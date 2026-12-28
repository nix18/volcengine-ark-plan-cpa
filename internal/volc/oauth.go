package volc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/errclass"
)

const (
	DefaultSSOURL        = "https://signin.volcengine.com"
	OAuthClientID        = "trn:signin:::devtools/cross-device"
	OAuthScope           = "Console:All:All"
	OAuthDeviceInfo      = "CLIProxyAPI"
	OAuthDeviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

	defaultTokenExpiresIn = 900
	defaultPollInterval   = 5
)

func (c *Client) ssoURL() string {
	if c != nil && strings.TrimSpace(c.SSOURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.SSOURL), "/")
	}
	return DefaultSSOURL
}

// DeviceAuthStart holds the response from POST /authorize/oauth/device_authorization.
type DeviceAuthStart struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresIn               int
	Interval                int
}

// LoginURL returns the preferred user-facing login URL.
func (d DeviceAuthStart) LoginURL() string {
	if strings.TrimSpace(d.VerificationURIComplete) != "" {
		return strings.TrimSpace(d.VerificationURIComplete)
	}
	return strings.TrimSpace(d.VerificationURI)
}

// DeviceTokenResult holds either a pending status or completed STS + identity tokens.
type DeviceTokenResult struct {
	Pending         bool
	SlowDown        bool
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	RefreshToken    string
	ExpiresIn       int
	AccountID       string
	TRN             string
	IDToken         string
}

// OAuthTerminalError represents a non-retryable OAuth failure (denied, expired, invalid).
type OAuthTerminalError struct {
	Code        string
	Description string
}

func (e *OAuthTerminalError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("volcengine oauth failed (%s): %s", e.Code, errclass.Redact(e.Description))
	}
	return fmt.Sprintf("volcengine oauth failed (%s)", e.Code)
}

// OAuthTransientError represents a temporary 5xx / server_error during polling.
type OAuthTransientError struct {
	StatusCode int
	Message    string
}

func (e *OAuthTransientError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("volcengine oauth temporary error (http %d): %s", e.StatusCode, errclass.Redact(e.Message))
	}
	return fmt.Sprintf("volcengine oauth temporary error (http %d)", e.StatusCode)
}

// IsOAuthTerminalError reports whether err represents a terminal OAuth rejection
// (such as invalid_grant or expired_token) that requires interactive re-login.
func IsOAuthTerminalError(err error) bool {
	var term *OAuthTerminalError
	return errors.As(err, &term)
}

// IsOAuthTransientError reports whether err represents a temporary OAuth failure
// (network error, timeout, 429, or 5xx) that can be retried later.
func IsOAuthTransientError(err error) bool {
	var trans *OAuthTransientError
	return errors.As(err, &trans)
}

// StartDeviceAuth initiates a Volcengine SSO OAuth2 Device Authorization Grant flow.
func (c *Client) StartDeviceAuth(ctx context.Context) (DeviceAuthStart, error) {
	if c == nil || c.HTTP == nil {
		return DeviceAuthStart{}, fmt.Errorf("volcengine oauth client unavailable")
	}
	form := url.Values{}
	form.Set("client_id", OAuthClientID)
	form.Set("scope", OAuthScope)
	form.Set("device_info", OAuthDeviceInfo)

	resp, err := c.HTTP.Do(ctx, pluginapi.HTTPRequest{
		Method: http.MethodPost,
		URL:    c.ssoURL() + "/authorize/oauth/device_authorization",
		Headers: http.Header{
			"Content-Type": {"application/x-www-form-urlencoded"},
			"Accept":       {"application/json"},
		},
		Body: []byte(form.Encode()),
	})
	if err != nil {
		return DeviceAuthStart{}, fmt.Errorf("start Volcengine device login failed: %s", errclass.Redact(err.Error()))
	}
	if resp.StatusCode != http.StatusOK {
		return DeviceAuthStart{}, fmt.Errorf("start Volcengine device login failed (http %d): %s", resp.StatusCode, errclass.Redact(extractOAuthError(resp.Body)))
	}

	var decoded struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.Unmarshal(resp.Body, &decoded); err != nil {
		return DeviceAuthStart{}, fmt.Errorf("invalid device authorization response JSON")
	}
	if strings.TrimSpace(decoded.DeviceCode) == "" {
		return DeviceAuthStart{}, fmt.Errorf("device authorization response missing device_code")
	}
	start := DeviceAuthStart{
		DeviceCode:              strings.TrimSpace(decoded.DeviceCode),
		UserCode:                strings.TrimSpace(decoded.UserCode),
		VerificationURI:         strings.TrimSpace(decoded.VerificationURI),
		VerificationURIComplete: strings.TrimSpace(decoded.VerificationURIComplete),
		ExpiresIn:               decoded.ExpiresIn,
		Interval:                decoded.Interval,
	}
	if start.ExpiresIn <= 0 {
		start.ExpiresIn = 600
	}
	if start.Interval <= 0 {
		start.Interval = defaultPollInterval
	}
	loginURL := start.LoginURL()
	if err := c.validateVerificationURL(loginURL); err != nil {
		return DeviceAuthStart{}, err
	}
	return start, nil
}

func (c *Client) validateVerificationURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("device authorization response missing verification_uri")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("device authorization returned invalid verification_uri")
	}
	if c != nil && c.AllowHTTP {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("device authorization returned unsupported verification_uri scheme %q", u.Scheme)
		}
		return nil
	}
	if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "signin.volcengine.com") {
		return fmt.Errorf("device authorization returned untrusted verification_uri host %q", u.Host)
	}
	return nil
}

// PollDeviceToken exchanges a device_code for STS credentials or returns pending/error states.
func (c *Client) PollDeviceToken(ctx context.Context, deviceCode string) (DeviceTokenResult, error) {
	if c == nil || c.HTTP == nil {
		return DeviceTokenResult{}, fmt.Errorf("volcengine oauth client unavailable")
	}
	form := url.Values{}
	form.Set("grant_type", OAuthDeviceGrantType)
	form.Set("client_id", OAuthClientID)
	form.Set("scope", OAuthScope)
	form.Set("device_code", strings.TrimSpace(deviceCode))

	resp, err := c.HTTP.Do(ctx, pluginapi.HTTPRequest{
		Method: http.MethodPost,
		URL:    c.ssoURL() + "/authorize/oauth/token",
		Headers: http.Header{
			"Content-Type": {"application/x-www-form-urlencoded"},
			"Accept":       {"application/json"},
		},
		Body: []byte(form.Encode()),
	})
	if err != nil {
		return DeviceTokenResult{}, &OAuthTransientError{Message: err.Error()}
	}
	if resp.StatusCode >= 500 {
		return DeviceTokenResult{}, &OAuthTransientError{
			StatusCode: resp.StatusCode,
			Message:    extractOAuthError(resp.Body),
		}
	}
	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(resp.Body, &errBody)
		code := strings.ToLower(strings.TrimSpace(errBody.Error))
		switch code {
		case "authorization_pending":
			return DeviceTokenResult{Pending: true}, nil
		case "slow_down":
			return DeviceTokenResult{Pending: true, SlowDown: true}, nil
		case "server_error", "temporarily_unavailable":
			return DeviceTokenResult{}, &OAuthTransientError{
				StatusCode: resp.StatusCode,
				Message:    firstNonEmpty(errBody.ErrorDescription, code),
			}
		case "access_denied", "expired_token", "invalid_device_code", "invalid_grant":
			return DeviceTokenResult{}, &OAuthTerminalError{
				Code:        code,
				Description: errBody.ErrorDescription,
			}
		default:
			if code == "" {
				code = fmt.Sprintf("http_%d", resp.StatusCode)
			}
			return DeviceTokenResult{}, &OAuthTerminalError{
				Code:        code,
				Description: firstNonEmpty(errBody.ErrorDescription, extractOAuthError(resp.Body)),
			}
		}
	}
	return parseTokenResponse(resp.Body, "")
}

// RefreshDeviceToken refreshes STS credentials using a Volcengine OAuth refresh_token.
// If the response omits refresh_token, previousRefreshToken is preserved.
func (c *Client) RefreshDeviceToken(ctx context.Context, clientID, refreshToken string) (DeviceTokenResult, error) {
	if c == nil || c.HTTP == nil {
		return DeviceTokenResult{}, fmt.Errorf("volcengine oauth client unavailable")
	}
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return DeviceTokenResult{}, fmt.Errorf("missing Volcengine OAuth refresh_token")
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		clientID = OAuthClientID
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", clientID)
	form.Set("scope", OAuthScope)
	form.Set("refresh_token", refreshToken)

	resp, err := c.HTTP.Do(ctx, pluginapi.HTTPRequest{
		Method: http.MethodPost,
		URL:    c.ssoURL() + "/authorize/oauth/token",
		Headers: http.Header{
			"Content-Type": {"application/x-www-form-urlencoded"},
			"Accept":       {"application/json"},
		},
		Body: []byte(form.Encode()),
	})
	if err != nil {
		return DeviceTokenResult{}, &OAuthTransientError{Message: err.Error()}
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return DeviceTokenResult{}, &OAuthTransientError{
			StatusCode: resp.StatusCode,
			Message:    extractOAuthError(resp.Body),
		}
	}
	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(resp.Body, &errBody)
		code := strings.ToLower(strings.TrimSpace(errBody.Error))
		desc := firstNonEmpty(errBody.ErrorDescription, extractOAuthError(resp.Body))
		switch code {
		case "server_error", "temporarily_unavailable":
			return DeviceTokenResult{}, &OAuthTransientError{
				StatusCode: resp.StatusCode,
				Message:    firstNonEmpty(desc, code),
			}
		case "invalid_grant", "expired_token", "access_denied", "unauthorized_client", "invalid_token":
			return DeviceTokenResult{}, &OAuthTerminalError{
				Code:        code,
				Description: desc,
			}
		}
		if resp.StatusCode == http.StatusUnauthorized {
			if code == "" {
				code = "unauthorized"
			}
			return DeviceTokenResult{}, &OAuthTerminalError{
				Code:        code,
				Description: desc,
			}
		}
		return DeviceTokenResult{}, fmt.Errorf("refresh Volcengine OAuth token failed (http %d): %s", resp.StatusCode, errclass.Redact(desc))
	}
	return parseTokenResponse(resp.Body, refreshToken)
}

func parseTokenResponse(body []byte, fallbackRefreshToken string) (DeviceTokenResult, error) {
	var decoded struct {
		AccessToken  json.RawMessage `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		IDToken      string          `json:"id_token"`
		ExpiresIn    int             `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return DeviceTokenResult{}, fmt.Errorf("invalid OAuth token response JSON")
	}
	sts, err := parseAccessTokenSTS(decoded.AccessToken)
	if err != nil {
		return DeviceTokenResult{}, err
	}
	expiresIn := decoded.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = defaultTokenExpiresIn
	}
	rt := strings.TrimSpace(decoded.RefreshToken)
	if rt == "" {
		rt = strings.TrimSpace(fallbackRefreshToken)
	}
	accountID, trn := ParseIDTokenClaims(decoded.IDToken)
	return DeviceTokenResult{
		AccessKeyID:     sts.AccessKeyID,
		SecretAccessKey: sts.SecretAccessKey,
		SessionToken:    sts.SessionToken,
		RefreshToken:    rt,
		ExpiresIn:       expiresIn,
		AccountID:       accountID,
		TRN:             trn,
		IDToken:         strings.TrimSpace(decoded.IDToken),
	}, nil
}

func parseAccessTokenSTS(raw json.RawMessage) (Credentials, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return Credentials{}, fmt.Errorf("OAuth token response missing access_token")
	}
	var inner []byte
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return Credentials{}, fmt.Errorf("OAuth access_token is not a valid JSON string")
		}
		inner = []byte(s)
	} else {
		inner = raw
	}
	var payload struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token"`
		AccessKeyIDAlt  string `json:"AccessKeyId"`
		SecretKeyAlt    string `json:"SecretAccessKey"`
		SessionTokenAlt string `json:"SessionToken"`
	}
	if err := json.Unmarshal(inner, &payload); err != nil {
		return Credentials{}, fmt.Errorf("OAuth access_token does not contain valid STS JSON")
	}
	creds := Credentials{
		AccessKeyID:     firstNonEmpty(payload.AccessKeyID, payload.AccessKeyIDAlt),
		SecretAccessKey: firstNonEmpty(payload.SecretAccessKey, payload.SecretKeyAlt),
		SessionToken:    firstNonEmpty(payload.SessionToken, payload.SessionTokenAlt),
	}
	if !creds.Valid() {
		return Credentials{}, fmt.Errorf("OAuth access_token missing access_key_id or secret_access_key")
	}
	return creds, nil
}

// ParseIDTokenClaims extracts `sub` (AccountID) and `trn` from an unverified JWT payload.
func ParseIDTokenClaims(idToken string) (accountID, trn string) {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) < 2 {
		return "", ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims struct {
		Sub string `json:"sub"`
		TRN string `json:"trn"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return "", ""
	}
	return strings.TrimSpace(claims.Sub), strings.TrimSpace(claims.TRN)
}

func extractOAuthError(body []byte) string {
	var errBody struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Message          string `json:"message"`
	}
	if json.Unmarshal(body, &errBody) == nil {
		if msg := firstNonEmpty(errBody.ErrorDescription, errBody.Message, errBody.Error); msg != "" {
			return msg
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// NextRefreshTime computes expiresAt - 2m, clamped to at least now + 30s when TTL is short.
func NextRefreshTime(now time.Time, expiresAt time.Time) time.Time {
	target := expiresAt.Add(-2 * time.Minute)
	minTarget := now.Add(30 * time.Second)
	if target.Before(minTarget) {
		return minTarget
	}
	return target
}
