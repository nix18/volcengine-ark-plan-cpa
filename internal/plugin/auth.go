package plugin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/config"
	"volcengine-ark-plan-cpa/internal/errclass"
	"volcengine-ark-plan-cpa/internal/volc"
)

const (
	DefaultCredentialName = "volcengine-ark-plan"

	authModeOAuth  = "oauth"
	authModeAPIKey = "api_key"

	agentPlanConsoleURL      = "https://ark.volcengine.com/region:cn-beijing/subscription/agent-plan"
	maxTransientPollErrs     = 5
	oauthTransientRetryDelay = 2 * time.Minute
)

type storedAuthRecord struct {
	Type         string `json:"type"`
	Provider     string `json:"provider,omitempty"`
	ID           string `json:"id"`
	Label        string `json:"label,omitempty"`
	AuthMode     string `json:"auth_mode,omitempty"`
	APIKey       string `json:"api_key"`
	AccessKey    string `json:"access_key,omitempty"`
	SecretKey    string `json:"secret_key,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	STSAK        string `json:"sts_ak,omitempty"`
	STSSK        string `json:"sts_sk,omitempty"`
	STSToken     string `json:"sts_token,omitempty"`
	STSExpiresAt string `json:"sts_expires_at,omitempty"`
	OAuthExpired bool   `json:"oauth_expired,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	TRN          string `json:"trn,omitempty"`
	Edition      string `json:"edition,omitempty"`
	Tier         string `json:"tier,omitempty"`
	SeatID       string `json:"seat_id,omitempty"`
	Region       string `json:"region,omitempty"`
	Disabled     *bool  `json:"disabled,omitempty"`
}

type oauthLoginSession struct {
	mu              sync.Mutex
	deviceCode      string
	userCode        string
	verificationURI string
	clientID        string
	scope           string
	interval        time.Duration
	expiresAt       time.Time
	nextPollAt      time.Time
	transientErrors int
}

// ParseAuth parses both OAuth-created credentials (auth_mode: "oauth") and
// config-managed manual API-key credentials (auth_mode: "api_key").
func (m *Manager) ParseAuth(_ context.Context, req pluginapi.AuthParseRequest) (pluginapi.AuthParseResponse, error) {
	var raw storedAuthRecord
	if err := json.Unmarshal(req.RawJSON, &raw); err != nil {
		if req.Provider == ProviderID {
			return pluginapi.AuthParseResponse{}, fmt.Errorf("volcengine-ark-plan auth record has invalid JSON")
		}
		return pluginapi.AuthParseResponse{}, nil
	}
	if (req.Provider != "" && req.Provider != ProviderID) || (raw.Type != ProviderID && raw.Provider != ProviderID) {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	apiKey := strings.TrimSpace(raw.APIKey)
	if apiKey == "" {
		return pluginapi.AuthParseResponse{}, fmt.Errorf("volcengine-ark-plan auth record has no api key")
	}
	if raw.ID == "" {
		raw.ID = req.FileName
	}

	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()

	mode := strings.ToLower(strings.TrimSpace(raw.AuthMode))
	if mode == "" {
		if strings.TrimSpace(raw.RefreshToken) != "" || strings.HasPrefix(raw.ID, oauthAuthPrefix) {
			mode = authModeOAuth
		} else {
			mode = authModeAPIKey
		}
	}

	region := strings.TrimSpace(raw.Region)
	if region == "" {
		region = cfg.Region
	}
	if region == "" {
		region = config.DefaultRegion
	}

	attrs := map[string]string{
		"api_key":   apiKey,
		"auth_mode": mode,
		"region":    region,
	}
	var nextRefresh time.Time
	var label string

	if mode == authModeOAuth {
		setIfNonEmpty(attrs, "client_id", raw.ClientID)
		setIfNonEmpty(attrs, "refresh_token", raw.RefreshToken)
		setIfNonEmpty(attrs, "sts_ak", raw.STSAK)
		setIfNonEmpty(attrs, "sts_sk", raw.STSSK)
		setIfNonEmpty(attrs, "sts_token", raw.STSToken)
		setIfNonEmpty(attrs, "sts_expires_at", raw.STSExpiresAt)
		setIfNonEmpty(attrs, "account_id", raw.AccountID)
		setIfNonEmpty(attrs, "trn", raw.TRN)
		setIfNonEmpty(attrs, "edition", raw.Edition)
		setIfNonEmpty(attrs, "tier", raw.Tier)
		setIfNonEmpty(attrs, "seat_id", raw.SeatID)
		if raw.OAuthExpired {
			attrs["oauth_expired"] = "true"
		} else if strings.TrimSpace(raw.RefreshToken) != "" {
			if exp, err := time.Parse(time.RFC3339, strings.TrimSpace(raw.STSExpiresAt)); err == nil {
				nextRefresh = volc.NextRefreshTime(m.now(), exp)
			}
		}
		label = strings.TrimSpace(raw.Label)
		if label == "" {
			label = oauthAccountLabel(raw.AccountID, raw.Edition, raw.Tier)
		}
		m.markOAuthActive(attrs)
	} else {
		ak, sk := strings.TrimSpace(raw.AccessKey), strings.TrimSpace(raw.SecretKey)
		if ak == "" || sk == "" {
			for _, entry := range cfg.APIKeys {
				if entry.Value == apiKey && entry.AccessKey != "" && entry.SecretKey != "" {
					ak, sk = entry.AccessKey, entry.SecretKey
					break
				}
			}
		}
		setIfNonEmpty(attrs, "access_key", ak)
		setIfNonEmpty(attrs, "secret_key", sk)
		setIfNonEmpty(attrs, "edition", raw.Edition)
		setIfNonEmpty(attrs, "tier", raw.Tier)
		setIfNonEmpty(attrs, "seat_id", raw.SeatID)
		label = accountLabel(cfg, apiKey, raw.Label, 0)
	}

	disabled := raw.Disabled != nil && *raw.Disabled
	return pluginapi.AuthParseResponse{
		Handled: true,
		Auth: pluginapi.AuthData{
			Provider:         ProviderID,
			ID:               raw.ID,
			FileName:         req.FileName,
			Label:            label,
			Disabled:         disabled,
			StorageJSON:      req.RawJSON,
			Attributes:       attrs,
			NextRefreshAfter: nextRefresh,
		},
	}, nil
}

// StartLogin initiates a Volcengine SSO OAuth2 Device Authorization Grant flow.
func (m *Manager) StartLogin(ctx context.Context, _ pluginapi.AuthLoginStartRequest) (pluginapi.AuthLoginStartResponse, error) {
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()

	timeout := cfg.RequestTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := m.volcClient(cfg, "")
	start, err := client.StartDeviceAuth(reqCtx)
	if err != nil {
		return pluginapi.AuthLoginStartResponse{}, err
	}

	now := m.now()
	expiresAt := now.Add(time.Duration(start.ExpiresIn) * time.Second)
	interval := time.Duration(start.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	state := newLoginState(start.DeviceCode)

	m.loginMu.Lock()
	if m.loginSessions == nil {
		m.loginSessions = make(map[string]*oauthLoginSession)
	}
	m.pruneExpiredLoginSessionsLocked(now)
	m.loginSessions[state] = &oauthLoginSession{
		deviceCode:      start.DeviceCode,
		userCode:        start.UserCode,
		verificationURI: start.LoginURL(),
		clientID:        volc.OAuthClientID,
		scope:           volc.OAuthScope,
		interval:        interval,
		expiresAt:       expiresAt,
		nextPollAt:      now,
	}
	m.loginMu.Unlock()

	return pluginapi.AuthLoginStartResponse{
		Provider:  ProviderID,
		URL:       start.LoginURL(),
		State:     state,
		ExpiresAt: expiresAt,
		Metadata: map[string]any{
			"device_code":      start.DeviceCode,
			"user_code":        start.UserCode,
			"verification_uri": start.LoginURL(),
			"client_id":        volc.OAuthClientID,
			"scope":            volc.OAuthScope,
			"interval":         int(interval.Seconds()),
			"expires_at":       expiresAt.UTC().Format(time.RFC3339),
		},
	}, nil
}

// lookupLoginDisplay returns only the public user-facing fields for an active
// OAuth device login session (never the secret device_code).
func (m *Manager) lookupLoginDisplay(state string) (userCode, verificationURI string, expiresAt time.Time, ok bool) {
	state = strings.TrimSpace(state)
	if state == "" {
		return "", "", time.Time{}, false
	}
	now := m.now()
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	m.pruneExpiredLoginSessionsLocked(now)
	sess, exists := m.loginSessions[state]
	if !exists || sess == nil {
		return "", "", time.Time{}, false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if now.After(sess.expiresAt) || strings.TrimSpace(sess.userCode) == "" {
		return "", "", time.Time{}, false
	}
	return sess.userCode, sess.verificationURI, sess.expiresAt, true
}

// PollLogin checks the Volcengine SSO device flow with interval throttling,
// then detects the user's Agent Plan subscription and fetches the Ark API key.
func (m *Manager) PollLogin(ctx context.Context, req pluginapi.AuthLoginPollRequest) (pluginapi.AuthLoginPollResponse, error) {
	now := m.now()
	sess := m.loadLoginSession(req.State, req.Metadata, now)
	if sess == nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "Volcengine login session not found or expired; please start login again",
		}, nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.deviceCode == "" {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "Volcengine login session not found or expired; please start login again",
		}, nil
	}
	if now.After(sess.expiresAt) {
		m.deleteLoginSession(req.State)
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "Volcengine login timed out; please start login again",
		}, nil
	}
	if now.Before(sess.nextPollAt) {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "Waiting for Volcengine SSO authorization...",
		}, nil
	}

	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	region := cfg.Region
	if region == "" {
		region = config.DefaultRegion
	}

	timeout := cfg.RequestTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := m.volcClient(cfg, region)
	tok, err := client.PollDeviceToken(reqCtx, sess.deviceCode)
	if err != nil {
		var transErr *volc.OAuthTransientError
		if errors.As(err, &transErr) {
			sess.transientErrors++
			if sess.transientErrors <= maxTransientPollErrs {
				sess.nextPollAt = now.Add(sess.interval)
				return pluginapi.AuthLoginPollResponse{
					Status:  pluginapi.AuthLoginStatusPending,
					Message: "Waiting for Volcengine SSO authorization (temporary server retry)...",
				}, nil
			}
		}
		m.deleteLoginSession(req.State)
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: errclass.Redact(err.Error()),
		}, nil
	}

	if tok.Pending {
		if tok.SlowDown {
			sess.interval += 5 * time.Second
		}
		sess.transientErrors = 0
		sess.nextPollAt = now.Add(sess.interval)
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "Waiting for Volcengine SSO authorization...",
		}, nil
	}

	// Token granted; clean up login session and provision Ark Agent Plan API key.
	m.deleteLoginSession(req.State)

	stsCreds := volc.Credentials{
		AccessKeyID:     tok.AccessKeyID,
		SecretAccessKey: tok.SecretAccessKey,
		SessionToken:    tok.SessionToken,
	}
	plan, err := client.DetectPlan(reqCtx, stsCreds)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: formatPlanProvisionError("failed to verify Agent Plan subscription", err),
		}, nil
	}
	if !plan.Active {
		return pluginapi.AuthLoginPollResponse{
			Status: pluginapi.AuthLoginStatusError,
			Message: fmt.Sprintf(
				"No active Volcengine Ark Agent Plan subscription found on this account. Subscribe or accept the Agent Plan agreement at %s, or configure an ark-... API key manually on the Volcengine Ark Plan settings page.",
				agentPlanConsoleURL,
			),
		}, nil
	}

	apiKey, err := client.FetchAgentPlanAPIKey(reqCtx, stsCreds, plan.Edition, plan)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: formatPlanProvisionError("failed to fetch Agent Plan API key", err),
		}, nil
	}

	expiresAt := now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	nextRefresh := volc.NextRefreshTime(now, expiresAt)
	authID := oauthAuthID(tok.AccountID, tok.TRN, apiKey)
	label := oauthAccountLabel(tok.AccountID, plan.Edition, plan.Tier)
	clientID := sess.clientID
	if clientID == "" {
		clientID = volc.OAuthClientID
	}

	record := storedAuthRecord{
		Type:         ProviderID,
		ID:           authID,
		Label:        label,
		AuthMode:     authModeOAuth,
		APIKey:       apiKey,
		ClientID:     clientID,
		RefreshToken: tok.RefreshToken,
		STSAK:        tok.AccessKeyID,
		STSSK:        tok.SecretAccessKey,
		STSToken:     tok.SessionToken,
		STSExpiresAt: expiresAt.UTC().Format(time.RFC3339),
		AccountID:    tok.AccountID,
		TRN:          tok.TRN,
		Edition:      plan.Edition,
		Tier:         plan.Tier,
		SeatID:       plan.SeatID,
		Region:       region,
	}
	rawJSON, err := json.Marshal(record)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "failed to encode OAuth credential record",
		}, nil
	}

	attrs := buildOAuthAttributes(record)
	m.putCachedSTS(authID, cachedSTS{
		creds:        stsCreds,
		refreshToken: tok.RefreshToken,
		expiresAt:    expiresAt,
	})
	m.activateFromOAuth(reqCtx, stsCreds, plan.Edition, plan.Tier)

	return pluginapi.AuthLoginPollResponse{
		Status:  pluginapi.AuthLoginStatusSuccess,
		Message: "Volcengine Ark Plan login succeeded",
		Auth: pluginapi.AuthData{
			Provider:         ProviderID,
			ID:               authID,
			FileName:         authID + ".json",
			Label:            label,
			StorageJSON:      rawJSON,
			Attributes:       attrs,
			NextRefreshAfter: nextRefresh,
		},
	}, nil
}

// RefreshAuth refreshes STS credentials for OAuth auths and leaves manual API-key auths unchanged.
// Refreshes are serialized per auth with FetchQuota to prevent refresh_token rotation races.
// When the OAuth refresh_token expires but a provisioned ark-... API key is present, the
// credential is kept alive for inference and STS refresh scheduling stops until re-login.
func (m *Manager) RefreshAuth(ctx context.Context, req pluginapi.AuthRefreshRequest) (pluginapi.AuthRefreshResponse, error) {
	var rec storedAuthRecord
	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &rec)
	}
	mode := strings.ToLower(strings.TrimSpace(rec.AuthMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(req.Attributes["auth_mode"]))
	}
	if mode != authModeOAuth {
		return pluginapi.AuthRefreshResponse{
			Auth: pluginapi.AuthData{
				Provider:    req.AuthProvider,
				ID:          req.AuthID,
				StorageJSON: req.StorageJSON,
				Metadata:    req.Metadata,
				Attributes:  req.Attributes,
			},
		}, nil
	}

	if rec.Type == "" {
		rec.Type = ProviderID
	}
	if rec.ID == "" {
		rec.ID = req.AuthID
	}
	rec.AuthMode = authModeOAuth
	if rec.APIKey == "" {
		rec.APIKey = strings.TrimSpace(req.Attributes["api_key"])
	}
	if rec.AccountID == "" {
		rec.AccountID = strings.TrimSpace(req.Attributes["account_id"])
	}
	if rec.TRN == "" {
		rec.TRN = strings.TrimSpace(req.Attributes["trn"])
	}
	if rec.Edition == "" {
		rec.Edition = strings.TrimSpace(req.Attributes["edition"])
	}
	if rec.Tier == "" {
		rec.Tier = strings.TrimSpace(req.Attributes["tier"])
	}
	if rec.SeatID == "" {
		rec.SeatID = strings.TrimSpace(req.Attributes["seat_id"])
	}

	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	region := firstNonEmptyStr(rec.Region, req.Attributes["region"], cfg.Region, config.DefaultRegion)
	rec.Region = region

	clientID := firstNonEmptyStr(rec.ClientID, req.Attributes["client_id"], volc.OAuthClientID)
	rec.ClientID = clientID

	authKey := firstNonEmptyStr(rec.ID, req.AuthID)
	unlock := m.lockSTSRefresh(authKey)
	defer unlock()

	now := m.now()
	diskRefreshToken := firstNonEmptyStr(rec.RefreshToken, req.Attributes["refresh_token"])
	diskExpiresAt, _ := time.Parse(time.RFC3339, firstNonEmptyStr(rec.STSExpiresAt, req.Attributes["sts_expires_at"]))
	cached, hasCached := m.getCachedSTS(authKey)

	// If FetchQuota already refreshed STS or rotated refresh_token in memory ahead of disk,
	// persist that fresher state directly without consuming the rotated token again.
	if hasCached && cached.creds.Valid() && now.Add(stsRefreshLeeway).Before(cached.expiresAt) &&
		(cached.expiresAt.After(diskExpiresAt) || (cached.refreshToken != "" && cached.refreshToken != diskRefreshToken)) {
		rec.RefreshToken = firstNonEmptyStr(cached.refreshToken, diskRefreshToken)
		rec.STSAK = cached.creds.AccessKeyID
		rec.STSSK = cached.creds.SecretAccessKey
		rec.STSToken = cached.creds.SessionToken
		rec.STSExpiresAt = cached.expiresAt.UTC().Format(time.RFC3339)
		rec.OAuthExpired = false
		return buildOAuthRefreshResponse(rec, req.Metadata, volc.NextRefreshTime(now, cached.expiresAt))
	}

	refreshToken := diskRefreshToken
	if hasCached && cached.refreshToken != "" && !diskExpiresAt.After(cached.expiresAt) {
		refreshToken = cached.refreshToken
	}

	oauthExpired := rec.OAuthExpired || strings.EqualFold(strings.TrimSpace(req.Attributes["oauth_expired"]), "true")
	if refreshToken == "" || (oauthExpired && diskRefreshToken == "") {
		if rec.APIKey != "" {
			return m.keepAliveExpiredOAuth(rec, req.Metadata)
		}
		return pluginapi.AuthRefreshResponse{}, fmt.Errorf("volcengine OAuth credential has no refresh_token; please log in again")
	}

	timeout := cfg.RequestTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := m.volcClient(cfg, region)
	tok, err := client.RefreshDeviceToken(reqCtx, clientID, refreshToken)
	if err != nil && volc.IsOAuthTerminalError(err) && diskRefreshToken != "" && diskRefreshToken != refreshToken {
		// Fallback to disk refresh_token once in case another login updated storage.
		tok, err = client.RefreshDeviceToken(reqCtx, clientID, diskRefreshToken)
	}
	if err != nil {
		if volc.IsOAuthTerminalError(err) {
			m.deleteCachedSTS(authKey)
			if rec.APIKey != "" {
				if m.bridge != nil {
					_ = m.bridge.Log("warn", "Volcengine OAuth session expired; keeping ark-... inference active until re-login", nil)
				}
				return m.keepAliveExpiredOAuth(rec, req.Metadata)
			}
			return pluginapi.AuthRefreshResponse{}, err
		}
		if rec.APIKey != "" {
			if m.bridge != nil {
				_ = m.bridge.Log("warn", fmt.Sprintf("Volcengine OAuth STS refresh failed transiently (%s); keeping ark-... inference active and retrying", errclass.Redact(err.Error())), nil)
			}
			rec.RefreshToken = refreshToken
			return buildOAuthRefreshResponse(rec, req.Metadata, now.Add(oauthTransientRetryDelay))
		}
		return pluginapi.AuthRefreshResponse{}, err
	}

	expiresAt := now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	nextRefresh := volc.NextRefreshTime(now, expiresAt)

	stsCreds := volc.Credentials{
		AccessKeyID:     tok.AccessKeyID,
		SecretAccessKey: tok.SecretAccessKey,
		SessionToken:    tok.SessionToken,
	}

	rec.RefreshToken = tok.RefreshToken
	rec.STSAK = tok.AccessKeyID
	rec.STSSK = tok.SecretAccessKey
	rec.STSToken = tok.SessionToken
	rec.STSExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	rec.OAuthExpired = false
	if tok.AccountID != "" {
		rec.AccountID = tok.AccountID
	}
	if tok.TRN != "" {
		rec.TRN = tok.TRN
	}
	if rec.APIKey == "" {
		if plan, pErr := client.DetectPlan(reqCtx, stsCreds); pErr == nil && plan.Active {
			rec.Edition = plan.Edition
			rec.Tier = plan.Tier
			rec.SeatID = plan.SeatID
			if key, kErr := client.FetchAgentPlanAPIKey(reqCtx, stsCreds, plan.Edition, plan); kErr == nil {
				rec.APIKey = key
			}
		}
	}

	m.putCachedSTS(authKey, cachedSTS{
		creds:        stsCreds,
		refreshToken: tok.RefreshToken,
		expiresAt:    expiresAt,
	})
	return buildOAuthRefreshResponse(rec, req.Metadata, nextRefresh)
}

func (m *Manager) keepAliveExpiredOAuth(rec storedAuthRecord, meta map[string]any) (pluginapi.AuthRefreshResponse, error) {
	rec.RefreshToken = ""
	rec.STSAK = ""
	rec.STSSK = ""
	rec.STSToken = ""
	rec.STSExpiresAt = ""
	rec.OAuthExpired = true
	return buildOAuthRefreshResponse(rec, meta, time.Time{})
}

// runOAuthKeepAliveOnce proactively refreshes all active, non-expired OAuth
// credentials and persists rotated refresh tokens + STS back to CPA storage.
func (m *Manager) runOAuthKeepAliveOnce(ctx context.Context) {
	if m.bridge == nil {
		return
	}
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()

	listCtx, cancelList := context.WithTimeout(ctx, registerRefreshTimeout)
	entries, err := m.bridge.AuthList(listCtx)
	cancelList()
	if err != nil {
		_ = m.bridge.Log("warn", fmt.Sprintf("volcengine-ark-plan oauth keepalive list failed: %v", err), nil)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if !entryIsOurs(entry) || entry.RuntimeOnly || strings.TrimSpace(entry.AuthIndex) == "" {
			continue
		}
		getCtx, cancelGet := context.WithTimeout(ctx, registerRefreshTimeout)
		fetched, gErr := m.bridge.AuthGet(getCtx, entry.AuthIndex)
		cancelGet()
		if gErr != nil || !isOAuthRawJSON(fetched.JSON) {
			continue
		}
		var rec storedAuthRecord
		if json.Unmarshal(fetched.JSON, &rec) != nil {
			continue
		}
		if (rec.Disabled != nil && *rec.Disabled) || rec.OAuthExpired {
			continue
		}
		m.keepAliveOAuthEntry(ctx, cfg, entry, fetched, rec)
	}
}

func (m *Manager) keepAliveOAuthEntry(ctx context.Context, cfg config.Config, entry pluginapi.HostAuthFileEntry, fetched pluginapi.HostAuthGetResponse, rec storedAuthRecord) {
	authKey := firstNonEmptyStr(rec.ID, entry.ID)
	if authKey == "" {
		return
	}
	unlock := m.lockSTSRefresh(authKey)
	defer unlock()

	now := m.now()
	diskRT := strings.TrimSpace(rec.RefreshToken)
	diskExp, _ := time.Parse(time.RFC3339, strings.TrimSpace(rec.STSExpiresAt))
	cached, hasCached := m.getCachedSTS(authKey)

	refreshToken := diskRT
	if hasCached && cached.refreshToken != "" && !diskExp.After(cached.expiresAt) {
		refreshToken = cached.refreshToken
	}
	if refreshToken == "" {
		return
	}

	name := firstNonEmptyStr(fetched.Name, entry.Name, authKey+".json")
	if !strings.HasSuffix(name, ".json") || filepath.Base(name) != name {
		name = authKey + ".json"
	}
	region := firstNonEmptyStr(rec.Region, cfg.Region, config.DefaultRegion)
	clientID := firstNonEmptyStr(rec.ClientID, volc.OAuthClientID)

	timeout := cfg.RequestTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := m.volcClient(cfg, region)
	tok, err := client.RefreshDeviceToken(reqCtx, clientID, refreshToken)
	if err != nil && volc.IsOAuthTerminalError(err) && diskRT != "" && diskRT != refreshToken {
		tok, err = client.RefreshDeviceToken(reqCtx, clientID, diskRT)
	}
	if err != nil {
		if volc.IsOAuthTerminalError(err) {
			m.deleteCachedSTS(authKey)
			if strings.TrimSpace(rec.APIKey) != "" {
				rec.RefreshToken = ""
				rec.STSAK = ""
				rec.STSSK = ""
				rec.STSToken = ""
				rec.STSExpiresAt = ""
				rec.OAuthExpired = true
				if raw, mErr := json.Marshal(rec); mErr == nil {
					saveCtx, cancelSave := context.WithTimeout(ctx, registerRefreshTimeout)
					_ = m.bridge.AuthSave(saveCtx, pluginapi.HostAuthSaveRequest{Name: name, JSON: raw})
					cancelSave()
				}
				_ = m.bridge.Log("warn", "Volcengine OAuth keepalive detected expired session; keeping ark-... inference active until re-login", nil)
			}
			return
		}
		_ = m.bridge.Log("warn", fmt.Sprintf("Volcengine OAuth keepalive refresh failed transiently: %s", errclass.Redact(err.Error())), nil)
		return
	}

	expiresAt := now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	stsCreds := volc.Credentials{
		AccessKeyID:     tok.AccessKeyID,
		SecretAccessKey: tok.SecretAccessKey,
		SessionToken:    tok.SessionToken,
	}
	if rec.Type == "" {
		rec.Type = ProviderID
	}
	if rec.ID == "" {
		rec.ID = authKey
	}
	rec.AuthMode = authModeOAuth
	rec.ClientID = clientID
	rec.Region = region
	rec.RefreshToken = tok.RefreshToken
	rec.STSAK = tok.AccessKeyID
	rec.STSSK = tok.SecretAccessKey
	rec.STSToken = tok.SessionToken
	rec.STSExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	rec.OAuthExpired = false
	if tok.AccountID != "" {
		rec.AccountID = tok.AccountID
	}
	if tok.TRN != "" {
		rec.TRN = tok.TRN
	}

	m.putCachedSTS(authKey, cachedSTS{
		creds:        stsCreds,
		refreshToken: tok.RefreshToken,
		expiresAt:    expiresAt,
	})
	m.mu.Lock()
	m.cpHint = &controlPlaneHint{creds: stsCreds, edition: rec.Edition, tier: rec.Tier}
	m.mu.Unlock()

	raw, mErr := json.Marshal(rec)
	if mErr != nil {
		return
	}
	saveCtx, cancelSave := context.WithTimeout(ctx, registerRefreshTimeout)
	sErr := m.bridge.AuthSave(saveCtx, pluginapi.HostAuthSaveRequest{Name: name, JSON: raw})
	cancelSave()
	if sErr != nil {
		_ = m.bridge.Log("warn", fmt.Sprintf("Volcengine OAuth keepalive save failed: %v", sErr), nil)
		return
	}
	_ = m.bridge.Log("info", "Volcengine OAuth keepalive refreshed STS credentials", nil)
}

func buildOAuthRefreshResponse(rec storedAuthRecord, meta map[string]any, nextRefresh time.Time) (pluginapi.AuthRefreshResponse, error) {
	rawJSON, err := json.Marshal(rec)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, fmt.Errorf("encode refreshed Volcengine OAuth record failed")
	}
	attrs := buildOAuthAttributes(rec)
	label := strings.TrimSpace(rec.Label)
	if label == "" {
		label = oauthAccountLabel(rec.AccountID, rec.Edition, rec.Tier)
	}
	return pluginapi.AuthRefreshResponse{
		Auth: pluginapi.AuthData{
			Provider:         ProviderID,
			ID:               rec.ID,
			Label:            label,
			StorageJSON:      rawJSON,
			Metadata:         meta,
			Attributes:       attrs,
			NextRefreshAfter: nextRefresh,
		},
		NextRefreshAfter: nextRefresh,
	}, nil
}

func formatPlanProvisionError(prefix string, err error) string {
	detail := errclass.Redact(err.Error())
	if volc.IsAuthOrPermissionError(err) || strings.Contains(strings.ToLower(detail), "agreement") || strings.Contains(strings.ToLower(detail), "no active") {
		return fmt.Sprintf(
			"%s: %s. Confirm your Agent Plan subscription and accept the service agreement at %s, or configure an ark-... API key manually on the Volcengine Ark Plan settings page.",
			prefix, detail, agentPlanConsoleURL,
		)
	}
	return fmt.Sprintf(
		"%s: %s. You can also check %s or configure an ark-... API key manually on the Volcengine Ark Plan settings page.",
		prefix, detail, agentPlanConsoleURL,
	)
}

func buildOAuthAttributes(rec storedAuthRecord) map[string]string {
	attrs := map[string]string{
		"api_key":   rec.APIKey,
		"auth_mode": authModeOAuth,
		"region":    rec.Region,
	}
	setIfNonEmpty(attrs, "client_id", rec.ClientID)
	setIfNonEmpty(attrs, "refresh_token", rec.RefreshToken)
	setIfNonEmpty(attrs, "sts_ak", rec.STSAK)
	setIfNonEmpty(attrs, "sts_sk", rec.STSSK)
	setIfNonEmpty(attrs, "sts_token", rec.STSToken)
	setIfNonEmpty(attrs, "sts_expires_at", rec.STSExpiresAt)
	setIfNonEmpty(attrs, "account_id", rec.AccountID)
	setIfNonEmpty(attrs, "trn", rec.TRN)
	setIfNonEmpty(attrs, "edition", rec.Edition)
	setIfNonEmpty(attrs, "tier", rec.Tier)
	setIfNonEmpty(attrs, "seat_id", rec.SeatID)
	if rec.OAuthExpired {
		attrs["oauth_expired"] = "true"
	}
	return attrs
}

func setIfNonEmpty(m map[string]string, k, v string) {
	if s := strings.TrimSpace(v); s != "" {
		m[k] = s
	}
}

func newLoginState(deviceCode string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	sum := sha256.Sum256([]byte(deviceCode))
	return hex.EncodeToString(sum[:16])
}

func (m *Manager) loadLoginSession(state string, meta map[string]any, now time.Time) *oauthLoginSession {
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	if m.loginSessions != nil {
		if s, ok := m.loginSessions[state]; ok {
			return s
		}
	}
	if len(meta) == 0 {
		return nil
	}
	dc, _ := meta["device_code"].(string)
	dc = strings.TrimSpace(dc)
	if dc == "" {
		return nil
	}
	clientID, _ := meta["client_id"].(string)
	if clientID == "" {
		clientID = volc.OAuthClientID
	}
	scope, _ := meta["scope"].(string)
	if scope == "" {
		scope = volc.OAuthScope
	}
	intervalSec := 5
	switch v := meta["interval"].(type) {
	case float64:
		if int(v) > 0 {
			intervalSec = int(v)
		}
	case int:
		if v > 0 {
			intervalSec = v
		}
	}
	expiresAt := now.Add(10 * time.Minute)
	if s, ok := meta["expires_at"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339, s); err == nil {
			expiresAt = parsed
		}
	}
	sess := &oauthLoginSession{
		deviceCode: dc,
		clientID:   clientID,
		scope:      scope,
		interval:   time.Duration(intervalSec) * time.Second,
		expiresAt:  expiresAt,
		nextPollAt: now,
	}
	if m.loginSessions == nil {
		m.loginSessions = make(map[string]*oauthLoginSession)
	}
	m.loginSessions[state] = sess
	return sess
}

func (m *Manager) deleteLoginSession(state string) {
	m.loginMu.Lock()
	delete(m.loginSessions, state)
	m.loginMu.Unlock()
}

func (m *Manager) pruneExpiredLoginSessionsLocked(now time.Time) {
	for k, s := range m.loginSessions {
		if now.After(s.expiresAt) {
			delete(m.loginSessions, k)
		}
	}
}

func oauthAuthID(accountID, trn, apiKey string) string {
	seed := strings.TrimSpace(accountID)
	if seed == "" {
		seed = strings.TrimSpace(trn)
	}
	if seed != "" {
		safe := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, seed)
		safe = strings.Trim(safe, "-")
		if safe != "" && len(safe) <= 48 {
			return oauthAuthPrefix + safe
		}
	}
	sum := sha256.Sum256([]byte(apiKey))
	return oauthAuthPrefix + hex.EncodeToString(sum[:16])
}

func oauthAccountLabel(accountID, edition, tier string) string {
	plan := formatAgentPlanName(edition, tier, "")
	if id := strings.TrimSpace(accountID); id != "" {
		return fmt.Sprintf("%s (%s)", plan, id)
	}
	return plan
}

func accountLabel(cfg config.Config, key, existing string, fallbackIndex int) string {
	index, configured := fallbackIndex, ""
	for i, entry := range cfg.APIKeys {
		if entry.Value == key {
			configured = strings.TrimSpace(entry.Name)
			index = i
			break
		}
	}
	label := strings.TrimSpace(existing)
	base := configured
	if base == "" {
		if label != "" && !generatedAccountLabel(label) {
			return label
		}
		base = DefaultCredentialName
		if len(cfg.APIKeys) > 1 {
			base = fmt.Sprintf("%s-%d", DefaultCredentialName, index+1)
		}
	}
	if label != "" && sameLabelFamily(label, base) {
		return label
	}
	return base
}

func sameLabelFamily(label, base string) bool {
	root := base
	if i := strings.LastIndexByte(base, '-'); i > 0 {
		if _, err := strconv.Atoi(base[i+1:]); err == nil {
			root = base[:i]
		}
	}
	l, r := strings.ToLower(label), strings.ToLower(root)
	if l == strings.ToLower(base) || l == r {
		return true
	}
	suffix, ok := strings.CutPrefix(l, r+"-")
	if !ok || suffix == "" {
		return false
	}
	_, err := strconv.Atoi(suffix)
	return err == nil
}

func generatedAccountLabel(label string) bool {
	switch {
	case label == DefaultCredentialName:
		return true
	case strings.HasPrefix(label, DefaultCredentialName+"-") && numericSuffix(label, DefaultCredentialName+"-"):
		return true
	case strings.HasPrefix(label, managedAuthPrefix):
		return true
	}
	return false
}

func labelTaken(taken map[string]struct{}, label string) bool {
	_, ok := taken[strings.ToLower(label)]
	return ok
}

func uniqueLabel(base string, taken map[string]struct{}) string {
	base = strings.TrimSpace(base)
	if base == "" {
		base = DefaultCredentialName
	}
	if !labelTaken(taken, base) {
		return base
	}
	root, n := base, 1
	if i := strings.LastIndexByte(base, '-'); i > 0 && i < len(base)-1 {
		if v, err := strconv.Atoi(base[i+1:]); err == nil && v > 0 {
			root, n = base[:i], v
		}
	}
	for {
		n++
		candidate := fmt.Sprintf("%s-%d", root, n)
		if !labelTaken(taken, candidate) {
			return candidate
		}
	}
}

func numericSuffix(label, prefix string) bool {
	_, err := strconv.Atoi(strings.TrimPrefix(label, prefix))
	return err == nil
}
