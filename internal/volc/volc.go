// Package volc implements Volcengine OpenAPI V4 HMAC-SHA256 signing,
// Ark Agent Plan control-plane RPCs, and Volcengine SSO OAuth2 Device Grant.
package volc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/errclass"
)

const (
	DefaultOpenAPIURL = "https://open.volcengineapi.com"
	DefaultRegion     = "cn-beijing"
	ArkService        = "ark"
	ArkAPIVersion     = "2024-01-01"

	EditionPersonal   = "personal"
	EditionEnterprise = "enterprise"
)

// HostClient executes HTTP requests through CPA's host bridge.
type HostClient interface {
	Do(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

// Credentials holds Volcengine AK/SK and optional STS session token.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

func (c Credentials) Valid() bool {
	return strings.TrimSpace(c.AccessKeyID) != "" && strings.TrimSpace(c.SecretAccessKey) != ""
}

// Client calls Volcengine OpenAPI control-plane and SSO endpoints via HostClient.
type Client struct {
	OpenAPIURL string
	SSOURL     string
	Region     string
	AllowHTTP  bool
	HTTP       HostClient
	Now        func() time.Time
}

func (c *Client) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Client) openAPIURL() string {
	if c != nil && strings.TrimSpace(c.OpenAPIURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.OpenAPIURL), "/")
	}
	return DefaultOpenAPIURL
}

func (c *Client) region() string {
	if c != nil && strings.TrimSpace(c.Region) != "" {
		return strings.TrimSpace(c.Region)
	}
	return DefaultRegion
}

// APIError represents an error returned by Volcengine OpenAPI.
type APIError struct {
	Action     string
	StatusCode int
	Code       string
	Message    string
	RequestID  string
}

func (e *APIError) Error() string {
	msg := errclass.Redact(e.Message)
	if e.Code != "" && msg != "" {
		return fmt.Sprintf("volcengine %s failed (%s): %s", e.Action, e.Code, msg)
	}
	if e.Code != "" {
		return fmt.Sprintf("volcengine %s failed (%s)", e.Action, e.Code)
	}
	if msg != "" {
		return fmt.Sprintf("volcengine %s failed (http %d): %s", e.Action, e.StatusCode, msg)
	}
	return fmt.Sprintf("volcengine %s failed (http %d)", e.Action, e.StatusCode)
}

// SignRequest builds a signed Volcengine V4 HMAC-SHA256 OpenAPI POST request.
// Volcengine V4 signing derives kDate directly from raw SecretAccessKey bytes (no "AWS4" prefix).
func SignRequest(baseURL, region, service, action, version string, creds Credentials, body []byte, ts time.Time) (pluginapi.HTTPRequest, error) {
	if !creds.Valid() {
		return pluginapi.HTTPRequest{}, fmt.Errorf("missing Volcengine access credentials")
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return pluginapi.HTTPRequest{}, fmt.Errorf("invalid OpenAPI base URL")
	}
	if region == "" {
		region = DefaultRegion
	}
	if service == "" {
		service = ArkService
	}
	if version == "" {
		version = ArkAPIVersion
	}
	if body == nil {
		body = []byte("{}")
	}

	canonicalURI := u.Path
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	queryPairs := []struct{ k, v string }{
		{"Action", action},
		{"Version", version},
	}
	sort.Slice(queryPairs, func(i, j int) bool { return queryPairs[i].k < queryPairs[j].k })
	var qBuf strings.Builder
	for i, p := range queryPairs {
		if i > 0 {
			qBuf.WriteByte('&')
		}
		qBuf.WriteString(volcEncode(p.k))
		qBuf.WriteByte('=')
		qBuf.WriteString(volcEncode(p.v))
	}
	canonicalQuery := qBuf.String()

	utc := ts.UTC()
	xDate := utc.Format("20060102T150405Z")
	shortDate := utc.Format("20060102")
	payloadSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadSum[:])

	headerMap := map[string]string{
		"content-type":     "application/json",
		"host":             u.Host,
		"x-content-sha256": payloadHash,
		"x-date":           xDate,
	}
	if tok := strings.TrimSpace(creds.SessionToken); tok != "" {
		headerMap["x-security-token"] = tok
	}

	keys := make([]string, 0, len(headerMap))
	for k := range headerMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(headerMap[k]))
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalRequest := strings.Join([]string{
		http.MethodPost,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	credentialScope := fmt.Sprintf("%s/%s/%s/request", shortDate, region, service)
	stringToSign := strings.Join([]string{
		"HMAC-SHA256",
		xDate,
		credentialScope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte(creds.SecretAccessKey), []byte(shortDate))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	authHeader := fmt.Sprintf(
		"HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID, credentialScope, signedHeaders, signature,
	)

	headers := http.Header{
		"Content-Type":     {"application/json"},
		"Host":             {u.Host},
		"X-Date":           {xDate},
		"X-Content-Sha256": {payloadHash},
		"Authorization":    {authHeader},
	}
	if tok := strings.TrimSpace(creds.SessionToken); tok != "" {
		headers.Set("X-Security-Token", tok)
	}

	reqURL := fmt.Sprintf("%s://%s%s?%s", u.Scheme, u.Host, canonicalURI, canonicalQuery)
	return pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     reqURL,
		Headers: headers,
		Body:    body,
	}, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func volcEncode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// CallAction signs and executes one Ark OpenAPI action through HostClient.
func (c *Client) CallAction(ctx context.Context, creds Credentials, action string, payload any, out any) error {
	if c == nil || c.HTTP == nil {
		return fmt.Errorf("volcengine client unavailable")
	}
	var body []byte
	if payload == nil {
		body = []byte("{}")
	} else {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode %s request: %w", action, err)
		}
	}
	httpReq, err := SignRequest(c.openAPIURL(), c.region(), ArkService, action, ArkAPIVersion, creds, body, c.now())
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(ctx, httpReq)
	if err != nil {
		return fmt.Errorf("volcengine %s request failed: %s", action, errclass.Redact(err.Error()))
	}

	var envelope struct {
		ResponseMetadata struct {
			RequestID string `json:"RequestId"`
			Error     *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"ResponseMetadata"`
		Result json.RawMessage `json:"Result"`
	}
	if len(resp.Body) > 0 {
		_ = json.Unmarshal(resp.Body, &envelope)
	}
	if envelope.ResponseMetadata.Error != nil && (envelope.ResponseMetadata.Error.Code != "" || envelope.ResponseMetadata.Error.Message != "") {
		return &APIError{
			Action:     action,
			StatusCode: resp.StatusCode,
			Code:       envelope.ResponseMetadata.Error.Code,
			Message:    envelope.ResponseMetadata.Error.Message,
			RequestID:  envelope.ResponseMetadata.RequestID,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{
			Action:     action,
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(resp.Body)),
			RequestID:  envelope.ResponseMetadata.RequestID,
		}
	}
	if out != nil && len(envelope.Result) > 0 && string(envelope.Result) != "null" {
		if err := json.Unmarshal(envelope.Result, out); err != nil {
			return fmt.Errorf("decode %s response: %w", action, err)
		}
	}
	return nil
}

// PlanInfo describes an active Personal or Team (Enterprise) Agent Plan subscription.
type PlanInfo struct {
	Active  bool
	Edition string // "personal" or "enterprise"
	Tier    string // e.g. "small", "medium", "large", "max"
	SeatID  string
	APIKey  string
	Status  string
}

type subscribeTradeItem struct {
	Status       string `json:"Status"`
	BizInfo      string `json:"BizInfo"`
	ResourceName string `json:"ResourceName"`
	ResourceType string `json:"ResourceType"`
}

type seatInfoResult struct {
	SeatID        string `json:"SeatID"`
	SeatIdAlt     string `json:"SeatId"`
	BillingStatus string `json:"BillingStatus"`
	SeatStatus    string `json:"SeatStatus"`
	BizInfo       string `json:"BizInfo"`
	PlanType      string `json:"PlanType"`
	Tier          string `json:"Tier"`
	APIKey        string `json:"ApiKey"`
	APIKeyAlt     string `json:"APIKey"`
}

func (s seatInfoResult) seatID() string {
	if v := strings.TrimSpace(s.SeatID); v != "" {
		return v
	}
	return strings.TrimSpace(s.SeatIdAlt)
}

func (s seatInfoResult) apiKey() string {
	if v := strings.TrimSpace(s.APIKey); v != "" {
		return v
	}
	return strings.TrimSpace(s.APIKeyAlt)
}

func (s seatInfoResult) tier() string {
	for _, v := range []string{s.BizInfo, s.Tier, s.PlanType} {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// DetectPlan checks personal Agent Plan (ListSubscribeTrade -> GetPersonalPlan fallback)
// and enterprise/team Agent Plan seat (GetSeatInfo).
func (c *Client) DetectPlan(ctx context.Context, creds Credentials) (PlanInfo, error) {
	var firstErr error

	// 1. Personal subscription via ListSubscribeTrade.
	var tradeRes struct {
		Items  []subscribeTradeItem `json:"Items"`
		List   []subscribeTradeItem `json:"List"`
		Data   []subscribeTradeItem `json:"Data"`
		Trades []subscribeTradeItem `json:"Trades"`
	}
	tradeReq := map[string]any{
		"ResourceTypes": []string{"AgentPlan"},
		"BizInfos":      []string{"small", "medium", "large", "max"},
		"ResourceNames": []string{"RealAgentPlanPersonal"},
	}
	if err := c.CallAction(ctx, creds, "ListSubscribeTrade", tradeReq, &tradeRes); err == nil {
		items := append(append(append(tradeRes.Items, tradeRes.List...), tradeRes.Data...), tradeRes.Trades...)
		for _, item := range items {
			if isActiveTradeStatus(item.Status) {
				return PlanInfo{
					Active:  true,
					Edition: EditionPersonal,
					Tier:    strings.TrimSpace(item.BizInfo),
					Status:  strings.TrimSpace(item.Status),
				}, nil
			}
		}
	} else {
		firstErr = err
	}

	// 2. Fallback: GetPersonalPlan.
	var personalRes struct {
		Status     string `json:"Status"`
		BizInfo    string `json:"BizInfo"`
		PlanType   string `json:"PlanType"`
		Tier       string `json:"Tier"`
		Active     bool   `json:"Active"`
		IsActive   bool   `json:"IsActive"`
		Subscribed bool   `json:"Subscribed"`
	}
	if err := c.CallAction(ctx, creds, "GetPersonalPlan", map[string]any{"Plan": "AgentPlan"}, &personalRes); err == nil {
		if isActiveTradeStatus(personalRes.Status) || strings.EqualFold(strings.TrimSpace(personalRes.Status), "Active") ||
			personalRes.Active || personalRes.IsActive || personalRes.Subscribed {
			tier := firstNonEmpty(personalRes.BizInfo, personalRes.Tier, personalRes.PlanType)
			return PlanInfo{
				Active:  true,
				Edition: EditionPersonal,
				Tier:    tier,
				Status:  strings.TrimSpace(personalRes.Status),
			}, nil
		}
	} else if firstErr == nil {
		firstErr = err
	}

	// 3. Enterprise/Team seat via GetSeatInfo.
	var seat seatInfoResult
	seatReq := map[string]any{
		"ProjectName": "default",
		"Scene":       "agent_plan_enterprise",
	}
	if err := c.CallAction(ctx, creds, "GetSeatInfo", seatReq, &seat); err == nil {
		sid := seat.seatID()
		if sid != "" && (strings.EqualFold(strings.TrimSpace(seat.BillingStatus), "Running") ||
			strings.EqualFold(strings.TrimSpace(seat.SeatStatus), "Active")) {
			return PlanInfo{
				Active:  true,
				Edition: EditionEnterprise,
				Tier:    seat.tier(),
				SeatID:  sid,
				APIKey:  seat.apiKey(),
				Status:  firstNonEmpty(seat.SeatStatus, seat.BillingStatus),
			}, nil
		}
	} else if firstErr == nil {
		firstErr = err
	}

	if firstErr != nil {
		return PlanInfo{}, firstErr
	}
	return PlanInfo{Active: false}, nil
}

func isActiveTradeStatus(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return s == "effective" || s == "running"
}

// FetchAgentPlanAPIKey retrieves the plaintext Ark API key for the detected plan.
func (c *Client) FetchAgentPlanAPIKey(ctx context.Context, creds Credentials, edition string, seatInfo PlanInfo) (string, error) {
	if strings.EqualFold(strings.TrimSpace(edition), EditionEnterprise) {
		key := strings.TrimSpace(seatInfo.APIKey)
		if key == "" {
			var seat seatInfoResult
			if err := c.CallAction(ctx, creds, "GetSeatInfo", map[string]any{
				"ProjectName": "default",
				"Scene":       "agent_plan_enterprise",
			}, &seat); err != nil {
				return "", err
			}
			key = seat.apiKey()
		}
		if err := validatePlaintextAPIKey(key); err != nil {
			return "", err
		}
		return key, nil
	}

	// Personal Agent Plan: ListApiKeys -> GetRawApiKey.
	var listRes struct {
		Items []struct {
			ID     int64  `json:"Id"`
			IDAlt  int64  `json:"ID"`
			Status string `json:"Status"`
		} `json:"Items"`
		ApiKeys []struct {
			ID     int64  `json:"Id"`
			IDAlt  int64  `json:"ID"`
			Status string `json:"Status"`
		} `json:"ApiKeys"`
	}
	listReq := map[string]any{
		"ProjectName": "default",
		"Filter": map[string]any{
			"AllowAll": true,
			"Scene":    "RealAgentPlanPersonal",
		},
		"PageNumber": 1,
		"PageSize":   100,
	}
	if err := c.CallAction(ctx, creds, "ListApiKeys", listReq, &listRes); err != nil {
		return "", err
	}

	var keyID int64
	for _, it := range append(listRes.Items, listRes.ApiKeys...) {
		id := it.ID
		if id <= 0 {
			id = it.IDAlt
		}
		if id > 0 && strings.EqualFold(strings.TrimSpace(it.Status), "Active") {
			keyID = id
			break
		}
	}
	if keyID <= 0 {
		return "", fmt.Errorf("no active Agent Plan API key found in Volcengine account")
	}

	var rawRes struct {
		ApiKey string `json:"ApiKey"`
		APIKey string `json:"APIKey"`
	}
	if err := c.CallAction(ctx, creds, "GetRawApiKey", map[string]any{
		"Id":          keyID,
		"ProjectName": "default",
	}, &rawRes); err != nil {
		return "", err
	}
	key := firstNonEmpty(rawRes.ApiKey, rawRes.APIKey)
	if err := validatePlaintextAPIKey(key); err != nil {
		return "", err
	}
	return key, nil
}

func validatePlaintextAPIKey(key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("Volcengine returned an empty Agent Plan API key")
	}
	if strings.Contains(key, "*") {
		return fmt.Errorf("Volcengine returned a masked Agent Plan API key")
	}
	return nil
}

// FlexFloat unmarshals a JSON number or numeric string into float64.
type FlexFloat float64

func (f *FlexFloat) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return err
		}
		*f = FlexFloat(v)
		return nil
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return err
	}
	*f = FlexFloat(v)
	return nil
}

// FlexInt64 unmarshals a JSON integer or numeric string into int64.
type FlexInt64 int64

func (n *FlexInt64) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		*n = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*n = 0
			return nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return err
		}
		*n = FlexInt64(v)
		return nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return err
	}
	*n = FlexInt64(v)
	return nil
}

// UsageWindow represents one AFP quota window (5-hour, weekly, or monthly).
type UsageWindow struct {
	Quota     float64
	Used      float64
	ResetTime string // RFC3339 UTC, or empty when unset
}

// AFPUsage holds normalized Volcengine Ark Agent Plan quota windows.
type AFPUsage struct {
	PlanType string
	FiveHour *UsageWindow
	Weekly   *UsageWindow
	Monthly  *UsageWindow
}

type rawUsageWindow struct {
	Quota     FlexFloat `json:"Quota"`
	Used      FlexFloat `json:"Used"`
	ResetTime FlexInt64 `json:"ResetTime"`
}

type rawAFPEntry struct {
	PlanType    string          `json:"PlanType"`
	Tier        string          `json:"Tier"`
	BizInfo     string          `json:"BizInfo"`
	AFPFiveHour *rawUsageWindow `json:"AFPFiveHour"`
	AFPWeekly   *rawUsageWindow `json:"AFPWeekly"`
	AFPMonthly  *rawUsageWindow `json:"AFPMonthly"`
	// AFPDaily is intentionally omitted (media/harness only).
}

func (r rawAFPEntry) toAFPUsage() AFPUsage {
	return AFPUsage{
		PlanType: firstNonEmpty(r.PlanType, r.Tier, r.BizInfo),
		FiveHour: convertWindow(r.AFPFiveHour),
		Weekly:   convertWindow(r.AFPWeekly),
		Monthly:  convertWindow(r.AFPMonthly),
	}
}

func convertWindow(w *rawUsageWindow) *UsageWindow {
	if w == nil || w.Quota <= 0 {
		return nil
	}
	return &UsageWindow{
		Quota:     float64(w.Quota),
		Used:      float64(w.Used),
		ResetTime: NormalizeResetTime(int64(w.ResetTime)),
	}
}

// NormalizeResetTime converts a Unix timestamp in seconds or milliseconds (>1e11) to RFC3339 UTC.
func NormalizeResetTime(raw int64) string {
	if raw <= 0 {
		return ""
	}
	if raw > 1e11 {
		return time.UnixMilli(raw).UTC().Format(time.RFC3339)
	}
	return time.Unix(raw, 0).UTC().Format(time.RFC3339)
}

// FetchAFPUsage retrieves Agent Plan usage windows for personal or enterprise plans.
func (c *Client) FetchAFPUsage(ctx context.Context, creds Credentials, edition, seatID string) (AFPUsage, error) {
	if strings.EqualFold(strings.TrimSpace(edition), EditionEnterprise) {
		if strings.TrimSpace(seatID) == "" {
			return AFPUsage{}, fmt.Errorf("enterprise seat ID is required for GetSeatAFPUsage")
		}
		var res struct {
			SeatAFPUsages []rawAFPEntry `json:"SeatAFPUsages"`
		}
		if err := c.CallAction(ctx, creds, "GetSeatAFPUsage", map[string]any{
			"SeatIDs": []string{strings.TrimSpace(seatID)},
		}, &res); err != nil {
			return AFPUsage{}, err
		}
		if len(res.SeatAFPUsages) == 0 {
			return AFPUsage{}, fmt.Errorf("GetSeatAFPUsage returned no seat usage entries")
		}
		return res.SeatAFPUsages[0].toAFPUsage(), nil
	}

	var res rawAFPEntry
	if err := c.CallAction(ctx, creds, "GetAFPUsage", map[string]any{}, &res); err != nil {
		return AFPUsage{}, err
	}
	return res.toAFPUsage(), nil
}

// VirtualModel describes one Agent Plan model returned by ListAgentPlanVirtualModelID.
type VirtualModel struct {
	ID                  string
	ContextWindow       int64
	MaxCompletionTokens int64
	InputModalities     []string
	OutputModalities    []string
}

// FetchVirtualModels queries ListAgentPlanVirtualModelID for dynamic model discovery.
func (c *Client) FetchVirtualModels(ctx context.Context, creds Credentials, edition, bizInfo string) ([]VirtualModel, error) {
	req := map[string]any{}
	if e := strings.TrimSpace(edition); e != "" {
		req["Edition"] = e
	}
	if b := strings.TrimSpace(bizInfo); b != "" {
		req["BizInfo"] = b
	}
	var res struct {
		Data []struct {
			VirtualModelID  string `json:"VirtualModelID"`
			ModelCapability struct {
				ContextWindow       int64    `json:"ContextWindow"`
				MaxCompletionTokens int64    `json:"MaxCompletionTokens"`
				InputModalities     []string `json:"InputModalities"`
				OutputModalities    []string `json:"OutputModalities"`
			} `json:"ModelCapability"`
		} `json:"Data"`
	}
	if err := c.CallAction(ctx, creds, "ListAgentPlanVirtualModelID", req, &res); err != nil {
		return nil, err
	}
	out := make([]VirtualModel, 0, len(res.Data))
	for _, row := range res.Data {
		id := strings.TrimSpace(row.VirtualModelID)
		if id == "" {
			continue
		}
		out = append(out, VirtualModel{
			ID:                  id,
			ContextWindow:       row.ModelCapability.ContextWindow,
			MaxCompletionTokens: row.ModelCapability.MaxCompletionTokens,
			InputModalities:     row.ModelCapability.InputModalities,
			OutputModalities:    row.ModelCapability.OutputModalities,
		})
	}
	return out, nil
}

// IsAuthOrPermissionError reports whether err is a Volcengine OpenAPI authorization or agreement failure.
func IsAuthOrPermissionError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden {
		return true
	}
	code := strings.ToLower(apiErr.Code)
	return strings.Contains(code, "accessdenied") ||
		strings.Contains(code, "unauthorized") ||
		strings.Contains(code, "agreement") ||
		strings.Contains(code, "forbidden")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
