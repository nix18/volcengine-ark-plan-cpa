package volc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type funcHTTPClient func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)

func (f funcHTTPClient) Do(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	return f(ctx, req)
}

func TestSignRequestGoldenNoAWS4PrefixAndSecurityToken(t *testing.T) {
	ts := time.Date(2026, 4, 15, 12, 34, 56, 0, time.UTC)
	body := []byte(`{"Plan":"AgentPlan"}`)
	creds := Credentials{
		AccessKeyID:     "AKTPtestaccesskey",
		SecretAccessKey: "test-secret-key-xyz",
		SessionToken:    "sts-token-abc",
	}

	req, err := SignRequest("https://open.volcengineapi.com", "cn-beijing", "ark", "GetPersonalPlan", "2024-01-01", creds, body, ts)
	if err != nil {
		t.Fatalf("SignRequest error = %v", err)
	}
	if req.URL != "https://open.volcengineapi.com/?Action=GetPersonalPlan&Version=2024-01-01" {
		t.Fatalf("URL = %q", req.URL)
	}
	if req.Headers.Get("X-Security-Token") != "sts-token-abc" {
		t.Fatalf("X-Security-Token = %q", req.Headers.Get("X-Security-Token"))
	}
	auth := req.Headers.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=content-type;host;x-content-sha256;x-date;x-security-token") {
		t.Fatalf("unexpected SignedHeaders in Authorization: %s", auth)
	}

	// Independently compute expected signature using raw SK (no "AWS4" prefix) and assert exact match.
	payloadSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadSum[:])
	canonicalReq := strings.Join([]string{
		"POST",
		"/",
		"Action=GetPersonalPlan&Version=2024-01-01",
		"content-type:application/json\nhost:open.volcengineapi.com\nx-content-sha256:" + payloadHash + "\nx-date:20260415T123456Z\nx-security-token:sts-token-abc\n",
		"content-type;host;x-content-sha256;x-date;x-security-token",
		payloadHash,
	}, "\n")
	crHash := sha256.Sum256([]byte(canonicalReq))
	sts := "HMAC-SHA256\n20260415T123456Z\n20260415/cn-beijing/ark/request\n" + hex.EncodeToString(crHash[:])

	mac := func(k, d []byte) []byte {
		h := hmac.New(sha256.New, k)
		h.Write(d)
		return h.Sum(nil)
	}
	kDate := mac([]byte(creds.SecretAccessKey), []byte("20260415"))
	kRegion := mac(kDate, []byte("cn-beijing"))
	kService := mac(kRegion, []byte("ark"))
	kSigning := mac(kService, []byte("request"))
	wantSig := hex.EncodeToString(mac(kSigning, []byte(sts)))

	// Also verify AWS4-prefixed signature would be different and is NOT used.
	awsKDate := mac([]byte("AWS4"+creds.SecretAccessKey), []byte("20260415"))
	awsSig := hex.EncodeToString(mac(mac(mac(mac(awsKDate, []byte("cn-beijing")), []byte("ark")), []byte("request")), []byte(sts)))
	if wantSig == awsSig {
		t.Fatal("sanity check failed: signatures unexpectedly collided")
	}
	if !strings.HasSuffix(auth, "Signature="+wantSig) {
		t.Fatalf("signature mismatch:\ngot:  %s\nwant: ...Signature=%s", auth, wantSig)
	}

	// Without SessionToken, X-Security-Token must be omitted from headers and SignedHeaders.
	noTok := Credentials{AccessKeyID: "AKLTlongterm", SecretAccessKey: "sk-long"}
	req2, err := SignRequest("https://open.volcengineapi.com", "cn-beijing", "ark", "GetAFPUsage", "2024-01-01", noTok, []byte("{}"), ts)
	if err != nil {
		t.Fatalf("SignRequest(no token) error = %v", err)
	}
	if req2.Headers.Get("X-Security-Token") != "" {
		t.Fatalf("expected empty X-Security-Token, got %q", req2.Headers.Get("X-Security-Token"))
	}
	if strings.Contains(req2.Headers.Get("Authorization"), "x-security-token") {
		t.Fatalf("SignedHeaders must omit x-security-token when empty: %s", req2.Headers.Get("Authorization"))
	}
}

func TestOAuthDeviceAuthPollAndRefresh(t *testing.T) {
	pollCount := 0
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"2100012345","trn":"trn:iam::2100012345:user/alice"}`))
	idToken := "eyJhbGciOiJSUzI1NiJ9." + jwtPayload + ".sig"

	client := &Client{
		SSOURL: "https://signin.volcengine.com",
		HTTP: funcHTTPClient(func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			form, _ := url.ParseQuery(string(req.Body))
			switch {
			case strings.HasSuffix(req.URL, "/authorize/oauth/device_authorization"):
				if form.Get("client_id") != OAuthClientID || form.Get("scope") != OAuthScope {
					t.Fatalf("unexpected device_authorization form: %v", form)
				}
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body: []byte(`{
						"device_code":"dev-code-1",
						"user_code":"ABCD-EFGH",
						"verification_uri":"https://signin.volcengine.com/device",
						"verification_uri_complete":"https://signin.volcengine.com/device?user_code=ABCD-EFGH",
						"expires_in":600,
						"interval":5
					}`),
				}, nil
			case strings.HasSuffix(req.URL, "/authorize/oauth/token"):
				if form.Get("grant_type") == "refresh_token" {
					// Omit refresh_token to verify fallback preservation.
					return pluginapi.HTTPResponse{
						StatusCode: 200,
						Body: []byte(`{
							"access_token":"{\"access_key_id\":\"AKTPnew\",\"secret_access_key\":\"sk-new\",\"session_token\":\"tok-new\"}",
							"expires_in":900
						}`),
					}, nil
				}
				pollCount++
				switch pollCount {
				case 1:
					return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"error":"authorization_pending"}`)}, nil
				case 2:
					return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"error":"slow_down"}`)}, nil
				case 3:
					return pluginapi.HTTPResponse{StatusCode: 502, Body: []byte(`bad gateway`)}, nil
				default:
					return pluginapi.HTTPResponse{
						StatusCode: 200,
						Body: []byte(`{
							"access_token":"{\"access_key_id\":\"AKTP1\",\"secret_access_key\":\"sk-1\",\"session_token\":\"tok-1\"}",
							"refresh_token":"rt-initial",
							"id_token":"` + idToken + `",
							"expires_in":900
						}`),
					}, nil
				}
			default:
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
		}),
	}

	start, err := client.StartDeviceAuth(context.Background())
	if err != nil {
		t.Fatalf("StartDeviceAuth error = %v", err)
	}
	if start.LoginURL() != "https://signin.volcengine.com/device?user_code=ABCD-EFGH" {
		t.Fatalf("LoginURL = %q", start.LoginURL())
	}

	r1, err := client.PollDeviceToken(context.Background(), start.DeviceCode)
	if err != nil || !r1.Pending || r1.SlowDown {
		t.Fatalf("poll 1 => %+v, %v", r1, err)
	}
	r2, err := client.PollDeviceToken(context.Background(), start.DeviceCode)
	if err != nil || !r2.Pending || !r2.SlowDown {
		t.Fatalf("poll 2 => %+v, %v", r2, err)
	}
	_, err = client.PollDeviceToken(context.Background(), start.DeviceCode)
	var transErr *OAuthTransientError
	if !errors.As(err, &transErr) {
		t.Fatalf("poll 3 expected OAuthTransientError, got %v", err)
	}
	r4, err := client.PollDeviceToken(context.Background(), start.DeviceCode)
	if err != nil || r4.Pending {
		t.Fatalf("poll 4 => %+v, %v", r4, err)
	}
	if r4.AccessKeyID != "AKTP1" || r4.SessionToken != "tok-1" || r4.RefreshToken != "rt-initial" || r4.AccountID != "2100012345" || r4.TRN != "trn:iam::2100012345:user/alice" {
		t.Fatalf("unexpected token result: %+v", r4)
	}

	refreshed, err := client.RefreshDeviceToken(context.Background(), OAuthClientID, r4.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshDeviceToken error = %v", err)
	}
	if refreshed.AccessKeyID != "AKTPnew" || refreshed.RefreshToken != "rt-initial" {
		t.Fatalf("expected preserved refresh_token and new STS, got %+v", refreshed)
	}
}

func TestStartDeviceAuthRejectsUntrustedHost(t *testing.T) {
	client := &Client{
		HTTP: funcHTTPClient(func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"device_code":"d1","verification_uri":"https://evil.example.com/phish"}`),
			}, nil
		}),
	}
	if _, err := client.StartDeviceAuth(context.Background()); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("expected untrusted verification_uri rejection, got %v", err)
	}
}

func TestControlPlaneRPCs(t *testing.T) {
	creds := Credentials{AccessKeyID: "AKTP1", SecretAccessKey: "sk-1", SessionToken: "tok-1"}
	mode := "personal"

	client := &Client{
		HTTP: funcHTTPClient(func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			u, _ := url.Parse(req.URL)
			action := u.Query().Get("Action")
			switch action {
			case "ListSubscribeTrade":
				if mode == "personal" {
					return okJSON(map[string]any{"Items": []map[string]any{{"Status": "Effective", "BizInfo": "max"}}}), nil
				}
				return okJSON(map[string]any{"Items": []any{}}), nil
			case "GetPersonalPlan":
				return okJSON(map[string]any{"Status": "Inactive"}), nil
			case "GetSeatInfo":
				if mode == "enterprise" {
					return okJSON(map[string]any{
						"SeatID":        "seat-99",
						"BillingStatus": "Running",
						"BizInfo":       "large",
						"ApiKey":        "ark-enterprise-plaintext-key",
					}), nil
				}
				return okJSON(map[string]any{}), nil
			case "ListApiKeys":
				return okJSON(map[string]any{"Items": []map[string]any{
					{"Id": 10, "Status": "Disabled"},
					{"Id": 42, "Status": "Active"},
				}}), nil
			case "GetRawApiKey":
				var body map[string]any
				_ = json.Unmarshal(req.Body, &body)
				if body["Id"] != float64(42) {
					t.Fatalf("unexpected GetRawApiKey Id: %v", body["Id"])
				}
				return okJSON(map[string]any{"ApiKey": "ark-personal-plaintext-key"}), nil
			case "GetAFPUsage":
				return okJSON(map[string]any{
					"PlanType":    "max",
					"AFPFiveHour": map[string]any{"Quota": "1000", "Used": "250.5", "ResetTime": 1776260000000}, // ms & strings
					"AFPWeekly":   map[string]any{"Quota": 5000, "Used": 1000, "ResetTime": 1776800000},         // sec & numbers
					"AFPMonthly":  map[string]any{"Quota": "20000", "Used": 4000, "ResetTime": 0},
					"AFPDaily":    map[string]any{"Quota": 100, "Used": 99, "ResetTime": 1776260000},
				}), nil
			case "GetSeatAFPUsage":
				return okJSON(map[string]any{
					"SeatAFPUsages": []map[string]any{{
						"Tier":        "large",
						"AFPFiveHour": map[string]any{"Quota": 2000, "Used": 500, "ResetTime": 1776260000},
					}},
				}), nil
			case "ListAgentPlanVirtualModelID":
				return okJSON(map[string]any{
					"Data": []map[string]any{{
						"VirtualModelID": "doubao-seed-2.1-pro",
						"ModelCapability": map[string]any{
							"ContextWindow":       256000,
							"MaxCompletionTokens": 32768,
							"InputModalities":     []string{"text", "image"},
							"OutputModalities":    []string{"text"},
						},
					}},
				}), nil
			default:
				return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
			}
		}),
	}

	// Personal plan detection + API key + AFP usage.
	plan, err := client.DetectPlan(context.Background(), creds)
	if err != nil || !plan.Active || plan.Edition != EditionPersonal || plan.Tier != "max" {
		t.Fatalf("DetectPlan(personal) => %+v, %v", plan, err)
	}
	key, err := client.FetchAgentPlanAPIKey(context.Background(), creds, plan.Edition, plan)
	if err != nil || key != "ark-personal-plaintext-key" {
		t.Fatalf("FetchAgentPlanAPIKey(personal) => %q, %v", key, err)
	}
	usage, err := client.FetchAFPUsage(context.Background(), creds, EditionPersonal, "")
	if err != nil {
		t.Fatalf("FetchAFPUsage(personal) error = %v", err)
	}
	if usage.FiveHour == nil || usage.FiveHour.Quota != 1000 || usage.FiveHour.Used != 250.5 || !strings.HasPrefix(usage.FiveHour.ResetTime, "2026-") {
		t.Fatalf("unexpected FiveHour: %+v", usage.FiveHour)
	}
	if usage.Weekly == nil || usage.Weekly.Quota != 5000 || usage.Weekly.Used != 1000 || !strings.HasPrefix(usage.Weekly.ResetTime, "2026-") {
		t.Fatalf("unexpected Weekly: %+v", usage.Weekly)
	}
	if usage.Monthly == nil || usage.Monthly.Quota != 20000 || usage.Monthly.Used != 4000 || usage.Monthly.ResetTime != "" {
		t.Fatalf("unexpected Monthly: %+v", usage.Monthly)
	}

	// Enterprise seat detection + key + seat usage.
	mode = "enterprise"
	plan, err = client.DetectPlan(context.Background(), creds)
	if err != nil || !plan.Active || plan.Edition != EditionEnterprise || plan.SeatID != "seat-99" {
		t.Fatalf("DetectPlan(enterprise) => %+v, %v", plan, err)
	}
	key, err = client.FetchAgentPlanAPIKey(context.Background(), creds, plan.Edition, plan)
	if err != nil || key != "ark-enterprise-plaintext-key" {
		t.Fatalf("FetchAgentPlanAPIKey(enterprise) => %q, %v", key, err)
	}
	seatUsage, err := client.FetchAFPUsage(context.Background(), creds, EditionEnterprise, plan.SeatID)
	if err != nil || seatUsage.FiveHour == nil || seatUsage.FiveHour.Quota != 2000 {
		t.Fatalf("FetchAFPUsage(enterprise) => %+v, %v", seatUsage, err)
	}

	// Reject masked key.
	if _, err := client.FetchAgentPlanAPIKey(context.Background(), creds, EditionEnterprise, PlanInfo{APIKey: "ark-****masked"}); err == nil {
		t.Fatalf("expected masked key rejection")
	}

	// Virtual model discovery.
	vms, err := client.FetchVirtualModels(context.Background(), creds, EditionPersonal, "max")
	if err != nil || len(vms) != 1 || vms[0].ID != "doubao-seed-2.1-pro" || vms[0].ContextWindow != 256000 {
		t.Fatalf("FetchVirtualModels => %+v, %v", vms, err)
	}
}

func okJSON(result any) pluginapi.HTTPResponse {
	b, _ := json.Marshal(map[string]any{"Result": result})
	return pluginapi.HTTPResponse{StatusCode: 200, Body: b}
}
