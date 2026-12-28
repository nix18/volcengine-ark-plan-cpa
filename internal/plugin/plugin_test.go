package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type fakeHost struct {
	mu          sync.Mutex
	authDir     string
	files       map[string][]byte // name -> json
	httpHandler func(req hostHTTPReq) (pluginapi.HTTPResponse, error)
	streamResp  func(req hostHTTPReq) (int, [][]byte)
	emitted     [][]byte
	streamDone  chan string
	streams     map[string][][]byte
	streamIdx   map[string]int
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	return &fakeHost{
		authDir:    t.TempDir(),
		files:      make(map[string][]byte),
		streamDone: make(chan string, 4),
		streams:    make(map[string][][]byte),
		streamIdx:  make(map[string]int),
	}
}

func (h *fakeHost) writeAuthFile(name string, content []byte) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := filepath.Join(h.authDir, name)
	_ = os.WriteFile(p, content, 0o600)
	h.files[name] = append([]byte(nil), content...)
	return p
}

func (h *fakeHost) call(method string, payload []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodHostLog:
		return okEnvelope(struct{}{}), nil
	case pluginabi.MethodHostAuthList:
		h.mu.Lock()
		defer h.mu.Unlock()
		var entries []pluginapi.HostAuthFileEntry
		for name, raw := range h.files {
			var rec storedAuthRecord
			_ = json.Unmarshal(raw, &rec)
			entries = append(entries, pluginapi.HostAuthFileEntry{
				ID:        rec.ID,
				AuthIndex: name,
				Name:      name,
				Path:      filepath.Join(h.authDir, name),
				Type:      rec.Type,
				Provider:  rec.Type,
				Label:     rec.Label,
			})
		}
		return okEnvelope(hostAuthListResponse{Files: entries}), nil
	case pluginabi.MethodHostAuthGet:
		var req pluginapi.HostAuthGetRequest
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		raw, ok := h.files[req.AuthIndex]
		h.mu.Unlock()
		if !ok {
			return ErrEnvelope("not_found", "missing"), nil
		}
		return okEnvelope(pluginapi.HostAuthGetResponse{
			AuthIndex: req.AuthIndex,
			Name:      req.AuthIndex,
			Path:      filepath.Join(h.authDir, req.AuthIndex),
			JSON:      raw,
		}), nil
	case pluginabi.MethodHostAuthSave:
		var req pluginapi.HostAuthSaveRequest
		_ = json.Unmarshal(payload, &req)
		h.writeAuthFile(req.Name, req.JSON)
		return okEnvelope(struct{}{}), nil
	case pluginabi.MethodHostHTTPDo:
		var req hostHTTPReq
		_ = json.Unmarshal(payload, &req)
		if h.httpHandler == nil {
			return ErrEnvelope("no_handler", "unexpected http call"), nil
		}
		resp, err := h.httpHandler(req)
		if err != nil {
			return ErrEnvelope("http_error", err.Error()), nil
		}
		return okEnvelope(resp), nil
	case pluginabi.MethodHostHTTPDoStream:
		var req hostHTTPReq
		_ = json.Unmarshal(payload, &req)
		status, chunks := h.streamResp(req)
		id := "up-1"
		h.mu.Lock()
		h.streams[id] = chunks
		h.streamIdx[id] = 0
		h.mu.Unlock()
		return okEnvelope(hostStreamStartResp{StatusCode: status, StreamID: id}), nil
	case pluginabi.MethodHostHTTPStreamRead:
		var req hostStreamIDReq
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		chunks := h.streams[req.StreamID]
		idx := h.streamIdx[req.StreamID]
		if idx >= len(chunks) {
			h.mu.Unlock()
			return okEnvelope(hostStreamReadResp{Done: true}), nil
		}
		chunk := chunks[idx]
		h.streamIdx[req.StreamID] = idx + 1
		h.mu.Unlock()
		return okEnvelope(hostStreamReadResp{Payload: chunk}), nil
	case pluginabi.MethodHostHTTPStreamClose:
		return okEnvelope(struct{}{}), nil
	case pluginabi.MethodHostStreamEmit:
		var req struct {
			Payload []byte `json:"payload"`
		}
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		h.emitted = append(h.emitted, req.Payload)
		h.mu.Unlock()
		return okEnvelope(struct{}{}), nil
	case pluginabi.MethodHostStreamClose:
		var req struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(payload, &req)
		h.streamDone <- req.Error
		return okEnvelope(struct{}{}), nil
	default:
		return ErrEnvelope("unknown_host_method", method), nil
	}
}

func decodeTestEnvelope(t *testing.T, raw []byte, out any) pluginabi.Envelope {
	t.Helper()
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v (%s)", err, string(raw))
	}
	if env.OK && out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			t.Fatalf("unmarshal result: %v (%s)", err, string(env.Result))
		}
	}
	return env
}

func registerPlugin(t *testing.T, mgr *Manager, yamlCfg string) {
	t.Helper()
	req, _ := json.Marshal(lifecycleRequest{ConfigYAML: []byte(yamlCfg)})
	raw, err := mgr.HandleCall(pluginabi.MethodPluginRegister, req)
	if err != nil {
		t.Fatalf("register err = %v", err)
	}
	env := decodeTestEnvelope(t, raw, nil)
	if !env.OK {
		t.Fatalf("register failed: %+v", env.Error)
	}
}

func TestStartLoginReturnsProviderURIAndAuthenticatedOAuthSession(t *testing.T) {
	host := newFakeHost(t)
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/authorize/oauth/device_authorization") {
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body: []byte(`{
					"device_code":"secret-device-code-999",
					"user_code":"WS0K-G55S",
					"verification_uri":"https://signin.volcengine.com/authorize/oauth/device?trace_id=abc",
					"expires_in":300,
					"interval":5
				}`),
			}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: 404}, nil
	}
	mgr := NewManager(NewHostBridge(host.call))
	mgr.nowFn = func() time.Time { return now }
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()

	registerPlugin(t, mgr, "")
	mReg, _ := json.Marshal(pluginapi.ManagementRegistrationRequest{ResourceBasePath: "/v0/resource/plugins/volcengine-ark-plan-cpa"})
	_, _ = mgr.HandleCall(pluginabi.MethodManagementRegister, mReg)

	raw, _ := mgr.HandleCall(pluginabi.MethodAuthLoginStart, []byte(`{"Provider":"volcengine-ark-plan"}`))
	var startResp pluginapi.AuthLoginStartResponse
	if env := decodeTestEnvelope(t, raw, &startResp); !env.OK {
		t.Fatalf("StartLogin failed: %+v", env.Error)
	}
	wantURL := "https://signin.volcengine.com/authorize/oauth/device?trace_id=abc"
	if startResp.URL != wantURL {
		t.Fatalf("StartLogin URL = %q, want %q", startResp.URL, wantURL)
	}

	// Unauthenticated /device resource route must not exist (404).
	devReq, _ := json.Marshal(managementCallRequest{
		ManagementRequest: pluginapi.ManagementRequest{
			Method: "GET",
			Path:   "/v0/resource/plugins/volcengine-ark-plan-cpa/device",
			Query:  url.Values{"state": {startResp.State}},
		},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodManagementHandle, devReq)
	var devResp pluginapi.ManagementResponse
	decodeTestEnvelope(t, raw, &devResp)
	if devResp.StatusCode != 404 {
		t.Fatalf("expected 404 for removed /device resource route, got %d", devResp.StatusCode)
	}

	// Authenticated management route returns userCode + verificationUri without leaking device_code.
	sessReq, _ := json.Marshal(managementCallRequest{
		ManagementRequest: pluginapi.ManagementRequest{
			Method: "GET",
			Path:   "/v0/management/volcengine-ark-plan/oauth/session",
			Query:  url.Values{"state": {startResp.State}},
		},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodManagementHandle, sessReq)
	var sessResp pluginapi.ManagementResponse
	decodeTestEnvelope(t, raw, &sessResp)
	if sessResp.StatusCode != 200 || !strings.Contains(string(sessResp.Body), `"userCode":"WS0K-G55S"`) || strings.Contains(string(sessResp.Body), "secret-device-code-999") {
		t.Fatalf("unexpected oauth session response: status=%d body=%s", sessResp.StatusCode, string(sessResp.Body))
	}
}

func TestOAuthLoginLifecycleThrottleRefreshAndReconcilePreservation(t *testing.T) {
	host := newFakeHost(t)
	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	tokenPollCalls := 0
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"2100088888","trn":"trn:iam::2100088888:user/dev"}`))
	idToken := "hdr." + jwtPayload + ".sig"

	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(req.URL, "/authorize/oauth/device_authorization"):
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body: []byte(`{
					"device_code":"dc-xyz",
					"user_code":"WXYZ-1234",
					"verification_uri_complete":"https://signin.volcengine.com/device?code=WXYZ-1234",
					"expires_in":600,
					"interval":5
				}`),
			}, nil
		case strings.HasSuffix(req.URL, "/authorize/oauth/token"):
			form, _ := url.ParseQuery(string(req.Body))
			if form.Get("grant_type") == "refresh_token" {
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body: []byte(`{
						"access_token":"{\"access_key_id\":\"AKTP-refreshed\",\"secret_access_key\":\"sk-refreshed\",\"session_token\":\"tok-refreshed\"}",
						"expires_in":900
					}`),
				}, nil
			}
			tokenPollCalls++
			if tokenPollCalls == 1 {
				return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"error":"slow_down"}`)}, nil
			}
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body: []byte(`{
					"access_token":"{\"access_key_id\":\"AKTP-login\",\"secret_access_key\":\"sk-login\",\"session_token\":\"tok-login\"}",
					"refresh_token":"rt-login",
					"id_token":"` + idToken + `",
					"expires_in":900
				}`),
			}, nil
		default:
			u, _ := url.Parse(req.URL)
			switch u.Query().Get("Action") {
			case "ListSubscribeTrade":
				return okRPC(map[string]any{"Items": []map[string]any{{"Status": "Running", "BizInfo": "large"}}}), nil
			case "ListApiKeys":
				return okRPC(map[string]any{"Items": []map[string]any{{"Id": 77, "Status": "Active"}}}), nil
			case "GetRawApiKey":
				return okRPC(map[string]any{"ApiKey": "ark-oauth-provisioned-12345678"}), nil
			case "ListAgentPlanVirtualModelID":
				return okRPC(map[string]any{"Data": []map[string]any{{"VirtualModelID": "doubao-seed-2.1-pro"}}}), nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
		}
	}

	mgr := NewManager(NewHostBridge(host.call))
	mgr.nowFn = func() time.Time { return now }
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()

	// Register with empty api-keys (keyless OAuth-only mode).
	registerPlugin(t, mgr, "")

	// 1. StartLogin.
	raw, _ := mgr.HandleCall(pluginabi.MethodAuthLoginStart, []byte(`{"Provider":"volcengine-ark-plan"}`))
	var startResp pluginapi.AuthLoginStartResponse
	if env := decodeTestEnvelope(t, raw, &startResp); !env.OK {
		t.Fatalf("StartLogin failed: %+v", env.Error)
	}
	if startResp.URL != "https://signin.volcengine.com/device?code=WXYZ-1234" || startResp.State == "" {
		t.Fatalf("unexpected StartLogin resp: %+v", startResp)
	}

	// 2. First PollLogin -> slow_down (interval becomes 10s).
	pollReq, _ := json.Marshal(pluginapi.AuthLoginPollRequest{Provider: ProviderID, State: startResp.State, Metadata: startResp.Metadata})
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthLoginPoll, pollReq)
	var poll1 pluginapi.AuthLoginPollResponse
	decodeTestEnvelope(t, raw, &poll1)
	if poll1.Status != pluginapi.AuthLoginStatusPending || tokenPollCalls != 1 {
		t.Fatalf("poll1 => %+v calls=%d", poll1, tokenPollCalls)
	}

	// 3. Poll 3 seconds later -> throttled locally without calling upstream!
	now = now.Add(3 * time.Second)
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthLoginPoll, pollReq)
	var pollThrottled pluginapi.AuthLoginPollResponse
	decodeTestEnvelope(t, raw, &pollThrottled)
	if pollThrottled.Status != pluginapi.AuthLoginStatusPending || tokenPollCalls != 1 {
		t.Fatalf("expected throttled poll without upstream call; status=%v calls=%d", pollThrottled.Status, tokenPollCalls)
	}

	// 4. Advance past 10s slow_down interval -> succeeds & provisions Ark key!
	now = now.Add(8 * time.Second)
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthLoginPoll, pollReq)
	var pollOK pluginapi.AuthLoginPollResponse
	decodeTestEnvelope(t, raw, &pollOK)
	if pollOK.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("pollOK failed: %+v", pollOK)
	}
	if pollOK.Auth.Attributes["api_key"] != "ark-oauth-provisioned-12345678" || pollOK.Auth.Attributes["auth_mode"] != "oauth" || pollOK.Auth.Attributes["edition"] != "personal" {
		t.Fatalf("unexpected AuthData attributes: %+v", pollOK.Auth.Attributes)
	}
	if pollOK.Auth.NextRefreshAfter.IsZero() {
		t.Fatalf("NextRefreshAfter should be set")
	}

	// Save the OAuth credential to fake host & verify models are published even with empty api-keys!
	oauthPath := host.writeAuthFile(pollOK.Auth.FileName, pollOK.Auth.StorageJSON)

	// Reconfigure with a manual key, verify manual file exists, then remove manual key -> manual key deleted, OAuth preserved!
	registerPlugin(t, mgr, "api-keys:\n  - name: \"TempManual\"\n    value: \"ark-manual-temp-12345678\"\n")
	manualPath := filepath.Join(host.authDir, "TempManual.json")
	if _, err := os.Stat(manualPath); err != nil {
		t.Fatalf("expected managed manual credential file to be created: %v", err)
	}
	registerPlugin(t, mgr, "api-keys: []\n")

	if _, err := os.Stat(manualPath); !os.IsNotExist(err) {
		t.Fatalf("expected removed manual key file to be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(oauthPath); err != nil {
		t.Fatalf("OAuth credential file was deleted by config reconciliation! err=%v", err)
	}
	// Verify static models are still published because OAuth credential is active!
	raw, _ = mgr.HandleCall(pluginabi.MethodModelStatic, nil)
	var modelResp pluginapi.ModelResponse
	decodeTestEnvelope(t, raw, &modelResp)
	if len(modelResp.Models) == 0 {
		t.Fatalf("expected active models when OAuth credential exists with empty api-keys")
	}

	// 5. ParseAuth handles OAuth credential cleanly.
	parseReq, _ := json.Marshal(pluginapi.AuthParseRequest{
		Provider: ProviderID,
		FileName: pollOK.Auth.FileName,
		RawJSON:  pollOK.Auth.StorageJSON,
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthParse, parseReq)
	var parseResp pluginapi.AuthParseResponse
	decodeTestEnvelope(t, raw, &parseResp)
	if !parseResp.Handled || parseResp.Auth.Attributes["auth_mode"] != "oauth" || parseResp.Auth.Attributes["sts_ak"] != "AKTP-login" {
		t.Fatalf("unexpected ParseAuth(oauth): %+v", parseResp)
	}

	// 6. RefreshAuth refreshes STS and preserves api_key + refresh_token.
	refreshReq, _ := json.Marshal(pluginapi.AuthRefreshRequest{
		AuthID:       pollOK.Auth.ID,
		AuthProvider: ProviderID,
		StorageJSON:  pollOK.Auth.StorageJSON,
		Attributes:   pollOK.Auth.Attributes,
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthRefresh, refreshReq)
	var refreshResp pluginapi.AuthRefreshResponse
	decodeTestEnvelope(t, raw, &refreshResp)
	if refreshResp.Auth.Attributes["sts_ak"] != "AKTP-refreshed" ||
		refreshResp.Auth.Attributes["api_key"] != "ark-oauth-provisioned-12345678" ||
		refreshResp.Auth.Attributes["refresh_token"] != "rt-login" {
		t.Fatalf("unexpected RefreshAuth result: %+v", refreshResp.Auth.Attributes)
	}

	// 7. RefreshAuth is a no-op for manual api_key credentials.
	manualRefreshReq, _ := json.Marshal(pluginapi.AuthRefreshRequest{
		AuthID:       "volcengine-ark-plan-key-1",
		AuthProvider: ProviderID,
		StorageJSON:  []byte(`{"type":"volcengine-ark-plan","auth_mode":"api_key","api_key":"ark-manual-12345678"}`),
		Attributes:   map[string]string{"auth_mode": "api_key", "api_key": "ark-manual-12345678"},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthRefresh, manualRefreshReq)
	var manualRefreshResp pluginapi.AuthRefreshResponse
	if env := decodeTestEnvelope(t, raw, &manualRefreshResp); !env.OK || manualRefreshResp.Auth.Attributes["api_key"] != "ark-manual-12345678" {
		t.Fatalf("unexpected manual RefreshAuth: %+v (%+v)", manualRefreshResp, env.Error)
	}
}

func TestOAuthLoginAgreementFailureReturnsActionableError(t *testing.T) {
	host := newFakeHost(t)
	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(req.URL, "/authorize/oauth/device_authorization"):
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"device_code":"dc-err","verification_uri":"https://signin.volcengine.com/device","expires_in":600,"interval":5}`),
			}, nil
		case strings.HasSuffix(req.URL, "/authorize/oauth/token"):
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"{\"access_key_id\":\"AKTP1\",\"secret_access_key\":\"sk-1\",\"session_token\":\"tok-1\"}","refresh_token":"rt-1","expires_in":900}`),
			}, nil
		default:
			u, _ := url.Parse(req.URL)
			switch u.Query().Get("Action") {
			case "ListSubscribeTrade":
				return okRPC(map[string]any{"Items": []map[string]any{{"Status": "Effective", "BizInfo": "small"}}}), nil
			case "ListApiKeys":
				return pluginapi.HTTPResponse{
					StatusCode: 403,
					Body:       []byte(`{"ResponseMetadata":{"Error":{"Code":"AccessDenied.AgreementNotSigned","Message":"agreement required"}}}`),
				}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
		}
	}

	mgr := NewManager(NewHostBridge(host.call))
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "")

	raw, _ := mgr.HandleCall(pluginabi.MethodAuthLoginStart, []byte(`{"Provider":"volcengine-ark-plan"}`))
	var startResp pluginapi.AuthLoginStartResponse
	decodeTestEnvelope(t, raw, &startResp)

	pollReq, _ := json.Marshal(pluginapi.AuthLoginPollRequest{Provider: ProviderID, State: startResp.State, Metadata: startResp.Metadata})
	raw, _ = mgr.HandleCall(pluginabi.MethodAuthLoginPoll, pollReq)
	var pollResp pluginapi.AuthLoginPollResponse
	decodeTestEnvelope(t, raw, &pollResp)
	if pollResp.Status != pluginapi.AuthLoginStatusError ||
		!strings.Contains(pollResp.Message, agentPlanConsoleURL) ||
		!strings.Contains(pollResp.Message, "ark-...") {
		t.Fatalf("expected actionable agreement error with console URL and manual fallback, got %+v", pollResp)
	}
}

func TestExecuteThreeProtocolsAndStream(t *testing.T) {
	host := newFakeHost(t)
	var seen []hostHTTPReq
	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		seen = append(seen, req)
		switch {
		case strings.HasSuffix(req.URL, "/api/plan/v3/chat/completions"):
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":"chat-1","model":"doubao-seed-2.1-pro","choices":[]}`),
			}, nil
		case strings.HasSuffix(req.URL, "/api/plan/v1/messages"):
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":"msg-1","type":"message","model":"glm-5.4","content":[]}`),
			}, nil
		case strings.HasSuffix(req.URL, "/api/plan/v3/responses"):
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":"resp-1","model":"doubao-seed-2.1-pro","output":[]}`),
			}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		}
	}
	host.streamResp = func(req hostHTTPReq) (int, [][]byte) {
		seen = append(seen, req)
		return 200, [][]byte{
			[]byte("data: {\"id\":\"s1\",\"model\":\"glm-5.4\"}\n\n"),
			[]byte("data: [DONE]\n\n"),
		}
	}

	mgr := NewManager(NewHostBridge(host.call))
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "api-keys:\n  - \"ark-test-key-12345678\"\n")

	// 1. OpenAI Chat Completions.
	req1, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-test-key-12345678"},
			SourceFormat:    "openai",
			Model:           "ark-plan/doubao-seed-2.1-pro",
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","messages":[]}`),
		},
	})
	raw, _ := mgr.HandleCall(pluginabi.MethodExecutorExecute, req1)
	var exec1 pluginapi.ExecutorResponse
	if env := decodeTestEnvelope(t, raw, &exec1); !env.OK {
		t.Fatalf("openai execute failed: %+v", env.Error)
	}
	if !strings.Contains(string(exec1.Payload), `"model":"ark-plan/doubao-seed-2.1-pro"`) {
		t.Fatalf("expected response model prefix restoration, got %s", exec1.Payload)
	}

	// 2. Anthropic Messages: verify BOTH x-api-key AND Authorization Bearer + case-insensitive anthropic-beta.
	req2, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-test-key-12345678"},
			SourceFormat:    "claude",
			Model:           "ark-plan/glm-5.4",
			Headers:         http.Header{"anthropic-beta": {"prompt-caching-2024-07-31"}},
			OriginalRequest: []byte(`{"model":"ark-plan/glm-5.4","messages":[]}`),
		},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodExecutorExecute, req2)
	var exec2 pluginapi.ExecutorResponse
	if env := decodeTestEnvelope(t, raw, &exec2); !env.OK {
		t.Fatalf("claude execute failed: %+v", env.Error)
	}
	claudeReq := seen[len(seen)-1]
	if claudeReq.Headers.Get("x-api-key") != "ark-test-key-12345678" ||
		claudeReq.Headers.Get("Authorization") != "Bearer ark-test-key-12345678" ||
		claudeReq.Headers.Get("anthropic-version") != "2023-06-01" ||
		claudeReq.Headers.Get("anthropic-beta") != "prompt-caching-2024-07-31" {
		t.Fatalf("unexpected claude upstream headers: %+v", claudeReq.Headers)
	}

	// 3. OpenAI Responses.
	req3, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-test-key-12345678"},
			SourceFormat:    "openai-response",
			Model:           "ark-plan/doubao-seed-2.1-pro",
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","input":"hi"}`),
		},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodExecutorExecute, req3)
	if env := decodeTestEnvelope(t, raw, nil); !env.OK {
		t.Fatalf("responses execute failed: %+v", env.Error)
	}

	// 4. Streaming Chat Completions with model prefix restoration.
	req4, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-test-key-12345678"},
			SourceFormat:    "openai",
			Model:           "ark-plan/glm-5.4",
			Stream:          true,
			OriginalRequest: []byte(`{"model":"ark-plan/glm-5.4","stream":true,"messages":[]}`),
		},
		StreamID: "down-1",
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodExecutorExecuteStream, req4)
	if env := decodeTestEnvelope(t, raw, nil); !env.OK {
		t.Fatalf("stream failed: %+v", env.Error)
	}
	select {
	case errMsg := <-host.streamDone:
		if errMsg != "" {
			t.Fatalf("stream closed with error: %s", errMsg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not complete")
	}
	host.mu.Lock()
	emitted := append([][]byte(nil), host.emitted...)
	host.mu.Unlock()
	if len(emitted) != 1 || !strings.Contains(string(emitted[0]), `"model":"ark-plan/glm-5.4"`) {
		t.Fatalf("unexpected emitted stream chunks: %q", emitted)
	}
}

func TestQuotaOAuthAutoRefreshAndManualAKSKAndMissingCreds(t *testing.T) {
	host := newFakeHost(t)
	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	refreshedCalled := false

	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/authorize/oauth/token") {
			refreshedCalled = true
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body: []byte(`{
					"access_token":"{\"access_key_id\":\"AKTP-auto\",\"secret_access_key\":\"sk-auto\",\"session_token\":\"tok-auto\"}",
					"expires_in":900
				}`),
			}, nil
		}
		u, _ := url.Parse(req.URL)
		switch u.Query().Get("Action") {
		case "GetAFPUsage":
			return okRPC(map[string]any{
				"PlanType":    "max",
				"AFPFiveHour": map[string]any{"Quota": 100, "Used": 25, "ResetTime": 1776260000},
				"AFPWeekly":   map[string]any{"Quota": "500", "Used": "100", "ResetTime": 1776800000000},
				"AFPMonthly":  map[string]any{"Quota": 2000, "Used": 500, "ResetTime": 0},
				"AFPDaily":    map[string]any{"Quota": 10, "Used": 9, "ResetTime": 1776260000},
			}), nil
		case "ListSubscribeTrade":
			return okRPC(map[string]any{"Items": []any{}}), nil
		case "GetPersonalPlan":
			return okRPC(map[string]any{"Status": "Inactive"}), nil
		case "GetSeatInfo":
			return okRPC(map[string]any{
				"SeatID":        "seat-1",
				"BillingStatus": "Running",
				"BizInfo":       "large",
			}), nil
		case "GetSeatAFPUsage":
			return okRPC(map[string]any{
				"SeatAFPUsages": []map[string]any{{
					"Tier":        "large",
					"AFPFiveHour": map[string]any{"Quota": 1000, "Used": 200, "ResetTime": 1776260000},
				}},
			}), nil
		default:
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		}
	}

	mgr := NewManager(NewHostBridge(host.call))
	mgr.nowFn = func() time.Time { return now }
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "")

	// 1. OAuth credential with expired STS -> auto-refreshes STS then calls GetAFPUsage.
	qReq1, _ := json.Marshal(pluginapi.QuotaFetchRequest{
		AuthID:   "volcengine-ark-plan-oauth-1",
		Provider: ProviderID,
		Attributes: map[string]string{
			"auth_mode":      "oauth",
			"edition":        "personal",
			"tier":           "max",
			"sts_ak":         "AKTP-expired",
			"sts_sk":         "sk-expired",
			"sts_expires_at": now.Add(-1 * time.Minute).Format(time.RFC3339),
			"refresh_token":  "rt-1",
		},
	})
	raw, _ := mgr.HandleCall(pluginabi.MethodQuotaFetch, qReq1)
	var qResp1 pluginapi.QuotaFetchResponse
	if env := decodeTestEnvelope(t, raw, &qResp1); !env.OK {
		t.Fatalf("OAuth quota failed: %+v", env.Error)
	}
	if !refreshedCalled {
		t.Fatalf("expected expired STS to auto-refresh via RefreshDeviceToken")
	}
	if qResp1.Subscription == nil || qResp1.Subscription.Plan != "Agent Plan Max" {
		t.Fatalf("unexpected plan: %+v", qResp1.Subscription)
	}
	if len(qResp1.Groups) != 1 || len(qResp1.Groups[0].Buckets) != 3 {
		t.Fatalf("expected 3 buckets (rolling/weekly/monthly, skipping AFPDaily), got %+v", qResp1.Groups)
	}
	if qResp1.Groups[0].Buckets[0].Window != "rolling" || qResp1.Groups[0].Buckets[0].RemainingFraction != 0.75 {
		t.Fatalf("unexpected rolling bucket: %+v", qResp1.Groups[0].Buckets[0])
	}

	// 2. Manual API key with AK/SK and no cached edition -> auto-detects enterprise seat -> GetSeatAFPUsage.
	qReq2, _ := json.Marshal(pluginapi.QuotaFetchRequest{
		AuthID:   "volcengine-ark-plan-key-abc",
		Provider: ProviderID,
		Attributes: map[string]string{
			"auth_mode":  "api_key",
			"api_key":    "ark-12345678",
			"access_key": "AKLTreadonly",
			"secret_key": "sk-readonly",
		},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodQuotaFetch, qReq2)
	var qResp2 pluginapi.QuotaFetchResponse
	if env := decodeTestEnvelope(t, raw, &qResp2); !env.OK {
		t.Fatalf("Manual AK/SK quota failed: %+v", env.Error)
	}
	if qResp2.Subscription == nil || qResp2.Subscription.Plan != "Agent Plan Team Large" {
		t.Fatalf("unexpected enterprise plan: %+v", qResp2.Subscription)
	}

	// 3. Manual API key without AK/SK -> clear error.
	qReq3, _ := json.Marshal(pluginapi.QuotaFetchRequest{
		AuthID:   "volcengine-ark-plan-key-noak",
		Provider: ProviderID,
		Attributes: map[string]string{
			"auth_mode": "api_key",
			"api_key":   "ark-only-key",
		},
	})
	raw, _ = mgr.HandleCall(pluginabi.MethodQuotaFetch, qReq3)
	env3 := decodeTestEnvelope(t, raw, nil)
	if env3.OK || env3.Error == nil || !strings.Contains(env3.Error.Message, "OAuth") {
		t.Fatalf("expected actionable quota error without AK/SK, got %+v", env3)
	}
}

func TestManagementSettingsAndModelsEndpoint(t *testing.T) {
	host := newFakeHost(t)
	mgr := NewManager(NewHostBridge(host.call))
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "")

	raw, _ := mgr.HandleCall(pluginabi.MethodManagementRegister, nil)
	var reg struct {
		Routes    []map[string]string `json:"routes"`
		Resources []map[string]string `json:"resources"`
	}
	if env := decodeTestEnvelope(t, raw, &reg); !env.OK {
		t.Fatalf("management register failed: %+v", env.Error)
	}
	if len(reg.Routes) != 2 || reg.Routes[0]["Path"] != modelsRoutePath || reg.Routes[1]["Path"] != oauthSessionPath || len(reg.Resources) != 1 || reg.Resources[0]["Menu"] != pluginDisplayName || reg.Resources[0]["Path"] != settingsResourcePath {
		t.Fatalf("unexpected management registration: %+v", reg)
	}

	// Fetch /settings HTML.
	sReq, _ := json.Marshal(managementCallRequest{ManagementRequest: pluginapi.ManagementRequest{Path: "/v0/resource/plugins/volcengine-ark-plan-cpa/settings"}})
	raw, _ = mgr.HandleCall(pluginabi.MethodManagementHandle, sReq)
	var sResp pluginapi.ManagementResponse
	decodeTestEnvelope(t, raw, &sResp)
	if sResp.StatusCode != 200 || !strings.Contains(string(sResp.Body), "Volcengine Ark Plan") {
		t.Fatalf("unexpected settings response: status=%d", sResp.StatusCode)
	}

	// Fetch /volcengine-ark-plan/models JSON.
	mReq, _ := json.Marshal(managementCallRequest{ManagementRequest: pluginapi.ManagementRequest{Path: "/v0/management/volcengine-ark-plan/models"}})
	raw, _ = mgr.HandleCall(pluginabi.MethodManagementHandle, mReq)
	var mResp pluginapi.ManagementResponse
	decodeTestEnvelope(t, raw, &mResp)
	if mResp.StatusCode != 200 || !strings.Contains(string(mResp.Body), "ark-code-latest") {
		t.Fatalf("unexpected models response: status=%d body=%s", mResp.StatusCode, mResp.Body)
	}
}

func TestExecutePromptCacheKeyAutoFillAndPreserveClientValue(t *testing.T) {
	host := newFakeHost(t)
	var capturedBodies []string
	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		capturedBodies = append(capturedBodies, string(req.Body))
		return pluginapi.HTTPResponse{
			StatusCode: 200,
			Body:       []byte(`{"id":"ok","model":"doubao-seed-2.1-pro","choices":[]}`),
		}, nil
	}
	mgr := NewManager(NewHostBridge(host.call))
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "api-keys:\n  - ark-cache-test-key-1234\n")

	// 1. OpenAI Chat without prompt_cache_key + canonical_session_id -> auto-filled opaque key.
	req1, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:           "ark-plan/doubao-seed-2.1-pro",
			SourceFormat:    "openai",
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","messages":[{"role":"user","content":"hi"}]}`),
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-cache-test-key-1234"},
			Metadata:        map[string]any{"canonical_session_id": "sess-user-phone-13800138000"},
		},
	})
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodExecutorExecute, req1), nil); !env.OK {
		t.Fatalf("req1 failed: %+v", env.Error)
	}

	// 2. OpenAI Responses WITH client prompt_cache_key -> preserved verbatim.
	req2, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:           "ark-plan/doubao-seed-2.1-pro",
			SourceFormat:    "openai-response",
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","prompt_cache_key":"my-own-key","input":"hi"}`),
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-cache-test-key-1234"},
			Headers:         http.Header{"x-session-id": {"hdr-session-2"}},
		},
	})
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodExecutorExecute, req2), nil); !env.OK {
		t.Fatalf("req2 failed: %+v", env.Error)
	}

	// 3. Claude Messages with session header -> never injects prompt_cache_key.
	req3, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:           "ark-plan/doubao-seed-2.1-pro",
			SourceFormat:    "claude",
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`),
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-cache-test-key-1234"},
			Headers:         http.Header{"x-claude-code-session-id": {"cc-session-3"}},
		},
	})
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodExecutorExecute, req3), nil); !env.OK {
		t.Fatalf("req3 failed: %+v", env.Error)
	}

	if len(capturedBodies) != 3 {
		t.Fatalf("expected 3 captured bodies, got %d", len(capturedBodies))
	}
	var b1, b2, b3 map[string]any
	_ = json.Unmarshal([]byte(capturedBodies[0]), &b1)
	_ = json.Unmarshal([]byte(capturedBodies[1]), &b2)
	_ = json.Unmarshal([]byte(capturedBodies[2]), &b3)

	key1, _ := b1["prompt_cache_key"].(string)
	if !strings.HasPrefix(key1, "cpa_") || len(key1) != 36 || strings.Contains(key1, "13800138000") {
		t.Fatalf("expected hashed opaque prompt_cache_key, got %q", key1)
	}
	if b2["prompt_cache_key"] != "my-own-key" {
		t.Fatalf("client prompt_cache_key overwritten: %v", b2["prompt_cache_key"])
	}
	if _, has := b3["prompt_cache_key"]; has {
		t.Fatalf("claude request must not get prompt_cache_key: %s", capturedBodies[2])
	}
}

func TestPayloadPriorityAndThinkingMetadata(t *testing.T) {
	host := newFakeHost(t)
	var sentBody string
	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		sentBody = string(req.Body)
		return pluginapi.HTTPResponse{
			StatusCode: 200,
			Body:       []byte(`{"id":"ok","model":"doubao-seed-2.1-pro","choices":[]}`),
		}, nil
	}
	mgr := NewManager(NewHostBridge(host.call))
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "api-keys:\n  - ark-think-test-key-1234\n")

	mRaw := mustInvoke(t, mgr, pluginabi.MethodModelStatic, nil)
	var mResp pluginapi.ModelResponse
	decodeTestEnvelope(t, mRaw, &mResp)
	if len(mResp.Models) == 0 || mResp.Models[0].Thinking == nil || !mResp.Models[0].Thinking.ZeroAllowed || len(mResp.Models[0].Thinking.Levels) == 0 {
		t.Fatalf("expected ThinkingSupport on published models, got %+v", mResp.Models)
	}

	req, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:           "ark-plan/doubao-seed-2.1-pro",
			SourceFormat:    "openai",
			Payload:         []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","reasoning_effort":"high","messages":[{"role":"user","content":"hi"}]}`),
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro(high)","messages":[{"role":"user","content":"hi"}]}`),
			AuthProvider:    ProviderID,
			AuthAttributes:  map[string]string{"api_key": "ark-think-test-key-1234"},
		},
	})
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodExecutorExecute, req), nil); !env.OK {
		t.Fatalf("execute failed: %+v", env.Error)
	}
	if !strings.Contains(sentBody, `"reasoning_effort":"high"`) {
		t.Fatalf("expected Payload reasoning_effort to be forwarded, got %s", sentBody)
	}
}

func TestOAuthRefreshTokenRotationSerializedBetweenQuotaAndRefreshAuth(t *testing.T) {
	host := newFakeHost(t)
	var mu sync.Mutex
	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	activeRT := "rt-1"
	refreshCalls := 0

	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/authorize/oauth/token") {
			form, _ := url.ParseQuery(string(req.Body))
			gotRT := form.Get("refresh_token")
			mu.Lock()
			defer mu.Unlock()
			refreshCalls++
			if gotRT != activeRT {
				return pluginapi.HTTPResponse{
					StatusCode: 400,
					Body:       []byte(`{"error":"invalid_grant","error_description":"refresh token already rotated"}`),
				}, nil
			}
			var nextRT, nextAK string
			switch activeRT {
			case "rt-1":
				nextRT, nextAK = "rt-2", "AKTP-rot-2"
			case "rt-2":
				nextRT, nextAK = "rt-3", "AKTP-rot-3"
			default:
				nextRT, nextAK = "rt-4", "AKTP-rot-4"
			}
			activeRT = nextRT
			body, _ := json.Marshal(map[string]any{
				"access_token":  `{"access_key_id":"` + nextAK + `","secret_access_key":"sk-rot","session_token":"tok-rot"}`,
				"refresh_token": nextRT,
				"expires_in":    900,
			})
			return pluginapi.HTTPResponse{StatusCode: 200, Body: body}, nil
		}
		u, _ := url.Parse(req.URL)
		if u.Query().Get("Action") == "GetAFPUsage" {
			return okRPC(map[string]any{
				"PlanType":    "max",
				"AFPFiveHour": map[string]any{"Quota": 100, "Used": 10, "ResetTime": 1776260000},
			}), nil
		}
		return pluginapi.HTTPResponse{StatusCode: 404}, nil
	}

	mgr := NewManager(NewHostBridge(host.call))
	mgr.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "")

	initialRec := storedAuthRecord{
		Type:         ProviderID,
		ID:           "volcengine-ark-plan-oauth-rot",
		AuthMode:     authModeOAuth,
		APIKey:       "ark-rot-test-key-1234",
		ClientID:     "trn:signin:::devtools/cross-device",
		RefreshToken: "rt-1",
		STSAK:        "AKTP-expired",
		STSSK:        "sk-expired",
		STSToken:     "tok-expired",
		STSExpiresAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
		Edition:      "personal",
		Tier:         "max",
		Region:       "cn-beijing",
	}
	diskJSON, _ := json.Marshal(initialRec)
	diskAttrs := buildOAuthAttributes(initialRec)

	// 1. FetchQuota triggers in-memory STS refresh and rotates rt-1 -> rt-2.
	qReq, _ := json.Marshal(pluginapi.QuotaFetchRequest{
		AuthID:      initialRec.ID,
		Provider:    ProviderID,
		StorageJSON: diskJSON,
		Attributes:  diskAttrs,
	})
	var qResp pluginapi.QuotaFetchResponse
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodQuotaFetch, qReq), &qResp); !env.OK {
		t.Fatalf("FetchQuota 1 failed: %+v", env.Error)
	}

	// 2. RefreshAuth runs with stale disk JSON (rt-1) and flushes in-memory rt-2 without calling upstream again.
	rReq, _ := json.Marshal(pluginapi.AuthRefreshRequest{
		AuthID:       initialRec.ID,
		AuthProvider: ProviderID,
		StorageJSON:  diskJSON,
		Attributes:   diskAttrs,
	})
	var rResp pluginapi.AuthRefreshResponse
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodAuthRefresh, rReq), &rResp); !env.OK {
		t.Fatalf("RefreshAuth 1 failed: %+v", env.Error)
	}
	if rResp.Auth.Attributes["refresh_token"] != "rt-2" || rResp.Auth.Attributes["sts_ak"] != "AKTP-rot-2" {
		t.Fatalf("expected RefreshAuth to flush rotated rt-2 / AKTP-rot-2, got %+v", rResp.Auth.Attributes)
	}
	mu.Lock()
	callsAfterFlush := refreshCalls
	mu.Unlock()
	if callsAfterFlush != 1 {
		t.Fatalf("expected exactly 1 upstream refresh call after flush, got %d", callsAfterFlush)
	}

	// 3. Advance past STS expiry and run RefreshAuth + FetchQuota concurrently; lock must serialize to 1 call (rt-2 -> rt-3).
	mu.Lock()
	now = now.Add(16 * time.Minute)
	mu.Unlock()

	rReq2, _ := json.Marshal(pluginapi.AuthRefreshRequest{
		AuthID:       initialRec.ID,
		AuthProvider: ProviderID,
		StorageJSON:  rResp.Auth.StorageJSON,
		Attributes:   rResp.Auth.Attributes,
	})
	qReq2, _ := json.Marshal(pluginapi.QuotaFetchRequest{
		AuthID:      initialRec.ID,
		Provider:    ProviderID,
		StorageJSON: rResp.Auth.StorageJSON,
		Attributes:  rResp.Auth.Attributes,
	})

	var wg sync.WaitGroup
	var rOut, qOut []byte
	wg.Add(2)
	go func() {
		defer wg.Done()
		rOut = mustInvoke(t, mgr, pluginabi.MethodAuthRefresh, rReq2)
	}()
	go func() {
		defer wg.Done()
		qOut = mustInvoke(t, mgr, pluginabi.MethodQuotaFetch, qReq2)
	}()
	wg.Wait()

	var rResp2 pluginapi.AuthRefreshResponse
	if env := decodeTestEnvelope(t, rOut, &rResp2); !env.OK {
		t.Fatalf("concurrent RefreshAuth failed: %+v", env.Error)
	}
	var qResp2 pluginapi.QuotaFetchResponse
	if env := decodeTestEnvelope(t, qOut, &qResp2); !env.OK {
		t.Fatalf("concurrent FetchQuota failed: %+v", env.Error)
	}
	if rResp2.Auth.Attributes["refresh_token"] != "rt-3" || rResp2.Auth.Attributes["sts_ak"] != "AKTP-rot-3" {
		t.Fatalf("expected rotated rt-3 / AKTP-rot-3, got %+v", rResp2.Auth.Attributes)
	}
	mu.Lock()
	totalCalls := refreshCalls
	mu.Unlock()
	if totalCalls != 2 {
		t.Fatalf("expected exactly 2 total upstream refreshes across serialized concurrency, got %d", totalCalls)
	}
}

func TestOAuthExpiryKeepAliveAndTransientRetry(t *testing.T) {
	host := newFakeHost(t)
	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	oauthStatus := 503
	oauthBody := `{"error":"temporarily_unavailable"}`

	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/authorize/oauth/token") {
			return pluginapi.HTTPResponse{StatusCode: oauthStatus, Body: []byte(oauthBody)}, nil
		}
		if strings.HasSuffix(req.URL, "/api/plan/v3/chat/completions") {
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":"chat-keepalive","model":"doubao-seed-2.1-pro","choices":[]}`),
			}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: 404}, nil
	}

	mgr := NewManager(NewHostBridge(host.call))
	mgr.nowFn = func() time.Time { return now }
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()
	registerPlugin(t, mgr, "")

	rec := storedAuthRecord{
		Type:         ProviderID,
		ID:           "volcengine-ark-plan-oauth-keepalive",
		AuthMode:     authModeOAuth,
		APIKey:       "ark-keepalive-key-12345678",
		RefreshToken: "rt-expiring",
		STSAK:        "AKTP-old",
		STSSK:        "sk-old",
		STSToken:     "tok-old",
		STSExpiresAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
		Edition:      "personal",
		Tier:         "max",
		Region:       "cn-beijing",
	}
	rawRec, _ := json.Marshal(rec)
	attrs := buildOAuthAttributes(rec)

	// 1. Transient 503 keeps credential alive, preserves refresh_token, and schedules retry in 2m.
	rReq, _ := json.Marshal(pluginapi.AuthRefreshRequest{
		AuthID:       rec.ID,
		AuthProvider: ProviderID,
		StorageJSON:  rawRec,
		Attributes:   attrs,
	})
	var transientResp pluginapi.AuthRefreshResponse
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodAuthRefresh, rReq), &transientResp); !env.OK {
		t.Fatalf("transient RefreshAuth should keep alive, got err: %+v", env.Error)
	}
	if transientResp.Auth.Attributes["refresh_token"] != "rt-expiring" || transientResp.Auth.Attributes["oauth_expired"] != "" {
		t.Fatalf("transient error must preserve refresh_token and not mark expired: %+v", transientResp.Auth.Attributes)
	}
	if !transientResp.NextRefreshAfter.Equal(now.Add(oauthTransientRetryDelay)) {
		t.Fatalf("expected 2m transient retry, got %v", transientResp.NextRefreshAfter)
	}

	// 2. Terminal invalid_grant keeps ark-... alive, marks oauth_expired=true, and stops refresh scheduling.
	oauthStatus = 400
	oauthBody = `{"error":"invalid_grant","error_description":"refresh token expired"}`
	var expiredResp pluginapi.AuthRefreshResponse
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodAuthRefresh, rReq), &expiredResp); !env.OK {
		t.Fatalf("terminal RefreshAuth with ark-... key should keep alive, got err: %+v", env.Error)
	}
	if expiredResp.Auth.Attributes["api_key"] != "ark-keepalive-key-12345678" ||
		expiredResp.Auth.Attributes["oauth_expired"] != "true" ||
		expiredResp.Auth.Attributes["refresh_token"] != "" ||
		!expiredResp.NextRefreshAfter.IsZero() {
		t.Fatalf("unexpected keep-alive expired auth: %+v next=%v", expiredResp.Auth.Attributes, expiredResp.NextRefreshAfter)
	}

	// 3. ParseAuth on the kept-alive record publishes active OAuth models and schedules no refresh.
	parseReq, _ := json.Marshal(pluginapi.AuthParseRequest{
		Provider: ProviderID,
		FileName: rec.ID + ".json",
		RawJSON:  expiredResp.Auth.StorageJSON,
	})
	var parseResp pluginapi.AuthParseResponse
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodAuthParse, parseReq), &parseResp); !env.OK {
		t.Fatalf("ParseAuth failed: %+v", env.Error)
	}
	if !parseResp.Handled || parseResp.Auth.Attributes["oauth_expired"] != "true" || !parseResp.Auth.NextRefreshAfter.IsZero() {
		t.Fatalf("unexpected ParseAuth for expired keep-alive OAuth: %+v", parseResp)
	}

	// 4. Inference with the preserved ark-... API key still works!
	execReq, _ := json.Marshal(executorRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider:    ProviderID,
			AuthAttributes:  parseResp.Auth.Attributes,
			SourceFormat:    "openai",
			Model:           "ark-plan/doubao-seed-2.1-pro",
			OriginalRequest: []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","messages":[{"role":"user","content":"hi"}]}`),
		},
	})
	if env := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodExecutorExecute, execReq), nil); !env.OK {
		t.Fatalf("inference with kept-alive ark-... key failed: %+v", env.Error)
	}

	// 5. Quota query returns clear actionable re-login message.
	qReq, _ := json.Marshal(pluginapi.QuotaFetchRequest{
		AuthID:      rec.ID,
		Provider:    ProviderID,
		StorageJSON: expiredResp.Auth.StorageJSON,
		Attributes:  expiredResp.Auth.Attributes,
	})
	qEnv := decodeTestEnvelope(t, mustInvoke(t, mgr, pluginabi.MethodQuotaFetch, qReq), nil)
	if qEnv.OK || qEnv.Error == nil || !strings.Contains(qEnv.Error.Message, "remains active") {
		t.Fatalf("expected actionable OAuth expired quota error, got %+v", qEnv)
	}
}

func TestOAuthPeriodicKeepAlivePersistsRotatedTokenAndHandlesExpiry(t *testing.T) {
	host := newFakeHost(t)
	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	phase := 1
	tokenCalls := 0

	host.httpHandler = func(req hostHTTPReq) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/authorize/oauth/token") {
			tokenCalls++
			if phase == 1 {
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body: []byte(`{
						"access_token":"{\"access_key_id\":\"AKTP-ka-2\",\"secret_access_key\":\"sk-ka-2\",\"session_token\":\"tok-ka-2\"}",
						"refresh_token":"rt-ka-2",
						"expires_in":900
					}`),
				}, nil
			}
			return pluginapi.HTTPResponse{
				StatusCode: 400,
				Body:       []byte(`{"error":"invalid_grant","error_description":"session ended"}`),
			}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: 404}, nil
	}

	mgr := NewManager(NewHostBridge(host.call))
	mgr.nowFn = func() time.Time { return now }
	defer func() { _, _ = mgr.HandleCall(pluginabi.MethodPluginShutdown, nil) }()

	activeRec := storedAuthRecord{
		Type:         ProviderID,
		ID:           "volcengine-ark-plan-oauth-ka1",
		AuthMode:     authModeOAuth,
		APIKey:       "ark-ka-active-12345678",
		ClientID:     "trn:signin:::devtools/cross-device",
		RefreshToken: "rt-ka-1",
		STSAK:        "AKTP-ka-1",
		STSSK:        "sk-ka-1",
		STSToken:     "tok-ka-1",
		STSExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339),
		Edition:      "personal",
		Tier:         "max",
		Region:       "cn-beijing",
	}
	activeRaw, _ := json.Marshal(activeRec)
	activeName := activeRec.ID + ".json"
	activePath := host.writeAuthFile(activeName, activeRaw)

	alreadyExpiredRec := storedAuthRecord{
		Type:         ProviderID,
		ID:           "volcengine-ark-plan-oauth-ka-dead",
		AuthMode:     authModeOAuth,
		APIKey:       "ark-ka-dead-12345678",
		OAuthExpired: true,
		Region:       "cn-beijing",
	}
	deadRaw, _ := json.Marshal(alreadyExpiredRec)
	host.writeAuthFile(alreadyExpiredRec.ID+".json", deadRaw)

	registerPlugin(t, mgr, "oauth:\n  keepalive-interval: \"12h\"\n")

	// Phase 1: keepalive refreshes active OAuth record, persists rotated rt-ka-2, and skips already-expired record.
	mgr.runOAuthKeepAliveOnce(context.Background())
	if tokenCalls != 1 {
		t.Fatalf("expected 1 keepalive token call, got %d", tokenCalls)
	}
	savedBytes, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatalf("read saved auth file: %v", err)
	}
	var saved storedAuthRecord
	if err := json.Unmarshal(savedBytes, &saved); err != nil {
		t.Fatalf("unmarshal saved auth file: %v", err)
	}
	if saved.RefreshToken != "rt-ka-2" || saved.STSAK != "AKTP-ka-2" || saved.OAuthExpired {
		t.Fatalf("expected rotated persisted keepalive record, got %+v", saved)
	}

	// Phase 2: terminal invalid_grant marks oauth_expired=true and preserves ark-... API key.
	phase = 2
	mgr.runOAuthKeepAliveOnce(context.Background())
	if tokenCalls != 2 {
		t.Fatalf("expected 2nd keepalive token call, got %d", tokenCalls)
	}
	savedBytes, _ = os.ReadFile(activePath)
	var expired storedAuthRecord
	_ = json.Unmarshal(savedBytes, &expired)
	if !expired.OAuthExpired || expired.RefreshToken != "" || expired.APIKey != "ark-ka-active-12345678" {
		t.Fatalf("expected keepalive terminal expiry to preserve api_key and mark oauth_expired, got %+v", expired)
	}

	// Phase 3: subsequent tick skips now-expired record without calling upstream again.
	mgr.runOAuthKeepAliveOnce(context.Background())
	if tokenCalls != 2 {
		t.Fatalf("expected expired record to be skipped, got %d total calls", tokenCalls)
	}
}

func mustInvoke(t *testing.T, mgr *Manager, method string, req []byte) []byte {
	t.Helper()
	out, err := mgr.HandleCall(method, req)
	if err != nil {
		t.Fatalf("%s err = %v", method, err)
	}
	return out
}

func okRPC(result any) pluginapi.HTTPResponse {
	b, _ := json.Marshal(map[string]any{"Result": result})
	return pluginapi.HTTPResponse{StatusCode: 200, Body: b}
}
