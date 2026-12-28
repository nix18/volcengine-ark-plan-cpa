package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/catalog"
	"volcengine-ark-plan-cpa/internal/config"
	"volcengine-ark-plan-cpa/internal/errclass"
	"volcengine-ark-plan-cpa/internal/volc"
)

const (
	ProviderID        = "volcengine-ark-plan"
	pluginName        = "volcengine-ark-plan-cpa"
	pluginDisplayName = "Volcengine Ark Plan"
	pluginAuthor      = "nix18"
	pluginVersion     = "0.1.8"
	githubRepoURL     = "https://github.com/nix18/volcengine-ark-plan-cpa"
	pluginLogo        = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1MTIiIGhlaWdodD0iNTEyIiB2aWV3Qm94PSIwIDAgNTEyIDUxMiIgZmlsbD0ibm9uZSI+PHJlY3Qgd2lkdGg9IjUxMiIgaGVpZ2h0PSI1MTIiIHJ4PSI5NiIgZmlsbD0iIzE2NjRGRiIvPjxwYXRoIGQ9Ik0yNTYgOTZMNDA4IDM4NEgzNDBMMjU2IDIyMEwxNzIgMzg0SDEwNEwyNTYgOTZaIiBmaWxsPSJ3aGl0ZSIvPjxwYXRoIGQ9Ik0yNTYgMjc2TDMwNCAzODRIMjA4TDI1NiAyNzZaIiBmaWxsPSIjOTRCRkZGIi8+PC9zdmc+"
)

const registerRefreshTimeout = 10 * time.Second

type controlPlaneHint struct {
	creds   volc.Credentials
	edition string
	tier    string
}

// Manager owns plugin state and dispatches all CPA v8 RPC methods.
type Manager struct {
	bridge *HostBridge
	nowFn  func() time.Time

	lifeMu sync.Mutex

	mu       sync.RWMutex
	cfg      config.Config
	mgr      *catalog.Manager
	hasOAuth bool
	cpHint   *controlPlaneHint
	stop     chan struct{}
	done     chan struct{}

	authWatchMu sync.Mutex
	authWatch   *authWatch

	loginMu       sync.Mutex
	loginSessions map[string]*oauthLoginSession

	stsCacheMu sync.Mutex
	stsCache   map[string]cachedSTS

	stsLocksMu sync.Mutex
	stsLocks   map[string]*sync.Mutex

	planCacheMu sync.Mutex
	planCache   map[string]cachedPlanInfo
}

func NewManager(bridge *HostBridge) *Manager {
	return &Manager{bridge: bridge}
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) volcClient(cfg config.Config, regionOverride string) *volc.Client {
	openAPI := cfg.OpenAPIURL
	if openAPI == "" {
		openAPI = config.DefaultOpenAPIURL
	}
	ssoURL := cfg.SSOURL
	if ssoURL == "" {
		ssoURL = config.DefaultSSOURL
	}
	region := strings.TrimSpace(regionOverride)
	if region == "" {
		region = cfg.Region
	}
	if region == "" {
		region = config.DefaultRegion
	}
	var hc volc.HostClient
	if m.bridge != nil {
		hc = m.bridge
	}
	return &volc.Client{
		OpenAPIURL: openAPI,
		SSOURL:     ssoURL,
		Region:     region,
		AllowHTTP:  cfg.AllowHTTP,
		HTTP:       hc,
		Now:        m.now,
	}
}

func (m *Manager) HandleCall(method string, request []byte) (resp []byte, err error) {
	debugTrace("handle method=%s request_bytes=%d", method, len(request))
	defer func() {
		if r := recover(); r != nil {
			resp = ErrEnvelope("plugin_error", fmt.Sprintf("internal error handling %s", method))
			err = nil
		}
	}()
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return m.handleLifecycle(request)
	case pluginabi.MethodModelStatic:
		return m.handleModels(false, nil)
	case pluginabi.MethodModelForAuth:
		return m.handleModels(true, request)
	case pluginabi.MethodPluginShutdown:
		return m.handleShutdown()
	case pluginabi.MethodExecutorExecute:
		return m.handleExecute(request)
	case pluginabi.MethodExecutorExecuteStream:
		return m.handleExecuteStream(request)
	case pluginabi.MethodAuthIdentifier:
		return okEnvelope(map[string]string{"identifier": ProviderID}), nil
	case pluginabi.MethodAuthParse:
		var req pluginapi.AuthParseRequest
		if json.Unmarshal(request, &req) != nil {
			return ErrEnvelope("invalid_request", "malformed auth parse request body"), nil
		}
		resp, err := m.ParseAuth(context.Background(), req)
		if err != nil {
			return ErrEnvelope("auth_failure", err.Error()), nil
		}
		return okEnvelope(resp), nil
	case pluginabi.MethodAuthLoginStart:
		var req struct {
			pluginapi.AuthLoginStartRequest
			HostCallbackID string `json:"host_callback_id,omitempty"`
		}
		if json.Unmarshal(request, &req) != nil {
			return ErrEnvelope("invalid_request", "malformed auth login request body"), nil
		}
		ctx := withHostCallbackID(context.Background(), req.HostCallbackID)
		resp, err := m.StartLogin(ctx, req.AuthLoginStartRequest)
		if err != nil {
			return ErrEnvelope("auth_failure", err.Error()), nil
		}
		return okEnvelope(resp), nil
	case pluginabi.MethodAuthLoginPoll:
		var req struct {
			pluginapi.AuthLoginPollRequest
			HostCallbackID string `json:"host_callback_id,omitempty"`
		}
		if json.Unmarshal(request, &req) != nil {
			return ErrEnvelope("invalid_request", "malformed auth poll request body"), nil
		}
		ctx := withHostCallbackID(context.Background(), req.HostCallbackID)
		resp, err := m.PollLogin(ctx, req.AuthLoginPollRequest)
		if err != nil {
			return ErrEnvelope("auth_failure", err.Error()), nil
		}
		return okEnvelope(resp), nil
	case pluginabi.MethodAuthRefresh:
		var req struct {
			pluginapi.AuthRefreshRequest
			HostCallbackID string `json:"host_callback_id,omitempty"`
		}
		if json.Unmarshal(request, &req) != nil {
			return ErrEnvelope("invalid_request", "malformed auth refresh request body"), nil
		}
		ctx := withHostCallbackID(context.Background(), req.HostCallbackID)
		resp, err := m.RefreshAuth(ctx, req.AuthRefreshRequest)
		if err != nil {
			return ErrEnvelope("auth_failure", err.Error()), nil
		}
		return okEnvelope(resp), nil
	case pluginabi.MethodQuotaIdentifier:
		return okEnvelope(map[string]string{"identifier": ProviderID}), nil
	case pluginabi.MethodQuotaDescribe:
		return okEnvelope(pluginapi.QuotaDescribeResponse{
			SupportedProviders: []string{ProviderID},
			DisplayName:        pluginDisplayName,
		}), nil
	case pluginabi.MethodQuotaFetch:
		var req struct {
			pluginapi.QuotaFetchRequest
			HostCallbackID string `json:"host_callback_id,omitempty"`
		}
		if json.Unmarshal(request, &req) != nil {
			return ErrEnvelope("invalid_request", "malformed quota request"), nil
		}
		ctx := withHostCallbackID(context.Background(), req.HostCallbackID)
		result, err := m.FetchQuota(ctx, req.QuotaFetchRequest)
		if err != nil {
			return ErrEnvelope("quota_failure", err.Error()), nil
		}
		return okEnvelope(result), nil
	case pluginabi.MethodQuotaReset:
		return ErrEnvelope("unsupported", "Volcengine Ark Plan does not support manual quota resets"), nil
	case pluginabi.MethodExecutorIdentifier:
		return okEnvelope(map[string]string{"identifier": ProviderID}), nil
	case pluginabi.MethodExecutorCountTokens:
		return classEnvelope(&errclass.Error{
			Class:   errclass.ClassUnsupported,
			Message: "executor.count_tokens is not supported by volcengine-ark-plan",
		}), nil
	case pluginabi.MethodExecutorHTTPRequest:
		return classEnvelope(&errclass.Error{
			Class:   errclass.ClassUnsupported,
			Message: "executor.http_request is not supported by volcengine-ark-plan",
		}), nil
	case pluginabi.MethodManagementRegister:
		return m.handleManagementRegister(request)
	case pluginabi.MethodManagementHandle:
		return m.handleManagementRequest(request)
	default:
		return ErrEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

type lifecycleRequest struct {
	ConfigYAML []byte `json:"config_yaml"`
}

type capabilities struct {
	ModelProvider         bool                         `json:"model_provider"`
	AuthProvider          bool                         `json:"auth_provider"`
	Executor              bool                         `json:"executor"`
	ExecutorModelScope    pluginapi.ExecutorModelScope `json:"executor_model_scope,omitempty"`
	ExecutorInputFormats  []string                     `json:"executor_input_formats,omitempty"`
	ExecutorOutputFormats []string                     `json:"executor_output_formats,omitempty"`
	QuotaProvider         bool                         `json:"quota_provider"`
	ManagementAPI         bool                         `json:"management_api"`
}

type registrationResult struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  capabilities       `json:"capabilities"`
}

func registrationEnvelope() []byte {
	formats := []string{"openai", "claude", "openai-response"}
	return okEnvelope(registrationResult{
		SchemaVersion: pluginabi.SchemaVersion,
		Metadata: pluginapi.Metadata{
			Name:             pluginDisplayName,
			Logo:             pluginLogo,
			Version:          pluginVersion,
			Author:           pluginAuthor,
			GitHubRepository: githubRepoURL,
		},
		Capabilities: capabilities{
			ModelProvider:         true,
			AuthProvider:          true,
			Executor:              true,
			ExecutorModelScope:    pluginapi.ExecutorModelScopeOAuth,
			ExecutorInputFormats:  formats,
			ExecutorOutputFormats: formats,
			QuotaProvider:         true,
			ManagementAPI:         true,
		},
	})
}

func (m *Manager) handleLifecycle(request []byte) ([]byte, error) {
	var req lifecycleRequest
	if err := json.Unmarshal(request, &req); err != nil {
		return ErrEnvelope("invalid_request", "malformed lifecycle request body"), nil
	}
	cfg, err := config.Load(req.ConfigYAML)
	if err != nil {
		return ErrEnvelope("invalid_config", err.Error()), nil
	}
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), registerRefreshTimeout)
	defer cancel()
	hasOAuth, cpHint, err := m.reconcileAuthRecords(ctx, cfg)
	if err != nil {
		return ErrEnvelope("auth_reconcile_failed", err.Error()), nil
	}
	if cpHint == nil {
		cpHint = configControlPlaneHint(cfg)
	}

	mgr := catalog.New(cfg)
	active := cfg.Configured() || hasOAuth
	var refreshErr error
	if active {
		refreshErr = m.refreshCatalogOnce(context.Background(), mgr, cfg, cpHint, registerRefreshTimeout)
	} else if m.bridge != nil {
		_ = m.bridge.Log("info", "volcengine-ark-plan: no API key or OAuth login configured; plugin is idle until login or key configuration", nil)
	}

	if oldDone := m.closeStop(); oldDone != nil {
		<-oldDone
	}

	m.mu.Lock()
	m.cfg = cfg
	m.hasOAuth = hasOAuth
	if cpHint != nil {
		m.cpHint = cpHint
	}
	if active && len(mgr.Models()) == 0 {
		if refreshErr != nil && cfg.Catalog.StaleWhileUnavailable && m.mgr != nil && len(m.mgr.Models()) > 0 {
			mgr.SeedFrom(m.mgr)
		} else {
			mgr.SeedBuiltin()
		}
	}
	m.mgr = mgr
	stop, done := make(chan struct{}), make(chan struct{})
	m.stop, m.done = stop, done
	interval := cfg.Catalog.RefreshInterval
	keepAlive := cfg.OAuth.KeepAliveInterval
	m.mu.Unlock()

	m.startBackgroundLoops(cfg, mgr, interval, keepAlive, stop, done)
	watchCtx, cancelWatch := context.WithTimeout(context.Background(), registerRefreshTimeout)
	m.syncAuthWatch(watchCtx, cfg)
	cancelWatch()
	return registrationEnvelope(), nil
}

func (m *Manager) handleModels(forAuth bool, request []byte) ([]byte, error) {
	if forAuth && len(request) > 0 {
		var req pluginapi.AuthModelRequest
		if json.Unmarshal(request, &req) == nil && strings.TrimSpace(req.Attributes["api_key"]) != "" {
			if strings.EqualFold(req.Attributes["auth_mode"], authModeOAuth) {
				m.markOAuthActive(req.Attributes)
			} else {
				m.ensureCatalogSeeded()
			}
		}
	}

	m.mu.RLock()
	mgr, cfg, hasOAuth := m.mgr, m.cfg, m.hasOAuth
	m.mu.RUnlock()

	if (forAuth || hasOAuth || cfg.Configured()) && (mgr == nil || len(mgr.Models()) == 0) {
		m.ensureCatalogSeeded()
		m.mu.RLock()
		mgr, cfg = m.mgr, m.cfg
		m.mu.RUnlock()
	}

	models := make([]pluginapi.ModelInfo, 0)
	if mgr != nil {
		for _, rec := range mgr.Models() {
			if !cfg.ModelAllowed(rec.ShortID) {
				continue
			}
			models = append(models, pluginapi.ModelInfo{
				ID:                        rec.PublicID,
				Object:                    "model",
				OwnedBy:                   ProviderID,
				DisplayName:               rec.DisplayName,
				ContextLength:             rec.ContextLimit,
				MaxCompletionTokens:       rec.OutputLimit,
				SupportedInputModalities:  rec.InputModes,
				SupportedOutputModalities: rec.OutputModes,
				Thinking:                  defaultArkThinking(),
			})
		}
	}
	return okEnvelope(pluginapi.ModelResponse{Provider: ProviderID, Models: models}), nil
}

func defaultArkThinking() *pluginapi.ThinkingSupport {
	return &pluginapi.ThinkingSupport{
		Min:            1024,
		Max:            131072,
		ZeroAllowed:    true,
		DynamicAllowed: true,
		Levels:         []string{"none", "minimal", "low", "medium", "high", "xhigh", "max"},
	}
}

func (m *Manager) ensureCatalogSeeded() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.BaseURL == "" {
		if defaults, err := config.Load(nil); err == nil {
			m.cfg = defaults
		}
	}
	if m.mgr == nil {
		m.mgr = catalog.New(m.cfg)
	}
	if len(m.mgr.Models()) == 0 {
		m.mgr.SeedBuiltin()
	}
}

func (m *Manager) markOAuthActive(attrs map[string]string) {
	var hint *controlPlaneHint
	if ak, sk := strings.TrimSpace(attrs["sts_ak"]), strings.TrimSpace(attrs["sts_sk"]); ak != "" && sk != "" {
		hint = &controlPlaneHint{
			creds: volc.Credentials{
				AccessKeyID:     ak,
				SecretAccessKey: sk,
				SessionToken:    strings.TrimSpace(attrs["sts_token"]),
			},
			edition: strings.TrimSpace(attrs["edition"]),
			tier:    strings.TrimSpace(attrs["tier"]),
		}
	}
	m.mu.Lock()
	m.hasOAuth = true
	if hint != nil {
		m.cpHint = hint
	}
	if m.cfg.BaseURL == "" {
		if defaults, err := config.Load(nil); err == nil {
			m.cfg = defaults
		}
	}
	if m.mgr == nil {
		m.mgr = catalog.New(m.cfg)
	}
	if len(m.mgr.Models()) == 0 {
		m.mgr.SeedBuiltin()
	}
	m.mu.Unlock()
}

func (m *Manager) activateFromOAuth(ctx context.Context, creds volc.Credentials, edition, tier string) {
	hint := &controlPlaneHint{creds: creds, edition: edition, tier: tier}
	m.mu.Lock()
	m.hasOAuth = true
	m.cpHint = hint
	if m.cfg.BaseURL == "" {
		if defaults, err := config.Load(nil); err == nil {
			m.cfg = defaults
		}
	}
	if m.mgr == nil {
		m.mgr = catalog.New(m.cfg)
	}
	cfg, mgr := m.cfg, m.mgr
	m.mu.Unlock()

	if err := m.refreshCatalogOnce(ctx, mgr, cfg, hint, registerRefreshTimeout); err != nil && len(mgr.Models()) == 0 {
		mgr.SeedBuiltin()
	}
}

var shutdownDrainTimeout = 15 * time.Second

func (m *Manager) handleShutdown() ([]byte, error) {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	m.stopAuthWatch()
	if oldDone := m.closeStop(); oldDone != nil {
		<-oldDone
	}
	if m.bridge != nil && !m.bridge.WaitForInFlight(shutdownDrainTimeout) {
		_ = m.bridge.Log("warn", "shutdown proceeding with host callbacks still in flight", nil)
	}
	m.mu.Lock()
	m.cfg, m.mgr, m.hasOAuth, m.cpHint = config.Config{}, nil, false, nil
	m.mu.Unlock()
	return okEnvelope(struct{}{}), nil
}

func (m *Manager) startBackgroundLoops(cfg config.Config, mgr *catalog.Manager, catalogInterval, keepAliveInterval time.Duration, stop, done chan struct{}) {
	stopCtx, cancel := context.WithCancel(context.Background())
	go func() {
		<-stop
		cancel()
	}()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(catalogInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				func() {
					defer func() {
						if r := recover(); r != nil && m.bridge != nil {
							_ = m.bridge.Log("error", "catalog refresh panicked", nil)
						}
					}()
					m.mu.RLock()
					active := m.cfg.Configured() || m.hasOAuth
					hint := m.cpHint
					curCfg := m.cfg
					m.mu.RUnlock()
					if !active {
						return
					}
					if hint == nil {
						hint = configControlPlaneHint(curCfg)
					}
					_ = m.refreshCatalogOnce(stopCtx, mgr, curCfg, hint, curCfg.RequestTimeout)
				}()
			}
		}
	}()
	if keepAliveInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(keepAliveInterval)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					func() {
						defer func() {
							if r := recover(); r != nil && m.bridge != nil {
								_ = m.bridge.Log("error", "oauth keepalive panicked", nil)
							}
						}()
						m.runOAuthKeepAliveOnce(stopCtx)
					}()
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		cancel()
		close(done)
	}()
}

func (m *Manager) closeStop() chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop == nil {
		return nil
	}
	done := m.done
	close(m.stop)
	m.stop, m.done = nil, nil
	return done
}

func (m *Manager) refreshCatalogOnce(parent context.Context, mgr *catalog.Manager, cfg config.Config, hint *controlPlaneHint, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = registerRefreshTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if hint == nil || !hint.creds.Valid() || m.bridge == nil {
		mgr.SeedBuiltin()
		return nil
	}
	client := m.volcClient(cfg, "")
	err := mgr.Refresh(ctx, client, hint.creds, hint.edition, hint.tier)
	if err != nil {
		if m.bridge != nil {
			_ = m.bridge.Log("warn", "volcengine-ark-plan catalog refresh failed; using fallback catalog", map[string]any{"error": err.Error()})
		}
		return err
	}
	return nil
}

func configControlPlaneHint(cfg config.Config) *controlPlaneHint {
	for _, k := range cfg.APIKeys {
		if k.AccessKey != "" && k.SecretKey != "" {
			return &controlPlaneHint{
				creds: volc.Credentials{
					AccessKeyID:     k.AccessKey,
					SecretAccessKey: k.SecretKey,
				},
			}
		}
	}
	return nil
}

func okEnvelope(result any) []byte {
	raw, _ := json.Marshal(result)
	out, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: raw})
	return out
}

func ErrEnvelope(code, message string) []byte {
	out, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: &pluginabi.Error{Code: code, Message: message}})
	return out
}

func availableAuthName(label string, existing map[string]struct{}) string {
	base := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, label)
	base = strings.Trim(base, "-")
	if base == "" {
		base = DefaultCredentialName
	}
	runes := []rune(base)
	if len(runes) > 80 {
		base = string(runes[:80])
	}
	name := base + ".json"
	for n := 2; ; n++ {
		if !authNameTaken(existing, name) {
			return name
		}
		name = fmt.Sprintf("%s-%d.json", base, n)
	}
}

func authNameTaken(existing map[string]struct{}, name string) bool {
	if _, ok := existing[name]; ok {
		return true
	}
	_, ok := existing[strings.ToLower(name)]
	return ok
}
