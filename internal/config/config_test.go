package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load(nil) error = %v", err)
	}
	if cfg.BaseURL != DefaultBaseURL {
		t.Fatalf("BaseURL = %q, want %q", cfg.BaseURL, DefaultBaseURL)
	}
	if cfg.OpenAPIURL != DefaultOpenAPIURL {
		t.Fatalf("OpenAPIURL = %q, want %q", cfg.OpenAPIURL, DefaultOpenAPIURL)
	}
	if cfg.Region != DefaultRegion {
		t.Fatalf("Region = %q, want %q", cfg.Region, DefaultRegion)
	}
	if !cfg.ModelPrefix.Enabled || cfg.ModelPrefix.Value != DefaultModelPrefix || !cfg.ModelPrefix.ApplyToResponse {
		t.Fatalf("unexpected ModelPrefix: %+v", cfg.ModelPrefix)
	}
	if cfg.Catalog.RefreshInterval != 15*time.Minute || !cfg.Catalog.StaleWhileUnavailable {
		t.Fatalf("unexpected Catalog: %+v", cfg.Catalog)
	}
	if !cfg.Protocols.ChatCompletions || !cfg.Protocols.Messages || !cfg.Protocols.Responses {
		t.Fatalf("unexpected Protocols: %+v", cfg.Protocols)
	}
	if cfg.Configured() {
		t.Fatalf("empty config should not report Configured()")
	}
}

func TestRejectsPayAsYouGoEndpoints(t *testing.T) {
	rejected := []string{
		"https://ark.cn-beijing.volces.com/api/v3",
		"https://ark.cn-beijing.volces.com/api/v3/",
		"https://ark.cn-beijing.volces.com/api/v3/chat/completions",
		"https://ark.cn-beijing.volces.com/api/compatible",
		"https://ark.cn-beijing.volces.com/api/compatible/v1",
		"https://ark.cn-beijing.volces.com/API/V3",
	}
	for _, raw := range rejected {
		_, err := Load([]byte("base-url: \"" + raw + "\"\n"))
		if err == nil {
			t.Errorf("Load(%q) succeeded, want rejection of pay-as-you-go endpoint", raw)
			continue
		}
		if !strings.Contains(err.Error(), "postpaid") && !strings.Contains(err.Error(), "/api/plan") {
			t.Errorf("Load(%q) error = %q, want clear billing/plan warning", raw, err.Error())
		}
	}
}

func TestEndpointURLResolution(t *testing.T) {
	planBases := []string{
		"https://ark.cn-beijing.volces.com",
		"https://ark.cn-beijing.volces.com/",
		"https://ark.cn-beijing.volces.com/api/plan",
		"https://ark.cn-beijing.volces.com/api/plan/v3",
		"https://ark.cn-beijing.volces.com/api/plan/v1",
	}
	for _, base := range planBases {
		cfg, err := Load([]byte("base-url: \"" + base + "\"\n"))
		if err != nil {
			t.Fatalf("Load(%q) error = %v", base, err)
		}
		if got, ok := EndpointURL(cfg.BaseURL, "openai"); !ok || got != "https://ark.cn-beijing.volces.com/api/plan/v3/chat/completions" {
			t.Errorf("base=%q openai => %q (%v)", base, got, ok)
		}
		if got, ok := EndpointURL(cfg.BaseURL, "openai-response"); !ok || got != "https://ark.cn-beijing.volces.com/api/plan/v3/responses" {
			t.Errorf("base=%q openai-response => %q (%v)", base, got, ok)
		}
		if got, ok := EndpointURL(cfg.BaseURL, "claude"); !ok || got != "https://ark.cn-beijing.volces.com/api/plan/v1/messages" {
			t.Errorf("base=%q claude => %q (%v)", base, got, ok)
		}
	}

	// Coding Plan compatibility paths are preserved.
	for _, base := range []string{
		"https://ark.cn-beijing.volces.com/api/coding",
		"https://ark.cn-beijing.volces.com/api/coding/v3",
	} {
		cfg, err := Load([]byte("base-url: \"" + base + "\"\n"))
		if err != nil {
			t.Fatalf("Load(%q) error = %v", base, err)
		}
		if got, ok := EndpointURL(cfg.BaseURL, "openai"); !ok || got != "https://ark.cn-beijing.volces.com/api/coding/v3/chat/completions" {
			t.Errorf("coding base=%q openai => %q (%v)", base, got, ok)
		}
		if got, ok := EndpointURL(cfg.BaseURL, "claude"); !ok || got != "https://ark.cn-beijing.volces.com/api/coding/v1/messages" {
			t.Errorf("coding base=%q claude => %q (%v)", base, got, ok)
		}
	}
}

func TestAPIKeysEnvAndAKSK(t *testing.T) {
	t.Setenv("TEST_ARK_KEY", "ark-from-env-12345678")
	t.Setenv("TEST_VOLC_AK", "AKLTenvaccesskey123")
	t.Setenv("TEST_VOLC_SK", "envsecretkey456")

	yamlCfg := `
api-keys:
  - "ark-plain-11111111"
  - name: "Max-1"
    value: "${TEST_ARK_KEY}"
    access-key: "${TEST_VOLC_AK}"
    secret-key: "${TEST_VOLC_SK}"
custom-models:
  - "doubao-seed-custom"
  - "doubao-seed-custom"
models-whitelist:
  - "ark-code-latest"
  - "ark-plan/doubao-seed-2.1-pro"
`
	cfg, err := Load([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("Load error = %v", err)
	}
	if len(cfg.APIKeys) != 2 {
		t.Fatalf("len(APIKeys) = %d, want 2", len(cfg.APIKeys))
	}
	if cfg.APIKeys[1].Value != "ark-from-env-12345678" || cfg.APIKeys[1].AccessKey != "AKLTenvaccesskey123" || cfg.APIKeys[1].SecretKey != "envsecretkey456" {
		t.Fatalf("env expansion failed: %+v", cfg.APIKeys[1])
	}
	if len(cfg.CustomModels) != 1 || cfg.CustomModels[0] != "doubao-seed-custom" {
		t.Fatalf("CustomModels = %v", cfg.CustomModels)
	}
	if !cfg.ModelAllowed("ark-code-latest") || !cfg.ModelAllowed("doubao-seed-2.1-pro") || cfg.ModelAllowed("glm-5.4") {
		t.Fatalf("unexpected ModelAllowed behavior")
	}

	// Half-configured AK/SK must fail.
	_, err = Load([]byte(`
api-keys:
  - value: "ark-12345678"
    access-key: "AKLTonlyak"
`))
	if err == nil || !strings.Contains(err.Error(), "access-key and secret-key") {
		t.Fatalf("expected AK/SK pairing error, got %v", err)
	}

	// Duplicate keys must fail.
	_, err = Load([]byte(`
api-keys:
  - "ark-dup-12345678"
  - value: "ark-dup-12345678"
`))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestOAuthKeepAliveIntervalConfig(t *testing.T) {
	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("default Load failed: %v", err)
	}
	if cfg.OAuth.KeepAliveInterval != DefaultOAuthKeepAliveInterval {
		t.Fatalf("expected default keepalive %v, got %v", DefaultOAuthKeepAliveInterval, cfg.OAuth.KeepAliveInterval)
	}

	for _, raw := range []string{"0", "0s", "off", "false"} {
		c, err := Load([]byte("oauth:\n  keepalive-interval: \"" + raw + "\"\n"))
		if err != nil {
			t.Fatalf("Load(%q) failed: %v", raw, err)
		}
		if c.OAuth.KeepAliveInterval != 0 {
			t.Fatalf("Load(%q) expected 0, got %v", raw, c.OAuth.KeepAliveInterval)
		}
	}

	c, err := Load([]byte("oauth:\n  keepalive-interval: \"6h\"\n"))
	if err != nil {
		t.Fatalf("Load(6h) failed: %v", err)
	}
	if c.OAuth.KeepAliveInterval != 6*time.Hour {
		t.Fatalf("expected 6h, got %v", c.OAuth.KeepAliveInterval)
	}

	for _, bad := range []string{"30s", "-5m", "notaduration"} {
		if _, err := Load([]byte("oauth:\n  keepalive-interval: \"" + bad + "\"\n")); err == nil {
			t.Fatalf("expected Load(%q) to fail", bad)
		}
	}
}
