// Package config loads and validates the volcengine-ark-plan-cpa plugin configuration.
package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBaseURL           = "https://ark.cn-beijing.volces.com"
	DefaultOpenAPIURL        = "https://open.volcengineapi.com"
	DefaultSSOURL            = "https://signin.volcengine.com"
	DefaultRegion            = "cn-beijing"
	DefaultModelPrefix            = "ark-plan"
	DefaultRefreshInterval        = 15 * time.Minute
	DefaultOAuthKeepAliveInterval = 12 * time.Hour
	DefaultRequestTimeout         = 5 * time.Minute
	DefaultStreamIdleTimeout = 5 * time.Minute
	DefaultMaxStreamDuration = 30 * time.Minute
	DefaultMaxResponseBytes  = int64(67108864) // 64 MiB
)

type ModelPrefix struct {
	Enabled         bool
	Value           string
	ApplyToResponse bool
}

func (c Config) ResponseModelPrefixed() bool {
	return c.ModelPrefix.Enabled && c.ModelPrefix.ApplyToResponse
}

type APIKey struct {
	Name      string
	Value     string
	AccessKey string
	SecretKey string
}

type Catalog struct {
	RefreshInterval       time.Duration
	StaleWhileUnavailable bool
}

type OAuth struct {
	KeepAliveInterval time.Duration
}

type Protocols struct {
	ChatCompletions bool
	Messages        bool
	Responses       bool
}

type Config struct {
	BaseURL           string
	OpenAPIURL        string
	SSOURL            string
	Region            string
	ModelPrefix       ModelPrefix
	APIKeys           []APIKey
	Catalog           Catalog
	OAuth             OAuth
	Protocols         Protocols
	ModelWhitelist    []string
	CustomModels      []string
	AllowHTTP         bool
	RequestTimeout    time.Duration
	StreamIdleTimeout time.Duration
	MaxStreamDuration time.Duration
	MaxResponseBytes  int64
}

func (c Config) Configured() bool { return len(c.APIKeys) > 0 }

func (c Config) ProtocolEnabled(sourceFormat string) bool {
	switch sourceFormat {
	case "openai":
		return c.Protocols.ChatCompletions
	case "claude":
		return c.Protocols.Messages
	case "openai-response":
		return c.Protocols.Responses
	default:
		return false
	}
}

type rawConfig struct {
	BaseURL           *string      `yaml:"base-url"`
	OpenAPIURL        *string      `yaml:"openapi-url"`
	SSOURL            *string      `yaml:"sso-url"`
	Region            *string      `yaml:"region"`
	ModelPrefix       rawPrefix    `yaml:"model-prefix"`
	APIKeys           []rawKey     `yaml:"api-keys"`
	Catalog           rawCatalog   `yaml:"catalog"`
	OAuth             rawOAuth     `yaml:"oauth"`
	Protocols         rawProtocols `yaml:"protocols"`
	ModelsWhitelist   []string     `yaml:"models-whitelist"`
	CustomModels      []string     `yaml:"custom-models"`
	AllowHTTP         bool         `yaml:"allow-http"`
	RequestTimeout    *string      `yaml:"request-timeout"`
	StreamIdleTimeout *string      `yaml:"stream-idle-timeout"`
	MaxStreamDuration *string      `yaml:"max-stream-duration"`
	MaxResponseBytes  *int64       `yaml:"max-response-bytes"`
}

type rawPrefix struct {
	Enabled         *bool   `yaml:"enabled"`
	Value           *string `yaml:"value"`
	ApplyToResponse *bool   `yaml:"apply-to-response"`
}

type rawKey struct {
	Name      string `yaml:"name"`
	Value     string `yaml:"value"`
	AccessKey string `yaml:"access-key"`
	SecretKey string `yaml:"secret-key"`
}

func (k *rawKey) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		k.Value = node.Value
		return nil
	case yaml.MappingNode:
		type plain rawKey
		var p plain
		if err := node.Decode(&p); err != nil {
			return fmt.Errorf("api-keys entry must be a string or {name, value, access-key, secret-key}")
		}
		*k = rawKey(p)
		return nil
	}
	return fmt.Errorf("api-keys entry must be a string or {name, value, access-key, secret-key}")
}

type rawCatalog struct {
	RefreshInterval       *string `yaml:"refresh-interval"`
	StaleWhileUnavailable *bool   `yaml:"stale-while-unavailable"`
}

type rawOAuth struct {
	KeepAliveInterval *string `yaml:"keepalive-interval"`
}

type rawProtocols struct {
	ChatCompletions *bool `yaml:"chat-completions"`
	Messages        *bool `yaml:"messages"`
	Responses       *bool `yaml:"responses"`
}

var lineNumRe = regexp.MustCompile(`line (\d+)`)

// Load decodes YAML, expands ${VAR} references in api-keys, applies defaults,
// and validates. Errors never echo secret values.
func Load(yamlBytes []byte) (Config, error) {
	var raw rawConfig
	if err := yaml.Unmarshal(yamlBytes, &raw); err != nil {
		if m := lineNumRe.FindStringSubmatch(err.Error()); m != nil {
			return Config{}, fmt.Errorf("decode config: invalid YAML structure near line %s", m[1])
		}
		return Config{}, fmt.Errorf("decode config: invalid YAML structure")
	}

	keys := make([]APIKey, 0, len(raw.APIKeys))
	for i, k := range raw.APIKeys {
		if strings.TrimSpace(k.Value) == "" && strings.TrimSpace(k.Name) == "" &&
			strings.TrimSpace(k.AccessKey) == "" && strings.TrimSpace(k.SecretKey) == "" {
			continue
		}
		v := strings.TrimSpace(os.ExpandEnv(k.Value))
		if v == "" {
			return Config{}, fmt.Errorf("api-keys[%d].value: expanded to empty", i)
		}
		ak := strings.TrimSpace(os.ExpandEnv(k.AccessKey))
		sk := strings.TrimSpace(os.ExpandEnv(k.SecretKey))
		if (ak == "") != (sk == "") {
			return Config{}, fmt.Errorf("api-keys[%d]: access-key and secret-key must both be set", i)
		}
		keys = append(keys, APIKey{
			Name:      strings.TrimSpace(k.Name),
			Value:     v,
			AccessKey: ak,
			SecretKey: sk,
		})
	}

	refreshInterval, err := parseDuration("catalog.refresh-interval", raw.Catalog.RefreshInterval, DefaultRefreshInterval)
	if err != nil {
		return Config{}, err
	}
	oauthKeepAlive, err := parseOptionalInterval("oauth.keepalive-interval", raw.OAuth.KeepAliveInterval, DefaultOAuthKeepAliveInterval)
	if err != nil {
		return Config{}, err
	}
	requestTimeout, err := parseDuration("request-timeout", raw.RequestTimeout, DefaultRequestTimeout)
	if err != nil {
		return Config{}, err
	}
	if requestTimeout <= 0 {
		return Config{}, fmt.Errorf("request-timeout: must be positive")
	}
	streamIdle, err := parseDuration("stream-idle-timeout", raw.StreamIdleTimeout, DefaultStreamIdleTimeout)
	if err != nil {
		return Config{}, err
	}
	if streamIdle <= 0 {
		return Config{}, fmt.Errorf("stream-idle-timeout: must be positive")
	}
	maxStream, err := parseDuration("max-stream-duration", raw.MaxStreamDuration, DefaultMaxStreamDuration)
	if err != nil {
		return Config{}, err
	}
	if maxStream <= 0 {
		return Config{}, fmt.Errorf("max-stream-duration: must be positive")
	}
	if raw.MaxStreamDuration == nil && streamIdle > maxStream {
		maxStream = streamIdle
	}
	if streamIdle > maxStream {
		return Config{}, fmt.Errorf("stream-idle-timeout: must not exceed max-stream-duration")
	}

	baseURL := strings.TrimRight(strings.TrimSpace(orDefault(raw.BaseURL, DefaultBaseURL)), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	openAPIURL := strings.TrimRight(strings.TrimSpace(orDefault(raw.OpenAPIURL, DefaultOpenAPIURL)), "/")
	if openAPIURL == "" {
		openAPIURL = DefaultOpenAPIURL
	}
	ssoURL := strings.TrimRight(strings.TrimSpace(orDefault(raw.SSOURL, DefaultSSOURL)), "/")
	if ssoURL == "" {
		ssoURL = DefaultSSOURL
	}
	region := strings.TrimSpace(orDefault(raw.Region, DefaultRegion))
	if region == "" {
		region = DefaultRegion
	}

	c := Config{
		BaseURL:    baseURL,
		OpenAPIURL: openAPIURL,
		SSOURL:     ssoURL,
		Region:     region,
		ModelPrefix: ModelPrefix{
			Enabled:         orDefault(raw.ModelPrefix.Enabled, true),
			Value:           strings.TrimSpace(orDefault(raw.ModelPrefix.Value, DefaultModelPrefix)),
			ApplyToResponse: orDefault(raw.ModelPrefix.ApplyToResponse, true),
		},
		APIKeys: keys,
		Catalog: Catalog{
			RefreshInterval:       refreshInterval,
			StaleWhileUnavailable: orDefault(raw.Catalog.StaleWhileUnavailable, true),
		},
		OAuth: OAuth{
			KeepAliveInterval: oauthKeepAlive,
		},
		Protocols: Protocols{
			ChatCompletions: orDefault(raw.Protocols.ChatCompletions, true),
			Messages:        orDefault(raw.Protocols.Messages, true),
			Responses:       orDefault(raw.Protocols.Responses, true),
		},
		ModelWhitelist:    normalizeStringList(raw.ModelsWhitelist),
		CustomModels:      normalizeStringList(raw.CustomModels),
		AllowHTTP:         raw.AllowHTTP,
		RequestTimeout:    requestTimeout,
		StreamIdleTimeout: streamIdle,
		MaxStreamDuration: maxStream,
		MaxResponseBytes:  orDefault(raw.MaxResponseBytes, DefaultMaxResponseBytes),
	}
	if c.ModelPrefix.Value == "" {
		c.ModelPrefix.Value = DefaultModelPrefix
	}
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// PlanRoot normalizes baseURL into the Ark Plan API root ({host}/api/plan or {host}/api/coding).
// It accepts bare hosts as well as /api/plan, /api/plan/v3, /api/plan/v1, /api/coding, /api/coding/v3, /api/coding/v1.
func PlanRoot(baseURL string) string {
	b := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	switch {
	case strings.HasSuffix(b, "/api/plan/v3"):
		return strings.TrimSuffix(b, "/v3")
	case strings.HasSuffix(b, "/api/plan/v1"):
		return strings.TrimSuffix(b, "/v1")
	case strings.HasSuffix(b, "/api/plan"):
		return b
	case strings.HasSuffix(b, "/api/coding/v3"):
		return strings.TrimSuffix(b, "/v3")
	case strings.HasSuffix(b, "/api/coding/v1"):
		return strings.TrimSuffix(b, "/v1")
	case strings.HasSuffix(b, "/api/coding"):
		return b
	case strings.HasSuffix(b, "/v3"):
		return strings.TrimSuffix(b, "/v3") + "/api/plan"
	case strings.HasSuffix(b, "/v1"):
		return strings.TrimSuffix(b, "/v1") + "/api/plan"
	default:
		return b + "/api/plan"
	}
}

// EndpointURL returns the upstream inference endpoint for sourceFormat.
func EndpointURL(baseURL, sourceFormat string) (string, bool) {
	root := PlanRoot(baseURL)
	switch sourceFormat {
	case "openai":
		return root + "/v3/chat/completions", true
	case "openai-response":
		return root + "/v3/responses", true
	case "claude":
		return root + "/v1/messages", true
	default:
		return "", false
	}
}

// PublicID returns the client-facing model ID for shortID.
func PublicID(c Config, shortID string) string {
	if c.ModelPrefix.Enabled {
		return c.ModelPrefix.Value + "/" + shortID
	}
	return shortID
}

// ModelAllowed reports whether a catalog model passes models-whitelist.
// Entries match shortID or prefixed PublicID; empty allows all.
func (c Config) ModelAllowed(shortID string) bool {
	if len(c.ModelWhitelist) == 0 {
		return true
	}
	shortID = strings.TrimSpace(shortID)
	publicID := PublicID(c, shortID)
	for _, m := range c.ModelWhitelist {
		if m == shortID || m == publicID {
			return true
		}
	}
	return false
}

func (c Config) validate() error {
	if err := validateURL("base-url", c.BaseURL, c.AllowHTTP); err != nil {
		return err
	}
	if err := validatePlanBaseURL(c.BaseURL); err != nil {
		return err
	}
	if err := validateURL("openapi-url", c.OpenAPIURL, c.AllowHTTP); err != nil {
		return err
	}
	if err := validateURL("sso-url", c.SSOURL, c.AllowHTTP); err != nil {
		return err
	}
	if !validRegion(c.Region) {
		return fmt.Errorf("region: invalid region %q", c.Region)
	}
	seen := make(map[string]bool, len(c.APIKeys))
	for i, k := range c.APIKeys {
		if k.Value == "" {
			return fmt.Errorf("api-keys[%d].value: expanded to empty", i)
		}
		if seen[k.Value] {
			return fmt.Errorf("api-keys: duplicate key values are not allowed")
		}
		seen[k.Value] = true
	}
	if c.Catalog.RefreshInterval < time.Minute {
		return fmt.Errorf("catalog.refresh-interval: must be at least 1m")
	}
	if c.OAuth.KeepAliveInterval < 0 || (c.OAuth.KeepAliveInterval > 0 && c.OAuth.KeepAliveInterval < time.Minute) {
		return fmt.Errorf("oauth.keepalive-interval: must be 0 (disabled) or at least 1m")
	}
	if c.MaxResponseBytes <= 0 {
		return fmt.Errorf("max-response-bytes: must be positive")
	}
	if c.ModelPrefix.Enabled && !validPrefix(c.ModelPrefix.Value) {
		return fmt.Errorf("model-prefix.value: invalid provider-ID characters %q", c.ModelPrefix.Value)
	}
	return nil
}

func validatePlanBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("base-url: invalid URL")
	}
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Path)), "/")
	if p == "/api/v3" || strings.HasPrefix(p, "/api/v3/") ||
		p == "/api/compatible" || strings.HasPrefix(p, "/api/compatible/") {
		return fmt.Errorf("base-url: standard pay-as-you-go endpoints (/api/v3, /api/compatible) are rejected to prevent accidental postpaid billing; use the host root or /api/plan (or /api/coding for Coding Plan)")
	}
	return nil
}

func validateURL(name, raw string, allowHTTP bool) error {
	if raw == "" {
		return fmt.Errorf("%s: must not be empty", name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: invalid URL", name)
	}
	if u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s: invalid URL %s://%s", name, u.Scheme, u.Host)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%s: must not contain query, fragment, or userinfo", name)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return fmt.Errorf("%s: http scheme requires allow-http", name)
		}
	default:
		return fmt.Errorf("%s: unsupported scheme %q; use https", name, u.Scheme)
	}
	return nil
}

func validPrefix(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		alnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if i == 0 && !alnum {
			return false
		}
		if !alnum && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func validRegion(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		alnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if i == 0 && !alnum {
			return false
		}
		if !alnum && r != '-' {
			return false
		}
	}
	return true
}

func normalizeStringList(raw []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, m := range raw {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

func parseDuration(name string, p *string, def time.Duration) (time.Duration, error) {
	if p == nil || strings.TrimSpace(*p) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(*p))
	if err != nil {
		return 0, fmt.Errorf("%s: invalid duration", name)
	}
	return d, nil
}

func parseOptionalInterval(name string, p *string, def time.Duration) (time.Duration, error) {
	if p == nil || strings.TrimSpace(*p) == "" {
		return def, nil
	}
	s := strings.TrimSpace(*p)
	switch strings.ToLower(s) {
	case "0", "off", "false":
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid duration", name)
	}
	return d, nil
}

func orDefault[T any](p *T, def T) T {
	if p != nil {
		return *p
	}
	return def
}
