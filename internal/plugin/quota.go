package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/config"
	"volcengine-ark-plan-cpa/internal/volc"
)

const (
	planCacheTTL     = time.Hour
	stsRefreshLeeway = time.Minute
)

type cachedSTS struct {
	creds        volc.Credentials
	refreshToken string
	expiresAt    time.Time
}

type cachedPlanInfo struct {
	edition   string
	tier      string
	seatID    string
	expiresAt time.Time
}

// FetchQuota queries the selected credential's Volcengine Ark Agent Plan
// 5-hour rolling, weekly, and monthly AFP usage windows.
func (m *Manager) FetchQuota(ctx context.Context, req pluginapi.QuotaFetchRequest) (pluginapi.QuotaFetchResponse, error) {
	empty := pluginapi.QuotaFetchResponse{}
	if req.Provider != ProviderID {
		return empty, fmt.Errorf("unsupported quota provider")
	}
	if m.bridge == nil {
		return empty, fmt.Errorf("quota bridge unavailable")
	}

	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()

	timeout := cfg.RequestTimeout
	if timeout <= 0 || timeout > 20*time.Second {
		timeout = 20 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stored storedAuthRecord
	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &stored)
	}

	region := firstNonEmptyStr(req.Attributes["region"], stored.Region, cfg.Region, config.DefaultRegion)
	client := m.volcClient(cfg, region)

	creds, err := m.resolveControlPlaneCreds(reqCtx, client, cfg, req, stored)
	if err != nil {
		return empty, err
	}

	edition := strings.ToLower(firstNonEmptyStr(req.Attributes["edition"], stored.Edition))
	tier := firstNonEmptyStr(req.Attributes["tier"], stored.Tier)
	seatID := firstNonEmptyStr(req.Attributes["seat_id"], stored.SeatID)

	planKey := planCacheKey(req.AuthID, creds.AccessKeyID, region)
	if edition == "" || (edition == volc.EditionEnterprise && seatID == "") {
		if cached, ok := m.getCachedPlan(planKey); ok {
			edition, tier, seatID = cached.edition, cached.tier, cached.seatID
		} else {
			plan, pErr := client.DetectPlan(reqCtx, creds)
			if pErr != nil {
				return empty, fmt.Errorf("detect Agent Plan failed: %w", pErr)
			}
			if !plan.Active {
				return empty, fmt.Errorf("no active Volcengine Ark Agent Plan subscription found")
			}
			edition, tier, seatID = plan.Edition, plan.Tier, plan.SeatID
			m.putCachedPlan(planKey, cachedPlanInfo{
				edition:   edition,
				tier:      tier,
				seatID:    seatID,
				expiresAt: m.now().Add(planCacheTTL),
			})
		}
	}

	usage, err := client.FetchAFPUsage(reqCtx, creds, edition, seatID)
	if err != nil {
		if volc.IsAuthOrPermissionError(err) {
			m.invalidateCachedPlan(planKey)
		}
		return empty, err
	}

	planLabel := formatAgentPlanName(edition, tier, usage.PlanType)
	return normalizeAFPQuota(usage, planLabel)
}

func (m *Manager) resolveControlPlaneCreds(
	ctx context.Context,
	client *volc.Client,
	cfg config.Config,
	req pluginapi.QuotaFetchRequest,
	stored storedAuthRecord,
) (volc.Credentials, error) {
	mode := strings.ToLower(firstNonEmptyStr(req.Attributes["auth_mode"], stored.AuthMode))
	if mode == authModeOAuth || firstNonEmptyStr(req.Attributes["refresh_token"], stored.RefreshToken) != "" {
		authKey := firstNonEmptyStr(req.AuthID, stored.ID, req.AuthIndex)
		unlock := m.lockSTSRefresh(authKey)
		defer unlock()

		now := m.now()

		// Prefer in-memory refreshed STS if valid and fresh.
		cached, hasCached := m.getCachedSTS(authKey)
		if hasCached && cached.creds.Valid() && now.Add(stsRefreshLeeway).Before(cached.expiresAt) {
			return cached.creds, nil
		}

		ak := firstNonEmptyStr(req.Attributes["sts_ak"], stored.STSAK)
		sk := firstNonEmptyStr(req.Attributes["sts_sk"], stored.STSSK)
		tok := firstNonEmptyStr(req.Attributes["sts_token"], stored.STSToken)
		expRaw := firstNonEmptyStr(req.Attributes["sts_expires_at"], stored.STSExpiresAt)
		diskExpiresAt, expErr := time.Parse(time.RFC3339, expRaw)

		needsRefresh := ak == "" || sk == ""
		if !needsRefresh && expRaw != "" {
			if expErr != nil || !now.Add(stsRefreshLeeway).Before(diskExpiresAt) {
				needsRefresh = true
			}
		}
		if !needsRefresh {
			return volc.Credentials{
				AccessKeyID:     ak,
				SecretAccessKey: sk,
				SessionToken:    tok,
			}, nil
		}

		diskRefreshToken := firstNonEmptyStr(req.Attributes["refresh_token"], stored.RefreshToken)
		refreshToken := diskRefreshToken
		if hasCached && cached.refreshToken != "" && (expErr != nil || !diskExpiresAt.After(cached.expiresAt)) {
			refreshToken = cached.refreshToken
		}
		clientID := firstNonEmptyStr(req.Attributes["client_id"], stored.ClientID, volc.OAuthClientID)
		oauthExpired := stored.OAuthExpired || strings.EqualFold(strings.TrimSpace(req.Attributes["oauth_expired"]), "true")
		if refreshToken == "" || (oauthExpired && diskRefreshToken == "") {
			return volc.Credentials{}, fmt.Errorf("Volcengine OAuth session expired (inference via ark-... API key remains active); please re-login on the Volcengine Ark Plan settings page to restore quota queries, or switch to manual API key + read-only AK/SK")
		}
		refreshed, err := client.RefreshDeviceToken(ctx, clientID, refreshToken)
		if err != nil && volc.IsOAuthTerminalError(err) && diskRefreshToken != "" && diskRefreshToken != refreshToken {
			refreshed, err = client.RefreshDeviceToken(ctx, clientID, diskRefreshToken)
		}
		if err != nil {
			if volc.IsOAuthTerminalError(err) {
				m.deleteCachedSTS(authKey)
				return volc.Credentials{}, fmt.Errorf("Volcengine OAuth session expired (inference via ark-... API key remains active); please re-login on the Volcengine Ark Plan settings page to restore quota queries, or switch to manual API key + read-only AK/SK")
			}
			return volc.Credentials{}, fmt.Errorf("refresh Volcengine OAuth STS for quota failed: %w", err)
		}
		creds := volc.Credentials{
			AccessKeyID:     refreshed.AccessKeyID,
			SecretAccessKey: refreshed.SecretAccessKey,
			SessionToken:    refreshed.SessionToken,
		}
		m.putCachedSTS(authKey, cachedSTS{
			creds:        creds,
			refreshToken: refreshed.RefreshToken,
			expiresAt:    now.Add(time.Duration(refreshed.ExpiresIn) * time.Second),
		})
		return creds, nil
	}

	// Manual API-key credential: check embedded AK/SK or matching config.APIKeys entry.
	ak := firstNonEmptyStr(req.Attributes["access_key"], stored.AccessKey)
	sk := firstNonEmptyStr(req.Attributes["secret_key"], stored.SecretKey)
	if ak == "" || sk == "" {
		apiKey := firstNonEmptyStr(req.Attributes["api_key"], stored.APIKey)
		for _, entry := range cfg.APIKeys {
			if entry.Value == apiKey && entry.AccessKey != "" && entry.SecretKey != "" {
				ak, sk = entry.AccessKey, entry.SecretKey
				break
			}
		}
	}
	if ak != "" && sk != "" {
		return volc.Credentials{
			AccessKeyID:     ak,
			SecretAccessKey: sk,
		}, nil
	}
	return volc.Credentials{}, fmt.Errorf("Volcengine Ark Plan quota requires Volcengine OAuth login or read-only Access Key / Secret Key configured on this API key")
}

func normalizeAFPQuota(usage volc.AFPUsage, plan string) (pluginapi.QuotaFetchResponse, error) {
	if strings.TrimSpace(plan) == "" {
		plan = "Agent Plan"
	}
	buckets := make([]pluginapi.QuotaBucket, 0, 3)
	for _, spec := range []struct {
		name string
		win  *volc.UsageWindow
	}{
		{"rolling", usage.FiveHour},
		{"weekly", usage.Weekly},
		{"monthly", usage.Monthly},
	} {
		if spec.win == nil || spec.win.Quota <= 0 {
			continue
		}
		if math.IsNaN(spec.win.Quota) || math.IsInf(spec.win.Quota, 0) || math.IsNaN(spec.win.Used) || math.IsInf(spec.win.Used, 0) {
			return pluginapi.QuotaFetchResponse{}, fmt.Errorf("quota usage numbers invalid")
		}
		rem := 1 - spec.win.Used/spec.win.Quota
		if rem < 0 {
			rem = 0
		}
		if rem > 1 {
			rem = 1
		}
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            spec.name,
			RemainingFraction: rem,
			ResetTime:         spec.win.ResetTime,
		})
	}
	if len(buckets) == 0 {
		return pluginapi.QuotaFetchResponse{}, fmt.Errorf("quota response has no active AFP usage windows")
	}
	return pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{Plan: plan},
		Groups: []pluginapi.QuotaGroup{{
			DisplayName: pluginDisplayName,
			Buckets:     buckets,
		}},
	}, nil
}

func formatAgentPlanName(edition, tier, planType string) string {
	t := strings.TrimSpace(tier)
	if t == "" {
		t = strings.TrimSpace(planType)
	}
	t = strings.TrimPrefix(strings.ToLower(t), "agent_plan_")
	t = strings.TrimPrefix(t, "agentplan_")
	t = strings.TrimPrefix(t, "afp_")

	tierLabel := ""
	switch t {
	case "small", "lite":
		tierLabel = "Small"
	case "medium", "pro":
		tierLabel = "Medium"
	case "large":
		tierLabel = "Large"
	case "max", "ultra":
		tierLabel = "Max"
	case "":
		tierLabel = ""
	default:
		tierLabel = strings.ToUpper(t[:1]) + t[1:]
	}

	isTeam := strings.EqualFold(strings.TrimSpace(edition), volc.EditionEnterprise)
	switch {
	case isTeam && tierLabel != "":
		return "Agent Plan Team " + tierLabel
	case isTeam:
		return "Agent Plan Team"
	case tierLabel != "":
		return "Agent Plan " + tierLabel
	default:
		return "Agent Plan"
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func planCacheKey(authID, ak, region string) string {
	sum := sha256.Sum256([]byte(authID + "\x00" + ak + "\x00" + region))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) getCachedSTS(key string) (cachedSTS, bool) {
	if key == "" {
		return cachedSTS{}, false
	}
	m.stsCacheMu.Lock()
	defer m.stsCacheMu.Unlock()
	if m.stsCache == nil {
		return cachedSTS{}, false
	}
	v, ok := m.stsCache[key]
	return v, ok
}

func (m *Manager) putCachedSTS(key string, v cachedSTS) {
	if key == "" {
		return
	}
	m.stsCacheMu.Lock()
	defer m.stsCacheMu.Unlock()
	if m.stsCache == nil {
		m.stsCache = make(map[string]cachedSTS)
	}
	m.stsCache[key] = v
}

func (m *Manager) deleteCachedSTS(key string) {
	if key == "" {
		return
	}
	m.stsCacheMu.Lock()
	defer m.stsCacheMu.Unlock()
	delete(m.stsCache, key)
}

// lockSTSRefresh serializes STS / refresh_token renewals per auth credential
// across RefreshAuth and FetchQuota so rotated refresh_tokens cannot race.
func (m *Manager) lockSTSRefresh(key string) func() {
	if key == "" {
		key = "_default"
	}
	m.stsLocksMu.Lock()
	if m.stsLocks == nil {
		m.stsLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := m.stsLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		m.stsLocks[key] = mu
	}
	m.stsLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func (m *Manager) getCachedPlan(key string) (cachedPlanInfo, bool) {
	m.planCacheMu.Lock()
	defer m.planCacheMu.Unlock()
	if m.planCache == nil {
		return cachedPlanInfo{}, false
	}
	entry, ok := m.planCache[key]
	if !ok || m.now().After(entry.expiresAt) {
		delete(m.planCache, key)
		return cachedPlanInfo{}, false
	}
	return entry, true
}

func (m *Manager) putCachedPlan(key string, entry cachedPlanInfo) {
	m.planCacheMu.Lock()
	defer m.planCacheMu.Unlock()
	if m.planCache == nil {
		m.planCache = make(map[string]cachedPlanInfo)
	}
	m.planCache[key] = entry
}

func (m *Manager) invalidateCachedPlan(key string) {
	m.planCacheMu.Lock()
	defer m.planCacheMu.Unlock()
	delete(m.planCache, key)
}
