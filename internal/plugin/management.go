package plugin

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/catalog"
	"volcengine-ark-plan-cpa/internal/config"
)

const (
	settingsResourcePath = "/settings"
	modelsRoutePath      = "/volcengine-ark-plan/models"
	oauthSessionPath     = "/volcengine-ark-plan/oauth/session"
	settingsMenuLabel    = pluginDisplayName
)

var modelsFetchTimeout = 20 * time.Second

func (m *Manager) handleManagementRegister(request []byte) ([]byte, error) {
	if len(request) > 0 {
		var req pluginapi.ManagementRegistrationRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return ErrEnvelope("invalid_request", "malformed management registration request body"), nil
		}
	}
	routes := []map[string]string{
		{
			"Method":      "GET",
			"Path":        modelsRoutePath,
			"Description": "Volcengine Ark Agent Plan model catalog for the settings page",
		},
		{
			"Method":      "GET",
			"Path":        oauthSessionPath,
			"Description": "Volcengine SSO OAuth device-code details for an active login state",
		},
	}
	// Resource routes are unauthenticated and serve static UI shell only.
	resources := []map[string]string{
		{
			"Path":        settingsResourcePath,
			"Menu":        settingsMenuLabel,
			"Description": settingsMenuLabel,
		},
	}
	return okEnvelope(map[string]any{"routes": routes, "resources": resources}), nil
}

type managementCallRequest struct {
	pluginapi.ManagementRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

func (m *Manager) handleManagementRequest(request []byte) ([]byte, error) {
	var req managementCallRequest
	if err := json.Unmarshal(request, &req); err != nil {
		return ErrEnvelope("invalid_request", "malformed management request body"), nil
	}
	switch {
	case strings.HasSuffix(req.Path, modelsRoutePath):
		return okEnvelope(m.modelsResponse()), nil
	case strings.HasSuffix(req.Path, oauthSessionPath):
		return okEnvelope(m.oauthSessionResponse(req.Query)), nil
	case strings.HasSuffix(req.Path, settingsResourcePath):
		return okEnvelope(settingsPage()), nil
	}
	return okEnvelope(pluginapi.ManagementResponse{
		StatusCode: 404,
		Headers:    map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte("not found"),
	}), nil
}

func (m *Manager) oauthSessionResponse(query url.Values) pluginapi.ManagementResponse {
	state := strings.TrimSpace(query.Get("state"))
	userCode, verifyURI, expiresAt, ok := m.lookupLoginDisplay(state)
	if !ok {
		body, _ := json.Marshal(map[string]string{"error": "login session not found or expired"})
		return pluginapi.ManagementResponse{
			StatusCode: 404,
			Headers: map[string][]string{
				"Content-Type":  {"application/json; charset=utf-8"},
				"Cache-Control": {"no-store"},
			},
			Body: body,
		}
	}
	remSec := int(expiresAt.Sub(m.now()).Seconds())
	if remSec < 0 {
		remSec = 0
	}
	body, _ := json.Marshal(map[string]any{
		"userCode":        userCode,
		"verificationUri": verifyURI,
		"expiresAt":       expiresAt.UTC().Format(time.RFC3339),
		"expiresIn":       remSec,
	})
	return pluginapi.ManagementResponse{
		StatusCode: 200,
		Headers: map[string][]string{
			"Content-Type":  {"application/json; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: body,
	}
}

type catalogModel struct {
	ID       string `json:"id"`
	PublicID string `json:"publicId"`
	Name     string `json:"name"`
	Source   string `json:"source"`
	Context  int64  `json:"context"`
}

func (m *Manager) modelsResponse() pluginapi.ManagementResponse {
	m.mu.RLock()
	cfg, snapshot, hint := m.cfg, m.mgr, m.cpHint
	m.mu.RUnlock()
	if cfg.BaseURL == "" {
		if defaults, err := config.Load(nil); err == nil {
			cfg = defaults
		}
	}
	if hint == nil {
		hint = configControlPlaneHint(cfg)
	}

	out := struct {
		Models []catalogModel `json:"models"`
		Source string         `json:"source"`
		Error  string         `json:"error,omitempty"`
	}{Models: []catalogModel{}}

	var records []catalog.ModelRecord
	if m.bridge != nil && hint != nil && hint.creds.Valid() {
		live := catalog.New(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), modelsFetchTimeout)
		err := live.Refresh(ctx, m.volcClient(cfg, ""), hint.creds, hint.edition, hint.tier)
		cancel()
		if err == nil && live.Source() == "live" {
			records, out.Source = live.Models(), "live"
		} else if err != nil {
			out.Error = err.Error()
		}
	}
	if out.Source == "" {
		if snapshot != nil && len(snapshot.Models()) > 0 {
			records = snapshot.Models()
			out.Source = snapshot.Source()
			if out.Source == "" {
				out.Source = "snapshot"
			}
		} else {
			seed := catalog.New(cfg)
			seed.SeedBuiltin()
			records = seed.Models()
			out.Source = "builtin"
		}
	}

	for _, rec := range records {
		out.Models = append(out.Models, catalogModel{
			ID:       rec.ShortID,
			PublicID: rec.PublicID,
			Name:     rec.DisplayName,
			Source:   rec.Source,
			Context:  rec.ContextLimit,
		})
	}
	body, _ := json.Marshal(out)
	return pluginapi.ManagementResponse{
		StatusCode: 200,
		Headers: map[string][]string{
			"Content-Type":  {"application/json; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: body,
	}
}

func settingsPage() pluginapi.ManagementResponse {
	return pluginapi.ManagementResponse{
		StatusCode: 200,
		Headers: map[string][]string{
			"Content-Type":  {"text/html; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: []byte(strings.ReplaceAll(settingsPageHTML, "__PLUGIN_ID__", pluginName)),
	}
}

const settingsPageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Volcengine Ark Plan 设置</title>
<style>
 :root {
  color-scheme: light dark;
  /* Feishu × Doubao ByteDance Console Tokens (Light) */
  --canvas: #f5f6f7;
  --surface: #ffffff;
  --surface-soft: #fafbfc;
  --surface-tile: #f2f4f7;
  --hairline: #ebedf0;
  --hairline-strong: #dcdfe5;
  --ink: #1f2329;
  --ink-body: #51565e;
  --ink-mute: #8a9099;
  --blue: #3370ff;
  --blue-hover: #245bdb;
  --blue-tint: #f0f5ff;
  --blue-light: #e8f0ff;
  --blue-border: rgba(51, 112, 255, .28);
  --green: #00b386;
  --green-light: #e6f9f2;
  --purple: #7b5bff;
  --purple-light: #f0ebff;
  --orange: #ff6f39;
  --orange-light: #fff1e8;
  --danger: #f53f3f;
  --danger-light: #ffece8;
  --shadow-sm: 0 1px 2px rgba(31, 35, 41, .05);
  --shadow: 0 2px 10px rgba(31, 35, 41, .06), 0 1px 2px rgba(31, 35, 41, .04);
  --shadow-lg: 0 16px 44px rgba(31, 35, 41, .14), 0 2px 8px rgba(31, 35, 41, .06);
  --footer-bg: rgba(255, 255, 255, .90);
  --font-ui: "Inter", "PingFang SC", "Noto Sans SC", "Microsoft YaHei", -apple-system, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, "SF Mono", Consolas, Menlo, monospace;
 }
 @media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]):not([data-theme="white"]) {
   --canvas: #101319;
   --surface: #171b24;
   --surface-soft: #1d222e;
   --surface-tile: #232938;
   --hairline: #272e3d;
   --hairline-strong: #364055;
   --ink: #eef1f6;
   --ink-body: #b6bfce;
   --ink-mute: #7f899a;
   --blue: #4c84ff;
   --blue-hover: #6697ff;
   --blue-tint: rgba(51, 112, 255, .14);
   --blue-light: rgba(51, 112, 255, .18);
   --blue-border: rgba(76, 132, 255, .36);
   --green: #2ebd85;
   --green-light: rgba(46, 189, 133, .14);
   --purple: #9b82ff;
   --purple-light: rgba(123, 91, 255, .16);
   --orange: #ff8a4c;
   --orange-light: rgba(255, 138, 76, .15);
   --danger: #ff6b6b;
   --danger-light: rgba(255, 107, 107, .14);
   --shadow-sm: 0 1px 3px rgba(0, 0, 0, .35);
   --shadow: 0 4px 16px rgba(0, 0, 0, .32);
   --shadow-lg: 0 22px 56px rgba(0, 0, 0, .6);
   --footer-bg: rgba(23, 27, 36, .88);
  }
 }
 :root[data-theme="dark"] {
  color-scheme: dark;
  --canvas: #101319;
  --surface: #171b24;
  --surface-soft: #1d222e;
  --surface-tile: #232938;
  --hairline: #272e3d;
  --hairline-strong: #364055;
  --ink: #eef1f6;
  --ink-body: #b6bfce;
  --ink-mute: #7f899a;
  --blue: #4c84ff;
  --blue-hover: #6697ff;
  --blue-tint: rgba(51, 112, 255, .14);
  --blue-light: rgba(51, 112, 255, .18);
  --blue-border: rgba(76, 132, 255, .36);
  --green: #2ebd85;
  --green-light: rgba(46, 189, 133, .14);
  --purple: #9b82ff;
  --purple-light: rgba(123, 91, 255, .16);
  --orange: #ff8a4c;
  --orange-light: rgba(255, 138, 76, .15);
  --danger: #ff6b6b;
  --danger-light: rgba(255, 107, 107, .14);
  --shadow-sm: 0 1px 3px rgba(0, 0, 0, .35);
  --shadow: 0 4px 16px rgba(0, 0, 0, .32);
  --shadow-lg: 0 22px 56px rgba(0, 0, 0, .6);
  --footer-bg: rgba(23, 27, 36, .88);
 }
 :root[data-theme="light"], :root[data-theme="white"] { color-scheme: light; }

 * { box-sizing: border-box; }
 html, body { margin: 0; padding: 0; }
 body {
  background: var(--canvas);
  color: var(--ink);
  font: 14px/1.6 var(--font-ui);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
 }
 ::selection { background: var(--blue-light); color: var(--ink); }
 ::-webkit-scrollbar { width: 8px; height: 8px; }
 ::-webkit-scrollbar-thumb { background: var(--hairline-strong); border-radius: 4px; }

 .wrap { max-width: 980px; margin: 0 auto; padding: 22px 20px 112px; }

 /* Brand Hero Banner */
 .hero {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 14px 20px; padding: 20px 22px; margin-bottom: 16px;
  border: 1px solid var(--hairline); border-radius: 16px;
  background: linear-gradient(135deg, var(--surface) 55%, var(--blue-tint) 100%);
  box-shadow: var(--shadow);
 }
 .brand { display: flex; align-items: center; gap: 14px; min-width: 0; }
 .logo {
  width: 44px; height: 44px; border-radius: 12px; flex: 0 0 44px;
  display: grid; place-items: center;
  background: linear-gradient(135deg, #3370ff 0%, #1664ff 60%, #7b5bff 100%);
  box-shadow: 0 8px 20px rgba(51, 112, 255, .28);
 }
 .brand-title { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
 h1 { font-size: 19px; font-weight: 650; letter-spacing: -.015em; margin: 0; }
 .brand-sub { color: var(--ink-body); font-size: 12.5px; margin-top: 2px; }
 .hero-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }

 .mono { font-family: var(--font-mono); }
 .pill {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: 12px; font-weight: 500; padding: 3px 10px; border-radius: 999px;
  border: 1px solid var(--hairline-strong); background: var(--surface-soft); color: var(--ink-body);
 }
 .pill.blue { border-color: var(--blue-border); background: var(--blue-light); color: var(--blue); font-family: var(--font-mono); font-size: 11.5px; }
 .pill.green { border-color: transparent; background: var(--green-light); color: var(--green); }
 .pill.ok { border-color: transparent; background: var(--green-light); color: var(--green); }
 .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ink-mute); }
 .pill.ok .dot { background: var(--green); box-shadow: 0 0 0 3px rgba(0, 179, 134, .20); }
 .link { background: none; border: none; color: var(--blue); cursor: pointer; padding: 4px 8px; border-radius: 8px; font: inherit; font-size: 12.5px; font-weight: 500; }
 .link:hover { background: var(--blue-tint); }

 /* Capability Overview Strip (Feishu colored icon tiles) */
 .tiles { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
 .tile {
  display: flex; align-items: center; gap: 12px; padding: 14px 16px;
  border: 1px solid var(--hairline); border-radius: 14px; background: var(--surface);
  box-shadow: var(--shadow-sm);
 }
 .tile-ico {
  width: 38px; height: 38px; border-radius: 10px; flex: 0 0 38px;
  display: grid; place-items: center;
 }
 .tile-ico.blue { background: var(--blue-light); color: var(--blue); }
 .tile-ico.green { background: var(--green-light); color: var(--green); }
 .tile-ico.purple { background: var(--purple-light); color: var(--purple); }
 .tile-k { font-size: 12px; color: var(--ink-mute); }
 .tile-v { font-size: 15px; font-weight: 650; color: var(--ink); line-height: 1.3; }
 .tile-s { font-size: 11.5px; color: var(--ink-body); }

 /* Cards */
 section.card {
  border: 1px solid var(--hairline); border-radius: 16px; background: var(--surface);
  padding: 18px 22px 20px; margin: 0 0 14px; box-shadow: var(--shadow);
 }
 section.card.featured {
  border-color: var(--blue-border);
  background: linear-gradient(180deg, var(--blue-tint) 0%, var(--surface) 110px);
 }
 .sec-hd { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
 .sec-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
 h2 { font-size: 15px; font-weight: 650; margin: 0; letter-spacing: -.01em; }
 .sec-desc { color: var(--ink-body); font-size: 12.5px; margin: 3px 0 0; }
 .code-tag {
  font-family: var(--font-mono); font-size: 11px; padding: 1px 7px; border-radius: 6px;
  background: var(--surface-tile); color: var(--ink-body);
 }

 /* OAuth Steps & Device Code Box */
 .steps { display: flex; flex-wrap: wrap; gap: 8px 14px; margin-bottom: 14px; }
 .step { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--ink-body); }
 .step-n {
  width: 20px; height: 20px; border-radius: 999px; display: grid; place-items: center;
  background: var(--blue-light); color: var(--blue); font-size: 11px; font-weight: 700;
 }
 .oauth-callout {
  margin-top: 12px; padding: 16px 18px; border-radius: 12px;
  border: 1px solid var(--blue-border); background: var(--surface);
  box-shadow: var(--shadow-sm);
 }
 .oauth-code-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
 .oauth-code-badge {
  font-family: var(--font-mono); font-size: 26px; font-weight: 700; letter-spacing: 4px;
  color: var(--blue); padding: 4px 14px; border-radius: 10px;
  background: var(--blue-tint); border: 1px dashed var(--blue-border);
 }
 .keepalive-bar {
  margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--hairline);
 }
 .ctrl-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
 .ctrl-row > input { flex: 1 1 200px; min-width: 160px; width: auto; }
 .presets { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; flex: 0 0 auto; }
 button.preset {
  height: 34px; padding: 0 12px; border-radius: 999px;
  border: 1px solid var(--hairline-strong); background: var(--surface-soft); color: var(--ink-body);
  font: inherit; font-size: 12px; font-weight: 500; cursor: pointer; line-height: 1;
  display: inline-flex; align-items: center; justify-content: center;
  transition: all .15s;
 }
 button.preset:hover { border-color: var(--blue); color: var(--blue); background: var(--blue-tint); }
 button.preset.active { border-color: var(--blue); background: var(--blue); color: #fff; }

 /* Inputs & Buttons */
 .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px 16px; }
 label.f, .f { display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--ink-mute); }
 label.f > span.t, .f > span.t { display: flex; align-items: center; gap: 6px; color: var(--ink); font-size: 13px; font-weight: 500; }
 input[type=text], input[type=password] {
  width: 100%; height: 36px; padding: 0 12px;
  border: 1px solid var(--hairline-strong); border-radius: 8px;
  background: var(--surface-soft); color: var(--ink); font: inherit; font-size: 13px;
  transition: border-color .15s, box-shadow .15s, background .15s;
 }
 input[type=text]:focus, input[type=password]:focus {
  outline: none; border-color: var(--blue); background: var(--surface);
  box-shadow: 0 0 0 3px var(--blue-light);
 }
 input::placeholder { color: var(--ink-mute); opacity: .85; }

 button.b {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  height: 36px; padding: 0 14px; border-radius: 8px;
  border: 1px solid var(--hairline-strong); background: var(--surface); color: var(--ink);
  cursor: pointer; font: inherit; font-size: 13px; font-weight: 500;
  transition: background .15s, border-color .15s, transform .08s, color .15s;
 }
 button.b:hover:not(:disabled) { background: var(--surface-tile); border-color: var(--blue-border); }
 button.b:active:not(:disabled) { transform: translateY(1px); }
 button.primary {
  background: var(--blue); border-color: var(--blue); color: #fff;
  box-shadow: 0 2px 6px rgba(51, 112, 255, .24);
 }
 button.primary:hover:not(:disabled) { background: var(--blue-hover); border-color: var(--blue-hover); }
 button.danger { color: var(--danger); }
 button.danger:hover:not(:disabled) { background: var(--danger-light); border-color: rgba(245, 63, 63, .35); }
 button:disabled { opacity: .45; cursor: default; }

 /* Toggle Switch */
 .toggle-list { border: 1px solid var(--hairline); border-radius: 12px; overflow: hidden; background: var(--surface-soft); }
 .toggle-row {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 12px 14px; border-bottom: 1px solid var(--hairline); cursor: pointer;
  transition: background .12s;
 }
 .toggle-row:last-child { border-bottom: none; }
 .toggle-row:hover { background: var(--surface-tile); }
 .toggle-title { display: flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 500; color: var(--ink); flex-wrap: wrap; }
 .toggle-sub { font-size: 12px; color: var(--ink-body); margin-top: 2px; }
 .sw { position: relative; flex: 0 0 40px; width: 40px; height: 22px; }
 .sw input { opacity: 0; width: 0; height: 0; position: absolute; }
 .sw-track {
  position: absolute; inset: 0; border-radius: 999px;
  background: var(--hairline-strong); transition: background .18s;
 }
 .sw-track::after {
  content: ""; position: absolute; left: 3px; top: 3px; width: 16px; height: 16px;
  border-radius: 50%; background: #fff; box-shadow: 0 1px 3px rgba(0, 0, 0, .25);
  transition: transform .18s cubic-bezier(.22, 1, .36, 1);
 }
 .sw input:checked + .sw-track { background: var(--blue); }
 .sw input:checked + .sw-track::after { transform: translateX(18px); }
 .sw input:disabled + .sw-track { opacity: .45; }

 /* Protocol Cards */
 .proto-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin-bottom: 14px; }
 .proto-card {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 14px; border: 1px solid var(--hairline); border-radius: 12px;
  background: var(--surface-soft); cursor: pointer; transition: all .15s;
 }
 .proto-card:hover { border-color: var(--blue-border); }
 .proto-card.on { border-color: var(--blue-border); background: var(--blue-tint); }
 .proto-name { font-size: 13px; font-weight: 600; color: var(--ink); }
 .proto-path { font-family: var(--font-mono); font-size: 11px; color: var(--ink-mute); margin-top: 2px; }

 /* Manual Key Cards */
 .key-card {
  border: 1px solid var(--hairline); border-radius: 12px; padding: 12px 14px; margin-bottom: 10px;
  background: var(--surface-soft); transition: border-color .15s;
 }
 .key-card:hover { border-color: var(--hairline-strong); }
 .key-row { display: grid; grid-template-columns: 28px minmax(110px, 1fr) minmax(200px, 2.4fr) auto auto; gap: 8px; align-items: center; }
 .key-idx {
  width: 24px; height: 24px; border-radius: 7px; display: grid; place-items: center;
  background: var(--blue-light); color: var(--blue); font-family: var(--font-mono); font-size: 11px; font-weight: 700;
 }
 .ak-wrap { margin-top: 10px; padding-top: 10px; border-top: 1px dashed var(--hairline-strong); }
 .ak-label { font-size: 11.5px; color: var(--ink-mute); margin-bottom: 6px; }
 .ak-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }

 /* Tag Chips */
 .bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }
 .bar .grow { flex: 1 1 220px; }
 .chip-box {
  border: 1px solid var(--hairline); border-radius: 12px; padding: 10px 12px;
  min-height: 50px; max-height: 240px; overflow: auto; background: var(--surface-soft);
  display: flex; flex-wrap: wrap; gap: 7px; align-content: flex-start;
 }
 .tag {
  display: inline-flex; align-items: center; gap: 6px; max-width: 100%;
  padding: 4px 7px 4px 11px; border-radius: 8px;
  border: 1px solid var(--hairline-strong); background: var(--surface);
  font-family: var(--font-mono); font-size: 12px; color: var(--ink);
  box-shadow: var(--shadow-sm);
 }
 .tag span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
 .tag .x {
  border: none; background: none; color: var(--ink-mute); cursor: pointer;
  width: 18px; height: 18px; border-radius: 5px; display: grid; place-items: center;
  font-size: 14px; line-height: 1; padding: 0;
 }
 .tag .x:hover { color: var(--danger); background: var(--danger-light); }

 .empty {
  width: 100%; padding: 14px 12px; color: var(--ink-mute); font-size: 12.5px;
  text-align: center; border: 1px dashed var(--hairline-strong); border-radius: 10px;
 }
 .prefix-box { display: grid; grid-template-columns: minmax(200px, 1fr) auto; gap: 10px; align-items: end; margin-bottom: 12px; }
 .preview-pill {
  height: 36px; padding: 0 12px; border-radius: 8px; display: inline-flex; align-items: center; gap: 6px;
  border: 1px solid var(--blue-border); background: var(--blue-tint);
  font-family: var(--font-mono); font-size: 12px; color: var(--ink);
 }

 /* Collapsible Advanced */
 details.adv {
  border: 1px solid var(--hairline); border-radius: 16px; background: var(--surface);
  margin: 0 0 14px; box-shadow: var(--shadow); overflow: hidden;
 }
 details.adv summary {
  list-style: none; cursor: pointer; padding: 16px 22px;
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  user-select: none; transition: background .15s;
 }
 details.adv summary::-webkit-details-marker { display: none; }
 details.adv summary:hover { background: var(--surface-soft); }
 .chev { transition: transform .18s ease; color: var(--ink-mute); flex: 0 0 auto; }
 details.adv[open] .chev { transform: rotate(180deg); }
 .adv-body { padding: 4px 22px 22px; border-top: 1px solid var(--hairline); }
 .adv-sub { font-size: 12px; font-weight: 600; color: var(--ink-mute); margin: 16px 0 10px; }

 .check { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--ink); cursor: pointer; }
 .check input { accent-color: var(--blue); width: 15px; height: 15px; cursor: pointer; }
 .muted { color: var(--ink-mute); font-size: 12.5px; }
 .err { color: var(--danger); font-size: 12.5px; }
 .ok { color: var(--green); font-size: 12.5px; font-weight: 500; }

 /* Floating Elevated Footer */
 footer { position: fixed; left: 0; right: 0; bottom: 0; z-index: 20; padding: 12px 16px; pointer-events: none; }
 footer .in {
  pointer-events: auto; max-width: 940px; margin: 0 auto; padding: 10px 14px 10px 18px;
  display: flex; gap: 10px; align-items: center;
  border: 1px solid var(--hairline-strong); border-radius: 14px;
  background: var(--footer-bg);
  -webkit-backdrop-filter: saturate(180%) blur(14px); backdrop-filter: saturate(180%) blur(14px);
  box-shadow: var(--shadow-lg); transition: border-color .2s;
 }
 footer.dirty .in { border-color: var(--blue-border); }
 footer .msg { flex: 1 1 auto; font-size: 12.5px; display: flex; align-items: center; gap: 8px; }
 .dirty-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--blue); display: none; flex: 0 0 8px; }
 footer.dirty .dirty-dot { display: inline-block; box-shadow: 0 0 0 3px var(--blue-light); }

 /* Modal Picker */
 .overlay {
  position: fixed; inset: 0; z-index: 40;
  background: rgba(15, 27, 59, .45);
  -webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px);
  display: flex; align-items: center; justify-content: center; padding: 16px;
 }
 .dialog {
  background: var(--surface); color: var(--ink);
  border: 1px solid var(--hairline); border-radius: 16px;
  width: min(740px, 100%); max-height: calc(100vh - 36px);
  display: flex; flex-direction: column; box-shadow: var(--shadow-lg); overflow: hidden;
 }
 .dialog .hd { padding: 16px 18px 12px; border-bottom: 1px solid var(--hairline); background: var(--surface-soft); }
 .dialog .bd { padding: 6px 12px; overflow: auto; flex: 1 1 auto; }
 .dialog .ft { padding: 12px 18px; display: flex; gap: 8px; align-items: center; border-top: 1px solid var(--hairline); background: var(--surface-soft); }
 .pick { display: flex; align-items: center; gap: 10px; padding: 8px 10px; border-radius: 8px; cursor: pointer; transition: background .1s; }
 .pick:hover { background: var(--surface-tile); }
 .pick input { accent-color: var(--blue); width: 15px; height: 15px; flex: 0 0 15px; }
 .pick .id { font-family: var(--font-mono); font-size: 12.5px; color: var(--ink); }
 .pick .nm { color: var(--ink-mute); font-size: 12px; }
 .chip { font-family: var(--font-mono); font-size: 11px; padding: 1px 8px; border-radius: 999px; background: var(--surface-tile); color: var(--ink-body); }
 .chip.s-live { background: var(--green-light); color: var(--green); }
 .chip.s-builtin { background: var(--blue-light); color: var(--blue); }
 .chip.s-custom { background: var(--purple-light); color: var(--purple); }
 .sp { flex: 1 1 auto; }
 [hidden] { display: none !important; }
 @media (max-width: 720px) {
  .tiles, .proto-grid { grid-template-columns: 1fr; }
  .key-row, .ak-row { grid-template-columns: 1fr; }
  .key-idx { display: none; }
  .prefix-box { grid-template-columns: 1fr; }
 }
</style>
</head>
<body>
<div class="wrap">
<header class="hero">
  <div class="brand">
    <div class="logo" aria-hidden="true">
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 4L20 19H16.2L12 11.2L7.8 19H4L12 4Z" fill="#fff"/><path d="M12 13.2L14.5 19H9.5L12 13.2Z" fill="#a9c5ff"/></svg>
    </div>
    <div>
      <div class="brand-title">
        <h1>Volcengine Ark Plan 设置</h1>
        <span class="pill blue">volcengine-ark-plan</span>
        <span class="pill green">套餐路径保护 · /api/plan</span>
      </div>
      <div class="brand-sub">火山方舟 Agent Plan 个人版与团队版一键接入、三协议转发与 AFP 实时配额</div>
    </div>
  </div>
  <div class="hero-right">
    <span id="conn-pill" class="pill"><span class="dot"></span><span id="conn">未连接</span></span>
    <button id="change-key" class="link" type="button" hidden>更换管理密钥</button>
  </div>
</header>

<section id="auth-box" class="card" hidden>
  <div class="sec-hd">
    <div>
      <h2>连接管理接口</h2>
      <p class="sec-desc">设置页通过管理接口读写本插件配置。若登录面板时勾选了“记住密码”，这里会自动复用；否则请粘贴一次 CPA 管理密钥或 CPAMP 管理员密钥。</p>
    </div>
  </div>
  <div class="bar">
    <input class="grow" type="password" id="auth-key" placeholder="CPA 管理密钥 / CPAMP 管理员密钥" autocomplete="current-password">
    <label class="check"><input type="checkbox" id="auth-remember">本次浏览器会话记住</label>
    <button id="auth-go" class="b primary" type="button">连接</button>
  </div>
  <div id="auth-err" class="err"></div>
</section>

<div id="form" hidden>
  <div class="tiles">
    <div class="tile">
      <div class="tile-ico blue" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
      </div>
      <div>
        <div class="tile-k">凭据模式</div>
        <div id="st-keys" class="tile-v">OAuth / 无手动 Key</div>
        <div id="st-keys-sub" class="tile-s">OAuth 与手动 Key 可共存</div>
      </div>
    </div>
    <div class="tile">
      <div class="tile-ico green" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>
      </div>
      <div>
        <div class="tile-k">模型目录</div>
        <div id="st-wl" class="tile-v">全部开放</div>
        <div id="st-wl-sub" class="tile-s">含内置目录与动态发现</div>
      </div>
    </div>
    <div class="tile">
      <div class="tile-ico purple" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>
      </div>
      <div>
        <div class="tile-k">OAuth 自动保活</div>
        <div id="st-ka" class="tile-v">每 12h</div>
        <div id="st-ka-sub" class="tile-s">后台定时刷新 STS 并落盘</div>
      </div>
    </div>
  </div>

  <section id="oauth-card" class="card featured">
    <div class="sec-hd">
      <div>
        <div class="sec-title"><h2>火山 SSO OAuth 一键登录</h2><span class="pill blue">推荐</span></div>
        <p class="sec-desc">通过设备码授权自动拉取 Agent Plan API Key、动态模型目录与 5h/周/月 AFP 实时额度；即便 OAuth 会话到期，已有 ark-... 推理仍自动保活。</p>
      </div>
    </div>
    <div class="steps">
      <span class="step"><span class="step-n">1</span>生成 8 位设备码</span>
      <span class="step"><span class="step-n">2</span>前往火山引擎页面确认授权</span>
      <span class="step"><span class="step-n">3</span>自动保存 Key 与配额凭据</span>
    </div>
    <div class="bar" style="margin-bottom:0">
      <button id="oauth-start" class="b primary" type="button">开始火山 SSO 登录</button>
      <span id="oauth-status" class="muted"></span>
    </div>
    <div id="oauth-box" class="oauth-callout" hidden>
      <div class="oauth-code-row">
        <span class="muted">设备授权码</span>
        <strong id="oauth-code" class="oauth-code-badge"></strong>
        <button id="oauth-copy" class="b" type="button">复制授权码</button>
        <button id="oauth-open" class="b primary" type="button">复制并前往火山授权</button>
      </div>
      <div id="oauth-hint" class="muted mono" style="margin-top:10px;word-break:break-all"></div>
    </div>
    <div class="keepalive-bar">
      <div class="f">
        <span class="t">定时自动保活间隔 <span class="code-tag">oauth.keepalive-interval</span></span>
        <div class="ctrl-row">
          <input type="text" id="oauth-keepalive" data-key="oauth" placeholder="12h">
          <div class="presets" id="ka-presets">
            <button type="button" class="preset" data-ka="6h">6h</button>
            <button type="button" class="preset" data-ka="12h">12h · 默认</button>
            <button type="button" class="preset" data-ka="24h">24h</button>
            <button type="button" class="preset" data-ka="0">关闭</button>
          </div>
        </div>
        <span>默认 12h，最小 1m，填 0 关闭后台保活</span>
      </div>
    </div>
  </section>

  <section class="card">
    <div class="sec-hd">
      <div>
        <div class="sec-title"><h2>手动 API Key</h2><span class="code-tag">api-keys</span></div>
        <p class="sec-desc">可选配置，与 OAuth 凭据共存。如需长期免重登并查询配额，可同时填入只读 IAM Access Key / Secret Key。</p>
      </div>
      <button id="key-add" class="b" type="button">＋ 添加 Key</button>
    </div>
    <div id="keys"></div>
  </section>

  <section class="card">
    <div class="sec-hd">
      <div>
        <div class="sec-title"><h2>模型白名单与自定义模型</h2></div>
        <p class="sec-desc">白名单留空时发布全量目录；也可手动追加尚未收录的新模型 ID。</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button id="wl-pick" class="b primary" type="button">选择模型…</button>
        <button id="wl-clear" class="b danger" type="button">清空</button>
      </div>
    </div>
    <div class="bar">
      <input class="grow" type="text" id="wl-manual" placeholder="手动添加白名单模型 ID，例如 ark-code-latest、doubao-seed-2.1-pro 或 ark-plan/glm-latest">
      <button id="wl-add" class="b" type="button">添加</button>
    </div>
    <div id="wl" class="chip-box"></div>
    <div id="wl-count" class="muted" style="margin-top:6px"></div>

    <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--hairline)">
      <div class="sec-title" style="margin-bottom:8px"><h2 style="font-size:13.5px">自定义追加模型</h2><span class="code-tag">custom-models</span></div>
      <div class="bar">
        <input class="grow" type="text" id="cm-manual" placeholder="添加未收录的新模型 ID，例如 doubao-seed-2.2-pro">
        <button id="cm-add" class="b" type="button">添加</button>
        <button id="cm-clear" class="b danger" type="button">清空</button>
      </div>
      <div id="cm" class="chip-box"></div>
    </div>
  </section>

  <section class="card">
    <div class="sec-hd">
      <div>
        <div class="sec-title"><h2>协议通道与模型前缀</h2></div>
        <p class="sec-desc">控制客户端协议转发与对外模型前缀命名。</p>
      </div>
    </div>

    <div class="proto-grid">
      <label class="proto-card" id="pc-chat">
        <div>
          <div class="proto-name">OpenAI Chat</div>
          <div class="proto-path">/api/plan/v3/chat/completions</div>
        </div>
        <span class="sw"><input type="checkbox" id="p-chat" data-key="protocols"><span class="sw-track"></span></span>
      </label>
      <label class="proto-card" id="pc-messages">
        <div>
          <div class="proto-name">Anthropic Messages</div>
          <div class="proto-path">/api/plan/v1/messages</div>
        </div>
        <span class="sw"><input type="checkbox" id="p-messages" data-key="protocols"><span class="sw-track"></span></span>
      </label>
      <label class="proto-card" id="pc-responses">
        <div>
          <div class="proto-name">OpenAI Responses</div>
          <div class="proto-path">/api/plan/v3/responses</div>
        </div>
        <span class="sw"><input type="checkbox" id="p-responses" data-key="protocols"><span class="sw-track"></span></span>
      </label>
    </div>

    <div class="f" style="margin-bottom:12px">
      <span class="t">模型前缀 <span class="code-tag">model-prefix.value</span></span>
      <div class="ctrl-row">
        <input type="text" id="prefix-value" data-key="model-prefix" placeholder="ark-plan">
        <div class="preview-pill"><span class="muted" style="font-family:var(--font-ui)">预览</span><span id="prefix-preview">ark-plan/ark-code-latest</span></div>
      </div>
      <span>对外模型名格式：前缀/模型；留空默认 ark-plan</span>
    </div>

    <div class="toggle-list">
      <label class="toggle-row">
        <div class="toggle-meta">
          <div class="toggle-title">启用模型前缀 <span class="code-tag">model-prefix.enabled</span></div>
          <div class="toggle-sub">开启后以 &lt;前缀&gt;/&lt;模型&gt; 发布，关闭后直接发布短模型名</div>
        </div>
        <span class="sw"><input type="checkbox" id="prefix-enabled" data-key="model-prefix"><span class="sw-track"></span></span>
      </label>
      <label class="toggle-row">
        <div class="toggle-meta">
          <div class="toggle-title">响应模型名保持一致 <span class="code-tag">model-prefix.apply-to-response</span></div>
          <div class="toggle-sub">将响应中回显的裸模型名还原为带前缀名（ark-code-latest 实际路由到的底层模型仍保持原样）</div>
        </div>
        <span class="sw"><input type="checkbox" id="prefix-response" data-key="model-prefix"><span class="sw-track"></span></span>
      </label>
    </div>
  </section>

  <details class="adv" id="adv-box">
    <summary>
      <div>
        <div class="sec-title"><h2>高级设置</h2><span id="adv-badge" class="pill blue" hidden></span></div>
        <div class="sec-desc">自定义方舟网关地址、OpenAPI 区域、目录刷新周期及超时与响应上限</div>
      </div>
      <svg class="chev" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
    </summary>
    <div class="adv-body">
      <div class="adv-sub">上游、区域与目录</div>
      <div class="grid">
        <label class="f"><span class="t">方舟网关地址 <span class="code-tag">base-url</span></span><input type="text" id="base-url" data-key="base-url" placeholder="https://ark.cn-beijing.volces.com"><span>留空自动路由至 /api/plan（严禁填入按量计费路径 /api/v3）</span></label>
        <label class="f"><span class="t">控制面 OpenAPI <span class="code-tag">openapi-url</span></span><input type="text" id="openapi-url" data-key="openapi-url" placeholder="https://open.volcengineapi.com"><span>留空 = https://open.volcengineapi.com</span></label>
        <label class="f"><span class="t">签名区域 <span class="code-tag">region</span></span><input type="text" id="region" data-key="region" placeholder="cn-beijing"><span>留空 = cn-beijing</span></label>
        <label class="f"><span class="t">目录刷新间隔 <span class="code-tag">catalog.refresh-interval</span></span><input type="text" id="refresh-interval" data-key="catalog" placeholder="15m"><span>动态目录刷新间隔，最小 1m；留空 = 15m</span></label>
      </div>

      <div class="adv-sub">超时与限制</div>
      <div class="grid">
        <label class="f"><span class="t">请求建连超时 <span class="code-tag">request-timeout</span></span><input type="text" id="request-timeout" data-key="request-timeout" placeholder="5m"><span>非流式请求与流建立超时；留空 = 5m</span></label>
        <label class="f"><span class="t">流静音超时 <span class="code-tag">stream-idle-timeout</span></span><input type="text" id="stream-idle-timeout" data-key="stream-idle-timeout" placeholder="5m"><span>相邻流式数据块的最大间隔；留空 = 5m</span></label>
        <label class="f"><span class="t">单流总时长上限 <span class="code-tag">max-stream-duration</span></span><input type="text" id="max-stream-duration" data-key="max-stream-duration" placeholder="30m"><span>单个流的最长持续时间；留空 = 30m</span></label>
        <label class="f"><span class="t">响应体上限 <span class="code-tag">max-response-bytes</span></span><input type="text" id="max-response-bytes" data-key="max-response-bytes" placeholder="67108864" inputmode="numeric"><span>单位字节；留空 = 64 MiB</span></label>
      </div>

      <div class="toggle-list" style="margin-top:14px">
        <label class="toggle-row">
          <div class="toggle-meta">
            <div class="toggle-title">目录刷新失败降级保留 <span class="code-tag">catalog.stale-while-unavailable</span></div>
            <div class="toggle-sub">动态目录刷新失败时保留上一份可用目录（否则降级为内置目录）</div>
          </div>
          <span class="sw"><input type="checkbox" id="stale" data-key="catalog"><span class="sw-track"></span></span>
        </label>
        <label class="toggle-row">
          <div class="toggle-meta">
            <div class="toggle-title">允许明文 HTTP 上游 <span class="code-tag">allow-http</span></div>
            <div class="toggle-sub">仅用于本地调试，生产环境建议保持关闭</div>
          </div>
          <span class="sw"><input type="checkbox" id="allow-http" data-key="allow-http"><span class="sw-track"></span></span>
        </label>
      </div>
    </div>
  </details>
</div>
</div>

<footer id="footer" hidden>
  <div class="in">
    <span class="msg"><span class="dirty-dot"></span><span id="msg" class="muted"></span></span>
    <button id="reload" class="b" type="button">放弃更改</button>
    <button id="save" class="b primary" type="button">保存配置</button>
  </div>
</footer>

<div id="picker" class="overlay" hidden>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="picker-title">
    <div class="hd">
      <div class="bar" style="margin-bottom:10px"><h2 id="picker-title" style="margin:0">选择模型</h2><span class="sp"></span><span id="picker-src" class="muted"></span></div>
      <div class="bar" style="margin-bottom:0">
        <input class="grow" type="text" id="picker-q" placeholder="搜索模型 ID / 名称，例如 doubao、glm、deepseek">
        <button id="picker-all" class="b" type="button">全选当前</button>
        <button id="picker-none" class="b" type="button">清空</button>
      </div>
    </div>
    <div class="bd" id="picker-list"></div>
    <div class="ft"><span id="picker-count" class="muted"></span><span class="sp"></span><button id="picker-cancel" class="b" type="button">取消</button><button id="picker-ok" class="b primary" type="button">确定</button></div>
  </div>
</div>

<script>
(function () {
  'use strict';
  var PLUGIN_ID = (function () {
    var m = /\/v0\/resource\/plugins\/([^\/]+)\//.exec(window.location.pathname);
    return m ? decodeURIComponent(m[1]) : '__PLUGIN_ID__';
  })();
  var CONFIG_URL = '/v0/management/plugins/' + encodeURIComponent(PLUGIN_ID) + '/config';
  var MODELS_URL = '/v0/management/volcengine-ark-plan/models';
  var OAUTH_SESSION_URL = '/v0/management/volcengine-ark-plan/oauth/session';
  var SESSION_KEY = 'volcengine-ark-plan-settings-key';
  var DEFAULTS = { 'request-timeout': '5m', 'stream-idle-timeout': '5m', 'max-stream-duration': '30m' };
  function $(id) { return document.getElementById(id); }
  var S = { key: '', loaded: null, dirty: {}, keys: [], whitelist: [], customModels: [], picker: null };

  var LANGUAGE_KEY = 'cli-proxy-language';
  function panelLanguage() {
    var value = '';
    try {
      var raw = window.localStorage.getItem(LANGUAGE_KEY);
      if (raw) {
        try {
          var parsed = JSON.parse(raw);
          value = typeof parsed === 'string' ? parsed : ((parsed && parsed.state && parsed.state.language) || (parsed && parsed.language) || '');
        } catch (e) { value = raw; }
      }
    } catch (e) {}
    return String(value || navigator.language || '').toLowerCase();
  }
  var ZH = panelLanguage().indexOf('zh') === 0;
  var EN = {
    'Volcengine Ark Plan 设置': 'Volcengine Ark Plan Settings',
    '套餐路径保护 · /api/plan': 'Plan Guard · /api/plan',
    '火山方舟 Agent Plan 个人版与团队版一键接入、三协议转发与 AFP 实时配额': 'Personal & Team Agent Plan SSO onboarding, three-protocol forwarding, and live AFP quotas',
    '未连接': 'Not connected',
    '更换管理密钥': 'Change key',
    '连接管理接口': 'Connect to management API',
    '设置页通过管理接口读写本插件配置。若登录面板时勾选了“记住密码”，这里会自动复用；否则请粘贴一次 CPA 管理密钥或 CPAMP 管理员密钥。': 'This page reads and saves plugin config via the management API. Saved panel logins are reused automatically; otherwise paste your CPA management key or CPAMP admin key once.',
    'CPA 管理密钥 / CPAMP 管理员密钥': 'CPA management key / CPAMP admin key',
    '本次浏览器会话记住': 'Remember for this browser session',
    '连接': 'Connect',
    '凭据模式': 'Credentials',
    'OAuth / 无手动 Key': 'OAuth / Keyless',
    'OAuth 与手动 Key 可共存': 'OAuth & manual keys coexist',
    '含 {n} 个手动 Key': '{n} manual key(s) configured',
    '模型目录': 'Model Catalog',
    '全部开放': 'All Models',
    '含内置目录与动态发现': 'Built-in & dynamic discovery',
    '含 {n} 个自定义模型': 'Includes {n} custom model(s)',
    'OAuth 自动保活': 'OAuth Keep-Alive',
    '每 12h': 'Every 12h',
    '每 {v}': 'Every {v}',
    '已关闭': 'Disabled',
    '后台定时刷新 STS 并落盘': 'Background STS refresh & save',
    '仅依赖 CPA 宿主刷新调度': 'CPA host refresh loop only',
    '火山 SSO OAuth 一键登录': 'Volcengine SSO OAuth Login',
    '推荐': 'Recommended',
    '通过设备码授权自动拉取 Agent Plan API Key、动态模型目录与 5h/周/月 AFP 实时额度；即便 OAuth 会话到期，已有 ark-... 推理仍自动保活。': 'Authorize with an 8-char device code to provision your Agent Plan API key, dynamic catalog, and 5h/weekly/monthly AFP quotas. Existing ark-... inference stays alive even if OAuth expires.',
    '生成 8 位设备码': 'Generate 8-char code',
    '前往火山引擎页面确认授权': 'Approve on Volcengine',
    '自动保存 Key 与配额凭据': 'Auto-save key & quota',
    '开始火山 SSO 登录': 'Start Volcengine SSO Login',
    '设备授权码': 'Device Code',
    '复制授权码': 'Copy Code',
    '复制并前往火山授权': 'Copy & Open Volcengine Auth',
    '定时自动保活间隔': 'Keep-Alive Interval',
    '默认 12h，最小 1m，填 0 关闭后台保活': 'Default 12h, min 1m, 0 to disable background keep-alive',
    '12h · 默认': '12h · Default',
    '关闭': 'Off',
    '正在发起授权…': 'Starting login…',
    '已复制授权码': 'Code copied',
    '等待在火山引擎页面确认授权…': 'Waiting for authorization on Volcengine…',
    '登录成功，凭证已自动保存。': 'Login succeeded. Credential saved.',
    '授权失败：{detail}': 'Login failed: {detail}',
    '手动 API Key': 'Manual API Keys',
    '可选配置，与 OAuth 凭据共存。如需长期免重登并查询配额，可同时填入只读 IAM Access Key / Secret Key。': 'Optional; coexists with OAuth. Add read-only IAM Access Key / Secret Key for long-lived quota queries without re-login.',
    '＋ 添加 Key': '+ Add key',
    '模型白名单与自定义模型': 'Whitelist & Custom Models',
    '白名单留空时发布全量目录；也可手动追加尚未收录的新模型 ID。': 'Leave whitelist empty to expose all catalog models, or append custom model IDs below.',
    '选择模型…': 'Select models…',
    '清空': 'Clear',
    '手动添加白名单模型 ID，例如 ark-code-latest、doubao-seed-2.1-pro 或 ark-plan/glm-latest': 'Add whitelist model ID, e.g. ark-code-latest, doubao-seed-2.1-pro, or ark-plan/glm-latest',
    '添加': 'Add',
    '自定义追加模型': 'Custom Models',
    '添加未收录的新模型 ID，例如 doubao-seed-2.2-pro': 'Add new model ID not in built-in catalog, e.g. doubao-seed-2.2-pro',
    '协议通道与模型前缀': 'Protocols & Model Prefix',
    '控制客户端协议转发与对外模型前缀命名。': 'Configure protocol endpoints and public model prefixing.',
    '模型前缀': 'Model Prefix',
    '对外模型名格式：前缀/模型；留空默认 ark-plan': 'Public model format: prefix/model; empty defaults to ark-plan',
    '预览': 'Preview',
    '启用模型前缀': 'Enable model prefix',
    '开启后以 <前缀>/<模型> 发布，关闭后直接发布短模型名': 'Publish as <prefix>/<model> when enabled, or bare IDs when disabled',
    '响应模型名保持一致': 'Prefix response model names',
    '将响应中回显的裸模型名还原为带前缀名（ark-code-latest 实际路由到的底层模型仍保持原样）': 'Match response model names to the requested prefix (actual models routed by ark-code-latest stay visible)',
    '高级设置': 'Advanced Settings',
    '自定义方舟网关地址、OpenAPI 区域、目录刷新周期及超时与响应上限': 'Custom gateway URL, OpenAPI region, catalog refresh interval, timeouts, and size limits',
    '上游、区域与目录': 'Upstream, Region & Catalog',
    '方舟网关地址': 'Ark Gateway URL',
    '留空自动路由至 /api/plan（严禁填入按量计费路径 /api/v3）': 'Empty routes to /api/plan (pay-as-you-go /api/v3 is rejected)',
    '控制面 OpenAPI': 'Control-Plane OpenAPI',
    '留空 = https://open.volcengineapi.com': 'Empty = https://open.volcengineapi.com',
    '签名区域': 'Signing Region',
    '留空 = cn-beijing': 'Empty = cn-beijing',
    '目录刷新间隔': 'Refresh Interval',
    '动态目录刷新间隔，最小 1m；留空 = 15m': 'Dynamic catalog refresh interval, min 1m; empty = 15m',
    '超时与限制': 'Timeouts & Limits',
    '请求建连超时': 'Request Timeout',
    '非流式请求与流建立超时；留空 = 5m': 'Non-stream request and stream start timeout; empty = 5m',
    '流静音超时': 'Stream Idle Timeout',
    '相邻流式数据块的最大间隔；留空 = 5m': 'Max gap between stream chunks; empty = 5m',
    '单流总时长上限': 'Max Stream Duration',
    '单个流的最长持续时间；留空 = 30m': 'Max duration of a single stream; empty = 30m',
    '响应体上限': 'Max Response Bytes',
    '单位字节；留空 = 64 MiB': 'Bytes; empty = 64 MiB',
    '目录刷新失败降级保留': 'Keep catalog on refresh failure',
    '动态目录刷新失败时保留上一份可用目录（否则降级为内置目录）': 'Retain last good catalog on failure (otherwise fall back to built-in)',
    '允许明文 HTTP 上游': 'Allow HTTP upstream',
    '仅用于本地调试，生产环境建议保持关闭': 'For local testing only; keep disabled in production',
    '放弃更改': 'Discard',
    '保存配置': 'Save Changes',
    '选择模型': 'Select Models',
    '搜索模型 ID / 名称，例如 doubao、glm、deepseek': 'Search model ID / name, e.g. doubao, glm, deepseek',
    '全选当前': 'Select shown',
    '取消': 'Cancel',
    '确定': 'Apply',
    '连接中…': 'Connecting…',
    '密钥无效（HTTP {status}）。在 CPAMP 中请使用 CPAMP 管理员密钥。': 'Invalid key (HTTP {status}). In CPAMP, use the CPAMP admin key.',
    '读取配置失败（HTTP {status}）：{detail}': 'Failed to read config (HTTP {status}): {detail}',
    '已连接（复用面板登录）': 'Connected (panel login)',
    '已连接': 'Connected',
    '请求失败：{detail}': 'Request failed: {detail}',
    '有 {n} 项未保存更改': '{n} unsaved change(s)',
    '配置已同步': 'Configuration synced',
    '已选 {n} 个': '{n} selected',
    '{n} 项已自定义': '{n} customized',
    '尚未配置手动 Key（仅使用 OAuth 登录时可留空）。点击右上角“添加 Key”可补充手动账号。': 'No manual keys configured (leave empty for OAuth-only mode). Click "+ Add key" to add one.',
    '名称（可选），例如 Max-1': 'Label (optional), e.g. Max-1',
    'ark-xxxxxxxx 或 ${ARK_API_KEY}': 'ark-xxxxxxxx or ${ARK_API_KEY}',
    '可选：只读 IAM AK/SK（用于手动 Key 模式下查配额与动态目录）': 'Optional: read-only IAM AK/SK (for quota & dynamic catalog in manual mode)',
    'Access Key（可选，如 AKLT...）': 'Access Key (optional, e.g. AKLT...)',
    'Secret Key（可选）': 'Secret Key (optional)',
    '显示': 'Show',
    '隐藏': 'Hide',
    '删除': 'Remove',
    '白名单为空：当前发布目录中的全部模型。点击“选择模型…”可按需筛选。': 'Whitelist empty: all catalog models are exposed. Click "Select models…" to filter.',
    '已选 {n} 个模型，仅这些模型对外发布并可调用': '{n} selected; only these models are published and callable',
    '暂无自定义模型。': 'No custom models configured.',
    '正在获取模型目录…': 'Fetching model catalog…',
    '获取模型失败（HTTP {status}）。可关闭对话框后手动添加模型 ID。': 'Failed to fetch models (HTTP {status}). Close this dialog to add IDs manually.',
    '当前目录中不存在': 'Not in current catalog',
    '实时目录': 'Live catalog',
    '内置目录': 'Built-in catalog',
    '插件缓存目录': 'Cached catalog',
    '{source} · {n} 个模型': '{source} · {n} models',
    '{text} · 实时获取失败：{detail}': '{text} · live fetch failed: {detail}',
    '没有匹配的模型': 'No matching models',
    '模型目录为空': 'Model catalog is empty',
    '已勾选 {n} 个（不勾选 = 全部模型可用）': '{n} checked (none checked = all models available)',
    '{name} 不是有效的 http(s) 地址': '{name} is not a valid http(s) URL',
    '{name} 使用 http:// 时需要同时勾选 allow-http': '{name} uses http:// and requires allow-http',
    'base-url 不允许使用按量计费路径（/api/v3 或 /api/compatible），请使用主机根地址或 /api/plan': 'base-url rejects pay-as-you-go endpoints (/api/v3 or /api/compatible); use the host root or /api/plan',
    '第 {n} 个 Key 缺少 API Key 值': 'Key {n} is missing its API key value',
    '第 {n} 个 Key 的 Access Key 与 Secret Key 必须成对填写': 'Key {n}: access-key and secret-key must both be set',
    'Key 重复：第 {n} 个': 'Key {n} is duplicated',
    'region 只能包含小写字母、数字和 -': 'region may contain only lowercase letters, digits, and -',
    'catalog.refresh-interval 需为至少 1m 的时长，例如 15m': 'catalog.refresh-interval must be at least 1m, e.g. 15m',
    'oauth.keepalive-interval 需为 0（关闭）或至少 1m 的时长，例如 12h、30m': 'oauth.keepalive-interval must be 0 (disabled) or at least 1m, e.g. 12h or 30m',
    'model-prefix.value 只能包含字母、数字、. _ -，且以字母或数字开头': 'model-prefix.value may contain only letters, digits, . _ - and must start with a letter or digit',
    '{name} 不是有效时长，例如 5m、90s、1h30m': '{name} is not a valid duration, e.g. 5m, 90s, 1h30m',
    'stream-idle-timeout 不能大于 max-stream-duration': 'stream-idle-timeout must not exceed max-stream-duration',
    'max-response-bytes 需为正整数': 'max-response-bytes must be a positive integer',
    '；': '; ',
    '没有需要保存的更改': 'Nothing to save',
    '保存中…': 'Saving…',
    '管理密钥已失效，请重新输入': 'Management key expired. Please enter it again.',
    '保存失败（HTTP {status}）：{detail}': 'Save failed (HTTP {status}): {detail}',
    '已保存。CPA 正在自动重载插件，几秒后生效。': 'Saved. CPA is reloading the plugin.',
    '重新加载失败（HTTP {status}）': 'Reload failed (HTTP {status})',
    '请先粘贴管理密钥': 'Paste the management key first'
  };
  function t(text, vars) {
    var out = ZH ? text : (EN[text] || text);
    if (vars) Object.keys(vars).forEach(function (k) { out = out.split('{' + k + '}').join(String(vars[k])); });
    return out;
  }
  function translateStatic() {
    if (ZH) return;
    document.documentElement.lang = 'en';
    document.title = t(document.title);
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    var node;
    while ((node = walker.nextNode())) {
      var tag = node.parentNode.nodeName;
      if (tag === 'SCRIPT' || tag === 'STYLE') continue;
      var key = node.nodeValue.trim();
      if (key && EN[key]) node.nodeValue = node.nodeValue.split(key).join(EN[key]);
    }
    Array.prototype.forEach.call(document.querySelectorAll('[placeholder]'), function (el) {
      if (EN[el.placeholder]) el.placeholder = EN[el.placeholder];
    });
  }
  translateStatic();
  window.addEventListener('storage', function (ev) {
    if (ev.key !== LANGUAGE_KEY) return;
    if (panelLanguage().indexOf('zh') === 0 !== ZH && !Object.keys(S.dirty).length) window.location.reload();
  });

  try {
    var th = JSON.parse(window.localStorage.getItem('cli-proxy-theme') || 'null');
    var mode = th && th.state && th.state.theme;
    if (mode === 'dark' || mode === 'light' || mode === 'white') document.documentElement.setAttribute('data-theme', mode);
  } catch (e) {}

  function panelKey() {
    try {
      var raw = window.localStorage.getItem('cli-proxy-auth');
      if (!raw) return '';
      var obj = null;
      if (raw.indexOf('enc::v2::') === 0 || raw.indexOf('enc::v1::') === 0) {
        var salt = 'cli-proxy-api-webui::secure-storage', host = window.location.host;
        var seeds = raw.indexOf('enc::v1::') === 0
          ? [salt + '|' + host + '|' + navigator.userAgent]
          : [salt + '|v2|' + host, salt + '|' + host];
        var bin = atob(raw.slice(9));
        for (var s = 0; s < seeds.length && !obj; s++) {
          var k = new TextEncoder().encode(seeds[s]);
          var out = new Uint8Array(bin.length);
          for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) ^ k[i % k.length];
          try { obj = JSON.parse(new TextDecoder().decode(out)); } catch (e) { obj = null; }
        }
      } else {
        obj = JSON.parse(raw);
      }
      var st = obj && (obj.state || obj);
      return st && typeof st.managementKey === 'string' ? st.managementKey.trim() : '';
    } catch (e) { return ''; }
  }
  function sessionKey() { try { return window.sessionStorage.getItem(SESSION_KEY) || ''; } catch (e) { return ''; } }

  function api(method, url, body) {
    var init = { method: method, headers: { 'Authorization': 'Bearer ' + S.key } };
    if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    return fetch(url, init).then(function (resp) {
      return resp.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        return { status: resp.status, ok: resp.ok, data: data, text: text };
      });
    });
  }

  function setMsg(text, cls) { var m = $('msg'); m.textContent = text || ''; m.className = cls || 'muted'; }
  function updateDirtyUI() {
    var n = Object.keys(S.dirty).length;
    $('footer').className = n ? 'dirty' : '';
    if (n) setMsg(t('有 {n} 项未保存更改', { n: n }), 'muted');
  }
  function markDirty(key) { S.dirty[key] = true; updateDirtyUI(); updateOverview(); }

  function updateOverview() {
    var activeKeys = S.keys.filter(function (k) { return k.value.trim(); }).length;
    $('st-keys').textContent = activeKeys ? t('含 {n} 个手动 Key', { n: activeKeys }) : t('OAuth / 无手动 Key');
    $('st-keys-sub').textContent = t('OAuth 与手动 Key 可共存');

    $('st-wl').textContent = S.whitelist.length ? t('已选 {n} 个', { n: S.whitelist.length }) : t('全部开放');
    $('st-wl-sub').textContent = S.customModels.length ? t('含 {n} 个自定义模型', { n: S.customModels.length }) : t('含内置目录与动态发现');

    var kaRaw = $('oauth-keepalive').value.trim();
    var kaLow = kaRaw.toLowerCase();
    var kaOff = kaLow === '0' || kaLow === '0s' || kaLow === '0m' || kaLow === '0h' || kaLow === 'off' || kaLow === 'false';
    $('st-ka').textContent = kaOff ? t('已关闭') : (kaRaw ? t('每 {v}', { v: kaRaw }) : t('每 12h'));
    $('st-ka-sub').textContent = kaOff ? t('仅依赖 CPA 宿主刷新调度') : t('后台定时刷新 STS 并落盘');
    Array.prototype.forEach.call(document.querySelectorAll('#ka-presets .preset'), function (btn) {
      var v = btn.getAttribute('data-ka');
      var matched = (v === '0' && kaOff) || (v === '12h' && (!kaRaw || kaLow === '12h')) || (v !== '0' && v !== '12h' && kaLow === v);
      btn.classList.toggle('active', matched);
    });

    $('pc-chat').classList.toggle('on', $('p-chat').checked);
    $('pc-messages').classList.toggle('on', $('p-messages').checked);
    $('pc-responses').classList.toggle('on', $('p-responses').checked);

    var pe = $('prefix-enabled').checked;
    var pv = $('prefix-value').value.trim() || 'ark-plan';
    $('prefix-preview').textContent = pe ? (pv + '/ark-code-latest') : 'ark-code-latest';

    var advIds = ['base-url', 'openapi-url', 'region', 'refresh-interval', 'request-timeout', 'stream-idle-timeout', 'max-stream-duration', 'max-response-bytes'];
    var advN = advIds.filter(function (id) { return $(id).value.trim() !== ''; }).length + ($('allow-http').checked ? 1 : 0) + (!$('stale').checked ? 1 : 0);
    var ab = $('adv-badge');
    ab.hidden = !advN;
    if (advN) ab.textContent = t('{n} 项已自定义', { n: advN });
  }

  function showAuth(errText) {
    $('form').hidden = true; $('footer').hidden = true; $('auth-box').hidden = false; $('change-key').hidden = true;
    $('conn-pill').className = 'pill';
    $('conn').textContent = t('未连接');
    $('auth-err').textContent = errText || '';
    $('auth-key').focus();
  }

  function connect(key, source) {
    S.key = key;
    $('conn-pill').className = 'pill';
    $('conn').textContent = t('连接中…');
    return api('GET', CONFIG_URL).then(function (r) {
      if (r.status === 401 || r.status === 403) { S.key = ''; showAuth(source === 'panel' ? '' : t('密钥无效（HTTP {status}）。在 CPAMP 中请使用 CPAMP 管理员密钥。', { status: r.status })); return false; }
      if (!r.ok) { showAuth(t('读取配置失败（HTTP {status}）：{detail}', { status: r.status, detail: r.text.slice(0, 200) })); return false; }
      $('auth-box').hidden = true; $('form').hidden = false; $('footer').hidden = false; $('change-key').hidden = false;
      $('conn-pill').className = 'pill ok';
      $('conn').textContent = source === 'panel' ? t('已连接（复用面板登录）') : t('已连接');
      fill(r.data && typeof r.data === 'object' ? r.data : {});
      return true;
    }, function (err) { showAuth(t('请求失败：{detail}', { detail: err })); return false; });
  }

  function str(v) { return v === undefined || v === null ? '' : String(v); }
  function fill(cfg) {
    S.loaded = cfg; S.dirty = {};
    var rawKeys = Array.isArray(cfg['api-keys']) ? cfg['api-keys'] : [];
    S.keys = rawKeys.map(function (k) {
      if (typeof k === 'string') return { name: '', value: k, accessKey: '', secretKey: '' };
      if (k && typeof k === 'object') return { name: str(k.name), value: str(k.value), accessKey: str(k['access-key']), secretKey: str(k['secret-key']) };
      return { name: '', value: '', accessKey: '', secretKey: '' };
    }).filter(function (k) { return k.name || k.value || k.accessKey || k.secretKey; });
    renderKeys();
    S.whitelist = (Array.isArray(cfg['models-whitelist']) ? cfg['models-whitelist'] : []).map(str).filter(Boolean);
    renderWhitelist();
    S.customModels = (Array.isArray(cfg['custom-models']) ? cfg['custom-models'] : []).map(str).filter(Boolean);
    renderCustomModels();
    $('base-url').value = str(cfg['base-url']);
    $('openapi-url').value = str(cfg['openapi-url']);
    $('region').value = str(cfg['region']);
    var cat = cfg['catalog'] && typeof cfg['catalog'] === 'object' ? cfg['catalog'] : {};
    $('refresh-interval').value = str(cat['refresh-interval']);
    $('stale').checked = cat['stale-while-unavailable'] !== false;
    var oa = cfg['oauth'] && typeof cfg['oauth'] === 'object' ? cfg['oauth'] : {};
    $('oauth-keepalive').value = str(oa['keepalive-interval']);
    var mp = cfg['model-prefix'] && typeof cfg['model-prefix'] === 'object' ? cfg['model-prefix'] : {};
    $('prefix-value').value = str(mp.value);
    $('prefix-enabled').checked = mp.enabled !== false;
    $('prefix-response').checked = mp['apply-to-response'] !== false;
    syncPrefixResponse();
    var pr = cfg['protocols'] && typeof cfg['protocols'] === 'object' ? cfg['protocols'] : {};
    $('p-chat').checked = pr['chat-completions'] !== false;
    $('p-messages').checked = pr['messages'] !== false;
    $('p-responses').checked = pr['responses'] !== false;
    ['request-timeout', 'stream-idle-timeout', 'max-stream-duration', 'max-response-bytes'].forEach(function (k) { $(k).value = str(cfg[k]); });
    $('allow-http').checked = cfg['allow-http'] === true;
    $('footer').className = '';
    updateOverview();
    setMsg(t('配置已同步'), 'muted');
  }

  function renderKeys() {
    var box = $('keys');
    box.textContent = '';
    if (!S.keys.length) {
      var e = document.createElement('div'); e.className = 'empty'; e.textContent = t('尚未配置手动 Key（仅使用 OAuth 登录时可留空）。点击右上角“添加 Key”可补充手动账号。');
      box.appendChild(e);
    }
    S.keys.forEach(function (k, idx) {
      var card = document.createElement('div'); card.className = 'key-card';
      var row = document.createElement('div'); row.className = 'key-row';
      var badge = document.createElement('span'); badge.className = 'key-idx'; badge.textContent = String(idx + 1);
      var name = document.createElement('input'); name.type = 'text'; name.placeholder = t('名称（可选），例如 Max-1'); name.value = k.name;
      name.addEventListener('input', function () { k.name = name.value; markDirty('api-keys'); });
      var val = document.createElement('input'); val.type = 'password'; val.className = 'mono'; val.placeholder = t('ark-xxxxxxxx 或 ${ARK_API_KEY}'); val.value = k.value; val.autocomplete = 'off'; val.spellcheck = false;
      val.addEventListener('input', function () { k.value = val.value; markDirty('api-keys'); });
      var eye = document.createElement('button'); eye.type = 'button'; eye.className = 'b'; eye.textContent = t('显示');
      var del = document.createElement('button'); del.type = 'button'; del.className = 'b danger'; del.textContent = t('删除');
      del.addEventListener('click', function () { S.keys.splice(idx, 1); markDirty('api-keys'); renderKeys(); });
      row.appendChild(badge); row.appendChild(name); row.appendChild(val); row.appendChild(eye); row.appendChild(del);

      var akWrap = document.createElement('div'); akWrap.className = 'ak-wrap';
      var akLbl = document.createElement('div'); akLbl.className = 'ak-label'; akLbl.textContent = t('可选：只读 IAM AK/SK（用于手动 Key 模式下查配额与动态目录）');
      var akRow = document.createElement('div'); akRow.className = 'ak-row';
      var ak = document.createElement('input'); ak.type = 'text'; ak.className = 'mono'; ak.placeholder = t('Access Key（可选，如 AKLT...）'); ak.value = k.accessKey; ak.autocomplete = 'off'; ak.spellcheck = false;
      ak.addEventListener('input', function () { k.accessKey = ak.value; markDirty('api-keys'); });
      var sk = document.createElement('input'); sk.type = 'password'; sk.className = 'mono'; sk.placeholder = t('Secret Key（可选）'); sk.value = k.secretKey; sk.autocomplete = 'off'; sk.spellcheck = false;
      sk.addEventListener('input', function () { k.secretKey = sk.value; markDirty('api-keys'); });
      eye.addEventListener('click', function () {
        var hidden = val.type === 'password';
        val.type = hidden ? 'text' : 'password';
        sk.type = hidden ? 'text' : 'password';
        eye.textContent = hidden ? t('隐藏') : t('显示');
      });
      akRow.appendChild(ak); akRow.appendChild(sk);
      akWrap.appendChild(akLbl); akWrap.appendChild(akRow);

      card.appendChild(row); card.appendChild(akWrap);
      box.appendChild(card);
    });
  }
  $('key-add').addEventListener('click', function () {
    S.keys.push({ name: '', value: '', accessKey: '', secretKey: '' });
    markDirty('api-keys'); renderKeys();
    var ins = $('keys').querySelectorAll('input[type=password]');
    if (ins.length >= 2) ins[ins.length - 2].focus();
  });

  Array.prototype.forEach.call(document.querySelectorAll('#ka-presets .preset'), function (btn) {
    btn.addEventListener('click', function () {
      var v = btn.getAttribute('data-ka');
      $('oauth-keepalive').value = v === '12h' ? '' : v;
      markDirty('oauth');
    });
  });

  function renderWhitelist() {
    var box = $('wl');
    box.textContent = '';
    if (!S.whitelist.length) {
      var e = document.createElement('div'); e.className = 'empty'; e.textContent = t('白名单为空：当前发布目录中的全部模型。点击“选择模型…”可按需筛选。');
      box.appendChild(e);
    }
    S.whitelist.forEach(function (id, idx) {
      var it = document.createElement('span'); it.className = 'tag';
      var s = document.createElement('span'); s.textContent = id;
      var x = document.createElement('button'); x.type = 'button'; x.className = 'x'; x.title = t('删除'); x.textContent = '×';
      x.addEventListener('click', function () { S.whitelist.splice(idx, 1); markDirty('models-whitelist'); renderWhitelist(); });
      it.appendChild(s); it.appendChild(x); box.appendChild(it);
    });
    $('wl-count').textContent = S.whitelist.length ? t('已选 {n} 个模型，仅这些模型对外发布并可调用', { n: S.whitelist.length }) : '';
  }
  $('wl-clear').addEventListener('click', function () { if (S.whitelist.length) { S.whitelist = []; markDirty('models-whitelist'); renderWhitelist(); } });
  function addManual() {
    var v = $('wl-manual').value.trim();
    if (!v) return;
    if (S.whitelist.indexOf(v) < 0) { S.whitelist.push(v); markDirty('models-whitelist'); renderWhitelist(); }
    $('wl-manual').value = '';
  }
  $('wl-add').addEventListener('click', addManual);
  $('wl-manual').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); addManual(); } });

  function renderCustomModels() {
    var box = $('cm');
    box.textContent = '';
    if (!S.customModels.length) {
      var e = document.createElement('div'); e.className = 'empty'; e.textContent = t('暂无自定义模型。');
      box.appendChild(e);
    }
    S.customModels.forEach(function (id, idx) {
      var it = document.createElement('span'); it.className = 'tag';
      var s = document.createElement('span'); s.textContent = id;
      var x = document.createElement('button'); x.type = 'button'; x.className = 'x'; x.title = t('删除'); x.textContent = '×';
      x.addEventListener('click', function () { S.customModels.splice(idx, 1); markDirty('custom-models'); renderCustomModels(); });
      it.appendChild(s); it.appendChild(x); box.appendChild(it);
    });
  }
  function addCustomModel() {
    var v = $('cm-manual').value.trim();
    if (!v) return;
    if (S.customModels.indexOf(v) < 0) { S.customModels.push(v); markDirty('custom-models'); renderCustomModels(); }
    $('cm-manual').value = '';
  }
  $('cm-add').addEventListener('click', addCustomModel);
  $('cm-manual').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); addCustomModel(); } });
  $('cm-clear').addEventListener('click', function () { if (S.customModels.length) { S.customModels = []; markDirty('custom-models'); renderCustomModels(); } });

  function openPicker() {
    S.picker = { models: [], selected: {} };
    S.whitelist.forEach(function (id) { S.picker.selected[id] = true; });
    $('picker').hidden = false; $('picker-q').value = ''; $('picker-src').textContent = '';
    var list = $('picker-list'); list.textContent = '';
    var l = document.createElement('div'); l.className = 'empty'; l.textContent = t('正在获取模型目录…'); list.appendChild(l);
    updatePickerCount();
    api('GET', MODELS_URL).then(function (r) {
      if (!S.picker) return;
      if (!r.ok || !r.data) { l.textContent = t('获取模型失败（HTTP {status}）。可关闭对话框后手动添加模型 ID。', { status: r.status }); return; }
      var models = Array.isArray(r.data.models) ? r.data.models : [];
      var known = {};
      models.forEach(function (m) { known[m.id] = m; if (m.publicId) known[m.publicId] = m; });
      Object.keys(S.picker.selected).forEach(function (id) {
        var m = known[id];
        if (m && m.id !== id) { delete S.picker.selected[id]; S.picker.selected[m.id] = true; }
      });
      Object.keys(S.picker.selected).forEach(function (id) {
        if (!known[id]) models.push({ id: id, name: t('当前目录中不存在'), source: '' });
      });
      S.picker.models = models;
      var srcLabel = r.data.source === 'live' ? t('实时目录') : (r.data.source === 'builtin' ? t('内置目录') : t('插件缓存目录'));
      var srcText = t('{source} · {n} 个模型', { source: srcLabel, n: models.length });
      $('picker-src').textContent = r.data.error ? t('{text} · 实时获取失败：{detail}', { text: srcText, detail: r.data.error }) : srcText;
      renderPicker();
      $('picker-q').focus();
    }, function (err) { l.textContent = t('请求失败：{detail}', { detail: err }); });
  }
  function hay(m) { return (m.id + ' ' + (m.publicId || '') + ' ' + (m.name || '')).toLowerCase(); }
  function renderPicker() {
    var q = $('picker-q').value.trim().toLowerCase();
    var list = $('picker-list'); list.textContent = '';
    var shown = 0;
    S.picker.models.forEach(function (m) {
      if (q && hay(m).indexOf(q) < 0) return;
      shown++;
      var row = document.createElement('label'); row.className = 'pick';
      var cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = !!S.picker.selected[m.id];
      cb.addEventListener('change', function () { if (cb.checked) S.picker.selected[m.id] = true; else delete S.picker.selected[m.id]; updatePickerCount(); });
      var id = document.createElement('span'); id.className = 'id'; id.textContent = m.id;
      row.appendChild(cb); row.appendChild(id);
      if (m.name && m.name !== m.id) { var nm = document.createElement('span'); nm.className = 'nm'; nm.textContent = m.name; row.appendChild(nm); }
      var sp = document.createElement('span'); sp.className = 'sp'; row.appendChild(sp);
      if (m.source) { var c = document.createElement('span'); c.className = 'chip s-' + m.source; c.textContent = m.source; row.appendChild(c); }
      if (m.context) { var cx = document.createElement('span'); cx.className = 'chip'; cx.textContent = Math.round(m.context / 1000) + 'K'; row.appendChild(cx); }
      list.appendChild(row);
    });
    if (!shown) { var e = document.createElement('div'); e.className = 'empty'; e.textContent = S.picker.models.length ? t('没有匹配的模型') : t('模型目录为空'); list.appendChild(e); }
    updatePickerCount();
  }
  function updatePickerCount() { if (S.picker) $('picker-count').textContent = t('已勾选 {n} 个（不勾选 = 全部模型可用）', { n: Object.keys(S.picker.selected).length }); }
  function closePicker() { $('picker').hidden = true; S.picker = null; }
  $('wl-pick').addEventListener('click', openPicker);
  $('picker-q').addEventListener('input', function () { if (S.picker) renderPicker(); });
  $('picker-all').addEventListener('click', function () {
    var q = $('picker-q').value.trim().toLowerCase();
    S.picker.models.forEach(function (m) { if (!q || hay(m).indexOf(q) >= 0) S.picker.selected[m.id] = true; });
    renderPicker();
  });
  $('picker-none').addEventListener('click', function () { S.picker.selected = {}; renderPicker(); });
  $('picker-cancel').addEventListener('click', closePicker);
  $('picker').addEventListener('click', function (ev) { if (ev.target === $('picker')) closePicker(); });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && S.picker) closePicker(); });
  $('picker-ok').addEventListener('click', function () {
    var next = [];
    S.picker.models.forEach(function (m) { if (S.picker.selected[m.id] && next.indexOf(m.id) < 0) next.push(m.id); });
    S.whitelist = next; markDirty('models-whitelist'); renderWhitelist(); closePicker();
  });

  document.addEventListener('input', function (ev) { var k = ev.target && ev.target.getAttribute && ev.target.getAttribute('data-key'); if (k) markDirty(k); });
  document.addEventListener('change', function (ev) { var k = ev.target && ev.target.getAttribute && ev.target.getAttribute('data-key'); if (k) markDirty(k); });
  function syncPrefixResponse() { $('prefix-response').disabled = !$('prefix-enabled').checked; }
  $('prefix-enabled').addEventListener('change', syncPrefixResponse);

  function parseDur(s) {
    if (!s) return 0;
    var re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g, m, total = 0, pos = 0;
    var mult = { ns: 1e-6, us: 1e-3, 'µs': 1e-3, ms: 1, s: 1000, m: 60000, h: 3600000 };
    while ((m = re.exec(s)) !== null) {
      if (m.index !== pos) return NaN;
      pos = re.lastIndex;
      total += parseFloat(m[1]) * mult[m[2]];
    }
    return pos === s.length ? total : NaN;
  }
  function urlCheck(v, name, errs) {
    if (!v) return;
    try {
      var u = new URL(v);
      if ((u.protocol !== 'https:' && u.protocol !== 'http:') || !u.host || u.search || u.hash || u.username || u.password) {
        errs.push(t('{name} 不是有效的 http(s) 地址', { name: name }));
      } else if (u.protocol === 'http:' && !$('allow-http').checked) {
        errs.push(t('{name} 使用 http:// 时需要同时勾选 allow-http', { name: name }));
      } else if (name === 'base-url') {
        var p = u.pathname.replace(/\/+$/, '').toLowerCase();
        if (p === '/api/v3' || p.indexOf('/api/v3/') === 0 || p === '/api/compatible' || p.indexOf('/api/compatible/') === 0) {
          errs.push(t('base-url 不允许使用按量计费路径（/api/v3 或 /api/compatible），请使用主机根地址或 /api/plan'));
        }
      }
    } catch (e) { errs.push(t('{name} 不是有效的 http(s) 地址', { name: name })); }
  }

  function collect() {
    var d = S.dirty, patch = {}, errs = [];
    if (d['api-keys']) {
      var seen = {}, out = [];
      S.keys.forEach(function (k, idx) {
        var name = k.name.trim(), val = k.value.trim(), ak = k.accessKey.trim(), sk = k.secretKey.trim();
        if (!name && !val && !ak && !sk) return;
        if (!val) { errs.push(t('第 {n} 个 Key 缺少 API Key 值', { n: idx + 1 })); return; }
        if ((ak && !sk) || (!ak && sk)) { errs.push(t('第 {n} 个 Key 的 Access Key 与 Secret Key 必须成对填写', { n: idx + 1 })); return; }
        if (seen[val]) { errs.push(t('Key 重复：第 {n} 个', { n: idx + 1 })); return; }
        seen[val] = true;
        var item = { value: val };
        if (name) item.name = name;
        if (ak && sk) { item['access-key'] = ak; item['secret-key'] = sk; }
        out.push(item);
      });
      patch['api-keys'] = out.length ? out : null;
    }
    if (d['models-whitelist']) patch['models-whitelist'] = S.whitelist.length ? S.whitelist.slice() : null;
    if (d['custom-models']) patch['custom-models'] = S.customModels.length ? S.customModels.slice() : null;
    ['base-url', 'openapi-url'].forEach(function (k) { if (d[k]) { var v = $(k).value.trim(); urlCheck(v, k, errs); patch[k] = v || null; } });
    if (d['region']) {
      var rg = $('region').value.trim();
      if (rg && !/^[a-z0-9][a-z0-9-]*$/.test(rg)) errs.push(t('region 只能包含小写字母、数字和 -'));
      patch['region'] = rg || null;
    }
    if (d['allow-http']) {
      patch['allow-http'] = $('allow-http').checked ? true : null;
      if (!$('allow-http').checked) ['base-url', 'openapi-url'].forEach(function (k) { urlCheck($(k).value.trim(), k, errs); });
    }
    if (d['catalog']) {
      var ri = $('refresh-interval').value.trim(), stale = $('stale').checked;
      if (ri) { var ms = parseDur(ri); if (!(ms >= 60000)) errs.push(t('catalog.refresh-interval 需为至少 1m 的时长，例如 15m')); }
      var cat = {};
      if (ri) cat['refresh-interval'] = ri;
      if (!stale) cat['stale-while-unavailable'] = false;
      patch['catalog'] = Object.keys(cat).length ? cat : null;
    }
    if (d['oauth']) {
      var ka = $('oauth-keepalive').value.trim();
      var kaLow = ka.toLowerCase();
      if (ka && kaLow !== '0' && kaLow !== '0s' && kaLow !== '0m' && kaLow !== '0h' && kaLow !== 'off' && kaLow !== 'false') {
        if (!(parseDur(ka) >= 60000)) errs.push(t('oauth.keepalive-interval 需为 0（关闭）或至少 1m 的时长，例如 12h、30m'));
      }
      patch['oauth'] = ka ? { 'keepalive-interval': ka } : null;
    }
    if (d['model-prefix']) {
      var pv = $('prefix-value').value.trim(), pe = $('prefix-enabled').checked;
      if (pv && !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(pv)) errs.push(t('model-prefix.value 只能包含字母、数字、. _ -，且以字母或数字开头'));
      var mp = {};
      if (!pe) mp.enabled = false;
      if (pv) mp.value = pv;
      if (pe && !$('prefix-response').checked) mp['apply-to-response'] = false;
      patch['model-prefix'] = Object.keys(mp).length ? mp : null;
    }
    if (d['protocols']) {
      var pr = { 'chat-completions': $('p-chat').checked, 'messages': $('p-messages').checked, 'responses': $('p-responses').checked };
      patch['protocols'] = pr['chat-completions'] && pr.messages && pr.responses ? null : pr;
    }
    ['request-timeout', 'stream-idle-timeout', 'max-stream-duration'].forEach(function (k) {
      if (!d[k]) return;
      var v = $(k).value.trim();
      if (v && !(parseDur(v) > 0)) errs.push(t('{name} 不是有效时长，例如 5m、90s、1h30m', { name: k }));
      patch[k] = v || null;
    });
    var idle = parseDur($('stream-idle-timeout').value.trim() || DEFAULTS['stream-idle-timeout']);
    var maxd = parseDur($('max-stream-duration').value.trim() || DEFAULTS['max-stream-duration']);
    if ((d['stream-idle-timeout'] || d['max-stream-duration']) && idle > 0 && maxd > 0 && idle > maxd) errs.push(t('stream-idle-timeout 不能大于 max-stream-duration'));
    if (d['max-response-bytes']) {
      var mb = $('max-response-bytes').value.trim();
      if (mb && !/^[1-9]\d*$/.test(mb)) errs.push(t('max-response-bytes 需为正整数'));
      patch['max-response-bytes'] = mb ? Number(mb) : null;
    }
    return { patch: patch, errs: errs };
  }

  $('save').addEventListener('click', function () {
    var c = collect();
    if (c.errs.length) { setMsg(c.errs.join(t('；')), 'err'); return; }
    if (!Object.keys(c.patch).length) { setMsg(t('没有需要保存的更改'), 'muted'); return; }
    var btn = $('save'); btn.disabled = true; setMsg(t('保存中…'), 'muted');
    api('PATCH', CONFIG_URL, c.patch).then(function (r) {
      if (r.status === 401 || r.status === 403) { showAuth(t('管理密钥已失效，请重新输入')); return; }
      if (!r.ok) { setMsg(t('保存失败（HTTP {status}）：{detail}', { status: r.status, detail: r.text.slice(0, 300) }), 'err'); return; }
      return api('GET', CONFIG_URL).then(function (g) {
        if (g.ok) fill(g.data && typeof g.data === 'object' ? g.data : {});
        setMsg(t('已保存。CPA 正在自动重载插件，几秒后生效。'), 'ok');
      });
    }, function (err) { setMsg(t('请求失败：{detail}', { detail: err }), 'err'); }).then(function () { btn.disabled = false; });
  });
  $('reload').addEventListener('click', function () {
    api('GET', CONFIG_URL).then(function (g) { if (g.ok) fill(g.data && typeof g.data === 'object' ? g.data : {}); else setMsg(t('重新加载失败（HTTP {status}）', { status: g.status }), 'err'); });
  });

  $('auth-go').addEventListener('click', function () {
    var k = $('auth-key').value.trim();
    if (!k) { $('auth-err').textContent = t('请先粘贴管理密钥'); return; }
    connect(k, 'manual').then(function (ok) {
      if (!ok) return;
      try { if ($('auth-remember').checked) window.sessionStorage.setItem(SESSION_KEY, k); else window.sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
      $('auth-key').value = '';
    });
  });
  $('auth-key').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); $('auth-go').click(); } });
  $('change-key').addEventListener('click', function () { try { window.sessionStorage.removeItem(SESSION_KEY); } catch (e) {} S.key = ''; showAuth(''); });
  window.addEventListener('beforeunload', function (ev) { if (Object.keys(S.dirty).length) { ev.preventDefault(); ev.returnValue = ''; } });

  var oauthPollTimer = null;
  var oauthCurrent = null;
  function stopOAuthPoll() { if (oauthPollTimer) { clearInterval(oauthPollTimer); oauthPollTimer = null; } }
  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {});
    }
    var ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    return Promise.resolve();
  }
  function startOAuth() {
    stopOAuthPoll();
    var btn = $('oauth-start'); btn.disabled = true;
    $('oauth-status').textContent = t('正在发起授权…');
    $('oauth-status').className = 'muted';
    $('oauth-box').hidden = true;
    api('GET', '/v8/management/oauth/auth-url?provider=volcengine-ark-plan&is_webui=true').then(function (r) {
      if (!r.ok) return api('GET', '/v0/management/volcengine-ark-plan-auth-url?is_webui=true');
      return r;
    }).then(function (r) {
      if (!r.ok || !r.data || !r.data.state) {
        $('oauth-status').textContent = t('授权失败：{detail}', { detail: (r.data && r.data.error) || ('HTTP ' + r.status) });
        $('oauth-status').className = 'err';
        return;
      }
      var state = r.data.state;
      return api('GET', OAUTH_SESSION_URL + '?state=' + encodeURIComponent(state)).then(function (sr) {
        if (!sr.ok || !sr.data || !sr.data.userCode) {
          $('oauth-status').textContent = t('授权失败：{detail}', { detail: (sr.data && sr.data.error) || ('HTTP ' + sr.status) });
          $('oauth-status').className = 'err';
          return;
        }
        oauthCurrent = { state: state, code: sr.data.userCode, uri: sr.data.verificationUri };
        $('oauth-code').textContent = sr.data.userCode;
        $('oauth-hint').textContent = sr.data.verificationUri;
        $('oauth-box').hidden = false;
        $('oauth-status').textContent = t('等待在火山引擎页面确认授权…');
        oauthPollTimer = setInterval(function () {
          api('GET', '/v0/management/get-auth-status?state=' + encodeURIComponent(state)).then(function (pr) {
            if (!pr.ok || !pr.data) return;
            if (pr.data.status === 'ok') {
              stopOAuthPoll();
              $('oauth-status').textContent = t('登录成功，凭证已自动保存。');
              $('oauth-status').className = 'ok';
            } else if (pr.data.status === 'error') {
              stopOAuthPoll();
              $('oauth-status').textContent = t('授权失败：{detail}', { detail: pr.data.error || 'unknown error' });
              $('oauth-status').className = 'err';
            }
          });
        }, 2500);
      });
    }, function (err) {
      $('oauth-status').textContent = t('授权失败：{detail}', { detail: err });
      $('oauth-status').className = 'err';
    }).then(function () { btn.disabled = false; });
  }
  $('oauth-start').addEventListener('click', startOAuth);
  $('oauth-copy').addEventListener('click', function () {
    if (!oauthCurrent) return;
    copyText(oauthCurrent.code).then(function () { $('oauth-status').textContent = t('已复制授权码'); });
  });
  $('oauth-open').addEventListener('click', function () {
    if (!oauthCurrent) return;
    copyText(oauthCurrent.code);
    window.open(oauthCurrent.uri, '_blank', 'noopener');
    $('oauth-status').textContent = t('等待在火山引擎页面确认授权…');
  });

  var pk = panelKey();
  if (pk) connect(pk, 'panel').then(function (ok) { if (!ok) { var sk = sessionKey(); if (sk) connect(sk, 'manual'); } });
  else { var sk = sessionKey(); if (sk) connect(sk, 'manual'); else showAuth(''); }
})();
</script>
</body>
</html>
`
