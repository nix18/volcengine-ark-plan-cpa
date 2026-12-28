# volcengine-ark-plan-cpa

[简体中文](README.md) | English

A native Volcengine Ark Agent Plan provider plugin for CLIProxyAPI (CPA) and CPA Manager Plus (CPAMP).

Exposes Volcengine Ark Agent Plan (Personal and Team/Enterprise) subscriptions under a single provider (`volcengine-ark-plan`), with one-click Volcengine SSO OAuth2 Device Grant login, multi-key pooling, native three-protocol forwarding, dynamic model discovery, and AFP quota reporting.

## Features

- **Single provider, three native APIs**: Forwards OpenAI Chat Completions (`/api/plan/v3/chat/completions`), Anthropic Messages (`/api/plan/v1/messages`, sending both `x-api-key` and `Authorization: Bearer`), and OpenAI Responses (`/api/plan/v3/responses`).
- **Postpaid billing protection**: Strictly resolves inference traffic to `/api/plan` (or explicitly configured `/api/coding`) and rejects standard pay-as-you-go endpoints (`/api/v3`, `/api/compatible`) at config validation time to prevent accidental postpaid charges.
- **Volcengine SSO OAuth2 Device Login**: Open the **Volcengine Ark Plan** settings page (authenticated via the CPA Management key) and click **Start Volcengine SSO Login** to obtain the 8-character device code, authorize in Volcengine, and automatically provision STS tokens, Personal/Team subscription metadata, and the plaintext Agent Plan API key with background STS refresh.
- **Coexisting OAuth & manual keys**: Works keyless in OAuth-only mode or alongside manual `ark-...` keys (with optional read-only IAM `access-key` / `secret-key` for quota and dynamic catalog). Config reconciliation only manages `volcengine-ark-plan-key-*` records and never alters or deletes OAuth credentials.
- **Dynamic & built-in model catalog**: Ships with the curated official Agent Plan model catalog plus `ark-code-latest`. When control-plane credentials (OAuth STS or AK/SK) are present, refreshes via `ListAgentPlanVirtualModelID`, merges `custom-models`, and falls back cleanly on errors.
- **Native AFP quota reporting**: Implements CPA's `QuotaProvider` via `GetAFPUsage` (Personal) and `GetSeatAFPUsage` (Team), mapping 5-hour (`rolling`), weekly (`weekly`), and monthly (`monthly`) windows and reset times.
- **Built-in settings page**: Adds a **Volcengine Ark Plan** page to the CPA / CPAMP sidebar with manual key + AK/SK editing, live model whitelist picker, custom models list, theme sync, and Chinese/English UI.

## Requirements

- CLIProxyAPI `v8.0.52+`
- Go `1.26.10+` with CGO and a C compiler (when building from source)
- An active Volcengine Ark Agent Plan Personal or Team subscription ([Ark Agent Plan Console](https://ark.volcengine.com/region:cn-beijing/subscription/agent-plan))

## Install

### From CPA Plugin Store (Recommended)

This plugin is available in the official [CLIProxyAPI-Plugins-Store](https://github.com/router-for-me/CLIProxyAPI-Plugins-Store):

1. In the CPA panel, open **Plugins -> Plugin Store**, find `volcengine-ark-plan-cpa`, and click **Install** and enable it.
2. Open **Plugin Pages -> Volcengine Ark Plan** in the sidebar, click **Start Volcengine SSO Login** to get the 8-character device code and authorize in Volcengine; or add manual `ark-...` API keys on the same page.

### Manual Install from Releases

1. Download `volcengine-ark-plan-cpa_<version>_<os>_<arch>.zip` and `checksums.txt` from [Releases](https://github.com/nix18/volcengine-ark-plan-cpa/releases).
2. Verify the SHA-256 checksum and copy the shared library (`.dll`, `.so`, or `.dylib`) into CPA's `plugins/<os>/<arch>/` directory.
3. Start or restart CPA and enable `volcengine-ark-plan-cpa` under plugin management.
4. Open **Plugin Pages -> Volcengine Ark Plan** and sign in with Volcengine SSO or add manual `ark-...` API keys.

### Build from Source

Windows (AMD64):

```powershell
go build -buildmode=c-shared -ldflags "-s -w" -o plugins/windows/amd64/volcengine-ark-plan-cpa.dll .
```

Linux (AMD64):

```bash
go build -buildmode=c-shared -ldflags "-s -w" -o plugins/linux/amd64/volcengine-ark-plan-cpa.so .
```

macOS (ARM64):

```bash
go build -buildmode=c-shared -ldflags "-s -w" -o plugins/darwin/arm64/volcengine-ark-plan-cpa.dylib .
```

## Configuration

OAuth login requires zero configuration. For custom options or manual keys, use the **Volcengine Ark Plan** settings page or edit `plugins.configs.volcengine-ark-plan-cpa` in `config.yaml`:

```yaml
plugins:
  configs:
    volcengine-ark-plan-cpa:
      # Ark plan gateway root (resolves to /api/plan; rejects /api/v3 and /api/compatible)
      base-url: "https://ark.cn-beijing.volces.com"

      # Control-plane OpenAPI endpoint and signing region
      openapi-url: "https://open.volcengineapi.com"
      region: "cn-beijing"

      # Optional manual Agent Plan API keys (leave empty for OAuth-only mode)
      # Supports plain strings or {name, value, access-key, secret-key} with ${ENV_VAR}
      api-keys:
        - name: "Max-1"
          value: "ark-xxxxxxxxxxxxxxxx"
          # Optional read-only IAM AK/SK for quota and dynamic catalog in manual mode
          access-key: "${VOLC_ACCESS_KEY}"
          secret-key: "${VOLC_SECRET_KEY}"

      # Models whitelist (empty = publish all catalog models)
      models-whitelist: []
      # models-whitelist: ["ark-code-latest", "doubao-seed-2.1-pro", "glm-latest"]

      # Extra user-defined model IDs merged into the catalog
      custom-models: []

      model-prefix:
        enabled: true
        value: "ark-plan"
        apply-to-response: true

      catalog:
        refresh-interval: "15m"
        stale-while-unavailable: true

      oauth:
        # Background OAuth keep-alive refresh interval (default 12h, min 1m, "0" to disable)
        keepalive-interval: "12h"

      protocols:
        chat-completions: true
        messages: true
        responses: true

      request-timeout: "5m"
      stream-idle-timeout: "5m"
      max-stream-duration: "30m"
      max-response-bytes: 67108864
      allow-http: false
```

### Options

| Option | Default | Description |
| --- | --- | --- |
| `base-url` | `https://ark.cn-beijing.volces.com` | Ark gateway root (also accepts `/api/plan`, `/api/plan/v3`, `/api/coding`). Rejects postpaid `/api/v3` and `/api/compatible`. |
| `openapi-url` | `https://open.volcengineapi.com` | Volcengine control-plane OpenAPI base URL. |
| `region` | `cn-beijing` | Volcengine V4 signing region. |
| `api-keys` | `[]` | Manual `ark-...` keys (with optional `access-key` / `secret-key`). Leaving empty never affects OAuth credentials. |
| `models-whitelist` | `[]` | Allowed model IDs (short or prefixed). Empty allows all. |
| `custom-models` | `[]` | Additional model IDs merged into the catalog. |
| `model-prefix.enabled` | `true` | Prefix public model IDs as `<prefix>/<model>`. |
| `model-prefix.value` | `ark-plan` | Model prefix string. |
| `model-prefix.apply-to-response` | `true` | Rewrite echoed bare upstream IDs back to the prefixed ID (real `ark-code-latest` routing stays visible). |
| `catalog.refresh-interval` | `15m` | Dynamic catalog refresh interval (minimum `1m`). |
| `catalog.stale-while-unavailable` | `true` | Retain last catalog on refresh failure; fall back to built-in catalog on cold start. |
| `oauth.keepalive-interval` | `12h` | Background OAuth keep-alive refresh interval (minimum `1m`, set `0` to disable). |
| `protocols.*` | `true` | Enable/disable `chat-completions`, `messages`, or `responses`. |
| `request-timeout` | `5m` | Non-streaming request and stream start timeout. |
| `stream-idle-timeout` | `5m` | Max silence between stream chunks. |
| `max-stream-duration` | `30m` | Absolute max duration of a single stream. |
| `max-response-bytes` | `67108864` | Max response body size in bytes (64 MiB). |
| `allow-http` | `false` | Permit `http://` upstreams (local testing only). |

## Quotas & Accounts

- **OAuth accounts**: Automatically detects Personal (`ListSubscribeTrade` / `GetPersonalPlan`) or Team (`GetSeatInfo`) plans, fetches the plaintext `ark-...` key, and refreshes short-lived STS credentials automatically. Note that Volcengine Console Login OAuth `refresh_token` sessions are capped by Volcengine's session policy (typically 12–24 hours, configurable up to 48 hours in console security settings) and require re-login upon expiry. For unattended long-running deployments, use manual `ark-...` API keys with optional read-only IAM `access-key` / `secret-key`.
- **Manual API keys**: Inference works with just `ark-...`; quota lookup requires either OAuth login or read-only `access-key` / `secret-key` on the key entry.
- **Quota windows**: Maps `AFPFiveHour` (`rolling`), `AFPWeekly` (`weekly`), and `AFPMonthly` (`monthly`), omitting media/harness-only `AFPDaily`.

## Test

```bash
go test ./...
go vet ./...
```
