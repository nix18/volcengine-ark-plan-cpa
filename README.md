# volcengine-ark-plan-cpa

简体中文 | [English](README_EN.md)

CLIProxyAPI（CPA）的火山方舟 Agent Plan 原生插件，支持 CPA 面板与 CPA Manager Plus（CPAMP）。

将火山方舟 Agent Plan 个人版与团队版订阅接入为单一 Provider（`volcengine-ark-plan`），原生支持火山引擎 SSO OAuth2 设备码一键登录、手动 API Key 池、三协议转发、动态模型发现与 AFP 实时额度查询。

## 功能

- **单 Provider 原生三协议**：透传 OpenAI Chat Completions（`/api/plan/v3/chat/completions`）、Anthropic Messages（`/api/plan/v1/messages`，自动同时携带 `x-api-key` 与 `Authorization: Bearer`）和 OpenAI Responses（`/api/plan/v3/responses`）。
- **防误扣按量计费保护**：严格校验并锁定套餐专用路径（`/api/plan`，亦兼容显式配置的 `/api/coding`），直接拒绝按量付费路径（`/api/v3`、`/api/compatible`），避免误走按量计费产生额外费用。
- **火山引擎 OAuth2 设备码登录**：打开左侧导航 **Volcengine Ark Plan** 设置页（受 CPA 管理密钥鉴权保护），点击「开始火山 SSO 登录」获取 8 位设备码并前往火山授权页确认，自动换取 STS、检测个人版/团队版订阅、拉取明文 Agent Plan API Key 并后台自动续期 STS，全程无需手工复制 Key。
- **手动 Key 与 OAuth 共存**：支持无 Key 纯 OAuth 模式，也支持在设置页配置多个手动 `ark-...` Key（可选填只读 IAM `access-key` / `secret-key` 以启用额度与动态目录）。配置同步仅管理 `volcengine-ark-plan-key-*` 凭证，不会修改或删除 OAuth 登录生成的凭证。
- **动态模型发现与内置目录**：内置官方 Agent Plan 全量模型与 `ark-code-latest` 自动路由；当具备控制面凭据（OAuth STS 或 AK/SK）时，定时调用 `ListAgentPlanVirtualModelID` 刷新并合并 `custom-models`，失败自动降级。
- **AFP 实时额度查询**：接入 CPA 原生 `QuotaProvider`，个人版调用 `GetAFPUsage`、团队版调用 `GetSeatAFPUsage`，自动映射 5 小时滚动（`rolling`）、周（`weekly`）、月（`monthly`）额度与重置时间。
- **独立设置页**：在 CPA / CPAMP 左侧导航提供 **Volcengine Ark Plan** 设置页，支持多 Key + AK/SK 管理、模型白名单选择器、自定义模型列表、主题与中英文跟随。

## 环境要求

- CLIProxyAPI `v8.0.52+`
- Go `1.26.10+`（源码编译需开启 CGO 并安装 C 编译器）
- 已开通火山方舟 Agent Plan 个人版或团队版订阅（[方舟 Agent Plan 控制台](https://ark.volcengine.com/region:cn-beijing/subscription/agent-plan)）

## 安装

### 从 CPA 插件商店安装（推荐）

插件已上架官方 [CLIProxyAPI-Plugins-Store](https://github.com/router-for-me/CLIProxyAPI-Plugins-Store)：

1. 在 CPA 面板打开 **插件管理 → 插件商店**，搜索 `volcengine-ark-plan-cpa` 并直接点击安装、启用。
2. 打开左侧导航 **插件页面 → Volcengine Ark Plan**，点击「开始火山 SSO 登录」获取 8 位设备码并在火山引擎页面确认授权；也可在同一页面手动添加 `ark-...` API Key 并保存。

### 从 Release 手动安装

1. 在 [Releases](https://github.com/nix18/volcengine-ark-plan-cpa/releases) 下载对应平台的 `volcengine-ark-plan-cpa_<version>_<os>_<arch>.zip` 与 `checksums.txt`。
2. 校验 SHA-256 后，将压缩包内的动态库（`.dll` / `.so` / `.dylib`）复制到 CPA 的 `plugins/<os>/<arch>/` 目录。
3. 启动或重启 CPA，在插件管理中启用 `volcengine-ark-plan-cpa`。
4. 打开左侧导航 **插件页面 → Volcengine Ark Plan**，通过火山 SSO 登录或手动添加 `ark-...` API Key 即可使用。

### 源码编译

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

## 配置

使用 OAuth 登录时可零配置运行；如需自定义参数或添加手动 Key，可在左侧导航 **Volcengine Ark Plan** 设置页编辑，或写入 CPA 的 `config.yaml`：

```yaml
plugins:
  configs:
    volcengine-ark-plan-cpa:
      # 方舟套餐网关根地址（自动补全 /api/plan；禁止填入 /api/v3 或 /api/compatible）
      base-url: "https://ark.cn-beijing.volces.com"

      # 控制面 OpenAPI 地址与签名区域
      openapi-url: "https://open.volcengineapi.com"
      region: "cn-beijing"

      # 可选：手动 Agent Plan API Key 列表（可留空仅使用 OAuth 登录）
      # 支持字符串或 {name, value, access-key, secret-key}，支持 ${ENV_VAR}
      api-keys:
        - name: "Max-1"
          value: "ark-xxxxxxxxxxxxxxxx"
          # 可选：填写只读 IAM AK/SK 以在手动 Key 模式下查询配额与动态目录
          access-key: "${VOLC_ACCESS_KEY}"
          secret-key: "${VOLC_SECRET_KEY}"

      # 模型白名单，留空表示发布目录中的全部模型
      models-whitelist: []
      # models-whitelist: ["ark-code-latest", "doubao-seed-2.1-pro", "glm-latest"]

      # 自定义追加模型 ID
      custom-models: []

      model-prefix:
        enabled: true
        value: "ark-plan"
        apply-to-response: true

      catalog:
        refresh-interval: "15m"
        stale-while-unavailable: true

      oauth:
        # 后台定时自动保活刷新间隔，默认 12h，最小 1m，设为 "0" 关闭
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

### 配置项说明

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `base-url` | `https://ark.cn-beijing.volces.com` | 方舟推理网关根地址，兼容 `/api/plan`、`/api/plan/v3`、`/api/coding`；显式拒绝按量付费路径 `/api/v3` 与 `/api/compatible` |
| `openapi-url` | `https://open.volcengineapi.com` | 火山引擎控制面 OpenAPI 地址 |
| `region` | `cn-beijing` | Volcengine V4 签名区域 |
| `api-keys` | `[]` | 手动 `ark-...` API Key 列表（可附带 `access-key` / `secret-key`）；留空时不影响已通过 OAuth 登录的凭证 |
| `models-whitelist` | `[]` | 模型白名单，可填短名或带前缀名；留空表示全量开放 |
| `custom-models` | `[]` | 手动合并进目录的新模型 ID |
| `model-prefix.enabled` | `true` | 是否为对外模型名添加前缀（`<prefix>/<model>`） |
| `model-prefix.value` | `ark-plan` | 模型前缀 |
| `model-prefix.apply-to-response` | `true` | 将响应中回显的裸模型 ID 还原为带前缀名；`ark-code-latest` 实际路由到的底层模型保持原样 |
| `catalog.refresh-interval` | `15m` | 动态模型目录刷新间隔，最小 `1m` |
| `catalog.stale-while-unavailable` | `true` | 动态目录刷新失败时保留上次成功结果，冷启动失败自动降级内置目录 |
| `oauth.keepalive-interval` | `12h` | OAuth 凭据后台定时保活刷新间隔，最小 `1m`，设为 `0` 关闭 |
| `protocols.*` | `true` | 分别开关 `chat-completions` / `messages` / `responses` |
| `request-timeout` | `5m` | 非流式请求及流式建连超时 |
| `stream-idle-timeout` | `5m` | 流式数据块最大静音间隔 |
| `max-stream-duration` | `30m` | 单次流式请求总时长上限 |
| `max-response-bytes` | `67108864` | 响应体字节上限（64 MiB） |
| `allow-http` | `false` | 允许 `http://` 上游（仅本地测试） |

## 额度与账号说明

- **OAuth 凭证**：登录时自动检测个人版（`ListSubscribeTrade` / `GetPersonalPlan`）或团队版（`GetSeatInfo`），自动拉取明文 `ark-...` Key 并定时续期短期 STS；查询配额时若 STS 临近过期会自动静默刷新。注意火山引擎 Console Login OAuth 的 `refresh_token` 受平台会话时长策略限制（通常 12–24 小时，控制台安全设置最高 48 小时），到期后需重新授权；如需长期免重新登录，推荐改用下方手动 `ark-...` API Key + 只读 IAM AK/SK 模式。
- **手动 Key 额度**：若仅配置 `ark-...` Key 而未提供 `access-key` / `secret-key`，请求转发正常可用，但额度查询会提示需要通过 OAuth 登录或补充只读 AK/SK。
- **窗口映射**：仅上报文本编程相关的 `AFPFiveHour`（`rolling`）、`AFPWeekly`（`weekly`）、`AFPMonthly`（`monthly`），跳过仅用于多模态/Harness 的 `AFPDaily`。

## 测试

```bash
go test ./...
go vet ./...
```
