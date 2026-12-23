## volcengine-ark-plan-cpa v0.1.0

- 首个发布版本：原生接入火山方舟 Agent Plan（个人版 & 团队版）到 CLIProxyAPI v8（`volcengine-ark-plan`）
- 支持火山引擎 SSO OAuth2 设备码一键登录、自动检测订阅并拉取明文 `ark-...` API Key、STS 自动续期，以及与手动 API Key 共存（配置同步不删除 OAuth 凭证）
- 原生三协议转发：OpenAI Chat Completions（`/api/plan/v3/chat/completions`）、Anthropic Messages（`/api/plan/v1/messages`）与 OpenAI Responses（`/api/plan/v3/responses`），显式拒绝按量付费路径（`/api/v3`、`/api/compatible`）防止误扣费
- 内置 20 个官方 Agent Plan 模型及 `ark-code-latest`，支持通过 `ListAgentPlanVirtualModelID` 动态发现与 `custom-models` 合并
- 接入 CPA 原生 `QuotaProvider`（`GetAFPUsage` / `GetSeatAFPUsage`），展示 5 小时滚动、周、月额度与重置时间
- 内置中英文双语、主题自适应的 **Volcengine Ark Plan** 设置页
