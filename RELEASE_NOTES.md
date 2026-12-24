## volcengine-ark-plan-cpa v0.1.3

- 安全修复（#1）：移除未鉴权的 `/v0/resource/plugins/.../device` 动态页面路由，`/v0/resource/plugins/...` 仅保留纯静态 `/settings` 页面
- `StartLogin` 直接返回火山引擎原始 `verification_uri` / `verification_uri_complete`，不再改写到未鉴权资源路径
- 设备授权码查询仅保留在受 CPA 管理密钥鉴权保护的 `/v0/management/volcengine-ark-plan/oauth/session` 接口，并通过 **Volcengine Ark Plan** 设置页内的「火山 SSO OAuth 一键登录」卡片展示与复制
