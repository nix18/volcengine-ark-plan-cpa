## volcengine-ark-plan-cpa v0.1.2

- OpenAI Chat 与 Responses 请求在客户端未传入 `prompt_cache_key` 且存在会话标识（`X-Session-Affinity` / `X-Claude-Code-Session-Id` / `X-Session-Id` / `Session-Id` 或 CPA `canonical_session_id`）时，自动补填 SHA-256 哈希后的不透明 `prompt_cache_key` 以提升隐式上下文缓存路由亲和
- 严格保留客户端已传入的非空 `prompt_cache_key`；Anthropic Messages 请求保持不注入该字段
