## volcengine-ark-plan-cpa v0.1.4

- 执行请求优先读取 CPA 处理后的 `req.Payload`（兜底 `req.OriginalRequest`），使 CPA 括号思考强度后缀（如 `model(high)`、`model(minimal)`、`model(none)`）及全局 `payload` 规则正常生效
- 模型目录声明 `ThinkingSupport` 档位（`none` / `minimal` / `low` / `medium` / `high` / `xhigh` / `max`）
