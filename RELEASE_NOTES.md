## volcengine-ark-plan-cpa v0.1.5

- 为同一 OAuth 凭据的 `RefreshAuth` 与 `FetchQuota` 增加按凭据粒度的互斥锁，避免火山 `refresh_token` 轮换（发新废旧）时发生并发竞态；`FetchQuota` 提前在内存中轮换后的新 STS 与 `refresh_token` 会由下次 `RefreshAuth` 直接落盘，不再重复消费旧 token
- 增加 OAuth 过期保活机制：当火山 OAuth 会话到期（`invalid_grant` / `expired_token`）或遇临时网络故障时，保留已获取的长期 `ark-...` API Key 推理能力不受影响（不再导致整条凭据被 CPA 标为不可用）；配额查询返回明确的重登提示，重新走一次火山 SSO 即可恢复
