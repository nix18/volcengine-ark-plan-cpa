## volcengine-ark-plan-cpa v0.1.6

- 新增可配置的 OAuth 后台定时自动保活机制（`oauth.keepalive-interval`，默认 `12h`，最小 `1m`，设为 `0` 关闭），并在设置页 OAuth 卡片中提供直接配置项
- 后台保活复用按凭据粒度的互斥锁串行刷新 STS 与轮换后的 `refresh_token`，自动通过 `AuthSave` 落盘；若命中终态过期则自动切换为 `oauth_expired` 保活态以保留 `ark-...` 模型调用可用并停止无效轮询
