## volcengine-ark-plan-cpa v0.1.1

- 修复火山引擎设备授权不返回 `verification_uri_complete` 导致 CPA 原生 OAuth 弹窗看不到 8 位设备码的问题：
  - `StartLogin` 在上游未返回预填链接时自动跳转至插件内置的 `/device` 授权码页，大字展示 8 位设备码并提供「一键复制并打开火山授权页」按钮与倒计时
  - 在左侧导航 **Volcengine Ark Plan** 设置页顶部新增「火山 SSO OAuth 一键登录」卡片，可在设置页原地查看/复制授权码并自动轮询登录结果
