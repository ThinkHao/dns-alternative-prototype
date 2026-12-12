# DNS Alternative v1.0.86

## 管理界面连接状态

- 总览页统一显示管理 API 连接状态，区分连接中、需要管理员登录、API 超时、HTTP 错误、网络连接失败、DNS 运行中和 DNS 已停止。
- 状态颜色与状态文字保持一致；连接失败时给出对应的处理提示，不会显示模拟运行数据。
- DNS 监听信息缺失时使用“运行中”说明，避免出现 `undefined`。

## 验证

- `verify_mvp.py`
- `verify_dnsdist_frontend.py`
- `managementApiStatus` 六种连接状态行为检查
