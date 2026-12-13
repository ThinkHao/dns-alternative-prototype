# DNS Alternative v1.0.118

## 性能诊断

- 完整链路隔离压测现在采集 dnsdist 前端和后端指标，便于区分客户端、dnsdist 与 DNS runtime 的延迟来源。
- 输出查询计数、延迟均值、P95 桶上界、后端查询增量及压测结束时的后端状态、延迟和 outstanding 数。
- 指标端点仅在隔离压测时临时开放于回环地址，并由回环 ACL 限制；正式 dnsdist 配置不变。
- GitHub Actions 增加指标解析、配置安全约束和 dnsdist 配置语法验证。
