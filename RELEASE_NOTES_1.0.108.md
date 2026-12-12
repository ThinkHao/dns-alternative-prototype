# DNS Alternative v1.0.108

## DNS 查询热路径优化

- 缓存常见 DNS 查询报文的解析结果，避免重复解析相同查询名称、类型和 EDNS 字段；DNS transaction ID 仍按每个请求独立处理。
- 为 PROXY v2 来源地址文本转换增加有界缓存。
- 查询解析缓存最多保留 4096 条，较大的报文绕过缓存。

## 验证

- Candidate 工作流执行 DNS 运行时、容器升级回滚、dnsdist 与 UDP/TCP 53 检查。
- 在 Rocky Linux 测试机以相同 50,000 次 UDP A 查询负载，对比 v1.0.107 与 v1.0.108 的吞吐、成功率和延迟。
