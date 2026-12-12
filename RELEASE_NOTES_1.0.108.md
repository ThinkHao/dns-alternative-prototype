# DNS Alternative v1.0.108

## DNS 查询热路径优化

- 缓存常见 DNS 查询报文的解析结果，避免重复解析相同查询名称、类型和 EDNS 字段；DNS transaction ID 仍按每个请求独立处理。
- 为 PROXY v2 来源地址文本转换增加有界缓存。
- 查询解析缓存最多保留 4096 条，较大的报文绕过缓存。

## 验证

- Candidate 工作流执行 DNS 运行时、容器升级回滚、dnsdist 与 UDP/TCP 53 检查。
- 在 Rocky Linux 测试机，以 `example.com A`、50,000 次 UDP 查询、64 并发和每 worker 100 次预热比较 v1.0.107 与隔离候选实例；两边各两轮均为 100% 成功。
- 基线中位数为 1,937 QPS / P95 42.15 ms，候选中位数为 2,121 QPS / P95 38.45 ms：吞吐提升约 9.5%，P95 降低约 8.8%。候选通过独立 dnsdist 端口压测，正式 53 端口未中断。
