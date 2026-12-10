# DNS Alternative v1.0.35（2026-12-11）

## 改进 DNS 压测工具

- 新增 `--udp-socket new|reuse`，可分别测量每次创建 UDP socket 与每个并发 worker 复用 socket 的客户端开销。
- JSON 结果增加 UDP socket 模式和是否将 socket 创建计入查询耗时两个字段。
- 默认模式仍为 `new`，保持原有压测行为。

## 验证

- `verify_benchmark_dns.py` 在隔离的本地 DNS runtime 上验证默认 UDP 与复用 UDP 的查询结果，并确认 32 个查询和 2 个预热请求只使用 4 个 UDP 源端口。
