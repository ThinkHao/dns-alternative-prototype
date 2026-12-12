# DNS Alternative v1.0.98

## 并发缓存命中可观测性

- 运行总览新增同域并发合并请求累计数，帮助区分缓存未命中与已经共享上游结果的并发查询。
- `/metrics` 与 DNS 基准报告新增 `dns_alternative_cache_coalesced_queries_total` 计数器。
- DNS 响应、缓存有效期与上游选择行为不变。
