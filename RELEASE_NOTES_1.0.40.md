# DNS Alternative v1.0.40（2026-12-11）

## 提升 EDNS0 缓存命中性能

- 缓存不存储 EDNS OPT 记录；EDNS0 查询命中缓存时直接复制普通 DNS 响应报文，更新事务 ID、TTL 与 AD 位，并按本次请求附加 OPT，避免完整解析和重新序列化。
- 仅对无 EDNS 选项且客户端 EDNS flags 为 0 的查询启用；带 DNSSEC DO 位、EDNS 选项或消息签名的请求继续使用安全的通用处理路径。
- 缓存键保留 EDNS 版本、payload 和 flags，避免不同 EDNS 参数共用缓存响应。
- 本机回环端到端合成测试（16 并发、每协议 2500 次、复用客户端 socket/连接、本地假 UDP 上游）：UDP 中位 QPS 约从 2552 提升至 3470（+36%），TCP 从 2383 提升至 3822（+60%）。此数据只表示本机缓存命中路径对照，不代表测试机或生产环境吞吐保证。
- `benchmark_dns.py` 新增 `--edns` 参数，可测量带空 OPT 的 UDP/TCP 请求。

## 验证

- `verify_mvp.py`：缓存 TTL、EDNS0 OPT 参数和报文 ID、DNSSEC 标志、负缓存及查询运行时回归通过。
- `verify_benchmark_dns.py`：UDP/TCP EDNS0 基准 CLI 和结果校验通过。
- `verify_dnsdist_frontend.py`：dnsdist 前端回归通过。
