# DNS Alternative v1.0.100

## 扩展常见 DNS 类型的缓存快捷路径

- 普通 IN 类查询的安全缓存命中现在可跳过 UDP、DNS/TCP 和 DoT 查询工作线程，覆盖 HTTPS、SVCB、TXT、MX 等记录类型。
- AXFR/IXFR、复杂 EDNS 查询、非 IN 类查询仍走完整处理路径；查询缓存键、TTL、策略匹配和日志语义保持不变。

## 验证

- `verify_mvp.py` 覆盖常见记录类型的轻量解析、AXFR/IXFR 回退，以及 HTTPS 缓存命中响应和 worker 派发计数。
- `verify_benchmark_dns.py` 覆盖 DNS 基准工具、TCP 连接复用及缓存命中时的 worker 派发指标。
- 测试机 `172.20.19.113` 实测：UDP、4 并发、1000 次请求、预热 12 次，HTTPS 热缓存从 1.0.99 的 675 QPS / p95 9.38 ms 提升到 1.0.100 的 1800 QPS / p95 3.52 ms；同条件 A 记录控制组为 1804 QPS / p95 3.00 ms。
- DNS/TCP 复用连接下 HTTPS 热缓存达到 1407 QPS / p95 3.91 ms；UDP、TCP 测试均 1000 次成功，缓存命中时无 worker 派发，队列保持为空。
