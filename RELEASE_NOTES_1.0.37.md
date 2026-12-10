# DNS Alternative v1.0.37（2026-12-11）

## 提升 DoT 上游转发性能

- DNS 工作线程按上游地址、端口、TLS 主机名和源 IP 复用已验证的 DoT 连接；每线程最多缓存 4 条连接，空闲 30 秒后关闭。
- 复用连接异常时清理连接，并对当前 DNS 查询建立一次新 TLS 连接重试；系统 CA、TLS 主机名校验和 DoT ALPN 保持启用。
- 本地 TLS DNS 上游对比（120 次连续冷缓存查询）：新建连接平均 5.469 ms / 182.9 QPS；复用连接平均 0.307 ms / 3255.0 QPS。此环回基准主要体现 TLS 握手节省，不代表远端生产吞吐保证。

## 验证

- `verify_mvp.py` 验证 TLS 连接复用、上游关闭连接后的自动重连，以及错误 TLS 主机名校验失败。
- `verify_benchmark_dns.py` 和 `verify_dnsdist_frontend.py` 通过。
