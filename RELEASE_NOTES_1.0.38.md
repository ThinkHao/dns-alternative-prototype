# DNS Alternative v1.0.38（2026-12-11）

## 提升 DoH 上游转发性能

- DNS 工作线程按 HTTPS 端点、源 IP、bootstrap IP 和地址族复用 DoH HTTP/TLS client；每线程最多缓存 4 个，空闲 30 秒后关闭。
- 连接使用 dnspython 的同款 HTTP 传输设置，继续验证 TLS 证书，并保留源 IP 绑定和 bootstrap 解析；复用连接发生传输错误时重建 client 并重试当前查询。
- 本地 TLS DoH 上游对比（120 次连续冷缓存查询）：每请求新建 client 平均 6.154 ms / 162.5 QPS；复用 client 平均 0.658 ms / 1519.1 QPS。该环回基准主要体现 TLS/HTTP 建连节省，不代表远端生产吞吐保证。

## 验证

- `verify_mvp.py` 验证 DoH 连接复用、连接关闭后的恢复、源 IP/bootstrap 保留和错误 endpoint 主机名校验失败。
- `verify_benchmark_dns.py` 和 `verify_dnsdist_frontend.py` 通过。
