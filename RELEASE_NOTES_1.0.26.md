# DNS Alternative v1.0.26（2026-12-11）

## DNS 缓存命中热路径

- 无域名策略、威胁域名库也没有候选项时，策略匹配会直接返回，避免对客户端地址做 CIDR 解析和不必要的域名后缀遍历。
- 同进程 A/B 基准：以 v1.0.25 原函数为基线，交替执行 5 轮、每轮 50000 次 `DnsRuntime.answer()` 缓存命中请求，关闭日志写入以隔离 DNS CPU 路径；中位数从 151198 QPS 提升到 164568 QPS，约 8.84%。该微基准不包含网络、UDP/TCP 套接字和日志写入开销。

## 验证

- `verify_mvp.py` 全量通过，覆盖解析策略、威胁域名库和缓存路径。
- `verify_benchmark_dns.py` 通过；Python 编译检查和 `git diff --check` 通过。
