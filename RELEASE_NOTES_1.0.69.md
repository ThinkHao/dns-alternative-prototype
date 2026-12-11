# DNS Alternative v1.0.69

发布日期：2026-12-12

## DNS 压测结果

- `benchmark_dns.py --metrics-url` 现在会输出按 UDP、DoT 和 DoH 区分的上游尝试、响应、传输错误和 SERVFAIL 计数增量。
- 保留原有直方图与缓存指标；无法从前后两次采集中读取到的计数显示为 `null`。

## 验证

- `verify_benchmark_dns.py` 验证三种上游传输的计数差值及 JSON 输出。
- 完整 `verify_mvp.py` 与跨平台 Actions 覆盖 DNS 运行时及服务端指标接口。
