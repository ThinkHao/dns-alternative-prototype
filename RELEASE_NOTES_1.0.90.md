# DNS Alternative v1.0.90

## 运行性能可见性

- 运行总览显示本机 UDP/TCP 查询 P95 桶上界和上游等待加权平均值；管理 API 暴露 P50/P95 汇总，帮助区分本机处理与上游延迟。
- P95 标注为本次启动累计的直方图桶上界估算；上游等待不包含缓存命中。
- 管理 API 与 Prometheus 指标沿用同一组运行时直方图数据。

## 验证

- `python -m py_compile dns_runtime.py server.py verify_mvp.py`
- `python verify_mvp.py`
- `python verify_dnsdist_frontend.py`
- `python verify_benchmark_dns.py`
- `git diff --check`
