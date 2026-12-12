# DNS Alternative v1.0.78

## 性能

- UDP 对可安全复用的简单 A/AAAA 响应缓存命中直接返回，跳过 DNS worker 派发。
- 仍先获取有界请求槽；缓存未命中、复杂查询、无效 PROXY v2 头和日志队列压力会回到原 worker 处理路径。
- UDP 快速路径支持 dnsdist PROXY v2，并保留真实客户端地址、查询日志和运行指标。

## 验证

- `verify_mvp.py` 覆盖 UDP 缓存命中不再进入 worker，以及 PROXY v2 客户端地址处理。
- `verify_benchmark_dns.py`、容器与跨平台 GitHub Actions 检查。
