# DNS Alternative v1.0.117

## UDP 并发性能

- 将 UDP 查询默认工作线程从 32 提高到 64，降低高并发、慢上游时的服务端排队等待。
- 新增 `DNS_ALT_UDP_WORKERS` 部署参数，可将 UDP 查询工作线程调整为 1 至 512；实际值可从运行状态和 Prometheus 指标查看。
