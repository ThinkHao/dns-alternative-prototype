# DNS Alternative v1.0.129

## 隔离压测工具

- 隔离压测现在可通过 `--udp-workers` 和 `--stream-workers` 设置 UDP 与 TCP/DoT worker 数，范围为 1–512。
- 压测结果会记录运行时 API 回读的实际 worker 数，便于复现实验和比较不同配置。
- 本次矩阵测试未发现 worker 数调整带来稳定的吞吐或延迟收益，因此不更改正式服务默认值。
