# DNS Alternative v1.0.130

## 隔离压测工具

- 隔离压测可通过 `--udp-workers` 和 `--stream-workers` 设置 UDP 与 TCP/DoT worker 数，范围为 1–512；压测结果会记录 API 回读的实际 worker 数。
- 本轮矩阵未发现 worker 数调整带来稳定的吞吐或延迟收益，因此不更改正式服务默认值。

## 发布信息

- 同步 README 中的正式版本、部署镜像和离线包示例，确保发布校验与当前版本一致。
