# DNS Alternative v1.0.56

发布日期：2026-12-11

## 改进

- 新增 `DNS_ALT_STREAM_WORKERS` 部署参数，用于调整 TCP 与 DoT 共用的查询工作线程数；默认 128，允许设置为 1 至 512。
- Compose、Podman Quadlet 和原生运行方式均可配置该值，运行状态与 Prometheus 指标会报告实际线程数。

## 验证

- 回归覆盖默认值、合法边界、非法值拒绝，以及 TCP/DoT 线程数覆盖。
- 发布候选工作流验证跨平台镜像构建和主机 UDP/TCP 53 冒烟检查。
