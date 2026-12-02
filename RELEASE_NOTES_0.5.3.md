# DNS Alternative v0.5.3

## 部署健康检查

- Compose 发布配置显式定义管理 API 健康检查，避免依赖容器镜像是否保留 Dockerfile 的 healthcheck 元数据。
- Podman Quadlet 显式定义健康检查间隔、超时、启动宽限和重试次数；容器持续不健康时停止容器，由 systemd 重启服务。

## 验证

- Rocky Linux 9.5 / Podman 5.2.2 上完成 v0.5.1 → v0.5.2 → v0.5.1 生命周期验收：API、DNS UDP/TCP、数据卷持久化、升级和回滚均通过，测试使用独立命名卷及回环高位端口。
- v0.5.2 正式镜像的显式 Podman 健康检查状态为 `healthy`；Quadlet generator dry-run 成功解析健康检查配置。
- v0.5.3 正式镜像在 Rocky Linux 9.5 / Podman 5.2.2 上健康状态为 `healthy`，API 与 DNS UDP/TCP 均通过；测试端口仅绑定回环地址，容器和专属卷已清理。
- Compose 发布配置通过 `docker compose config --quiet`。
- GitHub Actions 全部通过（run `46797787455`）：Windows、macOS、Linux Python 3.11/3.13、Compose、dnsdist 和 PowerDNS Recursor。
- GHCR manifest 已确认包含 `linux/amd64` 与 `linux/arm64` 镜像。
