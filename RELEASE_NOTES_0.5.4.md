# DNS Alternative v0.5.4

## Quadlet 健康检查修复

- 修正 `HealthCmd` 的引号形式，确保 Quadlet 生成的 systemd 单元能在容器内执行 Python API 健康检查。
- 保留连续健康检查失败后停止容器、再由 systemd 重启服务的策略。

## 验证

- v0.5.4 正式镜像在 Rocky Linux 9.5 / Podman 5.2.2 / SELinux Enforcing 上通过临时 Quadlet 单元验收：回环 53 端口 DNS UDP/TCP、API 健康检查、SELinux `container_file_t` 重标记和 systemd 重启后的配置持久化均通过。
- 通过临时失败健康命令验证 Podman 停止不健康容器、systemd 自动重启；恢复健康命令后服务正常。
- 故障注入、持久化和端口测试结束后，临时 systemd 单元、容器、数据目录均已清理。
- GitHub Actions 全部通过（run `46833267099`）：Windows、macOS、Linux Python 3.11/3.13、Compose、dnsdist 和 PowerDNS Recursor。
- GHCR manifest 已确认包含 `linux/amd64` 与 `linux/arm64` 镜像。
