# DNS Alternative v1.0.103

## 网络受限环境的 Podman 升级

- `deploy/podman/upgrade_image.py` 新增 `--offline-archive`：从 GitHub Release 下载压缩镜像包及 `.sha256` 文件并传到主机后，可在一个升级命令中完成校验、导入、Quadlet 备份、重启和 UDP/TCP 就绪确认。
- 导入前验证 SHA256、目标官方镜像 tag 和镜像架构；校验失败或包不含目标镜像时不会修改 Quadlet。
- 升级后就绪检查失败时，仍会自动恢复原镜像并复验旧服务。
- README 与三份 Quadlet 默认镜像版本已同步到 v1.0.103。

## 验证

- `verify_podman_upgrade.py` 覆盖校验文件、SHA256、镜像架构、就绪重试和自动回滚。
- Linux、macOS、Windows Python 3.11/3.13 与 dnsdist、Compose 发布检查通过后发布。
- 测试机 `172.20.19.113` 使用 Release 离线 amd64 包完成升级并通过 API、UDP/TCP 53 健康检查。
