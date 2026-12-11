# DNS Alternative v1.0.42（2026-12-11）

## 跨架构离线部署

- 正式 Release 附带 Linux amd64 和 arm64 的压缩镜像归档及独立 SHA256 校验文件。
- 发布工作流会在上传前检查归档架构与配置摘要，并回载镜像核对实际运行架构。
- 新增 `compose.offline.yml`，已导入镜像时可跳过 GHCR 拉取并离线启动。
- README 增加 Docker Compose 与 Podman 离线安装和升级说明。

## 验证

- GitHub Actions 将验证 Compose 离线组合配置，并在发布任务中生成、回载、校验及上传两个架构的镜像包。
