# DNS Alternative v1.0.17（2026-12-10）

## 部署模板更新

- 将 README 安装示例和三份 Podman Quadlet 模板中的镜像版本统一到 v1.0.17，避免从当前源码或 Release 取得部署文件后误装 v1.0.0。
- 涵盖本机桥接、主机网络直绑 53 端口和 dnsdist 后端三种部署方式。
- DNS 运行时和数据格式未变，无需迁移现有配置。

## 验证

- 检查 README 与全部 Quadlet 镜像标签和 `VERSION` 一致，旧模板标签无残留。
- Python 平台矩阵、dnsdist、Compose 构建和 UDP/TCP 53 烟测由 GitHub Actions 执行。
