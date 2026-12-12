# DNS Alternative v1.0.102

## Podman 升级就绪检查与自动回滚

- 新增 `deploy/podman/upgrade_image.py`：先准备新旧镜像，再备份 Quadlet 并更新；重启后等待目标版本管理 API、UDP DNS 和 TCP DNS 都返回可解析的 A 记录。
- 就绪检查超时会自动恢复原 Quadlet 镜像、重启并复验旧服务；升级失败时保留备份路径供人工处理。
- README 和三份 Podman Quadlet 模板已同步到 v1.0.102；集成校验会检查发行版本、安装示例与模板镜像一致。
- 原地重启期间仍可能短暂中断 DNS；该工具会等待服务完全就绪后才报告成功，或在超时后回滚。

## 验证

- `verify_podman_upgrade.py` 覆盖官方镜像校验、Quadlet 替换、就绪重试及失败后的自动回滚。
- `verify_mvp.py` 覆盖 README 和三份 Quadlet 默认版本与 `VERSION` 一致。
- Linux、macOS、Windows 的 Python 3.11/3.13 Actions，以及正式发布前的镜像和 dnsdist 检查通过。
- 测试机 `172.20.19.113` 通过升级工具部署 v1.0.102；复核管理 API 版本、健康状态、UDP/TCP 53 查询和回滚备份。
