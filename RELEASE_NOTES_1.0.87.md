# DNS Alternative v1.0.87

## 部署文档版本同步

- README 中的正式 Release 和 GHCR 镜像示例与当前版本 `VERSION` 同步，避免部署说明指向旧版本。
- MVP 验证新增版本链接和镜像标签一致性检查，后续版本号变更未同步文档时会直接失败。

## 验证

- `verify_mvp.py`
- `verify_dnsdist_frontend.py`
