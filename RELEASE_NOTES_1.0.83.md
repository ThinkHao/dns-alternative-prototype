# DNS Alternative v1.0.83

## DNS 性能

- 上游组在已有近期成功延迟样本时，先选择已验证的健康端点；未观测端点继续作为故障回退。
- 只有没有近期成功样本时，才优先探索未观测端点。
- 保留 v1.0.82 的成功延迟样本异步持久化与重启恢复。

## 验证

- `verify_mvp.py` 覆盖已观测健康端点优先、未观测端点回退和延迟样本恢复。
- `verify_dnsdist_frontend.py`、跨平台 GitHub Actions 发布检查和测试机 UDP/TCP DNS 验证。
