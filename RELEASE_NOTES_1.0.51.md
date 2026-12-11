# DNS Alternative v1.0.51（2026-12-11）

## DNS 上游尾延迟优化

- 冷却结束的故障端点不再抢在近期成功的上游前探测；健康上游失效或返回 SERVFAIL 时，仍会继续尝试该端点。
- 对应更新上游选择说明，并加入恢复端点排序和故障回退验证。

## 验证

- Windows Python 3.13：完整 `verify_mvp.py`、Python 编译和 `git diff --check`。
- GitHub Actions 发布工作流验证运行时、集群同步、情报源同步、dnsdist 和多架构镜像。
