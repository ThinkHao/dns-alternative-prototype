# DNS Alternative v1.0.52（2026-12-11）

## 上游恢复状态提示

- 上游组页面会说明冷却结束的端点作为回退节点参与选路，避免误以为下一次查询会优先探测该端点。
- 冷却中状态改为显示恢复探测资格剩余时间。

## 验证

- Windows Python 3.13：完整 `verify_mvp.py`、Python 编译和 `git diff --check`。
- GitHub Actions 发布工作流验证运行时、集群同步、情报源同步、dnsdist 和多架构镜像。
