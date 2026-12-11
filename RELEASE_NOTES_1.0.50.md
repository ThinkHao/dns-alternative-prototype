# DNS Alternative v1.0.50（2026-12-11）

## DNS 上游选路性能

- 有效延迟样本齐全时优先选择当前响应更快的健康上游，较慢端点保留作故障回退。
- 未观测或超过 60 秒未更新的端点继续参与探测；冷却结束的故障端点优先进行短超时恢复探测。
- 上游过载或传输失败会进入冷却，查询转向其他可用端点。

## 验证

- 测试机 v1.0.49 基线：8 个串行唯一 UDP 查询 P95 约 1.72 秒；两条默认上游实测约 1.21 秒和 197 毫秒。
- Windows Python 3.13：完整 `verify_mvp.py`、Python 编译检查通过。
- GitHub Actions [跨平台检查](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48752229912)通过：Windows、macOS、Linux，Python 3.11/3.13，DNS 集成、dnsdist、UDP/TCP 53 部署检查。
