# DNS Alternative v1.0.80

## 易用性

- 上游连通性测试按成功率和中位延迟显示优先建议，部分成功时提示复测，方便发现较慢或不稳定节点。
- 建议只提供参考，不会自动更改上游配置。

## 验证

- `verify_mvp.py` 检查上游测试建议与现有连通性结果。
- `verify_benchmark_dns.py` 与跨平台 GitHub Actions 检查。
