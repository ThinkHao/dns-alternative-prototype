# DNS Alternative v1.0.105

## 上游差异诊断

- 当同名随机探测同时收到 NXDOMAIN 与 NOERROR 且 Answer 为空时，测速结果解释两种负响应的差别。
- 提示管理员核对通配符、过滤规则和上游解析策略，并使用实际业务域名复核。
- 发现上游答案不一致时继续禁用自动按延迟排序。

## 验证

- `verify_mvp.py` 检查测速诊断文案及上游一致性行为。
- GitHub Actions 执行 Linux、macOS、Windows 与 Python 3.11/3.13 平台矩阵，以及容器和 UDP/TCP 53 检查。
