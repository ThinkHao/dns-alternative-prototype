# DNS Alternative v1.0.106

## 上游选择提示

- 上游答案不一致时，明确说明运行时仍会按近期延迟优先尝试可用上游，并在超时或 SERVFAIL 时回退。
- 区分“测速结果调整配置顺序”和运行时上游选择，建议对不同内网、过滤或通配符策略拆分上游组并按域名分流。
- 随机探测发现 NXDOMAIN 与 NOERROR/NODATA 差异时，保留原有诊断并补充运行时行为说明。

## 验证

- `verify_mvp.py` 检查诊断文案和运行时选择说明。
- GitHub Actions 执行 Linux、macOS、Windows 与 Python 3.11/3.13 平台矩阵，以及容器和 UDP/TCP 53 检查。
