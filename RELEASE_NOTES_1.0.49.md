# DNS Alternative v1.0.49（2026-12-11）

## 上游故障可观测性

- 管理 API 为每个上游端点返回连续失败次数和剩余冷却时间。
- 控制台明确显示上游冷却状态，以及冷却结束后的恢复探测提示。
- DNS 转发、超时和退避逻辑保持不变；新增字段仅用于运行状态展示。

## 验证

- Windows Python 3.13 定向上游状态验证、Python 编译检查和控制台 JavaScript 语法检查通过。
- GitHub Actions [跨平台检查](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48748037768)通过：Windows、macOS、Linux，Python 3.11/3.13，DNS 集成、dnsdist、容器 UDP/TCP 53 监听。
- 本机完整 `verify_mvp.py` 在 IPv6 临时端口绑定处遇到系统 `WinError 10013`；同一完整验证已在 GitHub Actions 的 Windows/Linux 矩阵通过。
