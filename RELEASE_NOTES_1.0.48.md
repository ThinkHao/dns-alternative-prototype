# DNS Alternative v1.0.48（2026-12-11）

## DNS 上游性能与恢复

- 修正延迟优先选择下的轮询顺序，避免突发查询集中到同一个上游。
- 上游故障冷却结束后保留失败计数；再次失败时延长退避时间，收到成功响应后清除退避。
- 已发生故障的 UDP 上游在冷却结束后进行恢复探测时，探测超时最多 500 毫秒；健康上游和 DoH/DoT 仍使用原配置超时。

## 验证

- GitHub Actions [跨平台检查](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48728470016)通过：Windows、macOS、Linux，Python 3.11/3.13，DNS 集成和 53 端口部署检查。
- GitHub Actions [候选镜像构建](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48728470015)通过：dnsdist 检查、amd64/arm64 镜像构建和 UDP/TCP 53 冒烟。
- 测试机隔离 A/B 使用静默丢包上游与快速 NXDOMAIN 上游；冷却结束后的恢复探测 max/p99 从 1514 毫秒降到 513 毫秒，80/80 查询成功。该测试未修改测试机正式 DNS 服务配置。
- 本机 Windows 针对上游退避与选择的定向检查通过。完整本机验证在 IPv6 临时端口绑定处遇到系统 `WinError 10013`；对应 Windows 3.11/3.13 GitHub Actions 检查通过。
