# DNS Alternative v1.0.47（2026-12-11）

## 管理控制台

- 侧栏状态改为读取管理 API 登录状态和 DNS 运行状态，清除固定的“本机 MVP”“只监听回环地址”演示文案。
- 移除虚构的“演示操作员”身份标识。
- 修复实时刷新覆盖顶部版本和时钟容器的问题；刷新时仅更新时钟，保留 API 版本信息。

## 验证

- Windows Python 3.13：`python verify_mvp.py` 全量通过。
- Node.js：控制台内联 JavaScript 语法检查通过。
- GitHub Actions [跨平台候选构建与验证](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48718418859) 通过，包含运行时回归、dnsdist 检查、amd64/arm64 构建，以及候选镜像 UDP/TCP 53 冒烟。
