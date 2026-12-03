# DNS Alternative v0.7.1

## 修复

- DoH POST 遇到不支持的 Content-Type 时，先在 DNS 报文大小限制内读取并丢弃请求体，再返回 415，避免 Windows 上未读数据导致连接重置。
- 在检查 Content-Type 前校验 Content-Length，并对超限请求返回 413。

## 验证

- `verify_mvp.py` 检查 DoH 对错误媒体类型返回 415。
- 完整跨平台 Actions、Compose 构建和 dnsdist/Recursor 检查随 v0.7.1 发布流程运行。
