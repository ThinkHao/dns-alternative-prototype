# DNS Alternative v0.5.2

## 运维可观测性

- Prometheus `/metrics` 增加查询日志队列深度 gauge 和日志写入失败计数器，可用于发现日志积压及持久化故障。
- 保持无域名、客户端 IP 等高基数标签；具体值仍可从本机管理健康接口查看。

## 验证

- 完整 `verify_mvp.py` 验收覆盖新指标及现有 DNS、日志、配置导入导出功能。
- 提交后运行 Windows、macOS、Linux Python 3.11/3.13、Compose、dnsdist 和 PowerDNS Recursor Actions。
- tag 发布工作流会构建并发布 `linux/amd64` 与 `linux/arm64` 镜像。
