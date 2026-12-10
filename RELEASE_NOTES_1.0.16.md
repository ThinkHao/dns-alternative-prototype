# DNS Alternative v1.0.16（2026-12-10）

## 上游耗时可观测性

- `/metrics` 新增 `dns_alternative_upstream_query_duration_seconds` 直方图，按 `udp`、`tls`、`doh` 汇总上游请求尝试的耗时，包含成功和失败尝试。
- 直方图仅使用固定传输类型标签，不暴露上游地址、域名或客户端地址，避免高基数标签和敏感信息。
- 上游耗时只在发生实际转发时记录；缓存命中路径不变，可据此区分上游等待与本机处理、worker 排队耗时。

## 验证

- Windows 本机 `verify_mvp.py` 全量回归通过，包含真实 mock 上游转发和 Prometheus 指标断言。
- Python 编译检查与 `git diff --check` 通过。
- amd64/arm64 镜像构建、dnsdist 集成检查和 UDP/TCP 53 端口烟测由候选发布工作流执行。
