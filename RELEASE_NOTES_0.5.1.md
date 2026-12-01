# DNS Alternative v0.5.1

## 修复与性能

- SQLite 配置库启用 WAL，降低并发 DNS 查询日志写入与策略读取之间的锁冲突。
- DNS 查询日志改为有界后台队列和批量事务，避免同步磁盘写入阻塞 DNS 应答；状态、日志检索和查询分析会等待积压日志写完后再返回。
- 健康接口增加日志队列深度和写入错误计数，便于发现日志积压或持久化失败。
- 配置写入继续使用 SQLite 默认 FULL 同步。异常退出时，尚未从内存队列写入的查询日志可能丢失；配置与 DNS 应答不依赖查询日志写入成功。

## 验证

- Rocky Linux 9.5 / Podman 5.2.2：完整 `verify_mvp.py` 通过，覆盖 UDP/TCP、管理 API、查询日志检索与统计、并发 DNS 查询和后台日志刷新。
- 独立负载客户端、16 并发突发 5,000 次：5,000 成功、0 超时，约 265 QPS，p95 约 80 ms，最大约 173 ms。
- 20 QPS 持续 5 分钟：6,000 成功、0 错误，p95 约 10 ms；结束后日志队列为 0、写入错误为 0，最近 2,000 条日志可回读。
- GitHub Actions [46625405179](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/46625405179) 已通过：Windows、macOS、Linux 的 Python 3.11/3.13 矩阵、Compose 构建、dnsdist 和 PowerDNS Recursor smoke。
- 发布工作流 [46626091000](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/46626091000) 已成功，`v0.5.1` GitHub Release 和 `linux/amd64`、`linux/arm64` GHCR 镜像均已发布。
