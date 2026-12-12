# DNS Alternative v1.0.110

## DNS 查询日志背压保护

- 查询日志队列已满时，DNS 请求线程不再等待 SQLite 写入；该条日志会被跳过，以保护 DNS 响应延迟。
- 运行总览显示当前待写日志数和本次启动累计丢弃数；发生丢弃时突出提示。
- `/metrics` 新增 `dns_alternative_query_log_dropped_total`，可用于告警和容量观察。
- 新增队列满载验证，确保日志压力不会阻塞 DNS worker，且丢弃量准确计数。

## 验证

- Windows 本机 Python 3.13 完整运行 `verify_mvp.py` 通过。
- Python 文件编译和 `git diff --check` 通过。
