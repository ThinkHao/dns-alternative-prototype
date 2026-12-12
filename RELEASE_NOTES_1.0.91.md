# DNS Alternative v1.0.91

## DNS 热缓存路径

- 缓存递归 ACL 判断结果（最多 4,096 个网络与客户端地址组合），重复客户端查询可跳过 CIDR 遍历；ACL 规则、IPv4 映射 IPv6 行为不变。
- 热路径直接映射常见 `NOERROR` 和 `NXDOMAIN` 响应码，其他响应码仍使用通用转换。

## 验证

- `python -m py_compile dns_runtime.py server.py verify_mvp.py`
- `python verify_mvp.py`
- `python verify_benchmark_dns.py`
- `git diff --check`
- 测试机 4 vCPU 隔离回环压测：临时数据库、缓存命中 12,375 次、错误 0、日志队列归零。运行时查询均值从 v1.0.90 的 0.137 ms 降至 0.129 ms；整体吞吐受负载调度影响，未宣称 QPS 提升。
