# DNS Alternative v1.0.44（2026-12-11）

## 权威 DNS 热路径

- 对单条 A/AAAA 权威记录增加 TTL 感知的响应报文缓存；缓存键包含区域序列号和请求标志，查询 ID 在返回前单独写入，配置变化会清空缓存。多记录、委派及 DNAME 相关查询继续走原权威应答路径。
- 缓存读取使用不可变字典快照，DNS 查询热路径不等待缓存写锁。
- 本机 Windows Python 3.13 回环基准，对比 v1.0.43，每轮 5000 次、3 轮、固定权威 A 记录：并发 1 时 UDP 吞吐约从 3.4k 提升到 5.2k QPS、P95 从 0.41 ms 降至 0.29 ms；TCP 吞吐约从 3.5k 提升到 5.1k QPS、P95 从 0.42 ms 降至 0.30 ms。并发 16/32 时 UDP 与 TCP 吞吐均有提升；并发 UDP 的 P95 分别增加约 1.5 ms 和 2.7 ms，后续优化仍需重点关注 UDP 高并发尾延迟。所有结果仅表示本机同条件前后对比，不构成其他硬件或网络环境的性能承诺。

## 验证

- `python -m py_compile dns_runtime.py verify_mvp.py` 通过。
- `python verify_mvp.py` 通过；覆盖权威缓存命中、DNS ID 保持和区域记录修改后的缓存失效。
- 本机 UDP/TCP 性能基准中每轮 5000 次查询均全部成功，响应码均为 NOERROR。
- GitHub Actions 多平台检查与发布工作流会继续验证运行时、集群同步、dnsdist 前端及 Linux amd64/arm64 镜像。
