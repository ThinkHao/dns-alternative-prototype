# DNS Alternative v1.0.119

## UDP 压测客户端

- `benchmark_dns.py --udp-engine auto` 现在在所有并发级别默认使用 asyncio，降低 UDP 基准客户端自身的 socket 与线程开销；需要线程模型对照时仍可显式传入 `--udp-engine threaded`。
- Windows 本机 16 并发、5,000 次查询对照中，asyncio 达到 11,290 QPS，threaded 复用 socket 为 8,462 QPS，threaded 新建 socket 为 5,932 QPS；P95 分别为 1.54 ms、4.25 ms、4.31 ms，三组请求均全部成功。
- 更新回归断言和使用说明，低并发自动选择也会被覆盖验证。
- Podman Quadlet 部署模板的默认镜像标签同步更新为 v1.0.119。
