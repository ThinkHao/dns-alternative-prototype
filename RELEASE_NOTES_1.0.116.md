# DNS Alternative v1.0.116

## 压测工具

- DNS 基准工具按并发自动选择 UDP 引擎：低并发使用 threaded，并发达到 64 时切换到 asyncio，减少 Windows 高并发压测客户端自身超时造成的误判；仍可通过 `--udp-engine` 显式选择。
