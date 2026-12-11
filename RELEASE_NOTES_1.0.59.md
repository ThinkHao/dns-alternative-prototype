# DNS Alternative v1.0.59

发布日期：2026-12-11

## 性能改进

- TCP/DoT 持久连接的长度前缀和正文读取改用 `asyncio.timeout`，避免每次 `asyncio.wait_for` 创建额外任务。
- 保留前缀和正文各自独立的空闲超时，以及短帧拒绝和连接关闭行为。

## 验证

- 本机全量 MVP 回归、基准 CLI 回归和跨平台 Actions 通过。
- TCP/DoT 热路径性能以测试机正式版与候选镜像的相同负载对比为准。
