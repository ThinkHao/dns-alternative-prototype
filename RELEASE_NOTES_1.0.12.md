# DNS Alternative v1.0.12（2026-12-10）

## 上游 SERVFAIL 自动切换

- 递归上游返回 SERVFAIL 时，当前查询继续尝试组内其他上游；如果其他节点也失败，则返回最后收到的 SERVFAIL 响应，保留上游提供的 DNS 扩展错误信息。
- SERVFAIL 不会被缓存，也不会单独触发传输故障退避；有效的 NXDOMAIN、REFUSED 等响应仍按原逻辑直接返回。
- 针对备用节点成功、全部节点 SERVFAIL、有效 NXDOMAIN 快速返回增加了回归用例。完整 DNS/dnsdist 检查、多架构候选镜像构建和 UDP/TCP 53 容器检查均通过 GitHub Actions。
