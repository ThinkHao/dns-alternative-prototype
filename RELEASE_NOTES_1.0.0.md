# DNS Alternative v1.0.0（2026-12-05）

本版本基于 v0.8.0，补齐 DNS 数据面可观测性、dnsdist 前端部署、多节点与威胁情报运维工具，并完善多平台候选发布流程。

## 版本重点

- DNS 数据面增加有界 UDP、TCP 和 DoT 工作队列、背压与运行指标；支持上游源地址绑定、DNS/TCP 持久连接、查询日志留存配置和完整 CSV 导出。
- dnsdist 集成支持后端池编译、PROXY v2 客户端地址透传、端口 53 前端和事务式配置切换/回滚。
- 增加 DNS 处理延迟直方图、Prometheus 告警规则和并发/唯一域名基准工具。
- 增加多节点策略、上游组、权威区域和威胁域名库的预检、发布、回读及失败恢复工具。
- 增加安全的在线威胁情报源同步；默认只预览，显式应用后才写入，并在失败时恢复原配置。
- 管理控制台静态资源限制为入口文件，阻止通过 HTTP 读取仓库源码、测试私钥和部署配置。
- 主 CI 和候选流程验证 Windows、macOS、Linux、dnsdist/Recursor、Docker/Podman 标准 UDP/TCP 53；候选构建 amd64/arm64 镜像，并提供 14 天保留、带 SHA256 的 amd64 离线工件。

## 部署

- Docker/Podman 镜像：`ghcr.io/thinkhao/dns-alternative-prototype:v1.0.0`。生产部署建议使用发布工作流摘要中的 digest 固定镜像。
- Rocky/RHEL 的 LAN DNS 部署使用 host-network Quadlet 变体；管理 API 绑定回环，DNS 根据部署配置绑定网卡地址。
- 升级前备份 SQLite 数据卷和部署配置；回退时恢复原镜像引用并按部署手册重启服务。

## 已知限制

- 在线威胁情报更新由运维方通过 Cron、systemd timer 或其他调度器执行，应用没有内置定时任务。
- 多节点同步通过命令行工具执行；控制台节点发现和持续心跳尚未实现。
- arm64 已通过多架构镜像构建验证，尚无 arm64 设备实机运行验证。
