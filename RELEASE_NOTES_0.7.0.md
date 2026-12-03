# DNS Alternative v0.7.0

## 新增

- 可选客户端 DNS-over-TLS（DoT）入口，TLS 最低版本为 1.2。
- 使用环境变量配置监听地址、端口、证书和私钥；未同时配置证书与私钥时不启动 DoT。
- DoT 使用与普通 DNS/TCP 相同的查询处理链路，包含客户端 CIDR 递归访问控制、策略、权威区、区域传送和查询日志。
- API 运行状态和控制台报告启用的传输方式；Prometheus 指标 `dns_alternative_dns_transport_enabled` 暴露 UDP、TCP、DoT 的启用状态。
- 可选 `compose.dot.yml` 与 Podman Quadlet 配置宿主机 TCP 853 到容器高位端口 8853 的映射；证书目录只读挂载。基础部署不占用 TCP 853。

## 安全与限制

- 服务端证书由部署方提供；TLS 证书链和主机名必须适配客户端验证配置。证书轮换后需要重启容器。
- DoT 默认没有监听，且容器端口映射默认绑定宿主机回环地址。对局域网开放时仍需按实际客户端收窄递归 CIDR，并配置主机防火墙。
- 本机仍不执行完整 DNSSEC 验证，不支持多节点配置分发和角色权限管理。

## 验证

- `verify_mvp.py` 覆盖 DoT TLS 握手、DNS/TCP 长度前缀、递归拒绝/响应路径和启用传输状态报告。
- GitHub Actions 覆盖 Windows、macOS、Linux、Compose 构建及 dnsdist/Recursor 集成检查。
