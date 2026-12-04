# DNS Alternative v0.8.0

## 新增

- DNS 运行时支持直接绑定标准 DNS 端口 53，提供 UDP 和 TCP；操作系统必须允许容器/进程绑定低端口。
- 增加 Rocky/RHEL Podman host-network Quadlet 变体，管理 API 固定绑定回环，DNS 可直接绑定主机网卡地址。
- 默认 Quadlet 和 Compose 仍可将主机 53 映射到容器高位端口；LAN 直绑部署使用 host-network 和 firewalld 来源规则。

## 验证

- GitHub Actions 在 Windows、macOS、Linux 的 Python 3.11 和 3.13 矩阵通过。
- Compose 验证宿主机映射的 UDP/TCP 53；Podman 验证非 root 应用在 host 网络直接绑定 UDP/TCP 53。
- dnsdist/PowerDNS Recursor 配置、运行时和 DNS 冒烟通过。
