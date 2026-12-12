# DNS Alternative v1.0.97

## Windows 临时端口绑定稳健性

- DNS 运行时创建 UDP/TCP 共享端口时，先由 UDP socket 选择临时端口，再在同一端口创建 TCP listener。
- 两种协议任一绑定失败都会关闭已创建的 socket 并重试，降低 Windows 对临时 TCP 端口和 UDP 端口限制不一致时的启动失败概率。
