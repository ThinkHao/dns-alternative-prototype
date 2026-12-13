# DNS Alternative v1.0.113

## 改进

- UDP 接收缓冲区受限时，总览直接标注“系统限制”。说明涵盖操作系统与容器；Linux 提示检查 `net.core.rmem_max`，其他平台提示检查对应 socket 接收缓冲区上限。
