# DNS Alternative v1.0.62

发布日期：2026-12-12

## 跨平台启动体验

- Windows、macOS 和 Linux 首次运行 `run.ps1` 或 `run.sh` 时会自动创建 Python 虚拟环境并安装依赖。
- 后续启动复用虚拟环境；只有依赖清单变化时才重新安装。
- README 将原生运行简化为一条启动命令，并统一正式版本号。

## 性能基线

- Rocky Linux 9.5 测试机（4 vCPU）通过 2048 次本机并发 UDP 查询；服务端查询处理 P95 落在 1 ms 桶内，handler P95 落在 5 ms 桶内，无 worker 背压或查询日志写入错误。
- Windows 本机 128 并发 UDP 压测出现客户端超时，但服务端没有对应队列积压或背压；不据此调整 DNS worker 默认值。

## 验证

- Windows PowerShell 启动脚本解析及原生启动验证通过。
- macOS/Linux shell 脚本语法及平台 CI 验证通过。
