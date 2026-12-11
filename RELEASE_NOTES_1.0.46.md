# DNS Alternative v1.0.46（2026-12-11）

## DNS 热路径

- DNS 运行时启动前预热策略、上游和权威区域配置快照。
- 配置快照在进程内持续复用；通过管理 API 变更配置时仍由数据库写入路径主动失效并重建快照。
- 权威应答缓存改为有界 FIFO 原地淘汰，避免每次新缓存写入复制并扫描整张缓存表；缓存仍限制为 4096 项，过期命中会单项清除，查询热路径读取不等待缓存写锁。

## 验证

- Windows Python 3.13：`python -m py_compile dns_runtime.py verify_mvp.py` 通过。
- Windows Python 3.13：`python verify_mvp.py` 全量通过，覆盖快照预热与持续复用、缓存有界淘汰和过期清除，以及既有 DNS、API、策略、日志和权威区功能。
- GitHub Actions [跨平台检查](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48713997264) 通过。
- 权威缓存写入微基准：预填 4096 项后追加 2000 项，5 轮中位数约 0.94 ms；v1.0.45 相同操作约 0.40 s。该微基准只衡量缓存写入函数，不代表 DNS 端到端吞吐。
- Rocky Linux 测试机隔离实例端到端对照：权威区含 10,240 条 A 记录，Windows 客户端每轮查询 500 个不同名称、并发 32、UDP，基线和候选各 3 轮，所有请求均成功。下表为三轮中位数。

| 指标 | v1.0.45 | v1.0.46 | 变化 |
| --- | ---: | ---: | ---: |
| QPS | 160.70 | 500.22 | 3.11 倍 |
| P50（毫秒） | 66.76 | 61.80 | 降低 7.4% |
| P95（毫秒） | 2159.22 | 72.52 | 降低 96.6% |

这些数据是同一测试机和网络路径下的前后对照，不构成不同硬件上的容量承诺。测试机候选健康接口确认版本为 1.0.46、监听 `0.0.0.0:15301`，最近一轮处理 500 个查询，日志队列为 0 且无写入错误。
- GitHub Actions [候选构建与验证](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/48713997106) 全部通过，包含完整运行时回归、dnsdist/Recursor 检查、amd64/arm64 镜像构建及已发布镜像 UDP/TCP 53 冒烟。
