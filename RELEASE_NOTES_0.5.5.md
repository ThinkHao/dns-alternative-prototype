# DNS Alternative v0.5.5

## 修复

- 修复查询日志批处理跨过 5 毫秒截止时间后向队列传入负超时、导致后台日志线程退出的问题。

## 验证

- 新增假时钟回归检查，确定性覆盖检查截止时间与计算等待时长之间发生时钟跨越的竞态。
- 本机完整 `verify_mvp.py` 集成检查通过。
- GitHub Actions 全部检查通过（run `46835619304`）：Windows、macOS、Linux Python 3.11/3.13、Compose、dnsdist 和 PowerDNS Recursor。
