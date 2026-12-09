# DNS Alternative v1.0.2（2026-12-09）

## 修复

- 移除总览初始化时对不存在的 `pendingCount` 元素的更新。此前该异常会中断页面初始化，导致浏览器不再请求管理 API，页面一直停留在等待状态。
- 保留 1.0.1 的 API 超时、单请求轮询、离线样例隐藏和重试提示。

## 部署

- 容器镜像：`ghcr.io/thinkhao/dns-alternative-prototype:v1.0.2`。
- 此次修复不改变 DNS 监听、策略、查询日志数据库或证书信任设置。
