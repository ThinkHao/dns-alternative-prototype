# DNS Alternative v1.0.70

发布日期：2026-12-12

## 跨平台验证稳定性

- Prometheus 规则校验前最多重试 3 次拉取校验镜像，降低 Docker Hub 短时 5xx/网关错误造成的 CI 假失败。
- 规则校验明确复用已拉取的镜像，不再在校验命令中隐式触发第二次拉取。

## 验证

- 平台 CI 将再次覆盖 Prometheus 规则校验、容器构建及端口 53 验证。
- `verify_benchmark_dns.py`、`verify_mvp.py` 和发布工作流覆盖应用测试与发布工件。
