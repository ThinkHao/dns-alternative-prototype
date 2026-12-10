# DNS Alternative v1.0.36（2026-12-11）

## 优化 DNS 缓存命中路径

- 每次缓存命中只读取一次配置快照，并在同一快照内完成策略、权威区域和默认上游检查。
- 配置中没有策略或权威区域时跳过对应匹配逻辑，减少常见递归缓存命中的固定 CPU 开销。

## 验证

- `verify_mvp.py`、`verify_benchmark_dns.py` 和 `verify_dnsdist_frontend.py` 全部通过。
- 本地 CPU profile 的缓存命中路径函数调用数从约 506k 降至 450k（5000 次调用）；端到端 QPS 仍处于测量噪声范围，不宣称有可见吞吐提升。
