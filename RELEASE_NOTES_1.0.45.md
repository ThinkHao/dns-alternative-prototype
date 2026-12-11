# DNS Alternative v1.0.45（2026-12-11）

## 权威 DNS 热路径

- 权威 A/AAAA 缓存支持单个 RRset 包含多条记录；缓存回放会更新 DNS 查询 ID 和全部记录 TTL。不同 TTL 的 RRset、委派和 DNAME 查询继续使用标准权威应答路径。

## 验证

- `python -m py_compile dns_runtime.py verify_mvp.py` 通过。
- `python verify_mvp.py` 覆盖多记录 A/AAAA 的应答内容、缓存命中、DNS ID 改写和各记录 TTL 递减。
