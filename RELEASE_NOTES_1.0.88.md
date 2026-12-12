# DNS Alternative v1.0.88

## 上游解析一致性检查

- 上游组测速会向所有服务器发送相同的一批随机域名，便于比较它们对同一查询的响应。
- 比较响应码、Answer 和 Authority 记录内容，忽略 TTL 差异。
- 检测到答案不一致或样本不可比时，展示差异并禁用自动测速排序，避免因单次测速改变现有解析语义。

## 验证

- `python -m py_compile dns_runtime.py server.py verify_mvp.py`
- `python verify_mvp.py`
- `python verify_dnsdist_frontend.py`
- `git diff --check`
