# DNS Alternative v1.0.89

## 上游响应一致性检查完善

- 比较 Answer、Authority、Additional 三个资源记录区，以及 AA、AD、TC、RA 响应标志；TTL 不参与比较。
- 资源记录名称按 DNS 大小写不敏感规则规范化，避免仅大小写不同造成误报。
- 检测到差异时列出差异字段，并展示对应记录区和响应标志，帮助定位上游策略差别。

## 验证

- `python -m py_compile dns_runtime.py server.py verify_mvp.py`
- `python verify_mvp.py`
- `python verify_dnsdist_frontend.py`
- `git diff --check`
