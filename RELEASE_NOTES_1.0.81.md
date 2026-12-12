# DNS Alternative v1.0.81

## 易用性

- 上游连通性测试后可按成功率和中位延迟排序配置输入，失败或未响应的上游仍保留在末尾作为回退。
- 排序不会自动保存；管理员确认后点击“保存上游组”才会生效。配置在测速后发生变化时，必须重新测速。

## 验证

- `verify_mvp.py`、`verify_dnsdist_frontend.py`、内联 JavaScript 语法检查及测速排序/IPv6/DoH 序列化边界检查。
- 跨平台 GitHub Actions 发布检查。
