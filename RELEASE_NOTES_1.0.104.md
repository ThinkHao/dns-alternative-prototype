# DNS Alternative v1.0.104

## 更可靠的上游一致性测速

- 将每台上游的同名随机子域探测从 3 次增加到 7 次，降低偶然漏过上游答案差异的概率。
- 测速页显示实际样本数；发现差异时继续禁止自动按延迟排序。
- 同步更新接口说明和回归检查。

## 验证

- `python -m py_compile dns_runtime.py verify_mvp.py` 通过。
- 隔离上游探测验证通过：7 个唯一同名查询均发送到两台上游，并识别出 4 个响应差异。
- 跨平台集成验证由 GitHub Actions 在 Linux、macOS、Windows 及 Python 3.11/3.13 矩阵执行。
- 上游查询热路径参数与测试机 DNS 配置未修改。
