# DNS Alternative v1.0.92

## 管理界面登录状态

- 退出登录按界面当前显示的操作执行，避免过期的会话状态把退出操作误导向登录框。
- 登录和退出请求增加超时；登出期间开始的旧 API 状态响应不会重新写入已清除的页面状态。
- 保护实时状态轮询，避免登出后迟到的运行数据覆盖未登录页面。

## 验证

- `python -m py_compile server.py dns_runtime.py verify_mvp.py`
- `python verify_mvp.py`
- `python verify_benchmark_dns.py`
- Playwright 浏览器回归：延迟 `/api/session` 响应，在登出后释放旧响应；按钮保持“管理员登录”、对话框不重开，5 秒轮询后仍未登录。
- 浏览器时区验证：`2026-12-12 08:00:00` UTC 显示为本地 `16:00:00`。
- `node --check` 内嵌控制台脚本；`git diff --check`
