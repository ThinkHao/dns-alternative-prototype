# DNS Alternative v1.0.67

发布日期：2026-12-12

## 管理界面更新

- 控制台 HTML 首页设置 `Cache-Control: no-cache`，浏览器重新打开或刷新时会向服务器验证页面版本，减少继续使用旧界面代码的情况。

## 验证

- `verify_mvp.py` 验证首页返回 `Cache-Control: no-cache`。
- 管理 API 响应仍使用 `Cache-Control: no-store`。
