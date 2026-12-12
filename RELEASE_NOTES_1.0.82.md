# DNS Alternative v1.0.82

## DNS 性能

- 上游延迟选择样本通过后台线程每 5 秒合并并原子保存；启动时只恢复最近 60 秒内的有效成功样本。
- DNS 查询热路径仍只更新内存；文件读写失败不会影响 DNS 应答。

## 验证

- `verify_mvp.py` 覆盖异步写入、原子替换、重启排序、过期样本丢弃和损坏文件忽略。
- `verify_dnsdist_frontend.py`、跨平台 GitHub Actions 发布检查和测试机 DNS/53 验证。
