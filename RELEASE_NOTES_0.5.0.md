# DNS Alternative v0.5.0

## 新增能力

- 支持 IPv6 客户端策略、IPv6 上游与 IPv6 监听；提供本机权威区域和 BIND 区域文件导入/导出。
- 权威区域内的子域 NS 委派返回 referral，并附加区内名称服务器地址作为 glue。
- 权威区域支持 DNAME 子树重定向，返回 DNAME 与合成 CNAME；拒绝 DNAME 下级数据及与委派冲突的配置。
- 控制台可直接编辑权威记录；变更自动备份区域快照并递增 SOA serial，无内容变化的重复保存不递增 serial。
- 可编辑权威区域 SOA 的 MNAME、RNAME、默认/负缓存 TTL 与 refresh/retry/expire；参数会写入权威应答、区域传送和 BIND 导入导出，实际变更递增 serial。
- 权威区域支持通配符记录合成、精确记录优先，以及空非终端 NODATA 响应。
- 上游转发支持 DNS-over-TLS，默认端口 853，并验证证书链与主机名。
- 上游组支持 DNS-over-HTTPS，可配置完整 HTTPS 端点 URL、可选 bootstrap IP，并验证证书链和端点主机名。
- 控制台可在保存前并行测试上游组中的每个端点，展示 DNS 响应码和耗时；诊断请求不会修改配置。
- 客户端入口支持 `/dns-query` 上的 DNS-over-HTTPS GET/POST；HTTPS 由同机反向代理终止，递归 ACL 使用经过验证的转发客户端 IP。
- 增加 NXDOMAIN / REFUSED 域名拦截、A/AAAA 多地址轮询和可选 TCP / HTTP 健康检查。
- 增加本地威胁域名库预览导入，支持 IDN、hosts 清单、精确/后缀匹配、客户端网段、优先级例外、整库替换、启停、审计、配置备份恢复和 dnsdist 规则输出；单来源 20000、总计 50000 个域名上限；不自动订阅第三方在线情报源。
- 解析策略支持按星期和服务器本地时间调度，包含起始时刻、不包含结束时刻，并可跨午夜；dnsdist 预览会排除这类规则。
- 解析策略可选到期日；到期日当天有效，次日本地日期起失效。带到期日的策略不导出到不支持到期调度的 dnsdist 规则片段，可编辑到期日恢复。
- 查询日志支持在最近 2000 条留存窗口内检索，并按 100 条分页浏览。
- 查询分析增加 1/6/24 小时时间窗、热门域名/客户端、响应码与拦截量汇总；分析范围受最近 2000 条日志留存上限约束。
- 增加 Prometheus `/metrics` 低基数指标。
- 增加上游正负响应缓存：正答按 RR TTL、负答按 SOA TTL 与 SOA.MINIMUM 的较小值递减；限制为最多 4096 条，并提供缓存指标。
- 运行总览显示上游缓存条目数；管理员可按需清空内存缓存，审计记录清理条数且保留累计指标。
- DNS/TCP 支持在一条持久连接上连续处理多个查询报文。
- 权威区域支持 TCP AXFR 和基于最近 16 个 serial 快照的 IXFR 增量；历史缺失或超出保留范围时回退完整 AXFR。区域传送默认关闭，可按区域要求来源 CIDR 与 TSIG HMAC-SHA256 双重授权。TSIG 密钥纳入配置备份。
- 管理 API 可配置单管理员密码；登录会话有效期 8 小时，支持来源校验、退出和安全 Cookie。
- 递归转发增加客户端 CIDR 白名单。默认允许回环地址、RFC1918 私网和 IPv6 ULA；不在白名单内的递归请求返回 REFUSED。权威区域仍能响应公网查询。
- Actions 验证 Windows、macOS、Linux 的 Python 3.11 / 3.13，构建 Docker Compose 镜像并执行 dnsdist / Recursor 查询检查。

## 部署注意

- 局域网部署应把 `DNS_ALT_RECURSION_ALLOW_CIDRS` 收窄到真实客户端网段，并在主机防火墙配置相同范围。通过非私网网段访问的递归客户端必须显式加入白名单。
- 区域传送应同时限制可信从服务器的来源 CIDR 并配置 TSIG。TSIG 密钥以明文包含在 SQLite 与导出的配置 JSON 中，备份须限制访问并加密保存；TSIG 不加密传输内容，仍应在主机防火墙或 VPN 限制 TCP DNS 流量。
- 管理页面默认只映射宿主机回环地址。远程管理应设置至少 12 字符的 `DNS_ALT_ADMIN_PASSWORD`、配置 `DNS_ALT_ALLOWED_HOSTS`，并通过同机 HTTPS 反向代理访问。
- SQLite 数据保存在持久卷；升级前仍建议从控制台导出配置备份。

## 产品边界

本版本面向单机递归转发与权威 DNS 替代场景。时间和到期策略只由本机 Python DNS 运行时执行；“出口线路”只是元数据，不会绑定网卡或设置操作系统策略路由。威胁域名库只接受管理员本地导入的清单，未实现第三方在线情报订阅、自动拉取和信誉评分。查询日志为最近 2000 条循环留存，尚未验证长期日志分析和高 QPS 下的日志开销。TSIG 当前仅支持 HMAC-SHA256，IXFR 历史仅保留每区最近 16 个 serial；DNSSEC 验证/签名、多节点配置下发、用户角色 / SSO 和外部审计尚未实现；集群页明确标记为未实现。旧版开发构建写入的域名型 NS/CNAME/MX/PTR/SRV/SVCB/HTTPS 目标值可能被缩短；升级后应复核已有权威记录，必要时备份后重新编辑。

## 验证

- 多平台 Actions 工作流：<https://github.com/ThinkHao/dns-alternative-prototype/actions/workflows/platform-ci.yml>
- 测试机使用 Rocky Linux 9.5、Podman 5.2.2 从本机上传源码和离线依赖后构建临时容器，并执行完整 DNS 集成检查；测试容器和远端临时目录已清理。
