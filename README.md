# 域衡 DNS 替代品

当前正式版为 [v1.0.134](https://github.com/ThinkHao/dns-alternative-prototype/releases/tag/v1.0.134)。这是一个可独立部署的 DNS 转发、策略与权威区域服务，包含本机管理控制台、SQLite 配置库、UDP/TCP/可选 DoT DNS 运行时、标准端口 53 直绑、配置备份恢复、可观测性和容器发布工件。

## 功能范围

- 按客户端 IPv4/IPv6 CIDR、域名精确匹配或通配后缀、优先级匹配策略。
- 策略可选按周一至周日和服务器本地时间窗口生效，包含起始时刻、不包含结束时刻，并支持跨午夜；关闭时间条件时全天生效。时间窗口由本机 Python DNS 运行时执行，dnsdist 预览会提示并排除这类策略，避免被误当作全天规则。
- 策略可选设置到期日，到期日当天仍有效，服务器本地日期进入次日后停止命中并从发布预览排除；留空表示长期有效。到期日及其编辑记录可通过配置快照和审计事件追溯，修改到期日可恢复。dnsdist 规则片段不支持到期调度，因此所有带到期日的策略都不会导出到该片段，仅由本机 Python DNS 运行时执行。
- 策略动作支持固定 A/AAAA、2–16 个同类型 IPv4 或 IPv6 地址的 A/AAAA 多地址轮询、上游转发及域名拦截；可导入本地威胁域名库，或使用 `deploy/feeds/update_feeds.py` 拉取纯文本在线情报。威胁库支持 IDN、hosts 文本、精确/后缀匹配、客户端 CIDR、优先级、预览、同名替换、启停、审计和配置备份恢复。单来源最多 20000 个域名、全部来源合计最多 50000 个。威胁条目同步进入 dnsdist 规则预览。轮询策略可选 TCP 或 HTTP GET 健康检查（5–300 秒），故障地址会从答复中摘除，全部故障时回退到下一条匹配策略或默认上游。启动或变更后首次探测完成前，未知目标暂按可用处理。TCP 检查连接端口；HTTP 检查只接受 2xx 状态，不验证 HTTPS、响应内容或业务语义；dnsdist 预览片段不执行此健康检查。威胁库变更后最多约 0.5 秒同步到查询运行时；在线情报由运维方显式执行拉取命令或配置外部定时器，应用内置定时调度尚未实现。
- 管理单机权威区域和 A、AAAA、CAA、CNAME、DNAME、HTTPS、MX、NS、PTR、SRV、SVCB、TXT 记录；DNAME 为子域查询返回标准 DNAME 与合成 CNAME；支持 DNS 通配符合成和空非终端 NODATA；子域 NS 委派返回非权威 referral，并附带区内名称服务器的 A/AAAA glue；控制台支持编辑区域记录和 SOA 的 MNAME、RNAME、默认/负缓存 TTL、refresh、retry、expire；支持 BIND 区域文件导入/导出、TCP AXFR 和基于最近 16 个 serial 快照的 IXFR 增量；区域传送默认拒绝，可按区域同时校验来源 CIDR 与 TSIG HMAC-SHA256。请求 serial 超出保留历史时回退为完整 AXFR。自动生成 SOA、权威应答、NXDOMAIN/NODATA 负缓存 SOA，并在记录或 SOA 设置变更时递增 SOA serial。
- 固定 A 应答，或转发到可配置的 IPv4/IPv6 DNS 上游组；支持默认回退组与多上游故障重试。每个上游组可选择延迟优先（默认）或按配置顺序主备。延迟优先模式会先探测未观测端点，随后优先使用近期响应更快的健康节点；配置顺序模式按列表尝试正常节点，用于固定主备或保持上游应答策略。两种模式在连接失败、超时或 SERVFAIL 后回退；故障节点冷却后作为恢复探测，全部节点冷却时轮换探测。延迟样本 60 秒未更新后重新参与选路。最近 60 秒内的有效成功延迟样本会从数据目录恢复；运行时每 5 秒由后台线程合并并原子保存，不在 DNS 查询热路径写磁盘。
- 上游组页面展示每个端点最近 5 分钟的延迟趋势，按 10 秒桶汇总样本数、平均值及最小/最大延迟；图表仅包含真实转发数据，且每个端点的内存历史固定上限为 30 个桶。
- 固定 A/AAAA 与多地址轮询目标在配置快照刷新时预解析，精确域名固定答复复用 RRset，简单查询复用已计算的策略匹配结果，降低高频应答中的重复解析和 CIDR 匹配成本。UDP、DNS/TCP 与 DoT 对可安全复用的简单 IN 查询缓存命中可直接应答，跳过工作线程调度；AXFR/IXFR、复杂 EDNS 查询、缓存未命中和日志队列接近满载时仍走有界工作线程池。
- 上游可使用标准 DNS（UDP，截断时回退 TCP）、DNS-over-TLS 或 DNS-over-HTTPS；加密上游均验证 TLS 证书，DoT 主机名可配置，DoH 可为每个端点指定 bootstrap IP。DoT/DoH 组可选择信任加密上游的 DNSSEC AD 验证标记：本机发送 AD 请求信号，并且只在客户端请求 AD/DO、未设置 CD 时回传上游 AD；明文上游的 AD 始终清除。该选项信任上游验证，不代表本机执行完整 DNSSEC 验签，遵循 [RFC 3655](https://www.rfc-editor.org/rfc/rfc3655.html) 和 [RFC 6840](https://www.rfc-editor.org/rfc/rfc6840.html) 的 AD 位信任与请求语义。
- DoT 上游转发会在 DNS 工作线程内复用经证书与主机名校验的 TLS 连接；每个线程最多缓存 4 条，空闲 30 秒后关闭，连接异常时自动重连并重试当前查询。
- DoH 上游转发会在 DNS 工作线程内复用经证书校验的 HTTP/TLS client；每个线程最多缓存 4 个，空闲 30 秒后关闭，并保留源 IP 绑定和 bootstrap IP 设置。
- 保存上游组前可从控制台并行测试每个端点，以随机子域检查 DNS 响应、RCODE 与延迟；也可选填业务域名并指定 A/AAAA，对照各上游的实际答案。业务域名会发送给组内每台上游；测试不会保存配置或计入运行时转发统计。DoH/DoT 测试沿用实际转发时的证书校验，结果只反映测试时刻和探测域名。
- 客户端可通过 `/dns-query` 使用 DNS-over-HTTPS，支持 RFC 8484 GET/POST；HTTPS 由同机反向代理终止，转发客户端地址后仍按递归 CIDR 策略检查。
- DNS 使用 UDP/TCP，DNS/TCP 持久连接可连续处理多个查询；可选启用客户端 DNS-over-TLS（TLS 1.2 或更新版本，符合 [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html) 与 [RFC 8310](https://www.rfc-editor.org/rfc/rfc8310.html) 的基础传输要求），由部署方提供证书和私钥，未配置时不启动 DoT 监听。DNS/TCP 与 DoT 均支持持久连接和多个连续查询；查询日志由后台批量写入，日志与统计读取会等待积压队列写完，默认保留最近 2000 条并按 100 条分页。`DNS_ALT_QUERY_LOG_LIMIT=0` 可关闭自动清理并保留完整历史；无上限会持续占用数据盘，需由部署方监控磁盘并制定备份/清理策略。进程异常退出时尚未落盘的查询日志可能丢失，不影响已保存的 DNS 配置。查询分析支持 1/6/24 小时时间窗、热门域名与客户端、响应码和拦截数；全历史保留模式会通过时间索引筛出所选窗口的数据。
- 上游转发缓存正、负响应：正答遵守响应 RR TTL，NXDOMAIN/NODATA 负答按 SOA TTL 与 SOA.MINIMUM 的较小值过期；负答必须包含 SOA，且不缓存 SERVFAIL 或无 SOA 依据的负答。同一缓存键的并发未命中会合并为一次上游请求，等待请求会收到各自的 DNS ID 和递减后的 TTL。容量最多 4096 条，缓存位于单进程内，重启后清空。
- 运行总览显示当前上游缓存条目，管理员可手动清空缓存；操作仅影响内存缓存并记入审计，不清零累计命中/未命中计数。
- 递归转发按客户端 CIDR 白名单控制；默认允许回环、RFC1918 私网和 IPv6 ULA，其他来源收到 REFUSED。此限制只作用于递归上游，已配置的权威区域仍可公开应答；可通过 `DNS_ALT_RECURSION_ALLOW_CIDRS` 收窄为实际客户端网段。
- 查询日志显示处理动作，可按当前搜索条件流式导出全部留存记录为 UTF-8 CSV；表格仍按 100 条分页。变更记录导出最近 50 条。
- 运行总览显示本机 DNS 状态、策略/上游组数量、最近请求和当前 QPS；QPS 按浏览器 5 秒轮询本机进程计数估算，进程重启后计数归零。
- DNS 数据面使用固定工作线程和有界排队，UDP 默认 64 个工作线程、256 个排队位；可用 `DNS_ALT_UDP_WORKERS` 将 UDP 查询线程数调整为 1 至 512。TCP/DoT 默认 128 个查询工作线程、128 个排队位；可用 `DNS_ALT_STREAM_WORKERS` 将 TCP/DoT 查询线程数调整为 1 至 512。UDP socket 默认请求 4 MiB 接收缓冲区，实际值受操作系统限制；运行状态和 `/metrics` 同时显示请求值与系统实际值。可设置 `DNS_ALT_UDP_RCVBUF=0` 使用系统默认值；Linux 主机可能需要管理员提高 `net.core.rmem_max` 才能达到请求值，程序不会修改系统网络参数。实际值低于请求值表示突发接收余量可能较小，不代表已发生丢包；可在压力测试前后比较 `nstat -az UdpRcvbufErrors` 的计数增量，只有计数增长时才考虑调高上限。TCP/DoT 使用异步连接管理，最多保留 1024 条客户端连接，空闲长连接不占用查询线程。运行状态和 `/metrics` 可查看连接数、工作线程、队列水位和背压。
- 提供 `/metrics` Prometheus 文本接口，导出 DNS 运行状态、已启用的 UDP/TCP/DoT 客户端传输方式、查询数、各 DNS 工作池水位、TCP/DoT 当前连接数、连接容量及超限拒绝数、背压等待次数和累计时长、查询日志队列深度和写入错误、按 UDP/TCP/DoT/DoH 区分的 DNS 服务端处理延迟直方图、上游尝试/响应/传输错误/SERVFAIL 计数、缓存命中/未命中/条目数、策略/权威区域/上游组数量和目标健康状态；不包含域名、客户端地址等高敏感或高基数标签。
- Compose 发布配置与 Podman Quadlet 显式检查本机管理 API 健康状态；Quadlet 连续检查失败时会停止容器，由 systemd 按重启策略拉起。
- 管理 API 默认仅接受回环 Host；可选设置管理员密码启用 8 小时会话。经同机 HTTPS 反向代理访问时，可将其域名加入 Host 白名单。
- 容器收到 SIGTERM 时会正常关闭 API 与 DNS 服务，便于安全停止和升级。
- 策略支持新增、编辑、启停、删除和待发布策略校验后应用到本机 DNS。
- 策略/上游组变更前自动保存配置快照，可回滚；控制台可导入/导出 JSON 配置备份。
- 默认空配置启动，不预置示例 A 记录或公共 DNS 上游。
- API/控制台默认仅绑定宿主机回环地址；DNS 默认监听本机高位端口。Linux host-network 部署可在授予低端口能力后让应用直接监听 UDP/TCP 53；Compose/桥接部署继续由宿主机将 53 映射到容器高位端口。
- GitHub Actions 覆盖 Windows、macOS、Linux 和 dnsdist/Recursor 集成验证；版本 tag 构建 amd64/arm64 GHCR 镜像、离线镜像包并创建 GitHub Release。

本版本是**单机递归转发与权威 DNS 替代品**。权威区、IPv6 客户端策略、IPv6 上游、DoT/DoH 上游、DoH 客户端入口、可选 DoT 客户端入口、周计划时间策略和受 CIDR 与 TSIG 控制的 AXFR/IXFR 已接入本机 DNS 查询链路。策略时间使用运行主机的本地时区，只在 Python DNS 运行时生效；dnsdist 预览片段不携带该调度能力。Python DNS 运行时和 dnsdist PoC 编译器的上游组均可选绑定源 IP；标准 DNS（含 TCP 回退）、DoT 和 DoH 后端会生成对应源地址配置。上游组可记录出口线路标签，转发策略会继承所选上游组的标签，便于核对策略与上游线路配置；标签本身不会选择物理网卡，实际路径仍由源 IP、操作系统路由表和回程路由决定。dnsdist 预览仍不支持时间调度、权威区域和地址池健康策略，不能直接用于生产。DNSSEC 目前仅可选择信任经 TLS 证书验证的 DoT/DoH 上游 AD 标记；不支持本机完整递归验证或权威区域签名。TSIG 目前只支持 HMAC-SHA256；IXFR 保留最近 16 个区域 serial 快照，超出范围或缺少历史时回退完整 AXFR。不支持多节点配置下发、角色/SSO 认证、外部审计和父区注册商委派管理。节点集群页明确显示未实现，不作为运行状态依据。

SOA 的 MNAME、RNAME、默认/负缓存 TTL、refresh、retry、expire 均可编辑；计时字段接受 0 至 4294967295 秒，并由权威查询、负缓存 SOA、AXFR/IXFR 与 BIND 导入导出共用。修改 SOA 设置会递增 serial，并清除该区 IXFR 历史，使旧 serial 请求安全回退完整 AXFR。

区域传送默认拒绝；启用后应使用可信从服务器的固定来源 CIDR，并配置至少 16 字节随机 TSIG 密钥。TSIG 密钥以 Base64 保存在 SQLite 和配置快照中；配置导出 JSON 会包含密钥明文，须按密码材料保护、限制访问并加密异机备份。TSIG 提供消息认证与完整性，不加密 DNS 流量；仍应在防火墙/VPN 层限制 TCP DNS 入口，不要把区域传送网段设为公网或整个办公网。

## Docker Compose 部署

在 Linux 主机安装 Docker Engine 和 Compose 插件后：

```sh
git clone https://github.com/ThinkHao/dns-alternative-prototype.git
cd dns-alternative-prototype
cp .env.example .env
```

编辑 `.env`，至少设置发布版本。要作为局域网 DNS 使用时，再设置 DNS 监听地址和宿主机端口：

```dotenv
DNS_ALT_VERSION=v1.0.134
DNS_ALT_STREAM_WORKERS=128
DNS_ALT_UDP_WORKERS=64
DNS_ALT_UDP_RCVBUF=4194304
DNS_ALT_API_PORT=8765
DNS_ALT_DNS_HOST=0.0.0.0
DNS_ALT_BIND_ADDRESS=0.0.0.0
DNS_ALT_HOST_DNS_PORT=53
```

远程管理或发布 DoH 时，再为 `.env` 增加以下变量，并配置同机 HTTPS 反向代理：

```dotenv
DNS_ALT_ADMIN_PASSWORD=请替换为至少 12 个字符的随机密码
DNS_ALT_ALLOWED_HOSTS=dns-admin.example.com
```

需要为客户端开放加密 DNS 时，可选启用 DoT。将证书目录放在仓库旁的 `certs`，确认容器内 UID 10001 能读取证书和私钥，再在 `.env` 设置容器路径；只有证书与私钥都配置后才会启动监听：

```dotenv
DNS_ALT_DOT_CERT_DIR=./certs
DNS_ALT_DOT_CERT_FILE=/certs/fullchain.pem
DNS_ALT_DOT_KEY_FILE=/certs/privkey.pem
DNS_ALT_DOT_HOST_PORT=853
```

启用时，启动命令需额外叠加 `compose.dot.yml`，它将宿主机 TCP 853 转发到容器高位端口 8853；基础配置不占用该端口。证书名称应与客户端配置的服务器域名匹配；证书轮换后重启服务。DoT 默认仍绑定 `DNS_ALT_BIND_ADDRESS`（示例为回环地址）；提供给局域网客户端前，应同时把它设为指定网卡地址、收窄递归 CIDR 并验证防火墙规则。

```sh
docker compose --env-file .env -f compose.release.yml -f compose.dot.yml up -d
```

原生运行可将 `DNS_ALT_DNS_HOST` 设为 `::` 并监听 IPv6。Linux Docker 部署可叠加 `compose.ipv6.yml` 启用 Compose 网络的 IPv6，再把 `.env` 中的 `DNS_ALT_DNS_HOST` 和 `DNS_ALT_BIND_ADDRESS` 设为 `::`。Docker 主机必须支持 IPv6；启用后应验证客户端来源地址能被容器保留，否则 IPv6 CIDR 策略无法按预期命中。[Docker Compose IPv6 网络配置](https://docs.docker.com/reference/compose-file/networks/#enable_ipv6)

拉取并启动发布镜像：

```sh
docker compose --env-file .env -f compose.release.yml up -d
```

### 离线部署

GitHub Release 提供 Linux `amd64` 和 `arm64` 镜像包及各自的 SHA256 文件。选择与目标主机 CPU 架构匹配的包，在可联网的机器下载后，通过可信通道传到部署主机；以 `amd64` 为例：

```sh
VERSION=v1.0.134
ASSET="dns-alternative-${VERSION}-linux-amd64.tar.gz"
curl -fLO "https://github.com/ThinkHao/dns-alternative-prototype/releases/download/${VERSION}/${ASSET}"
curl -fLO "https://github.com/ThinkHao/dns-alternative-prototype/releases/download/${VERSION}/${ASSET}.sha256"
sha256sum -c "${ASSET}.sha256"
docker load --input "${ASSET}"
```

使用 `arm64` 主机时，将文件名中的 `amd64` 换成 `arm64`。加载镜像后，用 `compose.offline.yml` 覆盖默认的联网拉取策略启动：

```sh
docker compose --env-file .env -f compose.release.yml -f compose.offline.yml up -d
```

Podman 用户可将 `docker load` 替换为 `podman load`；Quadlet 示例的 `Pull=missing` 会复用已加载的版本镜像。离线升级时需下载目标版本对应架构的镜像包，校验并加载后再执行上面的离线 Compose 命令；不要运行 `compose pull`。`.env` 中的 `DNS_ALT_VERSION` 或 Quadlet `Image=` 必须与镜像包版本一致。

需要双栈容器网络时，将启动命令中的 Compose 文件增加 `-f compose.ipv6.yml`。Docker Engine 的 IPv6 网络能力和主机 IPv6 路由仍需由部署环境提供。

默认管理页面只在部署主机访问：`http://127.0.0.1:8765`，API 端口也只映射到宿主机回环地址。需要远程管理时，设置至少 12 字符的 `DNS_ALT_ADMIN_PASSWORD` 和 `DNS_ALT_ALLOWED_HOSTS`，再由部署主机上的 HTTPS 反向代理转发到 `127.0.0.1:8765`；反向代理应保留浏览器的 Host 和 Origin。添加远程 Host 白名单时，应用会为会话 Cookie 设置 Secure 标志，并要求 HTTPS 来源。DoH 反向代理应把 `X-Forwarded-For` 覆盖为 `$remote_addr`；应用仅在同机 loopback 代理连接时接受此头，并将该客户端 IP 纳入递归 CIDR 检查。默认递归白名单拒绝公网客户端，需按业务网段精确配置；不要直接开放为全网递归。不要直接把未加密的 API 端口暴露到网络。DNS 监听 `0.0.0.0:53` 后，也应把 `DNS_ALT_RECURSION_ALLOW_CIDRS` 收窄为实际客户端网段，并在主机防火墙设置相同边界；公网权威区域数据不受递归白名单限制。若只是本机试用，可保留示例的 `127.0.0.1:15300`，并让两个可选认证变量保持空值。

Podman host-network 部署可使用 `deploy/systemd/dns-alternative-admin-proxy.service` 和 Caddyfile 示例提供远程管理，主机需安装 Caddy 2.11.9 或更高版本。将应用 Quadlet 中 `DNS_ALT_API_HOST` 改为 `0.0.0.0`，并通过 root-only `EnvironmentFile=/etc/dns-alternative/admin-api.env` 注入随机管理员密码和 `DNS_ALT_ALLOWED_HOSTS`；Caddy 的环境文件分别设置管理 Host 和获准客户端 CIDR。只开放 HTTPS 代理端口给获准来源，保持 8765 未开放；Caddy 的 `tls internal` 适用于私网，浏览器客户端需信任 Caddy 本地 CA。公网域名可改为 Caddy 自动签发的有效证书。先验证防火墙和来源限制，再从客户端测试登录。

首次使用请在“上游组”配置 DNS 服务器，并设为默认回退组；空配置没有默认上游时，未命中的递归查询会返回 `SERVFAIL`。权威区域需添加业务记录，并在域名注册商处配置 NS 委派和所需 glue；启用区域后，未命中客户端策略的区域查询由本机直接权威应答。客户端策略优先于权威区数据，可用于按来源网段覆盖解析结果。然后新增策略，预览并应用待发布策略。区域和固定 A 策略的变更会立即影响本机 DNS。

健康状态：

```sh
curl -fsS http://127.0.0.1:8765/api/health
docker compose -f compose.release.yml ps
```

SQLite 位于持久卷 `dns-data`。`docker compose down` 不会删除数据；不要执行 `docker compose down -v`，除非明确要销毁配置与日志。

### Prometheus 监控与告警

**deploy/prometheus/dns-alternative-alerts.yml** 提供服务不可达、UDP 监听关闭、地址池目标故障、DNS 工作队列持续拥塞/背压、P95 服务端处理延迟超过 500 ms 和查询日志写入错误告警；延迟阈值可按业务目标调整。将规则文件加入 Prometheus 的 rule_files，并配置名为 dns-alternative 的抓取任务；告警通知由 Alertmanager 的接收器负责。

    rule_files:
      - /etc/prometheus/rules/dns-alternative-alerts.yml

    scrape_configs:
      - job_name: dns-alternative
        static_configs:
          - targets: ["127.0.0.1:8765"]

示例目标要求 Prometheus 与 DNS Alternative 运行在同一主机。默认管理 API 仅绑定回环地址；若通过反向代理或其他方式远程抓取，应继续限制访问来源，不要将未加密的管理端口公开到不可信网络。

### 升级与回退

升级时先在控制台导出配置备份，再指定新版本并拉取：

```sh
# 修改 .env 中 DNS_ALT_VERSION，例如改为 v1.0.134
docker compose --env-file .env -f compose.release.yml pull
docker compose --env-file .env -f compose.release.yml up -d
```

如需回退程序版本，把 `DNS_ALT_VERSION` 改回原 tag，再执行相同的 `pull` 和 `up -d`。如果同时要恢复 DNS 配置，在控制台导入之前导出的 JSON 备份；导入前会自动保存当前快照。数据库卷与配置备份分开管理，建议把配置备份放到部署主机以外的受控位置。

## Rocky Linux / Podman Quadlet 部署

适用于安装了 Podman 5 和 systemd 的 Rocky/RHEL 主机。此配置以 systemd 管理容器，数据保存在 `/var/lib/dns-alternative`；管理页面和 DNS 默认只绑定宿主机回环地址及高位端口，不会改动系统 DNS 或防火墙。

先准备数据目录并安装 Quadlet 文件：

```sh
sudo install -d -o 10001 -g 10001 -m 0700 /var/lib/dns-alternative
sudo install -d -m 0750 /etc/dns-alternative/certs
sudo install -D -m 0644 deploy/podman/dns-alternative.container /etc/containers/systemd/dns-alternative.container
sudo systemctl daemon-reload
sudo systemctl start dns-alternative.service
```

Quadlet 的 `[Install]` 配置由 systemd generator 在启动时自动转换为 `multi-user.target` 依赖；生成的 service 不使用 `systemctl enable`。

检查服务和健康接口：

```sh
sudo systemctl status dns-alternative.service
curl -fsS http://127.0.0.1:8765/api/health
dig @127.0.0.1 -p 15300 example.com
```

容器默认以非 root 用户监听高位端口 `15300`。若只供宿主机使用标准 DNS 端口 `53`，可启用默认 Quadlet 的两条回环映射：`127.0.0.1:53:15300/udp` 和 `127.0.0.1:53:15300/tcp`。Rocky/RHEL 局域网部署请使用 `deploy/podman/dns-alternative-host-network.container` 变体：它让应用直接绑定主机 53，并由 firewalld 的 INPUT 规则过滤来源。桥接模式的 `PublishPort=` 在部分 Podman 系统上会绕过 firewalld，不能用它作为 LAN 来源控制。

升级前先导出配置备份。在仓库目录使用 `deploy/podman/upgrade_image.py`：在线时会从 GHCR 准备新旧镜像；网络受限时可用 `--offline-archive` 校验并导入随 Release 提供的压缩镜像包。工具备好镜像后备份 Quadlet、重启服务，并等待管理 API 和 DNS 的 UDP/TCP `A` 查询都通过；检查超时会自动恢复原镜像并再次验证。需要安装 Python 3、Podman、systemd 和 `dig`（Rocky/RHEL 的 `bind-utils`）；进程重启期间 DNS 可能短暂中断。探测域名必须能通过当前 DNS 上游解析，也可以用 `--probe-name` 指定已知可解析的内部域名：

```sh
sudo python3 deploy/podman/upgrade_image.py \
  --image ghcr.io/thinkhao/dns-alternative-prototype:v1.0.134 \
  --dns-address 192.0.2.53 \
  --probe-name example.com
```

离线升级时，将同一 Release 的 amd64 或 arm64 镜像包和 `.sha256` 文件一起传到主机；工具会校验文件名、SHA256、镜像 tag 和 CPU 架构，再导入并执行相同的就绪检查与回滚流程：

```sh
sudo python3 deploy/podman/upgrade_image.py \
  --image ghcr.io/thinkhao/dns-alternative-prototype:v1.0.134 \
  --offline-archive ./dns-alternative-v1.0.134-linux-amd64.tar.gz \
  --dns-address 192.0.2.53 \
  --probe-name example.com
```

工具会在 `/var/lib/dns-alternative/deploy-backups/quadlet` 保留升级前的 Quadlet。升级失败时会自动恢复原镜像；如需人工回退，可把 Quadlet 的 `Image=` 改回原 tag，执行 `systemctl daemon-reload` 与 `systemctl restart dns-alternative.service`，再用 UDP/TCP DNS 查询确认恢复。数据库和配置数据目录不会被升级工具改动。

临时停止服务不会删除配置。若要移除服务并取消开机启动，先停止服务，再移除 Quadlet 文件并重载 systemd；`/var/lib/dns-alternative` 数据目录会保留：

```sh
sudo systemctl stop dns-alternative.service
sudo rm /etc/containers/systemd/dns-alternative.container
sudo systemctl daemon-reload
```

Rocky Linux 9.5 / Podman 5.2.2 实测中，桥接模式的 `PublishPort=` 会让客户端访问端口，即使 firewalld 未开放对应端口。因此 LAN DNS 必须使用 host-network 变体。安装该变体前停止默认服务并备份原 Quadlet，再将变体安装为 `/etc/containers/systemd/dns-alternative.container`；编辑 `DNS_ALT_DNS_HOST` 为服务网卡地址、将 `DNS_ALT_RECURSION_ALLOW_CIDRS` 收窄到获准客户端，并只为相同来源添加 firewalld TCP/UDP 53 规则：

```sh
sudo systemctl stop dns-alternative.service
sudo cp -a /etc/containers/systemd/dns-alternative.container "/etc/containers/systemd/dns-alternative.container.backup.$(date +%Y%m%d%H%M%S)"
sudo install -m 0644 deploy/podman/dns-alternative-host-network.container /etc/containers/systemd/dns-alternative.container
# 编辑上述文件中的 DNS_ALT_DNS_HOST 和 DNS_ALT_RECURSION_ALLOW_CIDRS
sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="192.0.2.10/32" port port="53" protocol="udp" accept'
sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="192.0.2.10/32" port port="53" protocol="tcp" accept'
sudo firewall-cmd --reload
sudo systemctl daemon-reload
sudo systemctl start dns-alternative.service
```

把示例 CIDR 替换为服务器实际观察到的客户端来源；若网关做了 NAT，该来源可能代表网关后的整批客户端。host-network 单元只给容器 `CAP_NET_BIND_SERVICE` 以绑定 53，管理 API 固定绑定回环，不使用 `PublishPort=`。需从获准客户端验证 UDP/TCP 查询和拒绝来源；mihomo 等 DNS 接管会影响客户端测试结果。

### dnsdist 前端接管局域网 53 端口

需要 dnsdist 处理标准端口入口、并把真实客户端源地址传给本机 Python DNS 后端时，可使用仓库中的 dnsdist 前端单元和 host-network 后端 Quadlet。该模式仍由 Python 运行时执行 DNS 策略；dnsdist 负责 53 端口监听、PROXY v2 源地址传递和后端探活。已在 Rocky Linux 9.5、Podman 5.2.2、dnsdist 2.1.4 验证。切换时会短暂重启 DNS 服务；先确认维护窗口和现有 UDP/TCP 53 流量。

先备份现有 Quadlet，并准备 dnsdist 2.1.x。确认没有其他 DNS 服务占用目标地址的 53 端口；不要停止或接管由其他应用管理的 dnsdist 服务。将后端 Quadlet 安装到系统目录，并把 `Image=` 改成要部署的发布 tag 或 digest。`DNS_ALT_RECURSION_ALLOW_CIDRS` 必须包含获准客户端网段和服务器自身接口地址；管理 API 仍只监听回环：

```sh
sudo cp -a /etc/containers/systemd/dns-alternative.container \
  "/etc/containers/systemd/dns-alternative.container.backup.$(date +%Y%m%d%H%M%S)"
sudo install -D -m 0644 deploy/podman/dns-alternative-dnsdist-backend.container \
  /etc/containers/systemd/dns-alternative.container
sudoedit /etc/containers/systemd/dns-alternative.container
```

使用目标服务网卡的明确 IPv4 或 IPv6 地址生成 dnsdist listener。为每个允许访问的客户端网络重复 `--client-cidr`；该 ACL 应与后端递归白名单及 firewalld TCP/UDP 53 入站规则一致：

```sh
python3 deploy/dnsdist/render_frontend_config.py \
  --listen-address 192.0.2.53 \
  --client-cidr 192.0.2.0/24 \
  --output /tmp/dns-alternative-53.conf
sudo install -D -m 0644 deploy/dnsdist/dns-alternative-dnsdist.service \
  /etc/systemd/system/dns-alternative-dnsdist.service
sudo systemctl daemon-reload
```

切换顺序先让应用从 53 移到回环 `15300`，再用事务部署器启动 dnsdist 接管 53。部署器先做配置语法检查、原子替换并备份旧配置，再探测 UDP/TCP；失败时自动恢复旧配置和服务状态。首次切换失败时，应用 Quadlet 仍需按下方步骤人工回退：

```sh
sudo systemctl restart dns-alternative.service
sudo python3 deploy/dnsdist/apply_frontend.py /tmp/dns-alternative-53.conf \
  --probe-address 192.0.2.53 --probe-name example.com
sudo systemctl enable dns-alternative-dnsdist.service
sudo ss -lunpt | grep ':53'
dig @192.0.2.53 example.com A
dig +tcp @192.0.2.53 example.com A
```

如需手动回退，先停止 dnsdist，再还原切换前的 Quadlet 并重启应用；原 direct-bind 部署会重新接管 53。恢复旧 Quadlet 后不要保留启用的前端服务：

```sh
sudo systemctl disable --now dns-alternative-dnsdist.service
sudo cp -a /etc/containers/systemd/dns-alternative.container.backup.TIMESTAMP \
  /etc/containers/systemd/dns-alternative.container
sudo systemctl daemon-reload
sudo systemctl restart dns-alternative.service
```

dnsdist 前端配置和服务单元分别保存在 `/etc/dnsdist/dns-alternative-53.conf` 与 `/etc/systemd/system/dns-alternative-dnsdist.service`。自动回退覆盖 dnsdist 配置及该服务；应用 Quadlet 的首次迁移失败仍应按上面的手动步骤恢复。坏后端自动回退已在 Rocky 测试机的隔离 `127.0.0.1:5301` 实例验证，恢复后的 UDP/TCP 查询成功；生产 53 和候选 5300 未被该测试改动。

### 安全验证 dnsdist 候选配置

控制台“下载隔离候选配置”只生成绑定 `127.0.0.1:5300`、ACL 限定回环地址的候选文件。下面的部署器会先运行 `dnsdist --check-config`，备份旧候选文件后再原子替换；随后只启动独立的候选 systemd 单元并查询 `a.root-servers.net A`，最多等待 60 秒以覆盖进程启动时间。语法、启动或查询失败时会恢复旧文件和服务状态。它不会修改 DNS Alternative 的主服务、53 端口或 Mihomo。

先在有 dnsdist、systemd 和 `dig` 的 Linux 测试机安装候选单元；不要启用该单元的开机启动：

```sh
sudo install -D -m 0644 deploy/dnsdist/dns-alternative-dnsdist-candidate.service /etc/systemd/system/dns-alternative-dnsdist-candidate.service
sudo systemctl daemon-reload
```

然后把控制台下载的候选文件传到测试机，执行：

```sh
sudo python3 deploy/dnsdist/apply_candidate.py dnsdist-local-poc.conf
sudo systemctl status dns-alternative-dnsdist-candidate.service
dig @127.0.0.1 -p 5300 a.root-servers.net A
```

部署器只接受固定回环 listener/ACL，并拒绝候选中的额外 Lua 指令。候选配置仍不会覆盖本地权威区、时间/到期策略或轮询健康检查；它用于隔离引擎验证，不是主服务的升级步骤。测试完成后可停止候选实例：

```sh
sudo systemctl stop dns-alternative-dnsdist-candidate.service
```

### 从源码本机构建

开发或离线部署可用仓库自带的 `docker-compose.yml` 构建源码：

```sh
docker compose up --build -d
```

默认仅本机监听。`.env` 里的端口变量可调整 DNS 宿主机映射；DNS 容器内端口固定为 15300。

## Windows / macOS 原生运行

需要 Python 3.11 或更高版本。

Windows PowerShell：

```powershell
.\run.ps1
```

macOS / Linux：

```sh
sh ./run.sh
```

首次运行会创建 `.venv` 并安装依赖；之后直接复用该环境，只有 `requirements.txt` 变化时才重新安装。

控制台为 `http://127.0.0.1:8765`，DNS 默认监听 `127.0.0.1:15300` 的 UDP/TCP。原生运行的 SQLite 默认保存在仓库父目录下的 `work/dns-alternative-prototype.sqlite3`。可用 `DNS_ALT_API_PORT`、`DNS_ALT_DNS_HOST`、`DNS_ALT_DNS_PORT`、`DNS_ALT_DB_PATH`、`DNS_ALT_RECURSION_ALLOW_CIDRS`、`DNS_ALT_QUERY_LOG_LIMIT`、`DNS_ALT_UDP_WORKERS`、`DNS_ALT_STREAM_WORKERS` 和 `DNS_ALT_UDP_RCVBUF` 配置。UDP 查询线程默认 64 个，可配置 1 至 512；遇到上游慢响应时，可结合 `/metrics` 中的 worker 派发等待和上游耗时调节。UDP 接收缓冲请求默认 4194304 字节，范围为 0 至 67108864；0 表示使用系统默认值，实际可用值可能受 Linux `net.core.rmem_max` 限制并可从 API 运行状态或 Prometheus 指标查看。流式 DNS 查询线程默认 128 个，取值范围 1 至 512，TCP 与 DoT 共用此值；修改后需重启服务，建议结合目标机 CPU 和实测延迟调优。日志上限默认 2000；设为 `0` 表示不自动清理。`DNS_ALT_DNS_PROXY_PROTOCOL=true` 可启用 dnsdist 后端 PROXY v2 接收；启用时 DNS 运行时只允许绑定 `127.0.0.1` 或 `::1`。客户端查询必须携带有效 PROXY v2 PROXY 头；来自回环来源的 PROXY v2 LOCAL 头仅用于健康检查，源 IP 记为回环地址。原生运行可配置端口 53，但操作系统必须允许当前进程绑定低端口；默认仍使用高位端口。

## 配置接口

管理 API 只接受本机 Host：

- `GET /api/state`：策略、上游、日志、审计和最近快照。
- `GET /api/logs?q=example.com&page=1`：检索留存的 DNS 查询日志，按 100 条分页；`retained_limit` 返回配置上限，`0` 表示无上限。
- `GET /api/logs/export?q=example.com`：流式导出所有匹配的留存查询日志 CSV；省略 `q` 时导出全部留存记录。
- `GET /api/analytics?hours=1|6|24`：按所选时间窗汇总留存日志中的查询量、热门域名/客户端、响应码及拦截数；无上限模式仍保留并统计全量记录数，窗口聚合通过时间索引筛选。
- `GET /api/health`：API 与 DNS 运行时状态；DNS 未启动时返回 HTTP 503。
- `POST /api/cache/clear`：清空本机 DNS 运行时的上游响应缓存并写入审计事件；累计命中/未命中计数保留。
- `GET /metrics`：Prometheus 0.0.4 文本格式的低基数运行指标。
- `GET /api/config/export`、`POST /api/config/import`：导出/导入 `dns-local-config/v1` 配置。
- `POST /api/blocklists/preview`、`POST /api/blocklists`：校验并导入/替换本地威胁域名清单；来源同名时整库替换，域名库状态和内容会进入回滚快照及配置备份。
- `POST /api/blocklists/{id}/enable|disable|delete`：启停或删除威胁域名库。
- `POST /api/policies`、`PUT /api/policies/{id}`：新增或编辑策略。
- `POST /api/policies/{id}/enable|disable|delete`：启停或删除策略。
- `POST /api/zones`：创建权威区域，可选提供 SOA 主名称服务器、负责人名称和传送授权 CIDR。
- `POST /api/zones/import`：导入包含 SOA/NS 的 BIND 区域文件（最大 1 MB）；仅接受当前支持的六类记录。
- `GET /api/zones/{id}/export`：导出 BIND 区域文件。
- `PUT /api/zones/{id}`：更新 SOA 的 MNAME、RNAME、默认/负缓存 TTL 与 refresh/retry/expire 计时参数；实际变更递增 serial，清除 IXFR 历史并使旧 serial 回退完整 AXFR。
- `PUT /api/zones/{id}/transfer-settings`：配置 AXFR/IXFR 来源 CIDR 与 TSIG HMAC-SHA256 key；两项授权同时满足才允许传送。更换 key 时提供 Base64 密钥；密钥留空保留原值，清空 key 名可删除。
- `PUT /api/zones/{id}/transfer-acl`：兼容旧接口，只配置来源 CIDR；留空时拒绝所有区域传送。若该区域启用 TSIG，旧接口不会更改 TSIG 设置。
- `POST /api/zones/{id}/records`：新增权威记录；`PUT /api/zones/{id}/records/{record_id}` 编辑记录；`POST /api/zones/{id}/records/{record_id}/delete` 删除记录。新增和编辑均校验区域内名称、记录值和类型冲突；内容变更会备份区域快照并递增 SOA serial，相同内容的重复保存不会递增 serial。
- `POST /api/zones/{id}/enable|disable|delete`：启停或删除权威区域。
- `POST /api/upstreams`、`POST /api/upstreams/{name}/delete`：维护上游组。
- `POST /api/upstreams/test`：不保存配置，向组内所有上游发送相同的 7 个随机子域查询以避开缓存，返回有效 DNS 响应次数、RCODE 和中位/最慢延迟；多上游时还比较 Answer、Authority、Additional、AA/AD/TC/RA 标志（忽略 TTL），展示差异或不可比样本。可附加 `test_domain` 与 `test_type`（仅 A/AAAA）比较指定业务域名；发现随机探测或业务答案不一致时，控制台禁用自动测速排序，并解释 NXDOMAIN 与 NOERROR/NODATA 的区别、提示用实际业务域名复核。手动测试不计入运行时转发统计。NOERROR（含 NODATA）和 NXDOMAIN 均视为有效响应。
- `POST /api/preview`：结构校验、JSON 与 dnsdist 配置预览。
- `POST /api/apply`：校验并把待发布策略应用到本机 DNS。
- `POST /api/rollback`：恢复指定快照，提交 `{ "revision_id": 1 }`。

**边界：** `/api/apply` 仅更新本机策略；不会向其他服务器或 dnsdist 进程下发配置。权威记录由本机 DNS 进程读取。认证为单管理员密码和进程内 8 小时会话，不含用户管理、角色权限、SSO 或登录审计；重启服务会使会话失效。Docker Compose 管理端口默认只映射到 `127.0.0.1`。

## 多节点配置发布

`deploy/cluster/sync_nodes.py` 可把主节点导出的 `dns-local-config/v1` 配置发布到独立 DNS 节点。每个节点保留自己的数据库并独立提供 DNS 查询；此工具只同步策略、上游组、权威区域和威胁域名库，不同步查询日志、运行状态或用户会话。控制台集群管理页、节点发现和持续心跳仍未实现。

节点清单只保存名称、HTTPS 管理 URL 和密码环境变量名，不保存密码：

```json
[
  {"name":"edge-a","url":"https://dns-a.example.net","password_env":"DNS_EDGE_A_ADMIN_PASSWORD"},
  {"name":"edge-b","url":"https://dns-b.example.net","password_env":"DNS_EDGE_B_ADMIN_PASSWORD"}
]
```

从主节点控制台导出配置到受保护的本地文件，并由凭据管理器注入各节点密码环境变量后，先运行默认预检，再显式发布：

```sh
# DNS_EDGE_A_ADMIN_PASSWORD / DNS_EDGE_B_ADMIN_PASSWORD 由安全凭据管理器注入
python deploy/cluster/sync_nodes.py --config deploy/cluster/config-export.json --nodes deploy/cluster/nodes.json
python deploy/cluster/sync_nodes.py --config deploy/cluster/config-export.json --nodes deploy/cluster/nodes.json --apply
```

发布前会检查全部目标节点的 DNS 健康状态、应用版本、登录权限和现有配置；任何预检失败都会在写入前停止。发布按节点顺序执行导入、回读比对和健康检查；中途失败时按相反顺序恢复本次已触及节点的原配置，并报告回滚失败节点。回滚快照保存在发布进程内存中，建议同时保留独立配置备份。配置导出可能含 TSIG 密钥，必须按敏感凭据保护，勿提交到版本库。

每个目标都需启用管理员密码与 HTTPS 反向代理，并将管理域名加入 `DNS_ALT_ALLOWED_HOSTS`；代理需保留原 Host 和 Origin。内网 CA 可通过 `--ca-bundle <CA文件>` 指定，仍会校验证书。默认不使用 `HTTP(S)_PROXY` 环境变量；需要通过代理连接时再显式加 `--use-env-proxy`。节点 URL 必须指向 API 根路径，HTTP 仅允许通过 `--allow-loopback-http` 开启的本机自动化测试。

## 在线威胁情报拉取

`deploy/feeds/update_feeds.py` 支持多个 UTF-8 纯文本域名/hosts 清单；源 URL 和目标节点默认都要求 HTTPS、校验证书且不跟随重定向。清单示例：

```json
{
  "schema_version": "dns-threat-feeds/v1",
  "feeds": [
    {"name":"vendor-feed","url":"https://intel.example.net/domains.txt","match_mode":"suffix","client_networks":["192.168.0.0/16"],"priority":700,"status":"启用"}
  ]
}
```

密码由凭据管理器注入环境变量。默认命令只拉取并预览；全部源通过解析、目标 API 预览和 50000 域名总量检查后，加 `--apply` 才会发布。每个来源按名称替换，清单中未列出的现有来源会保留；发布后回读校验，失败时恢复发布前完整配置。为了保证自动回滚，若当前配置快照超出节点 API 的 1 MiB 导入上限，命令会在写入前拒绝发布。清单最多 64 KiB，源文件单个最多 1 MB；URL 不支持凭据和查询串；应用不会内置定时器，更新周期需由运维方用 Cron 或 systemd timer 调度。

```sh
# DNS_ALT_ADMIN_PASSWORD 由安全凭据管理器注入
python deploy/feeds/update_feeds.py --manifest deploy/feeds/feeds.json --node-url https://dns.example.net --password-env DNS_ALT_ADMIN_PASSWORD
python deploy/feeds/update_feeds.py --manifest deploy/feeds/feeds.json --node-url https://dns.example.net --password-env DNS_ALT_ADMIN_PASSWORD --apply
```

## 验证和发布

本机端到端检查（会启动临时 IPv4/IPv6 loopback DNS 和 mock 上游，不访问公网 DNS）：

```sh
python -m pip install -r requirements.txt
python verify_mvp.py
python verify_cluster_sync.py
python verify_feed_sync.py
python verify_cluster_sync.py --live
```

dnsdist/PowerDNS Recursor 引擎隔离验证由 `verify_dnsdist.py --recursor pdns_recursor` 执行。GitHub Actions 的 `platform-ci.yml` 在 Windows/macOS/Linux 的 Python 3.11 和 3.13 矩阵运行端到端检查，并构建 Compose 镜像；Linux 会分别验证宿主机映射到 53 的 UDP/TCP 查询，以及非 root 容器通过 `NET_BIND_SERVICE` 在 host 网络直接绑定 53。dnsdist/Recursor job 验证实际查询及后端故障恢复。

在隔离测试实例测量并发 UDP/TCP 数据面时，可运行：

每条 JSON 结果都会带 `client_cpu`：客户端 CPU 时间、采样耗时和平均使用的 CPU 核数。该采样包含预热和连接建立，不包含服务端指标抓取，可用于判断压测客户端是否先成为瓶颈；`duration_seconds` 仍只统计正式查询阶段。

```sh
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol both --queries 1000 --concurrency 16 --warmup 12 --name example.com --type A

# 比较 TCP 每条查询新建连接与每个 worker 复用连接
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol tcp --tcp-connection new --queries 1000 --concurrency 16 --warmup 12 --name example.com --type A
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol tcp --tcp-connection reuse --queries 1000 --concurrency 16 --warmup 12 --name example.com --type A
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol udp --udp-engine threaded --udp-socket new --queries 1000 --concurrency 16 --warmup 12 --name example.com --type A
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol udp --udp-engine threaded --udp-socket reuse --queries 1000 --concurrency 16 --warmup 12 --name example.com --type A

# UDP 基准默认使用 asyncio，在一个 UDP socket 上保持多个查询同时在途
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol udp --queries 100000 --concurrency 128 --warmup 128 --timeout 5 --name example.com --type A --metrics-url http://127.0.0.1:8765/metrics

# 冷路径近似测试：使用受控测试域名下的随机唯一子域名
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol udp --queries 1000 --concurrency 32 --warmup 0 --timeout 5 --name example.com --type A --unique-names --metrics-url http://127.0.0.1:8765/metrics

# 模拟常见 EDNS0 客户端（空 OPT，UDP payload 1232）
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol both --queries 1000 --concurrency 16 --warmup 12 --name example.com --type A --edns

# 使用受控测试域名下的随机唯一子域名减少缓存命中
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol both --queries 100 --concurrency 8 --warmup 1 --name example.com --type A --unique-names

# 同时采集服务端指标（例如在 DNS Alternative 主机本地运行）
python benchmark_dns.py --server 127.0.0.1 --port 53 --protocol both --queries 100 --concurrency 8 --warmup 1 --name example.com --type A --metrics-url http://127.0.0.1:8765/metrics

# HTTPS 指标使用自签证书时，只为本次采集指定 CA 文件，不安装到系统信任库
python benchmark_dns.py --server 172.20.19.113 --port 53 --protocol udp --queries 100 --concurrency 8 --warmup 1 --name example.com --type A --metrics-url https://172.20.19.113/metrics --metrics-ca ./admin-ca.pem

# 临时测试且保持证书未受信任时，可仅对指标请求跳过证书和主机名校验
python benchmark_dns.py --server 172.20.19.113 --port 53 --protocol udp --queries 100 --concurrency 8 --warmup 1 --name example.com --type A --metrics-url https://172.20.19.113/metrics --metrics-insecure
```

在 Rocky/Podman 测试机上对容器内 Python DNS runtime 后端做并发基准，使用 `deploy/podman/isolated_benchmark.py`。默认直接模式不经过 dnsdist，用于比较应用后端版本；完整入口测量见下方 `--full-path` 模式。工具以 SQLite 在线备份创建独立数据库，使用同一应用镜像启动副本；默认只绑定回环地址，也可将 DNS 绑定到显式指定的私有测试网卡地址。API 始终只监听回环，且不会接管或访问正式 53 端口。完成后自动删除容器和临时数据。需要 root、Podman，以及仓库中的 `benchmark_dns.py`：

同机容器模式的每条结果会同时报告 `client_cpu.average_cores`、客户端 CPU 配额和配额使用比例。配额使用比例接近 `1.0` 时，压测客户端可能限制测得的吞吐；外部客户端模式则使用 `benchmark_dns.py` 报告的进程 CPU 用量。

压测副本默认使用 64 个 UDP worker 和 128 个 TCP/DoT worker。可通过 `--udp-workers`、`--stream-workers` 在 1–512 范围内设置；启动元数据会回读实际 worker 数。每次运行只测试一组配置，重复运行即可对比 worker 数量。

```sh
sudo python3 deploy/podman/isolated_benchmark.py \
  --queries 20000 --warmup 128 \
  --concurrency 8 --concurrency 32 \
  --server-cpus 1.5 --client-cpus 1.5 \
  --udp-workers 8 --stream-workers 8
```

默认只测热查询；可用 `--cold-queries 1000 --cold-concurrency 8` 增加冷查询样本，这会向配置的上游发送唯一测试域名。若要把 DNS runtime 与公网递归网络分开测量，可启用本地受控 mock 上游。工具只改写临时 SQLite 副本中的上游组，使用本机回环 UDP 响应器；正式数据库和正式服务不变。普通基础名称返回 30 秒 TTL，`bench-*` 唯一名称返回 0 TTL，便于测出稳定热缓存和冷查询结果。

以下命令让同一次运行先测固定名称热缓存，再测 15% 唯一名称 / 85% 预热名称的混合负载；使用 10 ms mock 上游延迟，唯一名称不会访问公网 DNS：

```sh
sudo python3 deploy/podman/isolated_benchmark.py \
  --mock-upstream-delay-ms 10 --mixed-unique-percent 15 \
  --queries 20000 --warmup 128 \
  --concurrency 8 --concurrency 32 \
  --server-cpus 2 --client-cpus 1
```

`benchmark_dns.py` 采集服务器 `/metrics` 时，会在 `server_metrics.counter_deltas.cache_hit_ratio_percent` 报告实测缓存命中率；计算包含预热及并发请求，结果还会受测试期间其他客户端影响。

要单独测 0% 缓存命中率的冷查询，可运行 `--mock-upstream-delay-ms 10 --cold-queries 2000 --cold-concurrency 32`，并省略 `--mixed-unique-percent`。对照不同 DNS 版本时保持服务器与客户端 CPU 配额、内存、worker 数、协议、并发、查询总量、mock 延迟和运行时版本一致；至少重复三轮并比较中位数。若客户端 CPU 配额使用比例接近 1.0，或服务器资源配置不同，该轮结果不能用于直接归因产品差异。不要对承载真实客户端的正式 53 端口运行压力测试：查询日志有留存上限，压测可能轮换掉较早日志。

可用 `--synthetic-blocklist-domains 0|50000` 在隔离 SQLite 副本里清空或替换威胁域名库，最多 50,000 条、每来源不超过 20,000 条；该选项必须同时使用 `--mock-upstream-delay-ms`，避免唯一名称误发往真实递归上游。启用后测量请求均使用唯一名称，并在启动时记录首个查询耗时和容器内存。默认 `--name example.com` 用于测规则未命中路径；要测后缀命中，可将名称设为 `rule-49999.capacity.invalid`。例如：

```sh
sudo python3 deploy/podman/isolated_benchmark.py \
  --synthetic-blocklist-domains 50000 --mock-upstream-delay-ms 0 \
  --queries 20000 --warmup 128 --concurrency 32 \
  --server-cpus 2.5 --client-cpus 1.5
```

同一参数下分别运行 `--synthetic-blocklist-domains 0`、`50000` 未命中和 `50000 --name rule-49999.capacity.invalid` 命中场景；每种至少重复三轮并比较中位吞吐、P95、首查耗时和内存占用。

如需测完整入口链路，可在服务器启动隔离的 dnsdist + PROXY v2 + DNS runtime 副本。客户端网段必须使用服务器实际看到的来源地址；前端 ACL 和后端递归白名单都会使用这些网段：

```sh
sudo python3 deploy/podman/isolated_benchmark.py \
  --full-path --dns-host "$SERVER_IP" --dns-port 15354 --backend-port 15355 \
  --api-port 18766 --server-cpus 2.5 --client-cidr "$CLIENT_CIDR" \
  --wait-for-external-client
```

此模式的 dnsdist 以系统 `dnsdist` 用户运行，监听指定内网地址的高位端口；runtime 只监听回环后端端口。工具不修改防火墙。请在现有防火墙中仅允许测试客户端访问该高位 DNS 端口，并通过回环 SSH 隧道读取隔离 API：

```sh
ssh -N -L 28766:127.0.0.1:18766 root@"$SERVER_IP"
python benchmark_dns.py --server "$SERVER_IP" --port 15354 --protocol both \
  --queries 20000 --warmup 128 --concurrency 8 --udp-engine asyncio \
  --tcp-connection reuse --metrics-url http://127.0.0.1:28766/metrics
```

客户端完成后，在服务器压测进程中按回车，脚本会停止隔离 dnsdist、删除副本和临时数据库。`--server-cpus` 限制 DNS runtime 容器；dnsdist 不单独限制 CPU，使用测试机默认 CPU 资源。

完整链路模式会为隔离 dnsdist 临时启用 `/metrics`，只监听回环地址并限制为回环 ACL；每个热/冷压测窗口会额外输出 dnsdist 查询计数、延迟均值与 P95 桶上界（不是精确分位数）、上游查询增量，以及压测结束时的上游状态/时延和 outstanding 数。该窗口覆盖同次运行里的 UDP 与 TCP，并可能包含 dnsdist 定期健康检查；服务正式配置不会开启此指标端点。

如需只测 Python runtime（不经过 dnsdist），可用下面的直接模式：

```sh
sudo python3 deploy/podman/isolated_benchmark.py \
  --dns-host "$SERVER_IP" --wait-for-external-client
```

`--dns-host` 只能指定本机回环或 RFC1918 私有 IPv4；API 始终只监听回环。外部测试时只在受控的内网测试环境运行，并由现有防火墙限制 DNS 高位端口的来源地址；此工具不会修改防火墙。客户端直接访问 `$SERVER_IP:15354`，API 指标通过本机 SSH 隧道读取：

```sh
ssh -N -L 28765:127.0.0.1:18765 root@"$SERVER_IP"
python benchmark_dns.py --server "$SERVER_IP" --port 15354 --protocol both \
  --queries 20000 --warmup 128 --concurrency 8 --udp-engine asyncio \
  --tcp-connection reuse --metrics-url http://127.0.0.1:28765/metrics
```

客户端完成后，在服务器的压测进程中按回车，脚本会删除副本和临时数据库。

`--udp-engine` 默认使用 `auto`，所有并发级别均选择 `asyncio`；可以用 `--udp-engine threaded` 显式切换到线程客户端。实测 asyncio 在 Windows 本机 16 并发、5,000 次查询中比 threaded 新 socket 吞吐高约 90%，比 threaded 复用 socket 高约 33%，P95 也更低。asyncio 使用一个共享 UDP socket，并发维护最多 `--concurrency` 个在途请求，仅作用于 UDP；`--udp-socket` 只用于 threaded 引擎。DNS transaction ID 为 16-bit，因此 asyncio 模式并发上限为 65,535。建议从 32–128 并发逐步增加；容量结果必须确认 `errors` 为空，并结合服务端 handler、worker、缓存与队列指标。高并发压测也会受客户端 CPU 和 socket 收包能力限制，客户端出现超时不能据此判定服务端容量。

脚本逐协议输出 JSON，包括成功数、RCODE、QPS、P50/P95/P99 和最大延迟。`--metrics-url` 可在同一结果中附加 DNS 查询、handler、worker 调度、上游等待直方图增量、上游结果计数、缓存计数及队列水位；采集请求直接访问该 URL，不使用系统代理设置。worker 调度指标只统计进入 worker 池的查询；UDP、DNS/TCP 与 DoT 的直接缓存命中会被排除。HTTPS 默认使用系统证书信任校验；遇到自签证书时，`--metrics-ca` 可仅为本次采集追加指定 CA，系统信任库不变，主机名仍须与证书匹配。仅在临时测试且接受中间人风险时，`--metrics-insecure` 可只对指标请求跳过证书和主机名校验，不能与 `--metrics-ca` 同时使用。服务端指标窗口包含预热请求，也可能包含同时发生的其他客户端流量；均值由 Prometheus 直方图 sum/count 增量计算；P95 是桶上界，不是精确分位数，worker 调度计数在复用 TCP 时也不等于 DNS 查询数。`--edns` 会附加一个无选项的 EDNS0 OPT 记录和 1232 字节 payload，用于测量常见 EDNS 客户端路径。TCP 的 `--tcp-connection new` 会将每次建连时间计入查询延迟；`reuse` 会由每个 worker 并行建立并复用一条连接，准备阶段的建连与预热不计入查询耗时，避免串行预建连接造成空闲等待。UDP 的 `--udp-socket new` 每次查询创建 socket，`reuse` 则由每个 worker 复用一个 UDP socket。对照 `new` 与 `reuse` 可估计客户端连接或 socket 创建的影响，服务端仍按真实链路处理请求。上游耗时按传输类型聚合，不带域名、客户端或上游地址标签。`--unique-names` 为每个请求生成不同的随机子域名，减少缓存命中，用于近似观察上游未命中路径。示例中的 `example.com` 应替换为你控制的测试域名；请求会进入真实 DNS 链路并写入查询日志，确认测试范围后再限制请求量，只在测试实例运行。

当前正式版为 [v1.0.134](https://github.com/ThinkHao/dns-alternative-prototype/releases/tag/v1.0.134)，GHCR 镜像 `ghcr.io/thinkhao/dns-alternative-prototype:v1.0.134` 由发布工作流构建并推送 `linux/amd64`、`linux/arm64` 镜像；GitHub Release 同时附带两种架构的压缩离线镜像及 SHA256 校验文件，工作流会在上传前回载镜像并核对架构。`compose.offline.yml` 可让已导入的镜像在无网络时直接启动。发布前候选可推送 `candidate-*` 标签或从 GitHub Actions 手动运行 `Build DNS Alternative candidate`：通过运行时、dnsdist 和 UDP/TCP 53 检查后，生成带提交与运行编号的 amd64/arm64 GHCR 镜像，并回拉 amd64 工件再次验证；候选不会覆盖 `latest` 或创建正式 Release。Actions 摘要会记录镜像地址和 digest，部署时应固定使用该 digest；同时保留 14 天 amd64 候选离线镜像包及 SHA256 文件，供预发布验证。arm64 已通过多架构镜像构建验证，尚无 arm64 设备的实机运行验证。GHCR 的公开容器包允许匿名拉取；若在包设置中改为私有，部署主机需先登录 GHCR。[GitHub Packages 权限与公开镜像说明](https://docs.github.com/en/packages/learn-github-packages/about-permissions)

## 性能与易用性改进记录

### 已完成的改进

- DNS 热路径建立精确域名、后缀和客户端网段索引，复用固定答复模板与策略匹配结果，缓存未命中时避免重复匹配；安全的缓存命中可直接答复，减少工作线程调度。详情见 [v1.0.126](RELEASE_NOTES_1.0.126.md)、[v1.0.128](RELEASE_NOTES_1.0.128.md)、[v1.0.131](RELEASE_NOTES_1.0.131.md)；上游 DoT/DoH 连接复用、后台批量写查询日志和可调有界 worker 也已纳入运行时。
- 控制台登出流程处理会话过期、请求超时和迟到的旧状态响应，避免退出后重新弹登录框或恢复已清除的状态，见 [v1.0.92](RELEASE_NOTES_1.0.92.md)。
- 查询日志、审计记录、页面时钟和会话时间统一按北京时间显示，修复日志比实际时间慢 8 小时的问题，见 [v1.0.121](RELEASE_NOTES_1.0.121.md)。管理总览在 API 不可用时明确显示连接状态，不把样例数据冒充实时运行数据。
- 解析策略表单明确区分精确域名与 `*.` 子域匹配，并注明通配规则不覆盖根域，减少策略范围配置错误。

### 商业同档性能与 50,000 条规则验证（2026-12-14）

Infoblox BloxOne Small Branch 公开参考为 4 核、8 GB，0% 缓存命中约 160 QPS、85% 命中约 681 QPS、100% 命中约 1,600 QPS。测试机为 4 vCPU、7.5 GiB 的 QEMU 虚拟机，核心数和内存接近，CPU 型号、频率和虚拟化环境不同；因此这里只作相近资源档对照，不视为同款硬件验收。此前完整 dnsdist + PROXY v2 + DNS runtime 的 0% 命中中位数为 UDP 197.85、TCP 174.09 QPS，85% 命中为 UDP 794.91、TCP 684.79 QPS；100% 热缓存测试约 1.9K QPS。按现有可比数据，主要性能路径已达到或接近该商业参考档，后续不再主动扩展性能调优，除非真实部署数据暴露新的瓶颈。

本轮在 v1.0.133 的隔离 Python DNS runtime 上以 4 CPU、独立 Windows 客户端、并发 32、每协议每轮 5,000 个唯一名称、3 轮中位数测试。上游改为本机零延迟 mock；正式 53 端口和数据库未参与。50,000 条规则按每来源最多 20,000 条分为三个启用来源：

| 场景 | UDP 中位 QPS / P95 | TCP 中位 QPS / P95 | 结果 |
| --- | ---: | ---: | --- |
| 0 条规则，唯一名称未命中 | 197.91 / 194.09 ms | 190.77 / 217.26 ms | 零客户端错误，缓存命中率 0% |
| 50,000 条规则，唯一名称未命中 | 196.20 / 197.44 ms | 181.71 / 228.45 ms | 零客户端错误，日志丢弃/写入错误均为 0 |
| 50,000 条规则，后缀命中并拦截 | 499.60 / 72.53 ms | 440.12 / 85.94 ms | 全部返回 NXDOMAIN，未访问上游 |

50,000 条规则的未命中吞吐相对空规则下降约 0.9%（UDP）和 4.8%（TCP），处于本轮样本波动范围；命中行是本地拦截路径，与上游转发场景不同，不直接拿来和厂商 QPS 排名。规则首次加载后的容器内存约 49.33 MB，空规则约 42.85 MB；首次加载并命中的查询约 52 ms。测试后隔离容器、数据库、临时端口规则和 SSH 隧道已清理，正式 UDP/TCP 53 查询再次通过。

性能测试的详细条件、指标解释和商业数据来源见 [DNS 数据面与性能验证记录](ENGINE-POC.md)。后续迭代优先改善控制台高频流程和部署体验，并把用户实际遇到的易用性问题继续记录在本文。

## 产品参考

- [网瑞达智能 DNS 产品页](https://www.wrdtech.com/content/content.php?p=2_30_204)
- [DNS 流量调度方案](https://www.wrdtech.com/content/content.php?p=6_28_287)
- [产品停售与服务时间公告](https://www.wrdtech.com/content/content.php?p=56_27_289)
