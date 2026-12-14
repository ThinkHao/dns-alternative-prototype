# DNS 数据面选型验证记录（临时决策）

日期：2026-12-05
状态：**v1.0.0 已正式发布并部署到 Rocky 9.5 测试机；正式镜像 digest 为 `sha256:f93e02e35648f2c3819eba872dcc645101eb7c68bfa623cd9019252b30cc3c69`。dnsdist 通过标准 UDP/TCP 53 提供服务，应用健康、安全静态资源回归及客户端双协议查询通过**

## v1.0.0 正式发布与 Rocky 部署（2026-12-05）

- 正式发布工作流 [47404615136](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47404615136) 成功；主分支跨平台矩阵 [47403970281](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47403970281) 成功。Release `v1.0.0` 已创建，GHCR 发布 amd64/arm64 多架构镜像。
- Rocky 9.5 测试机由候选 digest `sha256:63f3c31c3e76c51e25b992e2cce6a7c94bc958f178e982a70078ebe4b7a3bd32` 升级到正式 digest `sha256:f93e02e35648f2c3819eba872dcc645101eb7c68bfa623cd9019252b30cc3c69`；Quadlet 备份保存在 `/etc/containers/systemd/dns-alternative.container.backup.pre-v1.0.0`，旧候选镜像保留用于回退。
- 正式容器健康状态为 `healthy`；dnsdist 继续监听主机 UDP/TCP 53；管理 API 只监听 `127.0.0.1:8765`。回环检查为 health 200、控制台 200、源码路径 404、回环 API 可用。
- Windows 客户端显式指定测试机为 DNS 服务器后，UDP 与 TCP 查询均获得响应。`example.com A` 返回 `198.18.1.147`，属于保留的基准测试地址范围；这验证了传输链路，但公网递归解析准确性仍需另用确认过的上游验证。未改动本机 Mihomo。

## 延迟指标候选发布与 Rocky 验证（2026-12-04）

- 新增按 UDP/TCP/DoT/DoH 分类的 DNS 服务端处理延迟直方图和 P95 告警；GitHub Actions [主 CI 47358999695](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47358999695) 与 [候选构建 47359389691](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47359389691) 均成功。候选 GHCR 多架构 index digest 为 `sha256:40a7182341459611c4ea32ac8bc921f598e91a30ea8ef9992eefdfbda1b6d0bd`；amd64/arm64 manifest 分别为 `sha256:13f325438f84961f7486e71528a3594f86ff56972baf2c3a8bcca66fe504ca74` 和 `sha256:c8ac233bfe385f205f3397fb4cb5cb9539c4e26ccefd83adced04091ace0cf38`。工作流在 GitHub-hosted runner 上验证发布镜像直接绑定 UDP/TCP 53。
- Rocky Linux 9.5 测试机经 GHCR 拉取同一候选，amd64 image ID 为 `sha256:6a9e8fb5fee881eec24876f24539a4baa4b760f23844556c64585901adc3dc07`。先从运行库做 SQLite 在线备份克隆，完整性 `ok`；隔离实例绑定 `127.0.0.1:15301` UDP/TCP 和 `127.0.0.1:8766` API，健康检查、真实 `example.com A` 递归和直方图 UDP/TCP 计数均通过，测试克隆随后清理。
- 升级前保留 SQLite 备份 `/var/lib/dns-alternative/deploy-backups/dns-alternative-pre-1ad9b07.sqlite3`，SHA256 `a099cef3d53730f90e962f5f8db59c87d8cd44221f51020e299d9ff756d94f96`；Quadlet 备份 `/var/lib/dns-alternative/deploy-backups/dns-alternative.container.pre-1ad9b07`，SHA256 `3ab5795c108b8edfd4f2e4cbf13c071e276529d8dea9ab2ccd9b0bd40b64db67`。部署差异只有镜像标签；备份保留恢复到 `candidate-ade2279` 所需的 Quadlet，本轮未触发故障回滚。
- 当前测试机 Quadlet 运行 `localhost/dns-alternative:candidate-1ad9b07`，systemd active，Podman health `healthy`；`ss` 确认 `172.20.19.113:53` UDP/TCP 监听，API 仍只监听 `127.0.0.1:8765`。数据库 `PRAGMA integrity_check=ok`，`upstream_groups.egress_line` 列存在；从测试机对 `example.com A` 的 UDP/TCP 查询均成功，Prometheus 直方图计数为 UDP=1、TCP=1，写日志队列和错误数均为 0。
- 随后执行一次 `systemctl restart dns-alternative.service`；服务自动恢复、Podman health 再次达到 `healthy`、53 UDP/TCP listener 与 loopback API listener 均重新建立，UDP/TCP `example.com A` 查询再次成功。
- Windows 本机从 Actions 下载离线归档时下载文件保持 0 字节；改由测试机拉取 GHCR 候选完成升级，没有启动 Docker Desktop，也未调整或断开 Mihomo。该主机端口 53 测试不代表本机客户端的绕代理访问路径已验证。
- 本候选仍报告正式应用版本 `0.8.0`，并非 v1.0 发布。dnsdist 尚未接管产品 53 端口；多节点配置、完整 DNSSEC 验签、集中日志与容量治理仍是产品成熟度缺口。

## 跨平台 CI 稳定性修复（2026-12-04）

- 文档记录提交的 [CI 47362429621](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47362429621) 在 Windows/Python 3.13 暴露了测试端口分配问题：共享 UDP/TCP 监听直接请求端口 `0` 时，runner 的 Winsock 返回 `WinError 10013`。测试现改为先探测一组可同时绑定 UDP/TCP 的回环端口，再启动运行时；本机 Python 3.13 与完整集成测试通过。
- 修复提交 `da54852` 的 [CI 47364093958](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47364093958) 在 Windows、macOS、Linux Python 3.11/3.13、容器 53 端口、dnsdist/Recursor 和 Prometheus 规则检查矩阵中全部成功。

## Rocky 53 端口热缓存短时基线（2026-12-04）

- 使用仓库 `benchmark_dns.py`（SHA256 `31d721861c4eb52802796c0f1ad64479a2dc5d1eed9e64a91c030d9fe891ff9f`）从临时 Podman 客户端容器以 host network 直连 `172.20.19.113:53`；查询固定为 `example.com A`，每种协议 100 个测量请求、1 个 warmup，分别以并发 1 和并发 8 运行。所有 UDP/TCP 请求均返回 NOERROR，无超时和客户端错误。
- 并发 1：UDP 444.93 QPS，P50/P95/P99 2.10/2.60/2.91 ms，最大 4.88 ms；TCP 124.35 QPS，P50/P95/P99 6.95/12.33/16.43 ms，最大 16.69 ms。并发 8：UDP 325.28 QPS，P50/P95/P99 22.60/28.73/33.24 ms，最大 36.87 ms；TCP 204.11 QPS，P50/P95/P99 36.14/56.98/65.94 ms，最大 68.21 ms。
- 这是同机客户端、重复域名的热缓存短样本，不能代表缓存未命中、远端链路、大规则集、持续负载或生产容量，也不应与不同测试条件下的旧基线直接比较。需补充缓存未命中与长时稳定性压测，再设定 v1.0 性能门槛。
- 测试前查询日志已达到 2000 行留存上限；为保留测试前状态，先在线备份至 `/var/lib/dns-alternative/deploy-backups/dns-alternative-pre-benchmark-1ad9b07.sqlite3`，SHA256 `c7a77b9578741982682a15f63eba1c3444a7e862abde5af207de3070963717cf`。测试后数据库仍为 2000 行，完整性 `ok`，写队列深度和写入错误均为 0；按既定留存上限轮换的旧记录仍可从此备份恢复。

## Rocky 53 端口冷缓存短样本与上游差异（2026-12-04）

- 基准脚本增加 `--unique-names`，为每个预热及测量请求生成不同随机子域名；本机集成验证确认 UDP/TCP 共 68 个请求名均不重复。该模式近似减少本地缓存命中，仍不是可控权威服务器上的纯粹引擎性能测试。
- 使用 50 个测量请求/协议、无预热、受控并发，从 Rocky 临时 Podman host-network 客户端直连活动服务 `172.20.19.113:53`。顺序 UDP/TCP 及并发 8 的 UDP/TCP 共发送 200 个唯一名称，所有传输请求均完成、客户端错误为 0；返回码包含 NOERROR 和 NXDOMAIN，这是随机名称测试的有效 DNS 响应，不表示传输失败。

| 并发 | 协议 | QPS | P50 | P95 | P99 / 最大 | NOERROR / NXDOMAIN |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | UDP | 1.88 | 237.58 ms | 1712.98 ms | 1737.19 / 1737.19 ms | 36 / 14 |
| 1 | TCP | 2.39 | 238.46 ms | 1239.57 ms | 1739.39 / 1739.39 ms | 39 / 11 |
| 8 | UDP | 12.14 | 259.87 ms | 1722.68 ms | 1730.54 / 1730.54 ms | 34 / 16 |
| 8 | TCP | 13.81 | 311.93 ms | 1257.74 ms | 1744.64 / 1744.64 ms | 37 / 13 |

- 服务指标缓存未命中数从 1 增至 201，和 200 个请求一致；运行后 API 查询数为 606，查询日志队列深度及错误数均为 0，数据库仍为 2000 行且 `PRAGMA integrity_check=ok`。运行前的在线备份保存在 `/var/lib/dns-alternative/deploy-backups/dns-alternative-pre-cache-miss-benchmark-1ad9b07.sqlite3`，SHA256 `dbc4d51a93d3b1c682e56fba5d2157295a69ad75c3362f41340e7547fc8895ea`。
- 这是单机、低样本、随机 `example.com` 子域名触发的冷缓存递归观察；延迟主要包含上游递归等待，不能作为产品容量数据或 SLA。NXDOMAIN 比例和长尾说明需要在受控权威测试域、明确上游条件下重测，并与缓存命中结果分开设门槛。
- 对测试机当前两个上游端点做了只读的同名探测：12 个随机 QNAME 中，端点索引 0 均返回 NOERROR，索引 1 返回 4 个 NOERROR、8 个 NXDOMAIN；8/12 个名称的应答类别不一致。索引 0 的延迟中位数约 414.64 ms、P95 约 1228.86 ms；索引 1 中位数约 208.23 ms、P95 约 215.81 ms。该结果只提示测试机上游视图/解析策略可能不同，尚不能归因于服务故障或某一上游配置；后续应在隔离克隆环境里比较响应内容、TTL、权威链路和可重复性，期间不变更主服务上游配置。

### 上游应答差异复查（2026-12-05）

- 在正在运行的容器内只读加载默认上游组，并直接调用运行时的上游查询函数；请求没有经过活动 DNS listener，也没有写入主服务查询日志或修改数据库。追加 8 组同名随机 QNAME 对照：端点索引 0 为 8/8 NOERROR 且 answer 为空；端点索引 1 为 4/8 NOERROR/NODATA、4/8 NXDOMAIN。两端均返回 `example.com` 的 SOA authority、相同 SOA RDATA/serial，RR TTL 分别为 1800 和 600 秒；无传输错误。端点索引 0 P50 426.34 ms、最大 431.43 ms，索引 1 P50 210.75 ms、最大 221.72 ms。
- 另以 6 个有记录的常见名称作同名对照，两端 RCODE 均为 NOERROR；其中 5 组 A 答案形态一致，`www.iana.org` 的 CNAME 链结构不同。该小样本未比较所有记录值、DNSSEC 或权威服务器各节点，因此只能说明复现的差异集中在随机不存在名称的负应答上，不能确定成因。
- 再从递归响应提取 `example.com` 的两个权威服务器地址，并将 3 个新的随机名称直接以 UDP 查询这两个权威服务器：权威端 6/6 均返回 AA=1 的 NXDOMAIN；同一名称经递归端点索引 0 为 3/3 NOERROR/NODATA，索引 1 为 1 个 NXDOMAIN、2 个 NOERROR/NODATA。权威端一致而递归结果不同，表明差异发生在递归解析路径或其策略/缓存层；当前证据不能区分是递归服务策略、上游链路改写还是其它中间层行为。
- 现有证据更适合保留为“上游负应答语义/缓存视图不一致”的待调查项；未切换或删除任何上游，也没有改变 Rocky 53 端口服务。后续需在隔离克隆中对相同 QNAME 直接比较权威端点和解析器路径，再决定产品是否需要可配置的上游一致性策略。

## 当前主分支：上游组线路标签关联（2026-12-04）

- 上游组新增可选 `egress_line`，SQLite 旧库通过默认空字符串迁移；旧 JSON 备份仍可导入。转发策略创建、编辑、状态回读、配置快照和回滚均以所选上游组的非空标签为准。
- 编辑已标记的上游组线路时，事务会同步所有引用该组的转发策略，并记录快照和审计事件。控制台编辑转发策略时继承上游组标签，显示上游组源 IP；未标记组仍支持旧式策略标签。
- Windows 本机完整 `verify_mvp.py` 回归通过，覆盖旧配置兼容、标签校验、策略继承、修改同步和快照往返；内联 JavaScript `node --check` 通过。主分支 [Actions run 47350114940](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47350114940) 全部通过 Windows/macOS/Ubuntu、Python 3.11/3.13、dnsdist/Recursor 和 Compose/Podman 53 端口检查。
- 该字段只关联策略与上游组的运维标签。上游组决定转发服务器和源 IP；物理接口选择、策略路由及回程路由仍由宿主机网络配置决定。

## Rocky 测试机离线候选升级与回滚（2026-12-04）

- [候选 Actions run 47351416576](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47351416576) 的运行时/dnsdist 检查、多架构构建、amd64/arm64 manifest 检查及已发布镜像直绑 UDP/TCP 53 检查全部成功。GHCR index digest 为 `sha256:02f9821496be005c93d8abb56206946ee684c5e549afe5dcee7a38fd1213074f`，amd64 manifest 为 `sha256:56e03242f86176ebb6df534bf32ecab6fb003c457c2b827683cbe70ce4617ca8`，arm64 manifest 为 `sha256:bf939b0ea81d1b33c19e235a645ea284d3ec91df5e9bb81df92779c78593d135`。
- 新候选工作流产出 131,225,088 字节 amd64 `docker save` tar 及 SHA256 文件，Actions 工件保留 14 天。Windows 本机实算 SHA256 `43c25eeaba729adb321686134fd645a23939070398d750d62eff7588a78cad73` 与 tar 内摘要一致；经 SSH 传到 Rocky 后 `sha256sum -c` 成功。未启动 Docker Desktop，也未修改或断开 Mihomo。
- 升级前 `/var/lib/dns-alternative/deploy-backups/dns-alternative-pre-ade2279.sqlite3` 完整性为 `ok`，含 1 个既有上游组；旧表尚无 `egress_line` 列。SQLite 备份 SHA256 为 `0aa26a74570c9aaadb7f4c8351756f3cba22c32ee770a0453bc51e822653594e`；Quadlet 备份 `/var/lib/dns-alternative/deploy-backups/dns-alternative.container.pre-ade2279` 的 SHA256 为 `38342314192779fc45a9d82512f2427a1b02c027d12fa8c573bcf04700c417be`。
- 先将备份数据库克隆到隔离容器，以 `127.0.0.1:15301` UDP/TCP 和 `127.0.0.1:8766` API 验证候选启动、自动迁移和真实上游解析。随后测试机主服务升级到本地导入镜像 `localhost/dns-alternative:candidate-ade2279`，数据库成功新增 `egress_line`，完整性仍为 `ok`，原 1 个上游组保留；管理健康接口正常，`172.20.19.113:53` UDP/TCP 均解析 `example.com A`，监听地址仍为服务网卡 `172.20.19.113`，API 仍只绑定 `127.0.0.1:8765`。
- 实际将 Quadlet 回滚到原 GHCR digest（revision `f506137`），旧版健康检查和 UDP/TCP `example.com` 查询均成功，且旧代码可读新增列后的数据库，完整性为 `ok`。随后已将测试机切回候选 `ade2279`；当前容器健康状态为 healthy，UDP/TCP 53 查询成功。正式版本号仍为 v0.8.0。

## v0.8.0 发布与端口 53 部署验证（2026-12-04）

- v0.8.0 已发布 amd64/arm64 镜像；[main CI](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47295030200)、[tag CI](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47295355258) 和 [release workflow](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47295355310) 均成功。
- Rocky Linux 9.5 / Podman 5.2.2 测试机已运行 v0.8.0 host-network Quadlet。`ss` 显示应用直接绑定 `172.20.19.113:53` UDP/TCP；管理 API 只监听 `127.0.0.1:8765`；健康接口返回 `mode=local-mvp`。
- 在主机 53 端口执行 UDP/TCP 策略查询均返回预期 `192.0.2.53`；随后已停用并删除临时测试策略。一次真实递归查询 `example.com A` 返回 NOERROR；当时运行指标为查询日志队列 0、写入错误 0。
- v0.8.0 host-network 端口 53 固定 A 单规则 UDP 基线：20.01 QPS 持续 60 秒，1200/1200 成功，0 错误；P50 7.03 ms、P95 10.11 ms、P99 13.15 ms、最大 139.48 ms。结束时日志队列 0、写入错误 0；该结果只代表本次单机 Python MVP 测试，不是 dnsdist/Recursor 容量结论或产品承诺。
- 同版本 16 并发固定 A 单规则 UDP 突发：5000/5000 成功、0 错误，用时 19.18 秒，260.65 QPS；P50 59.46 ms、P95 85.60 ms、P99 124.97 ms、最大 215.89 ms。该测试未覆盖随机未命中、真实递归流量、大规则集或多节点。
- 当前源码的 dnsdist 候选部署事务已在 WSL / dnsdist 2.1.3 验证：`--check-config` 后启动 loopback 5300、固定策略查询成功；随后故意注入错误健康预期，确认自动恢复上一份配置并重启到旧答复。此验证使用隔离进程，不改动测试机 53 端口。
- Rocky Linux 9.5 测试机安装 dnsdist 2.1.4；默认 `dnsdist.service` 保持 masked，独立候选服务只监听 `127.0.0.1:5300`，`LimitNOFILE=65536`。候选策略 UDP/TCP 均返回 `192.0.2.55`，健康探测返回 `192.0.2.1`；应用故意无健康答案的候选后，60 秒内回滚到原配置（SHA256 与部署前一致），服务和策略查询恢复。DNS Alternative 的 GHCR 候选 `ghcr.io/thinkhao/dns-alternative-prototype@sha256:5f6f32115c6020af3e086ee12b9617e9dd6b99e72e8be343871c55cf916cee3e`（revision `f506137`）由 [candidate Actions](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47344785268) 构建 amd64/arm64；工作流回拉并用 Podman 验证已发布 amd64 镜像直接绑定 UDP/TCP 53。测试机从 GHCR 拉取同一 digest 并运行于 `172.20.19.113:53`，API 仍只监听 `127.0.0.1:8765`；主服务 UDP/TCP 均成功解析 `example.com`。候选镜像生成的带源地址 dnsdist 配置通过 dnsdist 2.1.4 `--check-config`；WSL 的 dnsdist 2.1.3 集成验证覆盖 UDP、DoT、DoH 及 IPv6 同族源地址。升级前 SQLite 完整性检查为 `ok`，数据库与 Quadlet 配置均已备份；随后恢复旧 Quadlet 回滚到本地 460495e 镜像并再次验证健康和 DNS 查询，再切回上述 GHCR digest 并验证通过。正式版本号仍为 v0.8.0。
- WSL 中 dnsdist 2.1.3 → PROXY v2 → Python DNS 后端的 UDP/TCP 端到端验证通过；测试客户端 `198.51.100.42` 到达后端后仍保留原地址。Python 运行时的 PROXY 模式默认关闭，开启时强制只绑定回环 IP。该链路尚未接入主服务 53 端口，dnsdist 后端探活策略也未定型。
- firewalld 永久规则仅允许观测到的网关来源 `172.20.19.1/32` 访问 UDP/TCP 53。客户端仍经 Mihomo 接管 DNS，因此外部客户端到服务器的独立网络路径尚未验证；没有调整 Mihomo 或客户端路由。
- 升级前已备份 0.7.1 Quadlet 和 `/var/lib/dns-alternative` 数据目录，备份目录为 `/root/dns-alternative-v0.7.1-backup-20261204161634`。旧的 0.7.1 桥接部署现已替换为 0.8.0 host-network 部署。

## 当前源码缓存/并发对照（2026-12-04）

- 主机 53 继续运行 v0.8.0；从同一 v0.8.0 镜像启动隔离候选，在 15301 使用当前源码中的配置快照和 TCP backlog 128，数据库从主服务在线备份后单独挂载。两者均绑定相同主机网卡地址；完成后已删除候选及临时数据库，53 未停止或重启。
- 查询固定为 `a.root-servers.net A` 缓存命中，每种传输/实例先串行预热 8 次，再以 16 并发发送 128 次，共 3 轮并交替实例顺序。以下为三轮各指标的中位数；这是一次小规模工程对照，不是容量验收。

| 协议 | 实例 | 中位 QPS | P50 | P95 | P99 |
| --- | --- | ---: | ---: | ---: | ---: |
| UDP | v0.8.0 | 302.4 | 48.1 ms | 68.0 ms | 72.4 ms |
| UDP | 当前源码候选 | 593.7 | 22.4 ms | 32.8 ms | 35.2 ms |
| TCP | v0.8.0 | 119.5 | 123.8 ms | 170.4 ms | 204.7 ms |
| TCP | 当前源码候选 | 189.4 | 78.5 ms | 98.8 ms | 111.6 ms |

- TCP 基线三轮之一出现 1.04 秒 P99，候选三轮 P99 均低于 118 ms。指标显示热路径配置读取移入缓存后有明显收益；流量仅覆盖缓存命中和少量并发，不能外推至真实递归未命中、大规则集、长稳压测，也不能与产品广告 QPS 直接比较。
- 后续基准脚本为 `benchmark_dns.py`，结果 JSON 可保存用于复测；主 53 端口仍需部署后用相同脚本复测当前版本。

## 当前源码有界并发与跨平台验证（2026-12-04）

- 主分支提交 `dcf8855`、`81cd10f`、`1d9d625` 将 UDP、TCP 和 DoT 请求改为固定工作线程及有界队列：UDP 默认 32 个线程、256 个排队位；TCP/DoT 各默认 32 个线程、128 个排队位。运行状态和 Prometheus 指标按传输方式报告工作池水位、背压次数及累计等待时长。
- 本机 Windows 合成压力验证在 2 个线程、2 个排队位时分别向 UDP/TCP 突发 12 个请求，确认池容量限制、全部响应、背压计数与等待时间；还验证了服务关闭会中断空闲 TCP 连接。
- 同机单轮回环 UDP 基准：按包建线程版本为 3230 QPS，有界线程池版本为 5267 QPS；两次均为 1000 次固定 A 查询、并发 16、预热 20 次。该单轮 Windows 结果仅供代码前后对照，不能代替 Rocky 实机测试或容量验收。
- [提交 `1d9d625` 的跨平台 CI](https://github.com/ThinkHao/dns-alternative-prototype/actions/runs/47330930986) 全部通过：Windows/macOS/Ubuntu、Python 3.11/3.13、dnsdist/Recursor 集成，以及 Compose 端口映射和 Podman host-network UDP/TCP 53 直绑。
- 本次 Rocky SSH 只读预检因无可用密钥认证失败，没有改动服务器。桌面端对 `172.20.19.113:53` 的 UDP/TCP 单次查询均返回 NOERROR，但地址为 Mihomo Fake-IP 段，不能作为真实递归结果证据；Mihomo 未断开或修改。当前源码仍需在测试机做升级、监听、策略查询、重启回读和同条件性能复测。

## 目前建议验证的组合

**dnsdist + PowerDNS Recursor** 作为递归策略 PoC 的首选：dnsdist 接收客户端请求，按客户端源网段和查询域名选择后端池；每个池再指向相应的 Recursor 集群。PowerDNS Authoritative 单独承担权威区域服务与区域 API 管理，不放进递归上游池。

选择依据：

- dnsdist 官方规则提供 `NetmaskGroupRule`、`QNameRule`、`QNameSuffixRule` 和组合规则；动作提供 `PoolAction`、`SpoofAction`，可以直接承载本原型当前的网段/域名匹配、池转发和固定 A 应答。[规则选择器](https://www.dnsdist.org/reference/selectors.html) [规则动作](https://www.dnsdist.org/reference/actions.html) [服务器池](https://www.dnsdist.org/guides/serverpools.html)
- `QNameSuffixRule` 自 dnsdist 1.9 起可直接接收字符串；因此原型当前生成的规则片段要求目标环境使用 1.9 或更新版本，并须在隔离 PoC 中确认实际加载语法。[官方选择器说明](https://www.dnsdist.org/reference/selectors.html)
- Recursor 提供 Lua 查询钩子，适合定制查询处理；但按请求源网段和域名将流量送入命名上游池，dnsdist 已有更直接的 selector/action 映射。此处是基于官方接口形态的工程判断，不代表已验证性能或完整功能覆盖。[Recursor Lua 钩子](https://doc.powerdns.com/recursor/lua-scripting/hooks.html)
- Authoritative 提供 JSON/REST API 与 OpenAPI 描述，可独立作为权威区管理候选。[API 文档](https://doc.powerdns.com/authoritative/http-api/index.html)

## 原型编译器当前范围

```text
dns-policy/v1
  └─ dnsdist Lua 规则片段
       ├─ 客户端 IPv4/IPv6 CIDR
       ├─ 精确域名 / 不含根域的通配后缀
       ├─ PoolAction(上游池)
       ├─ A/AAAA 固定应答与多地址应答
       └─ NXDOMAIN / REFUSED 处置
```

规则顺序先按显式优先级降序；同优先级再按网段前缀长度、精确域名、后缀长度、策略 ID 确定。控制台 PoC 预览现在会从已保存配置生成真实 dnsdist 后端声明，覆盖 UDP/TCP、证书校验的 DoT/DoH 和具备引导 IP 的 DoH；listener 固定为 `127.0.0.1:5300`，只允许回环客户端。`verify_dnsdist.py` 在 Ubuntu 24.04 WSL 使用 PowerDNS dnsdist 2.1.3 检查生成配置，并可选启动 Recursor 5.4.9 测试实例，各自加载本地合成权威区，以 UDP/TCP 验证固定 A、命名池后缀转发和默认池回退；另启动故障后端并恢复，确认 dnsdist 健康检查将故障节点摘除、恢复后重新纳入。测试不访问公网 DNS，证明的是合成场景下的数据面行为，不等同真实递归上游集群、高可用和性能验证，也不能将配置用于生产。当前主分支给上游组增加可选出口线路标签，转发策略继承所选组标签，配置变更会同步既有转发策略并纳入备份；这使线路备注与选中的上游组保持一致，但不会选择物理网卡或修改主机路由。

```text
客户端
  └─> dnsdist 策略入口
       ├─ campus-upstream ─> Recursor 集群 A
       ├─ telecom-upstream ─> Recursor 集群 B
       └─ auth 服务（独立入口/转发路径） ─> Authoritative 集群

管理控制面 ─> 期望配置、编译、预览、审批、发布、回读
观测链路 ───> 查询日志、指标、节点健康与审计
```

控制面不在逐次 DNS 查询时访问数据库或远程 API。dnsdist/Recursor 应使用本地已加载配置；控制面中断不能导致查询路径依赖失效。

## 已知边界

1. 规则编译器已有 IPv4/IPv6 客户端 CIDR、A/AAAA 固定及多地址应答、上游组转发、NXDOMAIN 和 REFUSED 规则；PoC 后端声明可表达经证书校验的 DoT/DoH。ECS、DNSSEC 本机验证和基于地理/运营商数据库的动态匹配仍未接入运行数据面。
2. dnsdist 规则片段本身仍不可直接部署。PoC 完整配置已接入真实上游地址；新增的部署器只能管理独立 `127.0.0.1:5300` 候选服务，支持语法检查、备份、原子替换、查询健康检查和失败回滚。它尚未接入产品控制面的发布、回读与版本回滚，也不承载 53 端口流量。
3. 编译器不会验证上游组在目标环境中存在且健康。过期策略和时间计划被排除在片段外，需由生产引擎另行实现或明确标为不支持。
4. A/AAAA 规则只匹配相应查询类型，其他类型继续向后匹配；完整规则必须定义并验证优先级与默认回退关系。
5. Python DNS 运行时与 dnsdist 配置均支持上游组可选源 IP 绑定，覆盖标准 DNS、DoT 和 DoH；dnsdist 编译器将 IP 写入每个后端的 `source` 参数，并拒绝无效地址及源/目标地址族不一致的配置。源 IP 必须已分配到本机；绑定源 IP 不会选择物理网卡，操作系统路由表和回程路由仍需单独配置。dnsdist 还支持接口名，但控制台目前只提供源 IP 字段。[dnsdist `newServer` 配置参考](https://www.dnsdist.org/reference/config.html)
6. PowerDNS Authoritative API 含敏感运行信息；部署时要设置 API 密钥、监听范围与访问控制，不能将管理 API 暴露到不受信任网段。[API 安全说明](https://doc.powerdns.com/authoritative/http-api/index.html)
7. 本地查询日志已支持按行数配置留存（默认 2000，`DNS_ALT_QUERY_LOG_LIMIT=0` 表示不自动清理）、不限页数检索和按条件流式 CSV 导出；仍未提供集中采集、日志告警、时间/磁盘配额和高基数快速检索。无上限模式会持续增长 SQLite 文件，投产前需明确容量监控、备份和清理流程。当前 53 端口压测只覆盖 Python MVP 的单机固定答案流量。

## 隔离 PoC 验收门

- 在非生产 VM/容器网段以非特权端口运行；不修改现网 DNS 转发器、设备配置或 53 端口绑定。
- 建立至少两个客户端网段、两个 dnsdist 后端池、两个 Recursor 实例和一个权威样例区。
- 验证精确域名、后缀域名、后缀根域排除、策略优先级、未命中回退、A/AAAA、NXDOMAIN 与上游超时回退。
- 逐次增加规则数、QPS、缓存未命中比例和日志量；记录 P95/P99 延迟、丢包、CPU、内存、规则加载时间和日志缺口。
- 在坏配置、后端失联、控制面停止及上游不可用时，验证现有有效配置仍工作，并可按版本回退。
- 以现网忙时峰值和日志保留需求设定性能门槛；产品宣传数据只作参考，不作为验收结果。

PROXY v2 链路已扩展为支持 dnsdist 主动健康检查：DNS 后端仅绑定回环；真实客户端必须通过 PROXY 命令传入地址，来自回环的 PROXY v2 LOCAL 命令作为健康探测处理，并使用回环源 IP。dnsdist 集成验证使用主动 `auto` 健康检查，而不是把后端固定标记为可用。Rocky Linux 9.5、dnsdist 2.1.4 上已隔离验证实际 Python DNS 运行时通过 PROXY v2 UDP/TCP 获取模拟客户端 IP 并按该 IP 答复；随后 172.20.19.113 上主 DNS UDP/TCP 53 查询成功，候选服务仍仅绑定回环 5300。该测试没有切换主 DNS 53 到 dnsdist。

## 下一阶段

1. 已在本机 dnsdist 2.1.3 + Recursor 5.4.9 完成 loopback-only 配置、查询、健康摘除和恢复验证；GitHub Actions 将持续执行该集成检查。
2. 在隔离网段接入真实递归上游集群，验证实际链路的查询命中、未命中、超时与健康切换。
3. 定义完整的生产 listener、后端池和健康检查配置，再实现“线路/上游组”到池的明确映射。
4. 已在 dnsdist 集成验证中覆盖查询日志、缓存命中响应日志、自答响应日志和客户端网段策略；下一步把这些事件接入管理 API 的查询日志存储，并验证吞吐、日志缺口与背压。
5. 在日志管线具备等价行为后，用相同规则集、缓存命中率和请求量与 Python 运行时做数据面对照，再确定迁移范围与性能门槛。

本机 MVP 另含一个 Python 转发运行时，用于验证策略启停、固定 A、上游组、UDP/TCP 与查询日志的行为。它只绑定回环高位端口，不具备生产级性能或完整递归功能。dnsdist PoC 预览并非生产配置：启用的本地权威区、时间/到期策略和地址池健康检查仍由 Python 运行时负责，目标部署还需在隔离 Linux 环境对完整功能与故障回退进行验证。

## Rocky 测试机 dnsdist 前端接管 53（2026-12-05）

- 已将测试机 DNS 路径切换为 dnsdist 2.1.4 监听服务网卡 UDP/TCP 53，Python 后端仅监听 `127.0.0.1:15300` 并启用 PROXY v2；管理 API 仍只绑定 `127.0.0.1:8765`。dnsdist 单元以 `dnsdist` 非 root 用户运行，仅授予 `CAP_NET_BIND_SERVICE`。
- `example.com A` 经 53 端口的 UDP、TCP 查询都返回 DNS 答案；Python 后端重启后两种查询均恢复。健康接口回读版本 0.8.0、PROXY v2 已启用、查询日志队列 0、写入错误 0。日志中的源地址与测试机发起查询时的地址相符，表明本次测试场景下 PROXY v2 地址传递有效。
- 手动回退已实测：停用 dnsdist、还原原 direct-bind Quadlet、重载 systemd 并重启应用后，Python 直接监听 UDP/TCP 53 且查询成功。数据库在线备份和 Quadlet 原件均已保留在测试机部署备份目录。
- 前端 dnsdist 配置由 `deploy/dnsdist/render_frontend_config.py` 生成；示例拒绝未指定 listener 与全网 `0.0.0.0/0` ACL，支持 IPv4/IPv6 listener。正式单元、host-network 后端 Quadlet、跨平台验证脚本和切换/人工回退说明已加入仓库。
- 新增 `apply_frontend.py`，只接受配置生成器输出的单 listener、受限 ACL 和 loopback PROXY v2 后端；先检查 dnsdist 语法，再原子替换、备份并验证 UDP/TCP，失败时恢复旧文件、重启并再次探测旧服务。首个完整 Quadlet 切换失败仍需人工还原应用 Quadlet。
- 在 Rocky Linux 9.5 / Python 3.9.19 / dnsdist 2.1.4 上以独立 systemd 服务和 `127.0.0.1:5301` 做真实故障注入：原后端 `127.0.0.1:15300` 查询成功；再部署指向未监听 `15301` 的语法有效配置，DNS 健康探测失败后自动恢复原文件，SHA256 与部署前相同，旧服务重新 active，回退后的 UDP/TCP 查询再次成功。此次测试未改动生产 53、候选 5300、数据库或防火墙；临时服务和文件均已清理。
- 隔离部署首次发现 Rocky 系统 Python 3.9 不支持 `Path.write_text(newline=...)`；渲染器已改为兼容写法，并在 3.9.19 上生成配置、通过 dnsdist `--check-config` 和上述事务回退实测。

## 同机热缓存性能对照（2026-12-13）

- 在 Ubuntu WSL 中使用 dnsdist 2.1.3 + PowerDNS Recursor 5.4.9，所有服务只绑定 `127.0.0.1`；`taskset -c 0-3` 将测试进程限制在同一组 4 个 CPU。dnsdist 使用 10,000 条 packet cache，Recursor 仅提供本机 `test.` 权威样例区；Python MVP 预置同一 A 答案缓存。
- 使用同一个 asyncio UDP 客户端、每个并发 worker 复用 socket；64 并发，每轮 20,000 次测量和 2,560 次预热，各跑 3 轮。两边所有测量查询均成功，无超时。

| 数据面 | 中位 QPS | 中位 P95 | 中位 P99 | 成功率 |
| --- | ---: | ---: | ---: | ---: |
| dnsdist packet cache + Recursor | 31,807.54 | 2.54 ms | 2.83 ms | 100% |
| Python MVP 响应缓存 | 3,298.30 | 22.09 ms | 22.96 ms | 100% |

- Python MVP 同时执行逐查询日志入队并写入临时 SQLite；3 轮后日志队列为 0、写入错误为 0。dnsdist 对照未接入等价的逐查询日志，因此该结果是热缓存数据面的方向性证据，不是完整功能对等测试或部署容量承诺。它说明 native 数据面值得优先验证，不能单凭此样本决定生产切换。
- 随后的功能验证在 dnsdist 2.1.3 + Recursor 5.4.9 上开启逐查询文本日志、普通响应日志、缓存命中响应日志和自答响应日志。两次相同查询形成 2 条请求日志、1 条缓存未命中响应日志和 1 条缓存命中响应日志；客户端 `127.0.0.2` 的来源策略与日志地址均符合预期，缓存未命中后同一查询再次命中缓存仍被记录。策略自答结果也有对应响应记录。
- 同一回环环境又对比了关闭日志与开启逐查询/响应文本日志（均不缓冲文件写入）的热缓存 UDP 路径：4 CPU、64 并发，每轮 20,000 次测量 + 2,560 次预热，各跑 3 轮，客户端复用 UDP socket。两组每轮均为 20,000/20,000 成功；开启日志后查询日志共 67,681 行（含预热和启动探测），其中 1 条常规响应日志、67,680 条缓存命中响应日志。

| dnsdist 设置 | 中位 QPS | 中位 P95 | 中位 P99 |
| --- | ---: | ---: | ---: |
| packet cache，无逐查询日志 | 29,468.69 | 2.81 ms | 3.18 ms |
| packet cache，逐查询 + 缓存响应日志 | 31,430.73 | 2.58 ms | 2.99 ms |

- 本次 3 轮的波动范围重叠，不能据此声称日志提高性能；在该本机回环样本中，没有观察到日志导致吞吐明显下降或日志缺行。它没有覆盖磁盘压力、日志轮转、API/SQLite 导入、真实网卡、多规则集或远端上游，仍需在这些条件下重新测量。
- 当前验证尚未把 dnsdist 日志接入管理 API/SQLite，也没有测集中采集的队列积压或丢失率。性能基准本身仍未覆盖生产策略规模、冷查询比例、远端网卡链路；管理面日志回读和故障回滚通过前，不据此切换 DNS 数据面。

## Rocky 隔离副本持续基线（2026-12-13）

- 使用 SQLite 在线备份创建 v1.0.110 隔离副本，DNS/API 只绑定回环 `15354/18765`，实例 CPU 限额 1.5 核。原容器、53 端口和原数据库未修改。
- 冷查询运行 2,400 个唯一 `example.com A` 名称，并发 8，无预热，持续 65.362 秒。全部返回 NXDOMAIN、无传输错误；QPS 36.72，客户端 P50/P95/P99 为 215.46/235.03/265.05 ms。服务端上游等待均值 208.263 ms，handler 均值 213.495 ms，worker dispatch P95 桶不超过 5 ms，日志队列为 0、写入错误为 0。该样本再次表明冷查询主要等待上游。
- 热查询运行 30,000 次 `www.baidu.com A`，UDP 复用 socket，并发 16、预热 1 次，持续 77.069 秒。全部成功；客户端 QPS 389.26，P50/P95/P99 为 31.66/104.87/153.26 ms。服务端 query 均值 0.208 ms、handler 均值 0.376 ms，二者 P95 桶均不超过 1 ms；缓存命中 29,999、未命中 7，日志队列、丢弃及写入错误均为 0。
- 热查询由单独的 1 核压测容器发起，客户端尾延迟远高于服务端处理时间，因此这组 QPS 不能代表服务容量上限。曾尝试把客户端和服务端放在同一 CPU 限额容器内做更大样本，耗时过长后停止，未纳入结果。下一步应换用高并发异步负载发生器，再对隔离副本做缓存命中、冷查询和日志压力的容量测试。
- 测试后已移除隔离容器、SQLite 副本和临时脚本；正式 DNS/dnsdist 服务仍为 active，UDP/TCP 53 继续监听，隔离高位端口已关闭。

## v1.0.110 实际上游与策略热路径基线（2026-12-13）

- 测试机 `172.20.19.113` 健康接口返回 v1.0.110、DNS runtime running；容器 healthy，dnsdist 继续监听服务网卡 UDP/TCP 53。无服务重启、配置或代理变更。
- Windows 客户端对测试机做 120 个唯一子域名的 UDP 查询，全部收到 NXDOMAIN；QPS 35.00，P50/P95/P99 为 222.63/250.36/267.18 ms。服务端 UDP 上游均值为 208.14 ms，worker dispatch P95 桶不超过 10 ms，日志队列为 0。
- 测试机默认 UDP 上游组配置为延迟优先。容器内直连各上游各发 8 个唯一子域名查询：两边 P50 分别约 206 ms、211 ms，均无传输错误；样本少且查询结果码存在差异，只能说明冷查询等待主要出现在上游链路，不能据此评定上游优劣。
- Windows 客户端重复查询热缓存时，500 次 UDP 均成功；并发 4–32 的 QPS 约 1.86k–1.97k，而并发 64 降至 1.74k，客户端 P95 随并发上升至约 44.68 ms。服务器端处理均值约 0.16–0.37 ms、P95 桶不超过 1 ms，worker 队列、日志队列、写错误和丢弃均为 0。该差异表明这组客户端测量受客户端/收发调度影响，不能用作服务器容量上限。
- TCP 每次新建连接时 QPS 约 424–540、客户端 P95 约 35–44 ms；复用连接时 QPS 约 1.67k–1.90k、P95 约 5–12 ms。服务端 handler P95 桶不超过 1 ms；新建连接测量包含 TCP 建连成本。
- 在 Windows 本机以临时数据库、独立高位端口运行 v1.0.110，配置固定回答、拦截规则和本地模拟上游。固定回答/拦截并发 8–32 约 6.4k–7.2k QPS；本地模拟上游缓存热路径 5,000 次、并发 32 达 7,753.78 QPS，全部成功，客户端 P95 8.77 ms。服务端 query 均值 0.019 ms、P95 桶不超过 1 ms；缓存命中 5,032、未命中 0，日志队列/写错误/丢弃均为 0。临时实例、mock 上游和数据库均已停止并清理。
- 这些短时 Windows 样本与上文 Linux asyncio 客户端的 dnsdist 对照条件不同，不应直接比较。下一步应在测试机建立隔离副本，以同一客户端、规则和日志设置运行至少 60 秒压测；冷查询优化先针对上游链路实测，不在现有热路径上做无数据支持的改写。
- 本轮经测试机正式 53 端口压测约发出 7,824 条查询；查询日志仍按原有 2,000 条留存上限轮换，较早日志可能已被正常淘汰。未修改留存策略；后续正式机压测应改用隔离副本，避免测试流量影响运行日志。

## Rocky 异步 UDP 压测端对照（2026-12-13）

- 从正式服务 SQLite 做在线备份，在 `/var/tmp` 建立独立 v1.0.110 容器副本；DNS/API 绑定 `127.0.0.1:15354/18765`，服务容器限额 1.5 核，压测客户端限额 1 核。所有测量均为 `www.baidu.com A` 热查询、20,000 次、预热 1 次、同机 host 网络；测试只写副本数据库。
- UDP threaded 引擎、socket 复用、并发 16：20,000/20,000 成功，QPS 376.48，客户端 P50/P95/P99 为 32.19/109.82/157.17 ms。服务端 query/handler 均值为 0.211/0.386 ms，P95 桶均不超过 1 ms，缓存命中 20,000、日志队列深度 0、写错误 0。
- UDP asyncio 引擎、共享 socket、并发 128：20,000/20,000 成功，QPS 1,010.30，客户端 P50/P95/P99 为 116.72/212.97/255.27 ms。服务端 query/handler 均值为 0.118/0.211 ms，P95 桶均不超过 1 ms，worker/log 队列深度 0，日志写错误 0。
- 同并发 threaded 对照（并发 128）20,000/20,000 成功，QPS 222.31，客户端 P50/P95/P99 为 383.65/1,375.84/1,929.06 ms；这说明本机 1 核 Python threaded 生成端已明显受并发调度开销影响。以上吞吐数字是特定测试端的生成能力，不是服务器上限；asyncio 128 并发时客户端 P95 仍远高于服务端 handler 时间。
- 更高并发试跑出现客户端超时：asyncio 并发 256、客户端 1.5 核时 19,816/20,000 成功；并发 512、客户端 1 核时 18,711/20,000 成功。两轮副本服务端均记录全部 20,001 条请求，query/handler P95 桶不超过 1 ms，队列为 0、写错误为 0；故这些超时反映压测端/收包路径无法稳定匹配发送量，不能作为有效容量结果。README 示例因此采用已验证无错误的 128 热查询并发和较低的冷查询并发。
- 测试结束后已移除副本容器、在线备份和脚本目录。正式 v1.0.110 容器健康、DNS runtime running，dnsdist 仍监听服务网卡 UDP/TCP 53；隔离端口已关闭，未改动正式配置、数据库、日志留存或 Mihomo。

## Rocky UDP socket 接收缓冲区验证（2026-12-13）

- 复用 SQLite 在线备份，在 `/var/tmp` 建立隔离副本；DNS/API 仅监听 `127.0.0.1:15354/18765`，服务容器限额 1.5 CPU 核，正式 v1.0.110 容器与 53 端口不参与压测。运行时请求 UDP socket 接收缓冲区 4 MiB，并通过 API 与 Prometheus 同时回读请求值和系统实际值。
- Rocky 主机 `net.core.rmem_default` 与 `net.core.rmem_max` 均为 212,992 字节；内核实际提供 425,984 字节。运行状态同时报告系统上限提示，应用没有修改 sysctl。
- 3 个独立客户端各以 128 并发对热缓存 `www.baidu.com A` 发起查询。首轮每客户端 10,000 次，30,000/30,000 均返回 NOERROR；第二轮每客户端 20,000 次，60,000/60,000 均返回 NOERROR。第二轮各客户端约 929 QPS，总计约 2,786 QPS，服务端启动后累计处理数为 90,001（含首个预热查询）。
- 两轮压测前后 `UdpRcvbufErrors` 均为 2,369，监听 socket 的 `ss -m` 丢包计数 `d0`；UDP worker 背压、查询日志队列深度、日志写入错误与日志丢弃均为 0。此前同类三客户端压力轮次观察到 152 条 UDP socket 丢包；本次在内核上限不变的情况下将实际 socket 缓冲从 212,992 提高到 425,984 后未再观察到丢包，说明扩大应用 socket 缓冲可消除本轮负载下的接收溢出。此结果不代表更高流量或不同内核配置下的容量保证。
- 隔离实例、容器和临时数据已清理；正式 v1.0.110 healthy，API 返回 DNS runtime running，dnsdist 继续监听 UDP/TCP 53，UDP 与 TCP 查询都成功，隔离端口已释放。

## Rocky v1.0.113 隔离副本持续基线（2026-12-13）

- 从测试机正式 v1.0.113 容器对 SQLite 做在线备份，使用独立数据库在 `/var/tmp` 启动隔离副本；DNS/API 只绑定 `127.0.0.1:15354/18765`，副本与压测端各限额 1.5 CPU 核，测试使用同版本镜像和只读挂载的基准脚本。正式容器、53 端口和配置未参与压测。
- 热查询：`www.baidu.com A`，UDP asyncio 共享 socket，128 并发，预热 128 次，测量 100,000 次，持续 105.657 秒；100,000/100,000 成功，无客户端错误，QPS 946.46，客户端 P50/P95/P99 为 118.61/251.75/279.24 ms。服务端 DNS query/handler 均值为 0.132/0.248 ms，P95 桶均不超过 1 ms；缓存命中 100,126、未命中 11、日志队列 0、日志写入错误 0。由于客户端与服务端均受 1.5 核限额且客户端 P95 远高于服务端处理时间，此 QPS 是该受限测试组合的结果，不代表服务端容量上限。
- 冷查询：2,400 个唯一 `example.com A` 名称，UDP asyncio 共享 socket，并发 8，无预热，持续 70.358 秒；全部查询收到 DNS 响应，无客户端错误，QPS 34.11，客户端 P50/P95/P99 为 218.47/241.77/442.33 ms，最大 1,151.09 ms。服务端上游等待均值 217.959 ms、P95 桶不超过 250 ms，worker dispatch 均值 0.563 ms、P95 桶不超过 1 ms，日志队列与写入错误为 0。2,421 次上游尝试有 2,400 次响应、21 次传输错误；后续尝试仍为全部客户端查询取得了 DNS 响应，响应码包含 NOERROR 和 NXDOMAIN。
- 这组 v1.0.113 数据再次显示冷查询主要等待外部上游；在热查询下服务端处理时间远低于端到端延迟，后续容量结论需要更强的客户端发生器，不能用受限容器 QPS 宣称服务器上限。冷查询优化应以真实上游尾延迟和失败重试为对象。
- 压测后已删除隔离容器、数据库副本与脚本目录；正式 v1.0.113 服务和 dnsdist 均 active，正式 API 健康，UDP/TCP 53 查询成功，15354/18765 端口已关闭。Mihomo、系统代理、证书信任和 sysctl 未变更。

## v1.0.133 小型商用设备同档性能基线（2026-12-14）

- 参考 Infoblox BloxOne Host Options 的 Small Branch 档：4 核、8 GB；公开 DNS QPS 参考值按缓存命中率分别为 0% 约 160、85% 约 681、100% 约 1,600。来源：[硬件规格](https://www.infoblox.com/resources/datasheets/bloxone-host-options#page=2)、[性能表与测试说明](https://www.infoblox.com/resources/datasheets/bloxone-host-options#page=1)。
- 测试机运行 v1.0.133，4 vCPU、7.5 GiB，QEMU 虚拟 CPU；容量与内存接近参考档，但处理器型号不同。压测客户端在另一台 Windows 主机，服务端没有与压测端争用同机 CPU。查询固定为已预热的 `example.com A`，64 并发，热缓存路径。

| 样本 | 请求数 | QPS | P50 / P95 / P99 | 成功 / 错误 | 客户端 CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDP | 20,000 | 1,991.70 | 31.02 / 42.73 / 50.38 ms | 20,000 / 0 | 0.37 核 |
| UDP 复测（含服务端指标采集） | 10,000 | 1,928.64 | 32.75 / 42.63 / 61.59 ms | 10,000 / 0 | 0.38 核 |

- 两轮 UDP 的 QPS 是 1.6K 参考值的约 120%–124%。复测的服务端指标窗口包含预热：缓存命中 10,069、未命中 2；DNS query/handler 均值为 0.166/0.332 ms，P95 桶均不超过 1 ms；worker 队列、日志队列及日志写入错误均为 0。端到端 P95 受客户端与网络路径影响，不与厂商未公开的同口径延迟指标比较。该结果表明当前热缓存吞吐已达到并超过相近规格参考档，但不能替代同款 CPU、同一实验室条件下的容量验收。
- 冷查询另以 500 个唯一名称、16 并发对照：正式服务约 58.38 QPS、P50 225 ms、零客户端错误；同机客户端直连单个公共上游分别约 32.73 QPS（9 次超时）和 41.57 QPS（3 次超时），P50 约 207/212 ms。上游链路延迟明显主导该场景，因此不拿它与厂商 0% 命中 QPS 直接排名；要比较该档需使用响应时延受控的测试权威或上游。
- Windows 客户端的高并发 TCP 复测未完成全部请求（20,000 次中 7,825 次成功，其余为本机 socket 错误）；该样本不用于评定 DNS 服务 TCP 容量。此前隔离全链路 TCP 热缓存测试约 1.54K QPS、无错误，但仍需从独立客户端复测 TCP 并确认稳定性。
- 后续受控 85% 缓存命中率及 UDP/TCP 外部客户端复测见下节；1.93K–1.99K QPS 仅代表热缓存基线。下一步补测受控 0% 命中，并扩展持续负载与失败恢复验证。

## v1.0.133 受控 85% 缓存命中率对照（2026-12-14）

- 商用参考仍为 Infoblox BloxOne Small Branch：4 核 Celeron @ 2 GHz、8 GB；官方建议值为 681 QPS @ 85% CHR。见[官方硬件规格](https://www.infoblox.com/resources/datasheets/bloxone-host-options#page=2)和[性能表及测试说明](https://www.infoblox.com/resources/datasheets/bloxone-host-options#page=1)。
- 测试机为 4 vCPU、7.5 GiB、`QEMU Virtual CPU version 2.5+`；内存和核心数量接近参考档，但处理器型号、虚拟化和频率不同。服务端容器限 4 CPU，独立 Windows 客户端通过完整 dnsdist + PROXY v2 + DNS runtime 链路请求隔离端口 `15354`。正式 53 端口、正式数据库和 Mihomo 未参与或改动。
- 隔离数据库所有上游组改指向本机 UDP mock，上游响应延迟固定为 10 ms；固定名称返回 TTL 30，`bench-*` 唯一名称返回 TTL 0。每轮每个协议测量 20,000 次、并发 16、预热 128 次，其中 3,000 个名称唯一（15%），其余复用已预热名称。运行时指标确认实际 CHR 为 84.97%–85.10%，客户端 CPU 低于 0.2 核，查询日志写入错误为 0。

| 协议 | 3 轮 QPS | 中位 QPS | 中位 P50 / P95 / P99 | CHR 范围 | 客户端错误 |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDP | 788.30–797.69 | 794.91 | 15.33 / 43.22 / 56.04 ms | 85.04%–85.10% | 0 |
| TCP（连接复用） | 665.11–692.44 | 684.79 | 14.38 / 66.12 / 77.76 ms | 84.97%–85.06% | 0 |

- 对照官方 Small Branch 参考值 681 QPS，UDP 中位数高约 17%，TCP 中位数接近该值。官方数据没有分别给出 UDP 与 TCP 的独立 QPS，且其上游、软件功能和实验条件与本测试不同；此结果只说明在相近核心/内存规模、受控上游和相同 85% CHR 目标下，当前完整 DNS 链路达到相近吞吐级别，不能视作同硬件或同实验室验收。
- 一次同机容器试跑因 1 核客户端配额利用率达到 85%–93% 而被排除。正式表格使用另一台 Windows 客户端；dnsdist 测量窗口共计 120,988 次请求与响应，超时、ACL 丢弃和发送错误均为 0。隔离容器、临时数据库、SSH 隧道及只允许该客户端访问的临时高位端口规则已清理；正式容器仍为 v1.0.133 healthy，53 端口服务未中断。
- 受控 0% CHR 的三轮外部客户端对照见文末“受控 0% 缓存命中率对照”。

## v1.0.133 受控 0% 缓存命中率对照（2026-12-14）

- 商用参考为 Infoblox BloxOne Small Branch：4 核 Celeron @ 2 GHz、8 GB，官方参考值为 160 QPS @ 0% CHR。厂商说明该值来自受控环境下的单协议服务测试，开启额外协议/服务和环境差异会影响吞吐；因此本结果只作相近资源档对照，不等同同 CPU、同实验室复现。见[官方硬件规格](https://www.infoblox.com/resources/datasheets/bloxone-host-options#page=2)及[性能表与测试说明](https://www.infoblox.com/resources/datasheets/bloxone-host-options#page=1)。
- 测试机为 4 vCPU、7.5 GiB、`QEMU Virtual CPU version 2.5+`，服务容器配额 4 CPU；与参考档核心数/内存接近，CPU 型号、频率和虚拟化环境不同。独立 Windows 客户端经完整 dnsdist + PROXY v2 + DNS runtime 链路请求隔离端口 `15354`；隔离数据库将上游指向本机 UDP mock，固定延迟 10 ms。正式 53、生产数据库和 Mihomo 未参与压测或改动。
- 每协议每轮 20,000 个查询、并发 16、预热 0；所有压测名称均唯一，mock 对唯一名称返回 TTL 0，客户端工作负载按设计为 0% CHR。服务端健康检查仍按 2 秒间隔运行，因而运行时指标窗口额外计入健康检查请求，显示 0.23%–0.27% 的整体 CHR；不把该背景流量误作客户端缓存命中。客户端 CPU 低于 0.1 核。

| 协议 | 三轮 QPS | 中位 QPS | 中位 P50 / P95 / P99 | 服务端窗口 CHR | 客户端成功 / 错误 |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDP | 200.71 / 197.85 / 192.49 | 197.85 | 81.80 / 117.56 / 140.45 ms | 0.23%–0.24% | 20,000 / 0（每轮） |
| TCP（连接复用） | 174.62 / 174.09 / 173.04 | 174.09 | 91.36 / 125.49 / 141.32 ms | 0.26%–0.27% | 20,000 / 0（每轮） |

- 对照官方 160 QPS，UDP 中位数高约 23.7%，TCP 高约 8.8%。官方参考没有区分 UDP/TCP，且其公开数据为单协议服务；本测试包含完整代理入口并使用虚拟 CPU，所以不能据此声称同硬件下胜出。就相近 4 核/8 GB 资源档和受控 10 ms 上游而言，当前 DNS 全链路在冷查询场景已达到并略高于该公开参考量级。
- 另有一轮 UDP 20,000 次请求出现 16 次客户端超时（99.92% 成功），服务端记录 19,987 次上游响应、0 次上游传输错误；该轮不纳入上表中位数，随后补测得到零错误的有效第三轮。完整测试累计 dnsdist 窗口无 ACL 丢弃、无下游超时、无发送错误。隔离容器和临时数据库、SSH 隧道、15354 临时防火墙规则及 `/tmp/dns-alt-cold-bench-20261214*` 文件均已清理；正式 v1.0.133 容器仍 healthy，服务器网卡地址上的 UDP/TCP 53 查询成功。

## v1.0.133 受控 85% 缓存持续负载（2026-12-14）

- 使用同一台 4 vCPU / 7.5 GiB QEMU 测试机、4 CPU 服务容器配额和独立 Windows 客户端；完整路径为 dnsdist + PROXY v2 + DNS runtime。隔离数据库的上游全部指向 10 ms 本机 UDP mock，不访问正式数据库或 53 端口。
- UDP、TCP 各持续发送 120,000 次，16 并发、预热 128 次、15% 名称唯一（TTL 0），其余请求复用已预热名称。运行时实际 CHR 均为 84.95%。

| 协议 | QPS | P50 / P95 / P99 | 查询成功 / 错误 | CHR | 日志丢弃 / 写入错误 | 队列尾值 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 791.47 | 15.47 / 43.37 / 56.97 ms | 120,000 / 0 | 84.95% | 0 / 0 | 0 |
| TCP（连接复用） | 681.20 | 13.93 / 68.79 / 81.03 ms | 120,000 / 0 | 84.95% | 0 / 0 | 0 |

- 与此前 20,000 次短测的中位数相比，UDP QPS 下降约 0.4%，TCP 下降约 0.5%，未见随请求量增长的吞吐衰减。对照 Infoblox Small Branch 的 681 QPS @ 85% CHR，UDP 高约 16.2%，TCP 与该参考值相当；硬件核心数和内存接近，CPU 型号与虚拟化环境不同，且厂商未公开 UDP/TCP 分项数据，不能视为同条件验收。
- 合并的 dnsdist 观察窗口为 390 秒，共 240,256 次请求和响应；ACL 丢弃、下游超时、发送错误、后端丢弃及结束时未完成请求均为 0。mock 上游 36,025 次请求全部有响应。基准脚本现输出 `query_log_dropped` 计数差值，并由验证用例覆盖非零变化；本次长测计数为 0。
- 测试后隔离容器、数据库副本、临时防火墙规则、脚本目录和 SSH 隧道已清理；正式 v1.0.133 容器 healthy，服务器网卡上的 UDP/TCP 53 查询成功。

## v1.0.133 威胁域名库 50,000 条容量测试（2026-12-14）

- 测试机为 4 vCPU、7.5 GiB QEMU 虚拟机，运行正式 v1.0.133 镜像；隔离 Python DNS runtime 限 4 CPU，使用独立 Windows 客户端，DNS 仅监听 `172.20.19.113:15354`，API 使用回环高位端口。未经过 dnsdist/PROXY v2；正式 53、数据库、Mihomo 均未参与。每个场景每协议 5,000 个唯一名称、并发 32、预热 128，重复 3 轮；上游全部改指向零延迟本机 UDP mock。
- 合成列表分别为空或含 50,000 域名，后者拆成 20,000、20,000、10,000 三个来源，符合现有每来源与总量上限。未命中场景使用 `example.com` 唯一子域，命中场景使用 `rule-49999.capacity.invalid` 唯一子域并全部返回 NXDOMAIN。每轮 UDP/TCP 均 5,000/5,000 成功、无客户端错误；命中场景没有上游请求，日志丢弃与写入错误均为 0。

| 场景 | 协议 | 三轮 QPS | 中位 QPS | 三轮 P95 (ms) | 中位 P95 (ms) |
| --- | --- | --- | ---: | --- | ---: |
| 0 条规则，未命中 | UDP | 189.42 / 197.91 / 199.02 | 197.91 | 204.92 / 192.70 / 194.09 | 194.09 |
| 0 条规则，未命中 | TCP 复用 | 216.90 / 186.49 / 190.77 | 190.77 | 209.14 / 217.26 / 219.66 | 217.26 |
| 50,000 条，未命中 | UDP | 196.20 / 209.86 / 189.53 | 196.20 | 197.44 / 190.80 / 199.07 | 197.44 |
| 50,000 条，未命中 | TCP 复用 | 180.71 / 181.71 / 182.32 | 181.71 | 232.03 / 228.45 / 219.06 | 228.45 |
| 50,000 条，后缀命中 | UDP | 499.60 / 519.62 / 498.67 | 499.60 | 72.53 / 71.53 / 73.25 | 72.53 |
| 50,000 条，后缀命中 | TCP 复用 | 440.12 / 420.47 / 454.99 | 440.12 | 86.49 / 85.94 / 82.42 | 85.94 |

- 在该隔离测试配置下，50,000 条规则未命中吞吐相对空规则中位数低约 0.9%（UDP）和 4.8%（TCP），差异处于本轮短样本波动范围；命中路径会本地拦截，不应与上游转发吞吐直接比较。首次 query 触发懒加载，运行时 ready 时间为 2.56 秒（空规则 2.93 秒），首个命中查询约 52.48 ms（空规则 mock 查询 7.84 ms）；首次查询后容器内存约 49.33 MB（空规则 42.85 MB）。
- 对照 Infoblox Small Branch 4 核/8 GB、公开 160 QPS @ 0% CHR，该测试仅提供相近资源档下 Python runtime 的规则规模对照；CPU 型号、虚拟化、链路层次和协议测试方法不同，因此不把此表单独当作商用性能验收。完整路径的 0% 与 85% CHR 基准见前述章节。
- 测试时仅为客户端 `172.20.19.1/32` 临时开放 TCP/UDP 15354，并设自动过期；本轮清理前规则已自动过期，回读防火墙仅有原 53/443 规则。隔离容器、SQLite 副本、临时隧道、脚本和高位端口均已清理。随后正式 UDP/TCP 53 各进行 5 次显式 DNS 查询，全部成功；正式容器仍 healthy。
