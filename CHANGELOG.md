# CHANGELOG

## 0.16.0 · 2026-12-28

- 数据分发新增 `source = "external-addresses"`：读取 atlas `/api/export/external-addresses`，
  按客户推送 `kind = "external-addresses"` 的客户外部地址快照到中心（供暴露面评估与灯塔许可下发）。

## 0.15.0 · 2026-12-22

- **新增流量聚合对端地址归因** `GET /api/flows/aggregate/attributed`：参数与
  `/api/flows/aggregate` 一致，读侧按 `edges[].peer_addr` 查询 Atlas 的
  `public-addresses?address=` 与 `network-interfaces?private_ip=`，响应新增按地址去重的
  `attributions`；用判别字段 `match_kind` 区分 `exact`（单候选）、`ambiguous`（多候选，
  如不同 VPC 重复私网地址）与 `unresolved`（无命中）。公网地址绑定到 ENI 时补查网卡并带回
  VPC / 子网 / 主机 / 安全组信息；地址按每批最多 200 个查询，不按 IP 逐个发请求。
- 归因只读查询 Atlas，不写回资产；未配置 `[atlas] base_url` 返回 404
  `atlas_not_configured`，Atlas 故障返回 502 `field_upstream_failed`；evidence 的 4xx / 5xx
  响应保持原样透传。
- `GET /api/evidence/openapi.json` 同步登记新端点、归因判别 schema 与错误码；README 补充
  接口说明。

## 0.14.0 · 2026-12-21

- **向 cred 暴露信任证书**：新增 `[credentials.trust_anchors]` 配置（`file` / 可选 `hosts` / 可选 `id`），
  通过 `wist-cred-peer 0.7` 的 `GET /api/v1/internal/trust-anchors` 供 cred 主动拉取；
  相对路径按 `cred.toml` 所在目录解析，`hosts` 留空由 cred 回落为认证系统登记的 host。
- 依赖升级：`wist-cred-peer 0.7`（信任证书导出端点与 `TrustAnchorFile`）。

## 0.13.0 · 2026-12-20

- **trust bundle 与 issuer keyset 消费**：
  - 新增 `[trust]` 配置（`bundle_file` / `trust_bundle_public_key_file` / `default_public_key_file` / `services`）；
  - 启动加载 trust bundle / issuer keyset（Ed25519 / ECDSA P-384 两种公钥算法，支持多 root、
    keyset `roots` 元数据自动采纳与 generation 单调校验），验签失败或 bundle services 未命中时给出明确日志；
  - 凭据验签钥与 trust-bundle 验签钥分离；数据分发 HTTP 客户端按匹配的服务/主机加载信任锚；
  - 新增 `build_with_trust` / `trust_bundle_rx` 供宿主订阅热更新；
  - `distribution.toml` 的 `ca_file` 仍保留作为额外分发信任锚。
- 依赖升级：`wist-cred-peer 0.6` / `wist-auth 0.4`（P-384 与 trust bundle 支持）。

## 0.12.1 · 2026-12-18

- **数据分发支持中心私有 CA**：`distribution.toml` 新增可选 `ca_file`（PEM，相对 distribution.toml 或绝对路径），
  启动时作为额外信任锚加入 HTTP 客户端；用于中心快照端点为私有 CA 签发证书的部署。

## 0.12.0 · 2026-12-18

- **数据分发**：新增独立配置文件 `distribution.toml`（`WIST_FIELD_DISTRIBUTION_CONFIG` 指定，或默认取主配置同目录；
  `[[targets]]` 配 `source = secure-access-units | ztna-asset-model`、`kind`、`snapshot_base_url`、`token`）；
  定时间隔 `interval_secs`（默认 300，启动即先跑一轮）按 `[evidence].allowed_tenants` 逐客户导出 atlas 数据并推送到
  `PUT <snapshot_base_url>/api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`。
- 每轮结果落盘到 `distribution-history.json`（最多保留 100 轮），新增手动触发 `POST /api/distribution/run`
  与历史查询 `GET /api/distribution/history`（目标概览不回显 token）。
- 新增 `distribution.example.toml` 与 README 配置/接口说明。

## 0.11.0 · 2026-12-17

- **新增内网关注会话代理** `GET /api/flows/internal`：拆 `tenant` 后透传证据服务
  `/internal/flows/internal`，并在 OpenAPI 里登记 `InternalFlowRow` / `InternalFlowPage` 与筛选参数
  （`rule_id` / 时间重叠 / 来源三字段），供内网关注流记录查询。
- **OpenAPI 同步流记录 v2 双读**：`FlowRow` 补 `traffic_role` / `instigated_by` /
  `initiated_direction` / `tcp_flags`，`/api/flows` 与 `/api/flows/aggregate` 补三个
  来源筛选参数；`FlowEdgeRow.initiator` 说明改为聚合自 `instigated_by`。
  筛选与响应字段本身是原样透传证据服务，BFF 不改透传逻辑。

## 0.10.0 · 2026-12-17

- **新增流量拓扑聚合代理** `GET /api/flows/aggregate`：拆 `tenant` 后透传证据服务
  `/internal/flows/aggregate`，并在 OpenAPI 里登记聚合响应与 `min_bytes` / `limit` /
  `bucket_seconds` / `port` / `peer_port` 参数（单平面 `internet` / `full`，不收 `all`）。
- **`GET /api/flows` 透传 `port` / `peer_port`**：供流量拓扑边下钻到窗口明细，
  OpenAPI 参数清单同步补齐。

## 0.9.0 · 2026-12-14

- **`/api/api-status` 对齐接口展示契约**：补齐 `enabled` / `listen_addr` /
  `credentials_enabled` / `openapi`（本服务自己那张清单）；`required_role` 改为单值，
  另给 `required_roles` 数组。
- **`/api/api-self-check` 增加无令牌基线**（`no_token`，期望 401）：能区分「令牌没用」
  与「鉴权闸没工作」；返回补 `base_url` / `required_role`。
- 自检失败返回体按 **4 KB** 截断（按 UTF-8 边界），并标 `body_truncated`；
  成功仍不回传响应体。
- 新增**安全访问系统** CRUD 代理：`/api/atlas/secure-access-systems` 及 `{id}`、`/retire`。
- 探活 / 自检 / 上游 client 关闭系统代理（`no_proxy()`）：`HTTP_PROXY` 不能把回环
  或内网请求发出去。

## 0.8.9 · 2026-12-13

- **安全访问单元**：新增 9 条显式写代理（建 / 改 / 退役单元、确认快照、从业务单元导入、
  成员 upsert / 关闭 / 剔除）与 `effective-ips` 读代理；浏览器经 BFF 管理安全访问单元，
  `X-Actor` 与客户仍由 BFF 注入。
- 新增 `GET /api/api-status`：探活 + 两套 OpenAPI + 对外地址的单快照；页面「接口可用性」优先用它加载整页。
- 新增 `POST /api/api-self-check`：请求体可选 `{ "token": "wcr_…" }`，
  用该令牌在本机回环真调固定几条接口；令牌只进请求头，不进日志、不回显，不写业务数据。
- `/api/evidence/openapi.json` 增加 `servers`（按 `X-Forwarded-Proto` + `Host`）与错误码 enum。

## 0.8.8 · 2026-12-13

- **页面能建 / 改业务单元了**：BFF 新增四个写代理 —— 创建单元、编辑单元、退役单元、
  增删归属。之前 `/api/atlas/*` 只放行 GET，点「创建」直接报 `Method Not Allowed (405)`，
  业务单元只能在库上手工建。
- 写操作可按角色收紧（`atlas.write_roles`）；不配 = 不做额外角色校验，与旧部署一致。

## 0.8.7 · 2026-12-11

- OpenAPI 文档补上 `plane`（`/api/flows` 支持 `internet|full|all`，`/api/flows/peers` 只支持
  `internet|full`）。**行为无变化**：BFF 一直把未识别参数原样透传，取值白名单在证据服务（0.7.0 起）。
- 契约测试补两条：`plane` 原样到达上游（列表与对端反查各一）。

## 0.8.6 · 2026-12-08

- **「采集目标」不再把丢弃算进去**：`agent_collect_targets` 按 outcome 展开时，以前
  `succeeded + failed + dropped` 全累加进 `collect_targets`，页面读成「一共 303 个目标」——
  实际只有 153 个（容器采样上限 bug 时期 `dropped=150`）。现在 `collect_targets` 只算真正
  试过的（`succeeded + failed`），`dropped` 仍单独一列。
- 配合 agentd 0.58.7：`dropped=0` 也会上报，所以恢复后「丢弃」会立刻归零，
  不再挂着最后一次非零值等 VM 的 lookback 过期。

## 0.8.5 · 2026-12-06

- `/api/ingest/stats` 新增第 4 条通道 `flows`（主机流量）：读证据服务的
  `/internal/flows/stats`，看板「数据进来没有」从此能单独看流量有没有在入库
  （之前只有证据 / Atlas / 运行指标三条，流量写没写进来看不出来）。
- 证据服务还是老版本（没这个端点）时，这一行会写明「升级 wist-evidence 0.6.1+」，
  不静默缺一块。
- 流量通道不报窗口计数（`received` 恒 `null`）：`flow_window` 是窗口聚合表，
  重发是同键覆盖，没有 O(1) 的窗口 count。

## 0.8.4 · 2026-12-05

- `/api/metrics` 的主机侧新增 `internet_receive_bytes_per_second` /
  `internet_transmit_bytes_per_second`：把 agentd 的公网出入计数器
  （`system_network_internet_{receive,transmit}_bytes_total`）按采样窗口换成字节/秒，
  与其它字段一样「单位由 BFF 换算好、页面不做算术」。
- 口径：只含「一端是公网」的流量（eBPF 流采集）；流采集没跑或窗口内还没有
  settled 样本时两个字段为 `null` —— 那是「未采集」，不是 0。
- `wist-metrics` 依赖 0.13 → 0.23：这两条指标的 spec 只在 0.23 里有。

## 0.8.3 · 2026-12-03

- 新增 `POST /api/atlas/hosts/{id}/retire` 代理：BFF 只放行这一条**显式写路由**，
  主机 ID 按 UUID 形状校验；`/api/atlas/{*rest}` 仍然只允许 GET，atlas 的其它写面不暴露给浏览器。
- 退役接口幂等；仍在被观测的主机会被 atlas 以 409 拒绝，BFF 原样透传状态码与响应体。

## 0.8.2 · 2026-11-30

- `GET /api/flows` 的 OpenAPI 文档补上 `exclude`（逗号分隔的排除地址）与 `bytes_gt`
  （字节下限，严格大于）两个参数。BFF 一直把这组 query 原样透传给证据读口，
  行为不变 —— 改的是文档，让「接口说明」与真实契约一致（上游 `wist-evidence` 0.6.0 新增）。

## 0.8.1 · 2026-11-29

- **`GET /api/integration` 增加 `flows` 段**（主机流记录）：写端点 `<sink>/internal/flows`、
  两字段 `{cust_id, body}`、证据服务侧的批量上限（4096 条 / 4 MiB）、以及站点侧应复用的
  连接器 id（`wist-field-evidence`）。
- 目的：数据面接入页要有第四条通道的地址与可复制配置；不再靠人记路径。
  老页面忽略这个键即可（加法）。
- `GET /api/health` 的 `interfaces` 增加 `flows_read`（真读一次 `/internal/flows?limit=1`）：
  探活结果里能看到流量读链路是否通（**空结果是 200**，不代表没数据）。

## 0.8.0 · 2026-11-28

### 新增（主机流记录查询的浏览器面：`GET /api/flows`、`GET /api/flows/peers`）

- 两条只读接口，原样代理到证据读口的 `/internal/flows`、`/internal/flows/peers`
  （写在数据面直投，不经 BFF）。
- 客户闸与 `/api/evidence` 同一套：`tenant` 先拆出来校验（越界 403 `tenant_not_allowed`、
  多客户未指定 400 `tenant_required`），浏览器传的值不直接透传。
- 筛选与翻页参数不在 BFF 重复实现：定义在证据服务，两边各写一套同名校验只会漂。
- `/api/evidence/openapi.json` 同步补上这两条路径与 `FlowRow` / `FlowListPage` / `FlowPeerRow`：
  「接口可用性」页渲染的就是这份清单，不补就是页面自己少报了两个接口。

## 0.7.7 · 2026-11-15

- **`GET /api/ingest/stats` 改成「累计 + 最后一次」，可秒级轮询**：数据面的累计量由
  各自服务的进程内计数器给（O(1)），BFF 不再每次做窗口 count。每条通道多一个 `total`
  （累计写入量），`received` 只在显式传 `window_seconds > 0` 时给。
  **`window_seconds=0` = 只看累计**，概览页 3 秒轮询走这条。
- **Atlas 的单位从「批」改成「条」**：计数器记的是快照里的记录条数，不再是 `ingest_job` 行数。
- **指标通道给「最后一次样本」不再用瞬时查询**：数据源停了以后 VM 会把序列标 stale，
  匹配全部指标的瞬时查询直接返回空，会把「三小时前停的」报成「从来没有过」。改成
  `last_over_time` 两段回退（先 5 分钟、空了再 1 小时），平稳时不多付代价。
- **移除折线用的两个历史接口（不再有调用方）**：`GET /api/metrics/hosts/history`、
  `GET /api/metrics/agents/{agent_id}/history`。主机卡已改成实心读数条，不走区间查询。

## 0.7.6 · 2026-11-15

- **新增 `GET /api/ingest/stats`（数据面「有没有进来、进来多少」）**：概览页原来只有四个域的
  **探活**（端点通不通），但「探活 ok」不等于「有数据在进」—— 配置对、上游没发的时候看上去一切正常。
  这个端点按三条通道报窗口内收到了多少 + 最后一次时间：
  - **证据** → 调 `wist-evidence` 的 `GET /internal/evidence/stats`（条）；
  - **Atlas** → 调 `GET /internal/atlas/stats`（行 `ingest_job` = 一批，所以单位是批）；
  - **运行指标** → 直接问 VictoriaMetrics（`count_over_time` + `last_over_time` 的 `timestamp`，样本）。

  三个单元**故意不统一**（条 / 批 / 样本）：强行折算成一种单位只能靠编，
  而页面要回答的只是「在不在进、大概多少」。服务还没给端点时返回 `note`（不报 500、
  不自己翻页凑数、也不去读别人的库），页面把缺什么直接写在那一行下面。
  需要 `wist-evidence ≥ 0.3.1` / `wist-atlas ≥ 0.7.1` 才会真的出数；没升也安全（`received` 为 null）。

## 0.7.5 · 2026-11-12

- **`/api/health` 回显版本**：`version`（本服务构建版本，`CARGO_PKG_VERSION`）与
  `stack_version`（站点栈版本）。栈版本与 `wist-center` 同一个口径：环境变量
  `WIST_FIELD_STACK_VERSION` 优先，其次读 `WIST_FIELD_STACK_VERSION_FILE`
  （默认 `/config/stack-version.txt`，由 compose 把栈根 `version.txt` 只读挂进来）；
  两者都没有就返回 null，页面显示「—」，不编一个假值。
  页面左下角要能直接看出「页面 / 接口 / 栈」跑的是哪一组，不用再进容器 `docker inspect`。
  同时不动现有字段（`status` / `sources` / `interfaces`），老前端不受影响。
- **新增 `GET /api/metrics/hosts/history`（一屏主机的三条走势）**：主机卡上原来只有瞬时值，
  因为按 agent 单查 `/api/metrics/agents/{id}/history` 的话，13 台就是 13 个请求、每 30 秒一轮。
  新端点用 `avg by (agent)` 的 `query_range` 一条查询覆盖全队，三组：负载 / 内存使用率 /
  系统盘使用率，按 `agent` 归行，每条序列只留最后 120 个点（响应 ~117 KB / 13 台）。
  单位不在后端换算：负载是原始值（前端按核数折算），内存/磁盘是 0..1 的比例。
  鉴权 / 租户 / 未配置 三条口径与 `/api/metrics` 完全一致。
- **新增 `GET /api/metrics/middleware`（中间件层读数）**：按家族（kafka / mysql / pg / doris /
  container）各一条 `{__name__=~"<prefix>_.*"}` 即时查询，带回**全部序列与当前值**，label
  原样保留；布局留给页面（broker 卡 / 实例表）。没数据的家族也列出（`metrics: []`），
  页面才能说「契约在、采集没开」，而不是静默少一层。注意 Kafka 的 `instance` 有两种形状：
  broker 级是 `kafka:<cluster>:<broker>`，集群级（consumer group / 离线分区）是
  `kafka:<cluster>`——按 instance 直接分组会把一台 broker 拆成两张卡，页面侧按「节点 + 集群」聚合。

## 0.7.4 · 2026-11-12

- **预签名能力只认 `s3`**：`/api/evidence/capabilities` 的 `presign_supported` 原来是
  「不等于 `file` 就可签」，现在改成「**只有明确报 `s3`** 才可签」。
  起因：`wist-evidence` 0.3.0 多客户部署会报 `objects.kind = mixed`（部分客户在本地目录），
  旧判法会说「可签」，页面先吃一个 501 再回落。`file` / `mixed` / 探测不到一律走
  BFF 代理读正文（两种后端都读得出来）。
- **`/healthz` 回显启动时读到的客户清单**（S4）：`{"status":"ok",
  "customers":{"mode":"single|multi","ids":[...]},"auth":"cred|ingress"}`。
  多客户站点的故障大多是「客户集合不对」（清单没对齐 / 忘了 localize / 容器没重建），
  这一行就能一眼看出来。**不报**证据地址与 default tenant（服务端兜底，不外露）。

## 0.7.3 · 2026-11-11

- **资产拓扑按客户隔离**：`/api/atlas/*` 不再多客户站点一律 501。
  - 用与证据完全相同的出口选客户：多客户不带 `?tenant=` → **400 `tenant_required`**；
    越界 → **403 `tenant_not_allowed`**（不回显客户清单）；单客户自动选中。
  - 校验后 BFF **自己**把 `tenant=<cust_id>` 追加给上游（atlas 0.4 起读接口按 `?tenant=` 选库）；
    浏览器传的值不直接透传，其它 query 参数原样保留且 `tenant` 只出现一次。
  - 删掉 0.7.2 的 `501 atlas_not_multi_tenant` 闸门与它的契约用例；
    新增 3 条用例（转发校验后的客户 / 缺租户 400 / 越界 403）。
- 一个内部细节：query 值用了个手写的百分号编码（只编客户号那一个值），不为此引入依赖。

## 0.7.2 · 2026-11-11

- **修镜像构建**：`docker/Dockerfile` 不再跑 `apt-get`。
  `ubuntu:24.04` 本来就自带 `useradd`，运行期真正缺的只有「根证书 + 静态 busybox」，
  改成从 `alpine` / `busybox` 镜像直接 `COPY`，少一个构建期网络依赖。
  起因：GitHub runner 的 buildkit 容器解析不了 `archive.ubuntu.com` / `ports.ubuntu.com`，
  `apt-get update` 连续三次 `exit 100`，把一条只做打包、零编译动作的流水线卡死。
  镜像内容与 0.7.1 一致（二进制没变），只是打包方式变了。

## 0.7.1 · 2026-11-11

> ⚠ 这个版本**只发布了二进制，没有镜像**：镜像构建被 CI 网络故障挡住，见 0.7.2。
> 部署请用 0.7.2 及以后。

- **`/api/atlas/*` 在多客户站点显式失效**：返回 `501 atlas_not_multi_tenant`。
  atlas 的租户是独立 UUID，读接口也还不按客户过滤 —— 多客户站点继续放行等于
  “看着能用、实际跨客户可见”，这种半可用状态比坏掉更危险（与“页面能开但永远 401”同一类问题）。
  单客户站点（`allowed_tenants` 为空或只有一个）行为完全不变；`atlas` 未配置时仍回 404。
  真正的隔离（每客户拓扑库 + `?tenant=` 注入）见 `wist-field-stack` 的 `docs/atlas-m1.7-tasks.md`。

## 0.7.0 · 2026-11-11

- **多客户（M1.5）：按客户读证据 + 指标**。一套 BFF 服务多个客户，客户由**服务端**决定，
  浏览器只能“选”，不能“授”。
  - `[evidence] tenant` → `default_tenant`（**旧名仍可读**，`serde alias`），
    并且接上了 `${VAR}` 展开（以前模板只能写字面量）；
  - 新增 `allowed_tenants`：本栈服务的客户集合（本期来自配置；M2 换成凭据的 `resources.tenants`）；
  - `?tenant=` 语义：集合内 → 用它；越界 → **403 `tenant_not_allowed`**（不回显客户是否存在）；
    多客户不带 → **400 `tenant_required`**；单客户站点行为不变；
  - 四条读路径（list / get / content / presign）**全部**走同一校验；
  - 新增 `GET /api/session` → `{subject, roles, tenants}`，**不返回默认客户**
    （前端不许猜默认值，那类退化是看错客户的来源）；
  - 运行指标的所有 PromQL 统一注入 `tenant_id="<当前客户>"`（多客户的指标存在同一个 VM 里）；
  - 启动日志打出 `default=… allowed=N` 与“单/多客户”判据，便于现场排障。
- `/api/integration` 的 `customer` / `cust_id` 改为**当前选中的客户**（不再是配置单值）。
- 已知缺口（不在本期）：`/api/atlas/*` 仍不按客户过滤（atlas 租户是独立 UUID），
  代码与测试里都显式标注。


## 0.6.7 · 2026-11-11

- **`[metrics]` 新增 `write_url`（数据面视角的写入端点）**：与 `[atlas] sink_url` 同一性质 ——
  BFF 自己不用它，只透给「数据面接入」页 copy。`base_url` 保持 BFF 视角（栈内查询入口）不变。
- **`/api/integration` 新增 `metrics` 块**：
  `{ write_url, import_path, env, base_url }`，并把 `CONSOLE_VM_ENDPOINT` 一并放进
  `warp_parse.env`。变量名与导入路径是**协议事实**，收在 `api.rs` 两个常量里，
  页面不再手写 —— 原来页面写的是 `WIST_METRICS_ENDPOINT`，而数据面真正读的是
  `CONSOLE_VM_ENDPOINT`，两边对不上只会得到「接完了但没数据」。
- 没配 `write_url` 时回 `metrics: null`，**不编造占位地址**。

## 0.6.6 · 2026-11-09

- **`[verify].audience` 支持 `${…}` 展开**（与 `[init]` / `[publish]` 的字段同一机制）。
  audience 是**部署事实**：它必须等于 cred 侧那个 peer / 认证系统的名字，而不同站点往往
  用不同名字（例如 `local-field-alpha`）。以前只能改 `cred.toml` 本身，现在栈可以用
  `FIELD_API_AUDIENCE` 之类的变量渲染，站点在 `values/<系统>/sys_value.yml` 里设一次就行。
- 占位符解不开时启动期就报 `unresolved environment variable(s) in "…"`，不会拿占位符
  当 audience 继续跑 —— 那种情况 cred 侧只会得到 400 `audience_mismatch`，错在对端、极难查。
- 行为不变：不含 `${}` 的字面量原样使用（老配置零改动）。

## 0.6.5 · 2026-11-09

- **证据读接口的路径 key 改成「调查命令 id 优先」**：`GET /api/evidence/{cmd_id}`、
  `POST /api/evidence/{cmd_id}:presign`、`GET /api/evidence/{cmd_id}/content`。
  发起调查的人手里只有 `cmd_id`（证据 id 是不透明的、也不该由人转抄）；
  列表行里的 `artifact_id` 仍然可用 —— 定位规则在证据服务，BFF 只做路径安全校验与透传。
  路径参数名从 `artifact_id` 改成 `cmd_id`，URL 形状与鉴权不变。
- **列表支持 `?cmd_id=` 筛选**：`GET /api/evidence?cmd_id=cmd-...` 原样透传给证据服务，
  给页面的主筛选位用（命令 id 是发起调查的人手里唯一的关联键）。
- **新增 `GET /api/evidence/openapi.json`**：证据读接口的 OpenAPI 3.1 自述（列表 / 详情 /
  能力自述 / 正文代理读 / 预签名）。浏览器能调的就是这些 `/api/evidence*`，证据服务的
  `/internal/*` 不进去 —— 所以清单由 BFF 出，「接口可用性」页拿它渲染接口列表，
  页面不再需要另存一份（与 atlas 的 `/api/openapi.json` 同一个用法）。
- 端点与其它 `/api/*` 同一道门：要操作员身份（`401` 与业务接口一致）。
- **BFF 去读 atlas 时带令牌**：`field-api.toml` 的 `[atlas]` 新增 `auth_token`（通常是
  `${SEC_ATLAS_API_TOKEN}`）。atlas 从 0.3.4 起读接口要 `Authorization: Bearer`；
  浏览器仍然只持 BFF 的 `wcr_…` 令牌，atlas 的令牌只在本进程里。
  不配 = 对面是没开鉴权的老版本 atlas。
- 代理只发令牌，不做其他改写：atlas 的 401/404 原样透传给页面（不把上游的鉴权失败伪装成 BFF 的）。

## 0.6.4 · 2026-11-07

- **`/api/metrics` 新增「业务层」：主机集合 → 命名的逻辑单元**。`field-api.toml` 里配
  `[[business.units]]`（`id` / `name` / `agents`），响应多一个 `business` 数组：
  内存、进程、采集目标数**求和**，负载与磁盘使用率取**峰值**（它们本来就是单机口径，
  相加没有意义）。另外给出 `agents_present` / `agents_reporting` / `agents_missing` ——
  「配置里有、存储里没有」的主机不会被默默吃掉。
- **未归类主机单列**：`unassigned_agents` 列出不在任何业务里的主机，记到页面上而不是漏掉。
- **归属关系只存在于配置**，不下沉到数据面：agentd / wparse 的 label 契约不动，
  改归属不用重启数据面，也不需要 `tenant_id` / `biz` label。
- **一台主机只能属于一个业务**：跨业务共用会让投入（CPU / 内存 / 磁盘）重复计账，
  启动时直接报错。`id` 必填且唯一，`name` 留空时退回 `id`。
- 接口只做加法：新增字段，原有字段与语义不变；没配 `[[business.units]]` 时 `business` 是空数组。

## 0.6.3 · 2026-11-07

- **`/api/metrics` 新增主机侧数据**：每台 agent 多一个 `host` 块 —— 主机名 / IP / OS / 架构 / 内核、
  负载（1m/5m/15m）、内存（总量 / 可用 / 使用率）、系统盘使用率与容量、最紧张的挂载点、
  运行时长、采集到的进程数。
- **趋势多四条主机曲线**：1 分钟负载、主机内存使用率、系统盘使用率、最紧张挂载点使用率
  （`max by (__name__)` 折叠多挂载点）。仍排在 agent 自观测的四个之前。
- 指标名一律按 `fact_key` 查 `wist-metrics` 的 `METRIC_SPECS`，读侧不写死名字；
  新增一条单测钉住「每个 host fact 都能解析回指标名，且能反查」。
- 兼容：老 agentd 只报自观测时，`host` 里全为 `null`，页面显示「—」，不影响原有字段。

## 0.6.2 · 2026-11-07

- **TCR 推送从发版路径里拆出去**：`release.yml` 只推 ghcr（约 2 分钟出 tag + 多架构镜像），
  新增 `release-tcr.yml` 在同一 tag 上独立跑 TCR 同步。
- 起因：TCR 在腾讯云，从 GitHub runner 上传实测要 8~10 分钟（偶发 TLS 握手超时），
  把「推 tag → 镜像可用」从 2 分钟拖到 10 分钟以上；失败还会连累整条 Release。
- 现在 TCR 同步有独立 run，失败只重跑它，不影响已发布的 ghcr 镜像与 GitHub Release。
- **镜像内容与行为零变化**。

## 0.6.1 · 2026-11-06

- **发布流水线：原生分架构构建镜像，去掉 QEMU**（与 `wist-center` 同一套）：
  amd64 在 `ubuntu-24.04`、arm64 在 `ubuntu-24.04-arm` 各自原生构建；两个架构按 digest
  分别推 ghcr / TCR，最后由独立 job 在每个仓库内合并多架构 manifest（不跨仓库搬层）。
- 起因：0.6.0 的 `Build and push` 用了 **33 分钟** —— arm64 那一段在 amd64 runner 上模拟执行
  `apt-get`。改完预期 2~3 分钟。
- **镜像内容与行为零变化**（同基底、同二进制、同入口、同 tag 规则）。

## 0.6.0 · 2026-11-06

- **改名：`wist-console` → `wist-field-api`**（crate / 二进制 / 镜像同名）：
  - 环境变量：`WIST_CONSOLE_CONFIG` → `WIST_FIELD_CONFIG`、`WIST_CONSOLE_SEC_FILE` → `WIST_FIELD_SEC_FILE`；
  - 配置文件名：`console.toml` → `field-api.toml`（示例改为 `field-api.example.toml`）；
  - 错误码前缀：`console_*` → `field_*`（`field_operator_missing` / `field_credential_*` /
    `field_role_required` / `field_credential_store_unavailable` / `field_upstream_failed`）；
  - ingress 操作员头：`x-console-operator` → `x-field-operator`。
- **凭据侧一起改**：`cred.toml` 的 `audience` 改为 `wist-field-api`，栈侧密钥项
  `SEC_CONSOLE_PEER_SETUP_CODE` → `SEC_FIELD_API_PEER_SETUP_CODE`。
  ⚠ 这是一次**重新接入**：在 cred 里新建 `wist-field-api` 认证系统并签发新令牌，
  旧的 `wist-console` 令牌与摘要全部失效（令牌需重发，不需要改代码）。
- HTTP 接口路径与业务逻辑**零变更**。

## 0.5.0 · 2026-11-06

- **新增 `GET /api/evidence/capabilities`**：把证据服务 `/healthz` 的 `objects.kind` 转成
  页面能用的形状 `{ objects_kind, presign_supported }`。
- `presign_supported = false`（`objects.kind = file`）时，证据页「打开正文」直接走 BFF
  代理读（`/api/evidence/{id}/content`），不再先发一个必然 501 的签名请求。
- 证据服务不报 `objects`（老实例）/ 探测失败时回 `objects_kind: null` +
  `presign_supported: true`，页面保持「先试签名、失败再回落」。

## 0.4.0 · 2026-11-06

- **新增运行指标读接口**：`GET /api/metrics`（存储里有什么、谁在报、即时值）与
  `GET /api/metrics/agents/{agent_id}/history`（单台趋势）。读的是**计算区自己那份**
  VictoriaMetrics —— 数据面把 agent 采集指标镜像到这里；网关栈那份仍只服务控制面观测页。
- **口径收在 BFF**：指标名 / label 键 / 单位换算取自 `wist-metrics`（读侧不再手写名字），
  CPU 换算成百分比、时延换算成毫秒；用 `count_over_time` 判「采集静默」，窗口 5m–24h、
  步长 10–900s 自动夹紧，并按点数上限放宽步长。
- 未配置 `[metrics].base_url` 时返回 `503 metrics_not_configured`（那是「这一域还没接」，
  不是故障）。引擎 / 管道统计（`wparse_*`）只写网关栈，不在本服务范围内。

## 0.3.1 · 2026-11-06

- **`/api/integration` 不再下发连接器定义**：`warp_parse` 只保留 `env`（写端点地址），
  去掉 `connector` / `sink_group` —— 数据面接入统一复用现成的 `http_sink`，
  不再引导为证据 / atlas 各建一个 `[[connectors]]`。写端点、字段约定与允许的 kind 不变。

## 0.3.0 · 2026-11-05

- **新增 `POST /api/login`**：把访问令牌换成「你是谁 + 给了什么角色」
  （`{credential_id, subject, roles, audience, expires_at}`）。契约由 `wist-cred-peer` 0.5
  统一：401 `credential_missing` / `credential_invalid`、403 `role_required`、
  503 `credential_store_unavailable`。其它接口仍是每请求 Bearer —— 登录只回答“这串是谁”，
  不换 session。前端据此能把「令牌不对」和「角色不够」分开说。
- **修 0.2.0 的自注册启动死锁**：`require_signature = true` + 尚未初始化 + 公钥不在时，
  原来是启动期拒 —— 但公钥是自注册时随 bundle 下发的，于是进程起不来、永远打不开 `/__init`。
  现在只在**未初始化**时延后验签（WARN + 健康页写出来）；已初始化仍缺公钥照样拒启动。
- **运行期降级状态显式可见**：材料在运行中被删 → `is_initialized()` 立刻变 false，
  但 listener 还握着启动时加载的证书。503 响应体与健康页都会说“重新注册后必须**重启**”。
- `client-ca.pem` 在、但读不了（权限/损坏）→ 启动期报错。原来会滑进“未初始化”分支：
  cred-peer 认为已初始化（`/__init` 回 409），listener 又起不来，表现成“一切正常但推不进来”。
- 依赖 `wist-cred-peer` **0.5**。
- 用例：单测 23、契约 16。

## 0.2.1 · 2026-11-05

- 修 0.2.0 里两个「配了但没生效」——都是靠真配置启动才发现的那类：
  1. **`[publish].endpoint` 没做 `${VAR}` 展开**：栈渲染的
     `https://${CONSOLE_ADVERTISE_HOST}:…` 会被原样当成主机名，证书能签出来、注册也“成功”，
     真错要等 cred 拨号才暴露（而且错在对方）。现在启动期就展开，变量没渲染则当场报
     `unresolved environment variable`；
  2. `[verify].require_signature` / `[init].insecure_tls` 只认 TOML 字面 bool，栈没法用变量切。
     现在字面 `true` 与字符串 `"true"` / `"${VAR}"` 都认；值不认识就是启动期错误，
     不退化成“默认关掉一个安全开关”。
- 没开验签时不再为“公钥还没下发”打 `warn`（那是新部署的正常状态），
  只在“文件在但读不了”时告警。

## 0.2.0 · 2026-11-05

- **自注册（P1）**：`cred.toml` 可以不带 `[identity]`，只给 `[init]` + `[publish]` ——
  首次启动只开 `/__init`，由本服务自己向 cred 登记并把三件材料写进 cred.toml 同目录；
  材料齐了收数监听**自己起来**（`serve_when_ready`），不需要重启进程。
- **未初始化时业务面一律 `503 peer_not_initialized`**（`/healthz` 仍通，否则容器会被
  健康检查拖进无限重启）。以前这种状态只会表现为“页面能开、接口永远 401”。
- `[init].setup_code` 支持 `${SEC_…}`：`cred.toml` 不走 BFF 的 `RawConfig`，但秘密仍
  从同一个密钥文件展开；没展开成功就启动期报错，不退化成空口令。
- `[init].ca_file` / `insecure_tls` 原样交给 `wist-cred-peer`（入口自签的信任锚，或确知跳过）；
  变量渲染出来的空 `ca_file` 按“没配”处理。
- 启动错误带上 `cred.toml` 路径；`publish_endpoint` 没主机名、`[identity]`/`[init]` 都没有
  这类配置错，都在启动期就拒。
- 依赖 `wist-cred-peer` **0.4**（P1 的 `ca_file` / `serve_when_ready` 在 0.3 里没有）。

## 0.1.13 · 2026-11-05

- **凭据状态进了「接口可用性」**：`/api/health` 多一条 `credentials`，直接读本进程的两个事实 ——
  收数监听在不在、摘要表登记了几条。三种状态说得很直白：
  `已登记 N 条凭据；收数监听 x:3103 在线` / `一条凭据都没登记：检查 cred 侧的 endpoint`
  / `收数监听不在运行`。下次「cred 那边注册了但推不进来」在页面上就能看出来，不用猜。

## 0.1.12 · 2026-11-05

- 启动时如果摘要表**一条都没登记**，打一条 `warn` 并指出两个常见原因
  （peer 没配 endpoint / cred 到不了 listener）—— 否则现象只是「令牌全 401」，无从下手。

## 0.1.11 · 2026-11-05

- **接入 `wist-cred-peer` 做认证与授权，删掉 `dev`（不校验）模式**。
  `auth.mode = "cred"`（默认）：浏览器带 `Authorization: Bearer wcr_…`，BFF 用摘要表验；
  `cred` 通过 mTLS 把 `{digest, subject, roles, expires_at, signature}` 推到
  `credentials.listen_addr`（默认 3103），**只落 sha256**，重启不丢、撤销不复活。
- 401 / 403 分开：没带 token → `console_credential_missing`；不认识 / 过期 / 撤销 →
  `console_credential_invalid`（对外不区分原因）；角色不够 → `console_role_required`。
- `auth.mode = "ingress"` 保留：入口已经做了认证、并能保证头不被伪造时可用。
- 配置 fail-closed：`mode = "cred"` 但缺 `[credentials]`、`cred.toml` 读不到、
  `required_roles` 不在 `[verify].roles` 里 —— 都在**启动期**报错，不带病运行。
- **资产读接口收进 BFF**：新增 `GET /api/atlas/{*path}` → `{atlas.base_url}/api/{path}`。
  以前 `/atlas/api/*` 由 nginx 直连 atlas-web，等于给令牌认证留了个后门；
  现在与其它接口同一道门。只放行 GET，`/internal/*` 与路径穿越一律 400。

## 0.1.10 · 2026-11-05

- 新增 `[metrics] base_url`（VictoriaMetrics）：`/api/health` 多一条「运行指标存储」探活，
  `sources.metrics` 从 `not_configured` 变成真实状态。
- `[atlas]` 新增 `sink_url`（**数据面视角**的写端点），`/api/integration` 多一块 `atlas` 接入示例
  （两字段 `{cust_id, content}`，`content` 是 DSNAP 记录），`warp_parse.env` 相应多一个 `ATLAS_SINK_URL`。
- atlas 的 `/healthz` 现在也带 `probe` 块，接口可用性页会像证据写端点一样显示
  「写探针 N 秒前成功」——两条写链路同一套判据。

## 0.1.9 · 2026-11-05

- `/api/integration` 改成**三字段契约**：示例记录是 `{cust_id, cmd_id, content}`，
  连接器不再带 `username` / `password`，`env` 只剩 `EVIDENCE_SINK_URL`；
  sink 分组名改成 `evidence-uplink`（与 `wist-console-stack` 的示例对齐）。
- 「接口可用性」的写端点检查会读证据服务 `/healthz` 的 `probe` 块，直接显示
  「写探针 12 秒前成功（3 ms）」，而不是只说「端口通」。

## 0.1.8 · 2026-11-04

- 代理读正文的响应补 `cache-control: no-store` 与 `x-content-type-options: nosniff`：
  证据正文不能被浏览器 / 中间代理缓存。

## 0.1.7 · 2026-11-04

- 新增 `GET /api/evidence/{artifact_id}/content`：代理读正文。
  证据服务 `objects.kind = file` 时不签发预签名 URL（`:presign` 回 501），页面改用这条拿原文；
  BFF 依旧不缓存、不落盘，浏览器依旧不持任何凭据。

## 0.1.6 · 2026-11-04

- 接口可用性变成**可观测的功能**：`/api/health.interfaces[]` 每条多一个 `covers`，
  写明这一次探活验到了哪一层（页面直接展示，不让「绿」含糊）。
- 证据读端点改用**真读**探活（`GET /internal/evidence?limit=1`，带服务身份）：
  鉴权、租户/敏感度闸与 PG 索引都会被验到；不再只戳 `/healthz`。
- 写端点探活只验端口就绪，**不发测试写入**（不往证据库塞垃圾）。

## 0.1.5 · 2026-11-04

- `/api/health` 新增 `interfaces`：逐条探活 `evidence_read` / `evidence_write` / `atlas`，
  回状态、延迟（`latency_ms`）与最近检查时间（`checked_at_ms`）。三个探活**并发**发，
  一个上游挂掉不会把另外两条的延迟一起拖长。
- 新增配置项 `integration.sink_health_url`：**BFF 视角**的写端点探活地址。
  它与 `integration.sink_url` 不是一回事 —— 后者是给数据面看的（BFF 到不了）。
  没配时写端点显示 `not_configured` 并说明缺哪个配置项。
- `sources.atlas` 不再单独发一次探测：直接复用 `interfaces` 里那次结果。

## 0.1.4 · 2026-11-02

- 新增 `GET /api/integration`：给「数据面接入」页返回写端点、认证方式、允许的 kind，
  以及两份可直接 copy 的 wparse 配置（连接器 + sink 分组）。**不返回站点 token**。

## 0.1.3 · 2026-11-02

- `/api/health` 的数据源键 `pipeline` 改名 `metrics`（运行指标），与前端路由 `#/metrics` 对齐。

## 0.1.2 · 2026-11-02

- 镜像构建改用 `wist-gateway` 的同一套做法：release 流水线按平台**原生**编译二进制，
  镜像只打包 `docker/amd64` / `docker/arm64`，不再在镜像内编译。
- 运行镜像改为 `ubuntu:24.04` + `busybox-static`，uid 固定 10001。
- GitHub Release 附带三个平台的原生二进制 tarball。

## 0.1.1 · 2026-11-02

- 修正运行时镜像：`busybox:stable` 需要 glibc 2.38，bookworm 只有 2.36，容器健康检查会
  直接报 `GLIBC_2.38 not found`；改用静态的 `busybox:stable-musl`。

## 0.1.0 · 2026-11-02

首个骨架：计算区运维台的 BFF。

- `GET /api/health`：聚合证据 / atlas / 采集量 / 设备状态的就绪度（后两者显式 `not_configured`）；
- `GET /api/evidence`、`GET /api/evidence/{id}`、`POST /api/evidence/{id}:presign`：
  透传证据服务，状态码与 JSON 原样返回；
- 到证据服务的身份（租户 / scope / 敏感度）只来自配置，URL 里的 `tenant` 被丢弃；
- 入口身份：`ingress` 模式要求操作者头，`dev` 仅用于本机；
- 不缓存正文、不代理正文、不自己做授权判断。
