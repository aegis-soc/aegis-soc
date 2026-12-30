# 日志源、规则与字段规范

> 平台**只与 Graylog 对接**，不直接对接任何安全设备厂商。
> 本文件定义：有哪些日志源、每个源必须产出什么字段、Graylog 侧怎么归一化、平台侧怎么消费、质量怎么验收、字段怎么变更。
> 目标一句话：**换设备只改 Graylog 规则，平台代码零改动。**

## 1. 三层职责：谁该干什么

```
安全设备（IPS / WAF / 态感 / 零信任网关）
        │ syslog / kafka / filebeat
        ▼
Graylog  ── 接入、解析、归一化、路由、留存      ← 厂商差异只在这一层消化
        │ MCP 只读（search_messages / aggregate_messages）
        ▼
平台      ── 只读消费：SOAR 封禁、LBA 行为分析   ← 只认标准字段名，不解析原始日志
```

| 层 | 负责 | 明确不负责 |
|---|---|---|
| 设备 | 产出日志 | —— |
| Graylog | 字段改名、类型转换、必填校验打标、分流入流、原始留存 | 业务判断（谁该封、谁有风险） |
| 平台 | 按 `stream + 字段清单` 拉取、聚合、判定、处置 | 兼容厂商字段差异、猜测字段含义 |

**唯一解耦点 = 标准字段名 + `schema_version`。** 只要这条守住，加设备、换厂商、换品牌都不动平台代码。

### 1.1 为什么现在必须立这个规范

平台代码里已经出现了本不该存在的厂商耦合，这是实证：

| 位置 | 现状 | 问题 |
|---|---|---|
| `backend/app/services/patrol.py:42` | `FIELD_ALIASES` 7 组、40+ 别名，源 IP 依次试 `src_ip / source_ip / client_ip / remote_addr / srcaddr / attacker_ip / source_address / sip / src / ip` | 平台在替 Graylog 擦屁股；每接一家新设备就要加别名 |
| `backend/app/engines/alert_parser.py:30` | `SOURCE_FIELDS` 14 个候选字段判断来源 | 来源分类靠猜，`source` 这种通用字段极易误判 |
| `backend/app/engines/alert_parser.py:18` | `SOURCE_PATTERNS` 8 类、含"天清/雷池/长亭/启明星辰/深信服AF"等厂商词 | 厂商名硬编码进平台正则，等于没解耦 |

这些不是 bug——是**Graylog 侧没有强制规范时，平台侧的必然退化**。规范落地后它们应逐步退化为"过渡期兜底"并最终删除（见 §7.3）。

## 2. 日志源清单

四类源，两个用途，互不混用：

| source_code | 中文名 | 用途 | 消费方 | 归一化流 | 量级 |
|---|---|---|---|---|---|
| `ztna` | 零信任 7 层网关 | 用户访问行为 | **LBA**（用户×设备×IP）、巡检（账号异常研判） | `norm-ztna` | 高 |
| `ips` | 入侵防御 | 攻击事件 | SOAR 封禁、巡检、告警 | `norm-ips` | 中 |
| `waf` | Web 应用防火墙 | Web 攻击事件 | SOAR 封禁、巡检、告警 | `norm-waf` | 高 |
| `nta` | 态势感知 / 全流量 | 全流量威胁 | SOAR、告警 | `norm-nta` | 高 |

补充约定：

- **`ztna` 是 LBA 的唯一数据源。** LBA 不得读取 `ips/waf/nta`；需要攻击上下文时通过风险事件的 `src_ip` 反查，不直接拉别家日志。
- **`ztna` 同时被巡检使用，但口径与攻击源完全不同。** 它是**全量访问日志**（`log_nature=access`），绝大多数是正常访问，威胁模型是账号被盗用；因此巡检按 `username` 聚合研判（多地登录/多设备/认证爆发/跨域），只提示、不封 IP。`ips/waf/nta` 是**告警类**（`log_nature=alert`），每条即一次已判定事件，按 IP 计频次并可封禁。同一份数据、两份契约，不重复采集。
- **日志性质决定判定主体，不能只按流名猜。** 确有厂商把告警写进零信任流，所以 `log_nature` 可在数据源页显式覆盖；不填时按 `source_code` 推导（`ztna`→`access`，其余→`alert`）。
- **同一 `source_code` 允许多条流（按流名 `name` 唯一）。** 主流用附加查询排除了某一类日志、又需要单独监控时（如零信任主流排除了 `l7_app_request_type`，认证前的 `redirect_auth` 爆破需另接一条），新增同源流并给独立 `name`（如 `ZTNA-AUTH`），不重复建源、不另造配置表。
- 新增源（如 EDR、邮件安全）**必须先在本文档登记**，再在 Graylog 建流、在平台加 `log_source` 记录；顺序不能颠倒。

## 3. 标准字段规范

分三组：**信封字段**（所有源都有）、**攻击字段**（ips/waf/nta）、**访问字段**（ztna）。字段名一旦发布不得更改，只能新增（见 §8）。

> 跨产品适配的字段需求清单（P0/P1/P2、语义硬要求、缺字段会导致哪类规则写不出来）见 [`log-standard.md`](./log-standard.md)。本文回答「平台契约字段怎么写」，该文回答「设备必须给什么语义」。

### 3.1 命名与格式硬规则

| # | 规则 | 反例 |
|---|---|---|
| R1 | 全小写 + 下划线（snake_case），不加前缀 | `SrcIP`、`gl2_src_ip` |
| R2 | IP 只用 `src_ip` / `dst_ip`，禁止同义字段并存 | `source_ip`、`client_ip`、`remote_addr`、`sip` |
| R3 | 时间统一 `ts`，**UTC 毫秒整数**；另存 `ingest_ts` | `timestamp: "2026-11-22 10:33:01"` |
| R4 | 一字段一值，禁止逗号拼接多值 | `src_ip: "1.1.1.1,2.2.2.2"` |
| R5 | 缺失用 `null`，禁止空字符串 / `-` / `unknown` / `N/A` | `username: "-"` |
| R6 | 枚举值英文小写，取值必须来自受控词表（§3.5） | `action: "已阻断"` |
| R7 | 原始值与派生值分离，原始字段只追加不改写 | 直接把 `ua_raw` 改写成解析结果 |
| R8 | 单位写进字段名：`_ms`、`_bytes`、`_count` | `duration: 30`（秒还是毫秒？） |

### 3.2 信封字段（所有源必填）

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `ts` | long | ✅ | 事件发生时间，UTC 毫秒。设备时间，非入库时间 |
| `ingest_ts` | long | ✅ | Graylog 接收时间，UTC 毫秒。用于算入库延迟 |
| `source_code` | string | ✅ | `ztna` / `ips` / `waf` / `nta` |
| `vendor` | string | ✅ | 厂商标识，小写无空格：`sangfor` / `qiming` / `chaitin` / `hillstone` |
| `product` | string | ✅ | 产品名：`af` / `ips` / `safeline` / `atrust` |
| `device` | string | 建议 | 设备实例标识（主机名或管理 IP），多台同型号时用于定位 |
| `graylog_msg_id` | string | ✅ | Graylog 原生 `_id`，**全局去重主键** |
| `schema_version` | string | ✅ | 该源当前遵守的规范版本，如 `1.0` |

> `event_id` 不要求设备提供——由平台消费时用 `uuid4` 生成，保证跨源唯一、可用于溯源。

### 3.3 攻击字段（`ips` / `waf` / `nta`）

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `src_ip` | string | ✅ | **平台主判定 IP（封禁主键）**：封禁、跨流关联、去重都用它。单值、不带掩码、不带端口。取值来源见 §3.3.1。真伪研判**不改**此字段 |
| `source_ip` | string | 可选 | 三层头 IP（TCP 包头 source address）= **直连本设备的上一跳**。IP 层不可应用层伪造，但这只保证"直连谁"：对边界设备是真实客户端，对 WAF/态感等代理后的设备则是**自家代理 IP**，不是攻击者。见 §3.3.1 |
| `xff_ip` | string | 可选 | 七层 X-Forwarded-For 解析出的客户端候选，历史口径取链**尾**。XFF 是 HTTP 头、**可伪造**，仅作研判，永不作封禁主键。真实客户端按可信代理链另行推导，见 §3.3.2 |
| `xff_raw` | string | 可选 | X-Forwarded-For 原始链（如 `1.2.3.4, 5.6.7.8`），链首=原始客户端、链尾=最近代理，供溯源与伪造检测 |
| `ip_verdict` | string | 派生 | IP 真伪结论：`real_client` / `spoofed_candidate` / `unresolved`。平台自动派生，见 §3.3.2 |
| `src_ip_confidence` | string | 派生 | 真实源可信度：`high`（L3 直连公网）/ `medium`（可信代理+XFF 公网）/ `low`（XFF 冲突）/ `none`。封禁分流依据 |
| `src_ip_source` | string | 派生 | 真实客户端取自哪层：`l3` / `xff` / `none` |
| `spoof_reason` | string | 派生 | 伪造/异常标记，逗号分隔：`xff_private` / `xff_conflict` / `l3_untrusted` / `no_xff` 等 |
| `dst_ip` | string | 建议 | 受害 IP；NAT 后为内网地址时保留原值 |
| `src_port` | int | 可选 | |
| `dst_port` | int | 可选 | |
| `proto` | string | 可选 | `tcp` / `udp` / `icmp` |
| `action` | string | ✅ | 受控词表 `block/deny/drop/reset/alert/allow/log/monitor`。**统一到"是否已阻断"语义**，见 §3.5 |
| `severity` | string | ✅ | `low/medium/high/critical`（设备原始 1–4 或 1–10 由 Graylog 折算，平台不再折算） |
| `threat_type` | string | 建议 | `webshell` / `sqli` / `xss` / `bruteforce` / `c2` / `scan` / `exploit` / `other` |
| `rule_id` | string | 建议 | 设备规则/签名 ID |
| `rule_name` | string | 建议 | 规则名或签名名（平台展示用，不参与判定） |
| `url` | string | waf 必填 | 原始请求 URI（含 path，query 见 R7） |
| `http_method` | string | 可选 | 大写 `GET/POST/...` |
| `http_status` | int | 可选 | 响应码 |
| `in_bytes` / `out_bytes` | long | 可选 | 请求体 / 响应体大小（单位字节，**写进字段名**）。两者配对才能算「小请求大响应」（外带）与「大包上传」（webshell） |
| `session_id` | string | 可选 | 会话/请求唯一标识。**关联分析第一优先线索**，见 §3.4.1 |
| `outcome` | string | 可选 | 事件结果 `success/failure/unknown/blocked/allowed`。与 `action` 不同：动作是「设备做了什么」，结果是「做成了没有」 |
| `direction` | string | 可选 | `inbound/outbound/internal/lateral`。**外联（C2 回连）判定的唯一前提**，缺了 outbound 规则写不出来 |
| `app_protocol` | string | 可选 | 应用层协议 `http/https/dns/tls/ssh/...`，与 L4 `proto` 分开 |
| `duration` | int | 可选 | 会话/事件时长，**单位以设备为准、平台不折算**，只用于量级判断 |
| `device_id` / `site_id` | string | 可选 | 设备实例标识 / 站点出口标识，多台同型号、多出口时定位用 |

> `src_port` / `proto` / `rule_id` / `in_bytes` 这几行是 v1.1 补的：文档一直有，代码直到 2026-12-13 才真正认（`FIELD_ALIASES` 补齐）。文档承诺而代码不认，等于设备给了也拿不到。


### 3.3.1 三层 IP 的语义与判定口径

一条请求经过代理 / CDN / WAF 时，会同时出现三个不同层次的"来源 IP"，它们**不是同一个字段的别名**，各自承载不同语义，允许部分缺失：

| 字段 | 层次 | 取值 | 可伪造性 | 用途 |
|---|---|---|---|---|
| `source_ip` | L3 网络层 | TCP 包头源地址 = **直连本设备的上一跳** | 应用层不可伪造；但它未必是真实客户端 | 判定"直连谁"、溯源代理、识别回源 |
| `xff_ip` | L7 应用层 | XFF 链候选，历史口径取链**尾** | **可伪造**（HTTP 头可随意塞） | 研判真实客户端；与 `source_ip` 不一致时需交叉验证 |
| `src_ip` | 平台归一 | 按下方优先级取第一个非空值 | 取决于来源 | **封禁 / 关联 / 去重的主键** |

> 🔑 **关键纠正（不可伪造的边界）**：L3 `source_ip` 不可被应用层伪造，这一点**仅对最外层、直连客户端的边界设备**才等于"真实客户端 IP"。对 WAF / 态感（NTA）等部署在代理 / 负载均衡之后的设备，它们 L3 看见的源地址是**上一层设备的 IP（自家 LB/WAF）**，不是攻击者；这些设备只能靠 XFF 识别真实客户端，而 **XFF 可伪造**。因此"source_ip 不可伪造"绝不能等同于"source_ip 就是攻击源"——这正是需要 §3.3.2 可信代理链判定的原因。

**`src_ip` 归一优先级（保持现状，本次不改）**：沿用既有 `FIELD_ALIASES["ip"]`，
按 `src_ip → source_ip → client_ip → …` 顺序取第一个非空值。IPS / 黑名单流通常只有
`source_ip`，靠第 2 位兜底——这条绝对不能删，删了这两条流会取不到 IP、巡检全废。
零信任流真机实测 `src_ip` 与 `source_ip` 双份同值，第 1 位即命中。

> ⚠️ **研判字段不参与 `src_ip` 派生**：`source_ip` / `xff_ip` / `xff_raw` 及派生出的
> `ip_verdict` 等字段，仅用于展示、溯源和研判，**绝不改变封禁 / 关联 / 去重的主键取值**。
> XFF 可伪造，让它进主键会引入误封风险；这是刻意隔离。

**一致性检测**（`waf_spoofed` 规则，沿用现有口径）：`xff_ip` 与 `source_ip` 都非空且不相等 → 标记"疑似伪造 / 经过代理"。这是**研判信号**，不改变 `src_ip` 的取值，也不自动封禁。

**缺失约定**：三个字段允许部分或全部缺失。只有 `src_ip` 是必填（由上面优先级保证至少能取到一个）；`source_ip` / `xff_ip` / `xff_raw` 缺失时如实记录缺失率，不影响主判定。

### 3.3.2 通用 IP 真伪判定（可配置）

三流日志里"哪个 IP 才是真实攻击源"取决于设备在网络里的位置，无法用一条硬编码规则覆盖所有公司。平台把这些字段做成**判定与拓扑解耦**的策略模块（`backend/app/services/ip_verdict.py`）：每家公司只填自己的可信代理网段，其余用 RFC 标准段 + 统一决策树判定。

**三层职责**（互不覆盖）：

1. **事实层**：`source_ip` 恒等于 L3 直连源，**永不写入 XFF 值**；`xff_raw` / `xff_ip` 如实保留代理链。
2. **取信层**：XFF 只在"直连源命中可信代理网段"时采信。默认取链策略 `skip_trusted` = 从链尾往左跳过可信代理与私网段，取第一个公网 IP；另有 `rightmost`（兼容历史口径）、`leftmost`。三种策略都会跳过伪造/保留段，`rightmost` / `leftmost` 不会把私网代理当客户端。直连源不在可信代理网段时忽略 XFF。
3. **封禁层**：`src_ip` 保持归一现状；本模块只产出 `ip_verdict` / `src_ip_confidence` / `src_ip_source` / `spoof_reason` 供研判与封禁分流，默认 `observe_only` 不改封禁行为。

**决策树**（L3 优先取 `source_ip`；该字段缺失时用 `src_ip` 兜底——它同样是设备可见源，语义等价）：

```
L3 直连源（source_ip，缺失则 src_ip）
├─ 公网 IP ────────────────→ real_client / high（不可伪造，直接用 L3）
│                             若此时 XFF 又声明另一公网 IP → spoofed_candidate / xff_conflict
├─ 命中可信代理网段 ──────→ 按取链策略从 XFF 推导客户端
│                             ├─ 得到公网 IP → real_client / medium（source=xff）
│                             └─ 无公网 IP   → unresolved / no_public_xff
└─ 私网且非可信代理网段 / 缺失 ───→ unresolved / l3_untrusted（不还原、不封禁）
```

**伪造 / 异常标记**（写入 `spoof_reason`，只进研判不封禁）：

| 标记 | 含义 |
|---|---|
| `xff_private` | XFF 链中出现私网 / 回环 / CGNAT / 保留地址（RFC 段，见下） |
| `xff_conflict` | L3 已是公网客户端，XFF 却声明另一个公网 IP → 疑似头注入 |
| `l3_untrusted` | L3 是私网且不在可信代理网段 → 无法还原真实客户端 |
| `no_xff` / `no_public_xff` | 命中代理但 XFF 缺失 / 无可用公网地址 |
| `no_l3` | 直连源缺失 |

**配置项**（**系统设置 →「IP 真伪研判」页面配置，落库、保存即生效**，不用重启容器）：

| 配置 | 默认 | 说明 |
|---|---|---|
| 启用 IP 真伪研判 | 开 | 总开关 |
| 可信代理网段 | 空 | **每家公司填自己实际的** LB/WAF/前置网段，**没有固定值**。⚠️ **它不是放行名单**——来自这些地址的攻击报文照常判定、照常封禁，只是攻击源 IP 改用 XFF 里的真实客户端。留空 = 不采信 XFF，代理源 IP 单列展示、不混进攻击榜 |
| 伪造 / 无效地址段 | 内置 RFC 段 | 留空用默认值（RFC 1918/1122/6598/3927/6890/2544 + 组播/保留 + IPv6 ULA/回环/link-local），一般不用改 |
| XFF 取链策略 | `skip_trusted` | `skip_trusted` / `rightmost` / `leftmost` |
| 无法判定时 | `observe_only` | `observe_only` 仅研判；`mark_suspicious` 在 `spoof_reason` 追加 `unresolved_suspicious` 标记（仍不改封禁主键） |

> 历史版本用 `.env` 的 `IP_VERDICT_*` 配置。升级时 bootstrap 会把 `.env` 里已有的值**自动导入一次**到数据库，之后以页面为准，`.env` 不再参与判定——避免"改了 env 忘了重启 / 重启了却没生效"这类问题。

**聚合口径（Top 攻击源 IP，C 方案）**：边界分析 `top_ips` 与巡检 `top_ips` 都**不直接数原始 `src_ip`**，统一走 `ip_verdict.display_ip()`：

- 配了可信代理网段 → 用判定推导的 `verdict_client_ip`（真实客户端）计数，攻击榜直接显示真实攻击源；
- 没配可信代理网段 → 私网/保留段的代理源写入 `proxy_ips` / `proxy_unresolved` **单列展示**，不混进攻击榜（此时无法还原真实客户端，如实标注）；
- 公网直连 → 原值照常计数，与旧版行为一致。

因此**没有"某家公司固定网段"的默认值**：每台 WAF/前置只需在**系统设置页**填自己实际的代理网段；不配也不会让自家代理霸榜，只是暂时看不到真实客户端。

**Graylog pipeline 侧**：规则只做"派生字段 + 伪造标记"，不要覆盖 `source_ip` / `src_ip` 这类事实字段。典型两条：可信 LB 回源时用其 XFF 头派生 `xff_client_ip` 并标 `xff_suspicious`；XFF 落在私网段时标伪造。真正的真伪判定与封禁分流由本模块统一负责，避免多条规则顺序执行互相覆盖同一字段。

### 3.4 访问字段（`ztna`）

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `username` | string | ✅（可空值） | 登录账号。**匿名访问时为 `null`，不是空串**——匿名访问本身是高价值风险信号，必须能与"字段丢失"区分 |
| `src_ip` | string | ✅ | 用户出口 IP |
| `url` | string | ✅ | 完整 path，保留原始大小写 |
| `url_query` | string | 可选 | 查询串单独存，便于脱敏（§9.3） |
| `method` | string | ✅ | 大写 |
| `status_code` | int | ✅ | 网关返回码。401/403 是行为分析主特征 |
| `ua_raw` | string | ✅ | User-Agent 原文，**不截断** |
| `ua_class` | string | ✅ | 受控词表：`pc` / `mobile` / `tablet` / `feishu` / `other` |
| `ua_browser` | string | 建议 | `chrome` / `edge` / `safari` / `firefox` / `feishu` / `other` |
| `ua_browser_ver` | string | 建议 | 主版本号，`"131"` 而非 `"131.0.6778.86"`（设备指纹按主版本聚合） |
| `ua_os` | string | 建议 | `windows` / `macos` / `ios` / `android` / `linux` / `other` |
| `app_id` | string | 建议 | 被访问的内部应用标识（零信任侧的应用 ID） |
| `app_name` | string | 可选 | 应用显示名 |
| `display_name` | string | 可选 | 员工/用户显示名（区别于登录账号 `username`）。真实设备常给 `employee_name`，经字段映射（§3.6）反写进来 |
| `gateway_node` | string | 建议 | 网关节点标识，用于定位"某节点异常" |
| `req_bytes` | long | 可选 | 请求大小 |
| `resp_bytes` | long | 可选 | 响应大小 |
| `session_id` | string | 可选 | 零信任接入会话 ID。R-3 精确关联的落点，见 §3.4.1 |
| `auth_result` | string | 可选 | `success/failure/locked/mfa_pending/unknown`。**登录爆破的正解**——现在用「WAF 对登录页 REJECT 次数」代判，设备不给 REJECT 就判不出来 |
| `outcome` | string | 可选 | 同攻击字段：动作之后的结果 |
| `assigned_ip` | string | 可选 | VPN/零信任隧道内分配地址，用于把内网地址还原到具体终端 |
| `client_type` | string | 可选 | 终端类型/设备指纹类别（`ua_class` 只能分 PC/移动/飞书） |
| `resource` | string | 可选 | 被访问资源/应用名，越权横向判定用 |
| `user_id` | string | 可选 | 用户唯一标识。与 `username` 分开：账号改名后靠它续上关联 |

### 3.4.1 关联字段：有则精确，无则标注

关联分析的线索按优先级四条，缺哪条就退一档，**不许假装精确**：

| 优先级 | 字段 | 有 | 没有 |
|---|---|---|---|
| 1 | `session_id`（或 `request_id` / `flow_id` / `trace_id`） | 精确关联，结论可直接下发 | 退化为「时间窗 + 源 IP + 账号」模糊关联 |
| 2 | `username` / `user_id` / `user_type` | 知道「是谁」，处置可落到账号（锁号/踢会话/MFA） | 只能封 IP —— 共享出口场景会打断整栋楼 |
| 3 | `src_ip` / `dst_ip` / `assigned_ip` | 归因到主体与目标 | 无法关联 |
| 4 | `ts`（时区可定） | 时间窗对齐 | 整体偏移，**静默算错**（不报错） |

模糊关联的结果**必须标注「待人工确认」**（集团标准 R-3/R-4 的硬要求）：共享代理、CDN、办公出口会让同一 IP 对应成百上千人，仅凭 IP 定性就是误报流水线。


> `ua_class` / `ua_browser` / `ua_browser_ver` 是设备指纹的**唯一依据**（`device_key = sha1(username + ua_class + ua_browser + ua_browser_ver)`）。这三个字段缺失时设备数会失真，属高优先级缺失。
> 若网关原生提供 `ua_pc` / `ua_mobile` / `ua_feishu` 这类布尔分类字段，由 Graylog 换算成 `ua_class` 单值，平台不读原始布尔字段。

### 3.5 受控词表

| 词表 | 取值 | 说明 |
|---|---|---|
| `action` | `block` `deny` `drop` `reset` `alert` `allow` `log` `monitor` | 前 4 个 = 已阻断；后 4 个 = 仅记录。平台只按"已阻断/未阻断"二分，不做设备语义翻译 |
| `severity` | `low` `medium` `high` `critical` | 设备 1–4 → 直接映射；设备 5 级或 1–10 分由 Graylog 折算 |
| `ua_class` | `pc` `mobile` `tablet` `feishu` `other` | `feishu` 单列，因为企业受管终端的唯一可靠信号 |
| `threat_type` | `webshell` `sqli` `xss` `bruteforce` `c2` `scan` `exploit` `other` | 未覆盖的先归 `other`，**不新增值**；确需新增走 §8 |

### 3.6 字段映射（设备字段 → 平台契约）

真实设备的字段名经常和契约对不上——零信任网关（如深信服 aTrust）给的是
`employee_id` / `employee_name`，而平台消费 `username` / `display_name`。
**映射做成数据源级配置**，不改平台代码、不写死 pipeline：

| 项 | 说明 |
|---|---|
| 存放 | `patrol_setting.streams[].field_mapping`，数据源页「编辑 → 字段映射」可视化配置 |
| 方向 | **平台字段 → Graylog 实际字段**（如 `username: employee_id`） |
| 取数 | 向 Graylog 请求列时按映射名发（`fields: ["employee_id", ...]`） |
| 入库 | 记录取回后反写回平台字段名，LBA / 巡检永远只见契约字段 |
| 时间列 | `timestamp` 与 `source` 自动附带，不需要配置；`ts` 被映射到设备自己的时间列（如 `occurred_at`）时以映射为准 |
| 占位符 | 映射值为 `-` / 空串时不写入平台字段（设备用 `-` 表示缺失是常见习惯，直接反写会凭空多出叫 `-` 的用户）；根治手段是 pipeline 清洗规则（`ztna.rules` stage 0），平台侧反写跳过是兜底 |
| 布尔换算 | `ua_class` 映射到布尔列（如真机 `ua_is_pc`）时自动换词表：true→`pc`、false→`other`（布尔只声明「是不是 PC」，不猜 mobile） |
| 不覆盖 | 服务端本就回了同名标准字段（如原生 `username`）时，不做映射改写 |

现场示例（零信任网关，2026-11-26 真机 Fields 面板实测）：

```
真机字段：request_method / request_uri / request_user_agent / response_status
          source_ip + src_ip（双份同值）/ timestamp / ua_is_pc(布尔)
          employee_id(UUID) / employee_name(工号)——仅部分消息携带

required_fields: ts, src_ip, url, status_code, ua_raw, ua_class, username, display_name
field_mapping:   url → request_uri, status_code → response_status,
                 ua_raw → request_user_agent, ua_class → ua_is_pc,
                 username → employee_id, display_name → employee_name
```

> employee_id 是唯一值（UUID）做 `username`；employee_name 是工号/姓名做 `display_name`。
> employee_* 仅部分消息携带（匿名/资源访问类消息没有），缺失率如实呈现，属预期。
> 平台内置默认映射即上表（`patrol_settings.ZTNA_DEFAULT_MAPPING`），配置里未显式写
> field_mapping 的零信任流自动预填；显式清空 `{}` 不覆盖。

### 3.6.1 复核字段（`optional_fields`）：先看清设备给不给，再谈判定

写判定之前必须先回答一个事实问题：**这条流里到底有没有可判的字段？**
Graylog 指定 `fields` 后**只回请求过的列**，所以不写进请求清单的字段，
在平台上和「设备没有这一列」长得完全一样——这会导致两种相反的误判：
拿不存在的字段写规则（永远不触发），或以为设备没给（其实是我们没要）。

复核字段就是为这件事存在的，它与必填字段的关系是：

| | `required_fields` | `optional_fields` |
|---|---|---|
| 语义 | 契约：缺了这条流不合格 | 查证：设备到底给不给这一列 |
| 取数 | 请求（必选） | 请求（额度允许时） |
| 缺失率 | 计入，超 0.5% 判 `degraded` | **不计入** |
| 页面 | `state` / 缺失率 | 「试取数据」里的填充条数 |
| 缺失含义 | 故障，要修 | 结论，不要修 |

默认清单（按源）：

| 源 | 复核字段 |
|---|---|
| `ips` | `status_code` `method` `query` `dst_ip` `dst_port` `content_type` + 凭据四列 |
| `waf` | 同上 + `out_bytes` + 凭据四列 |
| `ztna` | `method` `query` `content_type` `dst_ip` `out_bytes`（`status_code` 已是必填；**不请求凭据列**） |
| `nta` | `status_code` `method` `dst_ip` `dst_port` `out_bytes` + 凭据四列 |

> 完整清单以 `patrol_settings.DEFAULT_OPTIONAL` 为准（还含 `session_id` / `rule_id` /
> `direction` / `protocol` / `src_port` / `in_bytes` / `device_id` / `site_id` 等）。
> **凭据四列** = `authorization` `cookie` `headers` `token`（2026-12-30 新增），
> 是「凭据盗用攻击」规则（`credential_replay`）的唯一原料：告警类日志已拦截
> （block/ban/reject）且请求仍带 Authorization / JWT / 会话 Cookie / 令牌时单条即判、
> 严重度提到 5。零信任是访问类，每条正常请求都带 Cookie，按 IP 判必然误伤，故不请求。
> **老配置不会自动回填**（显式保存过的清单视为用户选择）：升级后要在日志源页把这四列
> 加进复核字段或点「填入推荐值」，设备列名不同（`http_cookie` / `request_header`）做字段映射。

**32 列预算的分配顺序**：必填 → 时间列 → 来源列 → 域名列 → 复核字段（内部按
`patrol.OPTIONAL_PRIORITY` 排队：关联必需 → 行为判定 → 查证）。反过来（先拼完
再截断）会把 `timestamp` 截掉，正是「时间窗静默失效且不报错」的来源。

**刻意不收的泛名**：`status`、`bytes`、`method`、`query`（裸名）。这些名字在
不同设备上分别指任务状态、流量字节、操作名、查询条件，收进来会错认；只认
`response_status` / `sc_status` / `request_method` / `uri_query` 这类精确名。
代价是可能漏认某种设备，但可通过「试取数据」看到的真实列名补一条字段映射。

**`ua_family` 是派生字段**：由 `ua_raw` 现算（`app/services/ua_probe.py`），
枚举 `browser / curl / python / go / sdk / scanner / headless / other`，
设备直接给出时不覆盖。它与 `ua_class`（设备类型 pc/mobile/飞书）语义正交，
不能互相替代——同一个终端既可能跑浏览器也可能跑 `python-requests`。
空 UA 返回空串而非 `other`：多数自动化工具干脆不发 UA，这本身就是证据。

> 复核字段**默认只做「可见」**，缺失不计入健康度。写新判定前要先看到真实填充率，
> 否则就是给一个永远不响的规则表。
> **例外**：已被规则引用的列参与判定——`url` / `query` 之于载荷与扫描规则、
> `dst_ip` / `dst_port` / `dst_domain` 之于「铺开」形状规则、
> `authorization` / `cookie` / `headers` / `token` 之于凭据盗用规则。
> 它们仍按复核字段对待（不计缺失率），但**没请求就等于该规则整体空转**，
> 所以巡检执行日志会专门报一行口径自检（如「已拦截告警 N 条，但一条都没取到凭据列」），
> 把「我们没要」与「设备没有 / 真没攻击」区分开。
>
> **凭据列的脱敏纪律**：`authorization` / `cookie` / `headers` / `token` 的值只用于判定，
> `credential_probe` 只输出「载体名 + 类型 + `***`」，凭据原文不落库、不进告警与飞书卡片、
> 不外发给 AI（含 `full` 档）。「试取数据」的样本表按 `PROBE_SAMPLE_FIELDS` 白名单展示，
> 不含这四列；只有管理员看的「服务端原始返回」摘要可能带原文，用于核对设备到底给没给。

### 3.7 值映射（厂商枚举 → 平台标准词表）

字段名之外，**字段值**也随厂商各异：绿盟 IPS 的 `action=1` 是仅告警、`3` 是阻断、
`8` 是封禁；某 WAF 的 `action` 又是 `permit`(放行)/`drop`(拦截)/`block`(封禁)。
巡检规则**只认平台标准词表**，厂商差异由数据源级 `value_mapping` 配置抹平：

```
标准词表：observe(仅告警/记录) · audit(审计) · block(阻断) · ban(封禁)
          pass(放行) · reject(拒绝) · unknown
```

配置形态（数据源抽屉可视化编辑，与 field_mapping 并列）：

```json
"value_mapping": {
  "action": { "1": "observe", "3": "block", "6": "audit", "8": "ban" }
}
```

| 规则 | 说明 |
|---|---|
| 显式优先 | value_mapping 命中的值直接采用；**数字枚举必须显式配置**，启发式猜不了 |
| 启发兜底 | 未命中走关键词推断（banned→ban、drop→block、permit→pass、reject→reject、audit→audit…） |
| 不改语义 | 映射值不在标准词表时原样返回，规则判定自然落空，绝不悄悄改写 |
| 字段固定 action | 采集与巡检都只取 `value_mapping["action"]`。设备列名叫 `waf_action` 时，先在 `field_mapping` 里把它指到 `action`，原始值仍填设备真实取值；配在 `waf_action` / `severity` 名下的组**不会被读取** |

> 两层结构必须按字段拆开再喂给 `normalize_action`（见 `edge_collector.action_map_of`）。整份
> `value_mapping` 直传会让 `.get("1")` 永远落空，表现为边界页动作三分全落「未知」——巡检侧
> 自己取了 `.get("action")` 又是对的，两边不一致最难查（2026-12-12 修）。

界面上怎么看已配的映射：数据源列表新增「映射」列，上行为字段映射条数、下行为值映射条数，
悬停展开明细；出现橙色表示有组不生效（字段名不是 action），编辑抽屉里同样的组会给出红字警告。

流级还可配 `ip_whitelist`（每行一个 IP，如监控探针），命中的地址不进巡检候选。

**三流真机字段参照（2026-11-27 用户口径）**：

| 流 | 关键字段 | 说明 |
|---|---|---|
| IPS | `source_ip` `dst_ip` `action`(数字枚举) `threat_type` `event_msg` `scountry/scity` `security_name` `dst_port` `protocol` | action 需配值映射（1=告警 3=阻断 8=封禁，具体按厂商文档） |
| WAF | `source_ip` `src_ip`/`XForwardedFor` `waf_action` `r_url` | XFF 多 IP 链取最后一个为真实客户端 IP；与直连地址不一致 → 伪造 |
| 零信任 | `l7_app_request_type` `src_ip` `dst_domain` | redirect_auth=认证重定向、anonymous_access=匿名访问；dst_domain 供多域名扫描检测 |

默认映射预填：WAF 流 `url←r_url`、`action←waf_action`；零信任流见 §3.6。
取数列按 required_fields 请求（WAF 含 waf_action/r_url/xforwardedfor，零信任含
l7_app_request_type/dst_domain），未在映射里的厂商原生命按原名保留在记录里，
规则层通过内置别名（FIELD_ALIASES）定位。

## 4. Graylog 侧落地规范

### 4.1 流的分层

每个源建**两条流**，职责不同：

| 流命名 | 内容 | 保留期 | 谁读 |
|---|---|---|---|
| `raw-<vendor>-<product>` | 解析后的原始字段，不改名 | 7–30 天 | 只用于排障、回溯，平台**不读** |
| `norm-<source_code>` | 严格遵循本规范的标准化字段 | 与业务一致 | **平台唯一读取入口** |
| `norm-<source_code>-reject` | 必填字段缺失的日志 | 7 天 | 平台不读，用于质量看板与规则修复 |

混合品牌同源（如两台不同厂商 WAF）时，`raw-` 流分开建，`norm-waf` 合并——平台的 `source_code` 只有一个 `waf`，靠 `vendor` 字段区分。

### 4.2 pipeline 三阶段

```
Stage 1  rename    设备字段 → 标准字段（只做映射，不做加工）
Stage 2  cast      类型转换：ts → UTC ms long、status_code → int、severity → 词表
Stage 3  validate  必填校验 → 打标；缺必填 → 路由到 reject 流
```

Stage 3 打标字段（由 Graylog 写入，平台可读，用于质量统计）：

| 字段 | 取值 | 说明 |
|---|---|---|
| `_schema_ok` | `true` / `false` | 必填校验结果 |
| `_schema_missing` | 逗号分隔字段名 | 缺失的必填字段，便于批量修规则 |
| `_schema_version` | 如 `1.0` | 该条日志按哪个版本归一化 |

> 为什么不用 `set_field` 直接补默认值：**补齐会让缺失变得不可见**。缺 `username` 补成 `""`，匿名访问和字段丢失就再也分不开——而这两者的风险含义完全不同。

### 4.3 pipeline 规则示例（ztna）

```
rule "ztna: rename"
when has_field("ua_pc") OR has_field("ua_mobile") OR has_field("ua_feishu")
then
  // 三个布尔字段 → 单值 ua_class，优先级：feishu > mobile > pc
  let cls = "other";
  when to_bool(to_string($message.ua_feishu)) == true then let cls = "feishu"; end
  when to_bool(to_string($message.ua_mobile)) == true then let cls = "mobile"; end
  when to_bool(to_string($message.ua_pc)) == true then let cls = "pc"; end
  set_field("ua_class", cls);
  set_field("source_code", "ztna");
  set_field("vendor", "sangfor");
  set_field("product", "atrust");
end
```

```
rule "ztna: cast + validate"
when has_field("src_ip")
then
  set_field("ts", to_long(to_string($message.timestamp)));       // 已是 UTC ms 时可直接赋值
  set_field("status_code", to_int(to_string($message.status_code)));
  // 匿名访问：username 缺失 → 显式置 null，不写空串
  set_field("username", to_string($message.username));            // 缺失即 null
  let missing = "";
  when !has_field("src_ip") then let missing = concat(missing, "src_ip,"); end
  when !has_field("url") then let missing = concat(missing, "url,"); end
  when !has_field("ua_raw") then let missing = concat(missing, "ua_raw,"); end
  set_field("_schema_missing", missing);
  set_field("_schema_ok", missing == "");
end
```

> 规则要写成**按 `source_code` 分文件**（`pipeline/ztna.rules`、`pipeline/waf.rules`），避免一条巨型规则互相影响；改一家设备只动一个文件。

## 5. 厂商字段映射表（持续补充）

| 厂商 / 产品 | 设备原字段 | 标准字段 | 备注 |
|---|---|---|---|
| 深信服 AF / IPS | `src` / `sip` | `src_ip`（或 `source_ip` 兜底） | L3 直连源，见 §3.3.1 |
| 深信服 AF | `dst` / `dip` | `dst_ip` | |
| 通用 WAF | `source_ip` + `xforwardedfor` | `source_ip` + `xff_ip` / `xff_raw` | 事实字段各存各的；`src_ip` **不取 XFF**。真伪按 §3.3.2 可信代理链判定，两者不等 → 研判信号 |
| 通用 L4 代理 | `source_ip`（L3 头） | `source_ip` | 经代理时为直连代理地址，不可应用层伪造；该地址是上一跳、未必是客户端，见 §3.3.1 |
| 深信服 AF | `attack_name` / `threat_name` | `threat_type`（折算） / `rule_name` | 中文威胁名需映射到词表，映射不到归 `other` |
| 启明星辰 IPS | `SRC_IP` / `DST_IP` | `src_ip` / `dst_ip` | 大写字段，rename 时 lowercase |
| 启明星辰 IPS | `SEVERITY`（1–10） | `severity` | 按 1–3 low / 4–6 medium / 7–8 high / 9–10 critical |
| 长亭雷池 SafeLine | `remote_addr` | `src_ip` | |
| 长亭雷池 | `request_uri` | `url` | |
| 长亭雷池 | `attack_type` | `threat_type` | |
| 零信任网关（深信服 aTrust） | `ua_pc` / `ua_mobile` / `ua_feishu` | `ua_class` | 三布尔合一，优先级 feishu > mobile > pc |
| 零信任网关（**真机实测** 2026-11-26） | `request_method` | `method` | |
| 零信任网关（真机实测） | `request_uri` | `url` | query 串含 `?s_cache=...` 类缓存参数，按 R7 拆 `url_query` |
| 零信任网关（真机实测） | `request_user_agent` | `ua_raw` | 完整 UA 文本，可派生 ua_browser / ua_os（真机样本：Firefox 141 / Windows） |
| 零信任网关（真机实测） | `response_status` | `status_code` | |
| 零信任网关（真机实测） | `src_ip` + `source_ip` | `src_ip` | 双份同值；src_ip 已在时不并第二份 |
| 零信任网关（真机实测） | `ua_is_pc`（布尔） | `ua_class` | true→`pc`；false 不猜 mobile，交 ua_raw 文本兜底 |
| 零信任网关（真机实测） | `employee_id` / `employee_name` | `username` / `display_name` | UUID 唯一值 / 工号；**仅部分消息携带**（匿名与资源访问类消息没有） |
| 零信任网关 | `user_name` / `account` | `username` | 匿名时设备可能给 `anonymous` 字符串 —— **需在 Graylog 转成 null**，否则与真实账号混淆 |
| 零信任网关 | `app` / `app_name` | `app_id` / `app_name` | 若网关只给名字，`app_id` 用名字的稳定哈希或直接复用名字，**上线前定死** |
| 零信任网关 | `gateway` / `node` | `gateway_node` | |

新增设备时，这张表必须先补一行，再写 pipeline 规则——表是规则的唯一依据，避免"规则里改了但没人知道"。

## 6. 平台侧消费规范

### 6.1 日志源注册（配置化，不硬编码）

平台不新建第二套配置：**扩展现有 `patrol_setting.streams`**（现在结构是 `[{name,label,stream_id,query}]`，注释里已写明"避免两处维护"）。

同源多流的典型配置：零信任认证前流（`ZTNA-AUTH`）——主流排除了带 `l7_app_request_type` 的日志，
把 `redirect_auth`（302 认证重定向）单独接成**告警类**，走 IP 扫描规则产出可封禁候选：

```json
{
  "source_code": "ztna",
  "name": "ZTNA-AUTH",
  "label": "零信任接入-认证前",
  "stream_id": "<与主流相同>",
  "query": "l7_app_request_type:redirect_auth",
  "purpose": ["patrol"],
  "log_nature": "alert",
  "required_fields": ["ts", "src_ip", "url", "l7_app_request_type", "dst_domain"],
  "optional_fields": ["status_code", "ua_raw", "ua_class", "display_name", "method", "query", "session_id", "dst_ip", "dst_port"],
  "max_records": 1000,
  "enabled": true
}
```

要点：`purpose` 只勾 `patrol`（不勾 `lba`/`edge`，LBA 只选 purpose 含 `lba` 的零信任流）；
`log_nature=alert` 让它走告警类规则（`auth_redirect_scan` 不同路径≥6（不要求归类，忽略任意目录下的 favicon/robots，
不排除 js/css/png）、`scan_sensitive_file` 单条、`scan_dir_bruteforce` 同类≥6 不同路径、
`scan_multi_vector`、`web_attack_payload`、`high_freq` ≥50 条）；**不要**把 `username` / `display_name` /
`ua_class` 放进必填（认证前记录天然没有工号，健康度校验对这类流也不提示身份列）；附加查询只取
`redirect_auth`，避免把普通 `anonymous_access` 计入高频触发误报。

现有配置结构示例：

```json
[
  {
    "source_code": "ztna",
    "name": "ZTNA",
    "label": "零信任接入",
    "stream_id": "6xxxxxxxxxxxxxxx",
    "query": "",
    "purpose": ["lba", "patrol"],
    "log_nature": "access",
    "schema_version": "1.0",
    "required_fields": ["ts", "src_ip", "url", "method", "status_code", "ua_raw", "ua_class",
                        "username", "display_name"],
    "field_mapping": {
      "url": "request_uri",
      "status_code": "response_status",
      "ua_raw": "request_user_agent",
      "ua_class": "ua_is_pc",
      "username": "employee_id",
      "display_name": "employee_name"
    },
    "enabled": true
  }
]
```

向后兼容：旧配置没有 `source_code` 时，按 `name` 推导（`IPS`/`WAF`/`ZTNA` → `ips`/`waf`/`ztna`），`schema_version` 默认 `"1.0"`，缺字段不影响启动。

**已落地**：

| 件 | 位置 |
|---|---|
| 读：配置 + 最近一轮健康度 | `GET /api/v1/log-sources`（权限 `inspection:read`，不触发 Graylog 查询，复用巡检落库的每流统计） |
| 写：新增同源流 | `POST /api/v1/log-sources`（权限 `system:*`，写审计 `LOG_SOURCE_CREATE`）；`name` 大写唯一（≤16 字符），`source_code` 决定字段契约 |
| 写：stream_id / 契约 / 启停 | `PUT /api/v1/log-sources/{key}`（`key` 为流名，如 `ZTNA-AUTH`；也兼容 `source_code` 定位该源第一条流；权限 `system:*`，写审计 `LOG_SOURCE_UPDATE`） |
| 页面 | 菜单「数据源」（`frontend/src/views/LogSources.vue`）：四源状态、同源多流、缺失率、不合规率、最近拉取；「新增数据源」新建流，抽屉里改 stream_id、日志性质与必填字段 |
| Graylog 侧规则 | `deploy/graylog/pipeline/ztna.rules` + `deploy/graylog/README.md`（建流、挂 stage、验证、排错） |

健康度的六态：`ok`（正常）/ `degraded`（缺失率 > 0.5% 或不合规 > 1%）/ `failed` / `unconfigured` / `disabled` / `empty` / `skipped` / `unknown`。
阈值集中在 `backend/app/services/log_sources.py`，与 §7.2 保持一致。

### 6.2 读取规则

| 场景 | 做法 |
|---|---|
| 取字段 | `record.get("src_ip")` 直读。**不再多候选尝试** |
| 字段缺失 | 该条记录跳过并计入 `log_source_field_missing{source,field}`，不抛异常、不整批失败 |
| 未知字段 | 忽略（Graylog 可能新增字段，平台必须宽容读） |
| 类型不符 | 按契约类型转换一次，失败即视为缺失并计数（**不做二次猜测**） |
| 契约版本 | 每轮拉取带上 `schema_version`，与注册表不一致时记 `log_source_schema_drift` 并告警 |

### 6.3 消费方与用途隔离

- LBA 只读 `purpose` 含 `lba` 的源（当前仅 `ztna`）；
- SOAR 巡检读 `purpose` 含 `patrol` 的源（`ips` / `waf` / `ztna` / `nta`）；
- 一个源可被多个消费方读，但**字段子集各自声明**，互不依赖对方新增的字段。

## 7. 质量规范

### 7.1 准入验收（接新源 / 改规则后必须全过）

| # | 检查 | 通过标准 |
|---|---|---|
| A1 | 必填字段完整性 | 抽样 1000 条，`_schema_ok=true` 占比 ≥ 99.5% |
| A2 | 时间可解析 | `ts` 为整数毫秒 100%，无字符串时间 |
| A3 | 时间合理性 | `ts ≤ ingest_ts`，且 `ingest_ts - ts < 24h` 的占比 ≥ 99% |
| A4 | IP 合法 | `src_ip` 通过 IPv4/IPv6 校验 ≥ 99%，无 CIDR、无端口 |
| A5 | 枚举合规 | `action` / `severity` / `ua_class` 100% 在词表内 |
| A6 | 主键唯一 | 同一窗口内 `graylog_msg_id` 重复率 < 0.1% |
| A7 | 匿名可辨 | `ztna` 中 `username` 为 `null` 的记录数 > 0 时，能确认是真实匿名（对照原始流抽样） |

### 7.2 运行监控（Prometheus + 数据源健康页）

| 指标 | 含义 | 告警阈值 |
|---|---|---|
| `log_source_fetch_total{source}` | 拉取条数 | 环比 7 天同时段 ±50% 告警（断流/爆发） |
| `log_source_field_missing_total{source,field}` | 缺失计数 | 缺失率 > 0.5% 持续 10 分钟 |
| `log_source_schema_drift_total{source}` | 版本不一致 | > 0 立即告警（有人在改规则未通知） |
| `log_source_count_gap{source}` | `aggregate` 总量 − 实际拉取量 | > 200 持续 2 轮（采集缺口，需补拉） |
| `log_source_ingest_delay_seconds{source}` | `ingest_ts - ts` 分位 | P95 > 60s 告警（设备/网络时钟或积压） |
| `log_source_reject_ratio{source}` | reject 流占比 | > 1% 告警（归一化规则失效） |

### 7.3 去别名的迁移路径

`FIELD_ALIASES` 不立刻删——它有过渡价值，但要**可观测、可退出**：

1. 加指标 `field_alias_hit_total{field,alias}`，记录每次靠别名兜底命中；
2. 直读命中（`src_ip` 存在）优先，别名仅在其后兜底；
3. 某别名连续 7 天命中为 0 → 从表里删除；
4. 全部别名清零后删除整张表，平台进入"严格契约模式"。

这样不会因为某台设备还没改 pipeline 就导致线上丢数据，也不会让兜底永久留存。

## 8. 变更管理

`schema_version` 语义化，`major.minor`：

| 变更类型 | 版本 | 流程 |
|---|---|---|
| 新增可选字段 | minor +1 | 文档登记 → Graylog 加字段 → 平台按需读 |
| 新增必填字段 | minor +1 | 先双写（新字段上线但暂不校验）7 天 → 再改 `required_fields` |
| 字段改名 / 改类型 / 删字段 | **major +1** | ① Graylog 同时写新旧字段 ② 平台切读新字段 ③ 观察 7 天 ④ 删旧字段 ⑤ 版本号更新 |

硬约束：

- **禁止**不经登记直接改 pipeline 字段名——平台会静默丢字段，且只在指标上表现为缺失率上升，很难定位；
- **禁止**在平台代码里出现厂商名分支（`if vendor == "sangfor"`）——同类差异一律回 Graylog；
- 每次 major 变更需在 `CHANGELOG.md` 记一条，写明影响哪些消费方。

## 9. 安全与隔离

| 项 | 规范 |
|---|---|
| 账号 | 平台使用**只读** Graylog 账号，仅授 `norm-*` 流读权限；`raw-*` 与 `reject` 不对平台开放 |
| 拉取约束 | 必须带 `stream_id` + 时间窗，禁止无 stream 全量检索；单轮条数上限按任务配置（见 LBA 采集设计） |
| 并发 | 每源独立限流，避免多消费方同时大窗口查询拖垮 Graylog |
| 敏感字段 | `url_query` 落库前对 `token/session/password/ticket/code/auth` 等键做掩码；`username` 属 PII，仅在有权限的页面展示，导出走审计 |
| 留存 | 原始日志留 Graylog（7–30 天）；平台只存事件、画像、快照，不存原始日志副本 |
| 溯源 | 平台"一键溯源"通过 MCP 回查 Graylog，不在平台侧重建日志存储 |

## 10. 落地清单

### 运维侧（接一台新设备）

1. 设备日志接入 Graylog，建 `raw-<vendor>-<product>` 流，确认能收到
2. 写 `pipeline/<source_code>.rules`：rename → cast → validate
3. 建 `norm-<source_code>` 与 `-reject` 流，配好 pipeline 连接
4. 跑 §7.1 七项准入检查，全过再继续
5. 在本文档 §5 映射表补行，在平台 `log_source` 登记 `stream_id` 与 `schema_version`
6. 观察 24 小时指标，无异常即完成

### 开发侧（消费一个新源）

1. 读注册表拿 `stream_id` / `required_fields` / `schema_version`，不写死
2. 按字段名直读，缺失计数、类型转换失败即降级
3. 补该源对应用例（含"缺必填字段"与"类型不符"两个负例）
4. 在健康页暴露该源指标
5. 更新 `docs/lba-api.md` 或相应接口文档中的数据来源说明

## 11. 与现有模块的关系

| 模块 | 关系 |
|---|---|
| 日志巡检（Patrol） | 读 `norm-ips/waf/ztna/nta`，用 L1 规则找漏封；规范落地后 `FIELD_ALIASES` 逐步退出 |
| 告警归一化（`alert_parser`） | Graylog Webhook 推送的告警也应遵守 §3 字段；`source_code` 由 Graylog 直接给出，平台不再靠正则猜厂商 |
| LBA | 只读 `norm-ztna`，按 §3.4 字段契约消费；设备指纹依赖 `ua_class`/`ua_browser`/`ua_browser_ver` 三字段 |
| 系统设置页 | 现有三流配置升级为"数据源"Tab：显示 `source_code`、`stream_id`、`schema_version`、近 24h 缺失率与延迟（只读为主，改流需管理员） |

## 12. 分期

| 阶段 | 内容 | 产出 | 状态 |
|---|---|---|---|
| P0 | 规范定稿、映射表初版、四源清单 | 文档 + 词表 | ✅ 完成 |
| P1 | Graylog 侧 `norm-*` 流与 pipeline 规则（先 `ztna`） | 可读的标准流 | 规则文件就绪，待现场按 `deploy/graylog/README.md` 导入 |
| P2 | 平台侧注册表扩展、字段直读、缺失/打标指标 | 数据源健康可观测 | ✅ 完成（接口 + 页面 + 巡检内统计） |
| P3 | `reject` 流质量看板、去别名、严格契约模式 | 厂商耦合清零 | 待做 |

> 顺序理由：`ztna` 先做（LBA 与巡检都要），`ips/waf` 跟随（巡检已在用，风险最高），`nta` 最后（消费方少）。
