# LBA：零信任 7 层网关行为分析系统设计

> LBA = L7 Behavior Analysis。数据源：Graylog 上的零信任 7 层网关日志（username / src_ip / url / ua_raw / method / status_code / app_id / gateway_node 等）。
> 上层能力：IP / 账号 / UA / 应用画像、风险策略引擎、风险事件、告警、日志溯源。
> **本文结论先行：LBA 不另起炉灶，作为 AegisSoc 的一个域（`lba`）集成，只新增一个 `lba-collector` 采集容器。**
>
> 字段与流的规范以 [`docs/log-source-spec.md`](./log-source-spec.md) 为准：LBA 只读 `norm-ztna` 流，按该文档 §3.4 的访问字段契约消费，不在采集器里做「多候选字段名猜测」。

---

## 0. 集成 vs 独立：为什么做成模块

独立方案（单独的 FastAPI + Vue3 + MySQL + Redis + 前端）会重复建设 AegisSoc 已有的东西：

| 能力 | 独立方案要重建 | AegisSoc 现状 | 结论 |
|---|---|---|---|
| Graylog MCP 客户端 | 要写一套 | 已有（巡检在用，含错误处理） | 复用 |
| MCP 地址 / Token / Stream 配置 | 要做配置页 | 已有 MCP 配置界面，ZTNA 流已映射 | 复用，零新配置 |
| 登录 / JWT / RBAC | 要做一套 | admin / operator / auditor 三角色 | 复用，加 `lba:*` 权限位 |
| 操作审计 | 要做一套 | 全链路审计已有 | 复用 |
| MySQL / Redis | 要部署两套 | 已有 | 复用，新增 4 张 `lba_` 表 |
| Vue3 前端骨架 | 要做一套 | 已有（含 i18n、菜单、路由守卫） | 复用，加菜单组 |
| 告警输出 | 要对接飞书 | 已有飞书 Webhook 卡片体系 | 复用 |
| 处置闭环 | 只能告警 | 黑名单 API + 6 级封禁规则 + 白名单优先 + 熔断 | **LBA 风险事件一键封禁——独立方案给不了的最大增益** |
| 部署 | 多一套 compose | install.sh / 升级文档齐全 | 只加一个 collector 容器 |

唯一值得独立出去的是**采集层**：采集节奏、并发、故障域都和业务引擎不同，未来 MCP 撑不住要换 Kafka 时只动采集层。所以最终形态是「**一个新容器 + 后端一个新域**」。

---

## 1. 整体架构

```
┌──────────────────────────────────────────────────────────────┐
│ AegisSoc 前端（复用）                                          │
│   行为分析大盘 · 风险事件 · 画像查询 · 风险策略 · 日志溯源       │
└──────────────────────────┬───────────────────────────────────┘
                           │ /api/v1/lba/*
┌──────────────────────────▼───────────────────────────────────┐
│ AegisSoc 后端（FastAPI，新增 lba 域）                          │
│   lba engine（事件消费·规则匹配·画像·窗口）                     │
│   lba api（事件/画像/策略/大盘）                                │
│   溯源转发（复用 MCP client，查原始日志）                        │
│   告警分发（复用飞书 Webhook）                                  │
│   一键封禁（复用 blacklist API / 6 级规则 / 白名单优先 / 熔断）   │
└─────────┬──────────────────────────────┬─────────────────────┘
          │                              │
┌─────────▼─────────┐          ┌─────────▼────────────────────┐
│ Redis（复用）       │          │ MySQL（复用，新增 4 张表）      │
│ lba:stream:event   │          │ lba_policy                    │
│ 滑动窗口/画像/去重  │          │ lba_risk_event                │
│ 检查点×3           │          │ lba_profile_snapshot          │
│                    │          │ lba_collect_state             │
└─────────┬─────────┘          └──────────────────────────────┘
          │ Redis Stream
┌─────────▼────────────────────────────────────────────────────┐
│ lba-collector（新增独立容器，asyncio 三协程）                   │
│   Task-1min   近实时检测（窗口 120s，重叠 60s）                 │
│   Task-5min   补偿+对账（窗口 10min，重叠 2min）                │
│   Task-30min  完整性兜底（窗口 60min，重叠 10min）              │
│   共用：MCP client · 标准化 · 全局 _id 去重 · 检查点 · sink      │
└─────────┬────────────────────────────────────────────────────┘
          │ MCP Protocol
┌─────────▼──────────┐
│ Graylog 7.1 MCP     │  stream = 零信任 7 层网关日志流（复用现有 ZTNA 映射）
└────────────────────┘
```

---

## 2. 采集层设计（lba-collector）

### 2.1 三个任务（采纳修订版方案，参数不变）

| 任务 | 周期 | 窗口 | 重叠 | limit | 职责 |
|---|---|---|---|---|---|
| Task-1min | 60s | 120s | 60s | 1000 | 近实时风险：账号高频访问、连续 401、异常 UA |
| Task-5min | 300s | 10min | 2min | 2000 | 补 1min 漏读；`aggregate_messages` 对账；5min 维度画像 |
| Task-30min | 1800s | 60min | 10min | 3000 | 完整性兜底；长缺口补拉；长周期统计 |

- 重叠窗口防分页漂移丢数；重复日志靠全局 `_id` 去重丢弃，不会重复进引擎
- 三个任务**独立检查点**：`lba:graylog:mcp:checkpoint:task_{1min,5min,30min}`
- 全局去重：Redis Set `lba:collector:dedup:msg_id`，TTL 90min（覆盖最长窗口，防内存膨胀）
- 5min / 30min 任务先 `aggregate_messages` 取窗口总数，与实拉数比对，差值超阈值记 `count_gap` 并触发补偿——这是解决 MCP 分页黑盒丢数的核心手段

### 2.2 与 AegisSoc 的衔接点

| 项 | 做法 |
|---|---|
| MCP 地址 / Token | **复用现有 MCP 配置**（`system_setting` 里那套），collector 启动时从后端拉取，MCP 配置页改了能感知（轮询或改配置时后端写一个版本号，collector 比对版本热更新） |
| Stream | 读 `norm-ztna`（由 Graylog pipeline 归一化后的流），stream_id 从日志源注册表取；原始 `raw-*` 流不读 |
| 字段契约 | 按 `log-source-spec.md` §3.4 直读标准字段；设备差异由 Graylog 侧消化，collector 不做别名兜底 |
| 投递 | Redis Stream `lba:stream:event`，MAXLEN 上限（如 100 万条）防内存失控 |
| 部署 | 新容器 `aegis-soc-lba-collector`，compose 里独立 service，4vCPU/8G |
| 未来换 Kafka | 只改 collector 的 sink，上游引擎不动 |

### 2.3 标准化事件结构

```json
{
  "event_id": "uuid",
  "source_code": "ztna",
  "schema_version": "1.0",
  "graylog_msg_id": "_id 原值",
  "ts": 1763891234000,
  "ingest_ts": 1763891239000,
  "username": "zhangsan | null（匿名访问保留 null，与字段丢失区分）",
  "src_ip": "10.1.2.3",
  "url": "/internal/api/user",
  "method": "GET",
  "status_code": 200,
  "ua_raw": "Mozilla/xxx | null",
  "ua_class": "pc | mobile | tablet | feishu | other",
  "ua_browser": "chrome",
  "ua_browser_ver": "131",
  "ua_os": "windows",
  "app_id": "app-finance",
  "gateway_node": "zt-gw-01",
  "req_bytes": 120,
  "resp_bytes": 1450,
  "collect_task": "1min",
  "vendor": "sangfor",
  "product": "atrust"
}
```

规则：字段名与类型严格遵循 `log-source-spec.md` §3（`ts` 而非 `timestamp`、`ua_raw` 而非 `user_agent`）；字段缺失置 `null` 不丢整批（计数 `field_missing_total`）；`username: null` 是**匿名访问**这一有效信号，不得补默认值——归一阶段归 `null`，聚合阶段才以 `(anonymous)` 占位主体承载（见 §17.1 二次修复）。设备指纹仍按 `sha1(username + ua_class + ua_browser + ua_browser_ver)` 生成。

---

## 3. 风险引擎（后端 lba 域）

### 3.1 消费与匹配流程

```
消费 lba:stream:event
  → 提取实体（src_ip / username / user_agent / app_id）
  → 更新 Redis 滑动窗口（1min/5min/15min）与实时画像（Hash + TTL）
  → 遍历 lba:policy:cache 中启用策略，JSON 条件匹配
  → 命中 → 写 lba_risk_event → 告警去重（lba:alert:dedup）→ 飞书推送
```

一期只做 JSON 条件表达式规则引擎（确定性、可测试、运营可控），不接模型；AI 研判放二期，走 AegisSoc 现有插件接口。

### 3.2 零信任网关专属策略维度

- `username` 为空（匿名访问内部应用）
- `status_code IN (401,403)` 频次 > N / 1min
- 同一 `src_ip` 短时间访问多个不同 `app_id`
- `user_agent` 为空 / 爬虫 UA 访问核心应用
- 单 `gateway_node` 异常请求量

内置 4 条模板策略（启用即可用）：
1. 匿名账号访问内部应用
2. 同一账号 1 分钟内连续 5 次 401
3. 陌生 IP 短时间批量访问多个内部应用
4. 异常爬虫 UA 访问核心应用

### 3.3 与现有 SOAR 能力的联动（本方案核心增益）

`lba_risk_event` 详情页提供**一键封禁**：调用现有黑名单 API，自动走白名单优先、内网/保留地址保护、IOC 类型与设备能力匹配、全局熔断、6 级封禁规则、任务审计——LBA 发现的异常行为源可以直接落地成封禁动作，形成「发现 → 处置」闭环。封禁动作写现有审计，LBA 侧不重复记录。

---

## 4. 数据模型（MySQL 新增 4 张表）

```
lba_policy
  id, name, desc, status, priority, condition_json, risk_level, tag,
  action(仅记录/告警/推送SOC), create_time, update_time

lba_risk_event
  id, event_id, graylog_msg_id, src_ip, username, user_agent, url,
  method, status_code, app_id, gateway_node,
  risk_policy_id, risk_level, risk_tag, raw_fields_json,
  occur_time, status(未处置/已忽略/已处置), handle_user, handle_comment,
  block_task_id(一键封禁生成的黑名单任务ID，可空)

lba_device
  id, device_key, owner_username, ua_raw, ua_class(feishu/mobile/pc/unknown),
  browser(chrome/edge/firefox/feishu/wecom/other), browser_ver,
  device_type, managed(managed/unknown；ua_feishu 命中=受管(推断)),
  first_seen, last_seen
  -- device_key = sha1(username + ua_class + browser 主版本)，见 11.1

lba_device_ip
  id, device_key, ip, country, city, isp,
  first_seen, last_seen
  -- 归属地板件只接 ip2region（国家/省市/ISP），无 ASN，见 11.2

lba_profile_snapshot
  id, entity_type(ip/username/ua/device/app_id), entity_value,
  stats_json(请求数、URL集合、终端分布、响应码分布、应用分布、最近访问),
  snapshot_time

lba_collect_state
  task(1min/5min/30min), last_window_end_ts, last_msg_id,
  last_run_success, last_run_time, fetched, dedup_hit, count_gap
  （检查点的 MySQL 镜像，页面展示采集状态用；运行时以 Redis 为准）
```

复用表：`system_user`（账号）、`audit_log`（操作审计）、MCP 配置（`system_setting`）。

### Redis 键规划（`lba:` 前缀与现有键隔离）

| 键 | 结构 | 说明 |
|---|---|---|
| `lba:stream:event` | Stream | collector 投递，engine 消费，MAXLEN 限幅 |
| `lba:profile:{type}:{key}` | Hash + TTL | 实时画像 |
| `lba:window:{w}:{entity}` | 计数器 | 1min/5min/15min 滑动窗口 |
| `lba:policy:cache` | Hash | 启用策略缓存，热更新 |
| `lba:collector:dedup:msg_id` | Set + TTL 90min | 全局 `_id` 去重 |
| `lba:alert:dedup` | Set + TTL | 告警去重（同 IP+同策略静默期内不重复轰炸） |
| `lba:graylog:mcp:checkpoint:task_*` | String(JSON) | 三任务独立检查点 |

---

## 5. 接口清单（挂在 `/api/v1/lba/*`，即前端 mock 的契约依据）

> 前端先行开发时，本节接口的**响应结构要先行定死**（字段名、分页结构 `{items,total,page,page_size}`、枚举值英 code），mock 按契约造数，后端按契约实现——切真实接口前端零改动。

| 模块 | 接口 |
|---|---|
| 大盘 | `GET /lba/dashboard/overview`（总量、等级分布、时序）；`GET /lba/dashboard/top`（TOP IP/账号/UA/应用/401 来源） |
| 登录行为中心 | `GET /lba/login/overview`（4 KPI：今日活跃用户 / 识别设备数 / 待核查异常用户 / 高风险用户）；`GET /lba/login/anomaly-users`（用户异常行为列表：用户、设备台数与类型、IP 变化摘要、当前风险） |
| 用户详情 | `GET /lba/profile/user/{username}`：24h 访问时间线、设备列表（每台：UA、类型、受管标记、关联 IP 含国家/城市/ASN、最近活跃）、风险变化历史（时间点 + 等级变化 + 触发原因=命中策略与条件值快照） |
| 风险事件 | `GET /lba/event/list`（分页多条件）；`GET /lba/event/{id}`；`PUT /lba/event/{id}/handle`；`POST /lba/event/export`；`POST /lba/event/{id}/block`（一键封禁，走黑名单 API） |
| 策略 | `GET/POST/PUT/DELETE /lba/policy`；`POST /lba/policy/test`（模拟事件测命中）；`POST /lba/policy/{id}/toggle` |
| 画像 | `GET /lba/profile/{type}/{value}`；`GET /lba/profile/search` |
| 溯源 | `POST /lba/trace/search`（后端转发 MCP `search_messages`，支持按 username/app_id/网关节点/响应码筛） |
| 采集状态 | `GET /lba/collect/status`（三任务独立状态：上次执行、成功/失败、拉取条数、对账差值） |
| 配置 | `GET/PUT /lba/settings`（SOC webhook、告警开关、静默期、保留天数） |

权限位：`lba:read`（auditor 可）、`lba:handle`（operator）、`lba:policy:*`（operator）、`lba:settings`（admin）。封禁动作额外要求现有封禁权限。

---

## 6. 前端页面（在现有 AegisSoc 前端加菜单组「行为分析」）

| 页面 | 内容 |
|---|---|
| **登录行为分析中心**（用户/设备维度看板，新需求） | 4 张 KPI 卡：**今日活跃用户**（24h distinct username）、**识别设备数量**（库内累计 device 数）、**待核查异常用户**（存在未处置中/高风险事件的用户数）、**高风险用户**（当前风险等级为高的用户数）；下方**用户异常行为列表**：用户 / 设备（台数+类型，如「2台设备」「1台手机」）/ IP 变化（如「3个IP」「2个国家」「2个城市」）/ 风险等级；行点击进入用户详情页；支持按风险等级、时间范围筛选 |
| **用户详情页**（从登录行为中心/事件/画像均可跳转） | ① **最近 24h 访问时间线**（时间、应用、URL、方法、响应码、当时 IP）；② **设备卡片列表**：每台设备的 UA 原文、设备类型（PC/手机/平板）、**是否企业受管设备**（managed/unmanaged/unknown）、关联过的 IP（每 IP 标注国家、城市、ASN/运营商、最近活跃）、设备最近一次活跃时间；③ **风险变化历史**：风险等级升降时间点 + 触发原因（命中策略名 + 条件命中值快照，如「1min 内 401×7」）；④ 快捷动作：按该用户任一 IP 一键封禁、跳转该用户风险事件列表 |
| 行为分析大盘 | 卡片（今日接入量、风险事件数、高风险数、待处置）+ 事件时序 + 等级/标签饼图 + TOP 排行（IP/账号/UA/应用/401 来源）+ 待处置列表快捷处置 |
| 风险事件 | 多条件筛选（时间/等级/IP/账号/UA/策略/状态/应用）；表格含 method、status_code、app_id、gateway_node；详情弹窗含命中策略说明、**一键溯源**、画像快捷跳转、**一键封禁** |
| 画像查询 | 实体类型：IP / 用户名 / UA / **应用** / **设备**；画像卡片：访问统计、终端分布、响应码分布、访问应用/URL 列表、历史命中、趋势 |
| 风险策略 | 列表 + 表单；**ConditionBuilder 可视化条件构建器**（字段下拉为零信任网关字段，运算符 + 窗口选择，产出 condition_json，不手写 JSON）；策略测试工具；启停 |
| 日志溯源 | 轻量 Graylog 检索面板（时间/Stream/查询语句/字段/分页），底层转发 MCP；运营不用切 Graylog 页面 |
| 采集状态 | 三个任务卡片：上次执行时间、成功/失败、拉取条数、去重命中、对账差值、缺口补偿记录 |

配套：全局右下角通知（一期轮询，二期 WebSocket）、Excel 导出、按钮级权限（auditor 无处置/编辑按钮）。**所有新页面文案走语言包（`lba.*` 命名空间，zh-CN/en-US 双侧同步）**，沿用刚落地的 i18n 体系与 `pick()` 未知值兜底约定。

---

## 7. 监控指标（Prometheus，`task` 标签隔离）

| 指标 | 说明 |
|---|---|
| `lba_collector_fetch_total{task}` | 拉取总条数 |
| `lba_collector_dup_total{task}` | 去重丢弃条数 |
| `lba_collector_mcp_error_total{task}` | MCP 调用失败 |
| `lba_collector_mcp_duration_seconds{task}` | MCP 查询耗时 |
| `lba_collector_count_gap{task}` | 对账差值（aggregate − 实拉），**核心告警指标** |
| `lba_collector_field_missing_total{task,field}` | 字段缺失 |
| `lba_engine_consume_tps` / `lba_engine_policy_hit_total` | 引擎吞吐与命中 |
| `lba_pending_high_risk_events` | 待处置高风险数（业务告警） |

告警规则：task_1min 连续 2 次 MCP 失败；task_5min `count_gap > 200`；task_30min 超过 2 个周期未运行。

---

## 8. 与现有日志巡检（Patrol）的边界

两者都读零信任/三流日志，必须划清边界避免重复建设：

| | 日志巡检 Patrol（已有） | LBA（本设计） |
|---|---|---|
| 问题域 | Graylog 规则**漏报的攻击源**（IPS 未阻断、WAF 放行等） | **行为画像与异常行为**（频次、匿名、异常 UA、跨应用扫描） |
| 维度 | 以 IP / 告警为主 | 账号 / IP / UA / 应用多维 |
| 输出 | 巡检报告 + 飞书卡片（dry-run） | 风险事件 + 处置 + 一键封禁 |
| 数据处理 | 每 5 分钟批量拉取分析，不留行为状态 | 持续消费事件流，维护滑动窗口与画像 |
| 关系 | Patrol 的结论（漏封 IP）可以作为 LBA 的富化输入 | LBA 的高风险 IP 走一键封禁进入现有黑名单流程 |

---

## 9. 开发路径与里程碑

### 9.0 开发路径：前端先行（UI 驱动，mock 数据）

**结论：前端先做、collector 不急。** 理由：

1. **ConditionBuilder 是全项目风险最高的组件**——策略条件的字段、运算符、窗口交互必须先在真实界面上定下来，`condition_json` 的 schema 由它反推，而不是先定 schema 再憋 UI
2. **LBA 是新需求，需求未定型**——事件详情放什么字段、画像卡片长什么样，先出界面快速试错；改界面的成本远低于改已入库的表
3. **collector 天然要等**——真实零信任日志字段靠 `list_fields` 实测，还要碰生产 Graylog；不能让它阻塞前端

两条护栏（否则 mock 会变成第二套真相）：

- **先冻结 API 契约，再写页面**：响应结构（字段名、分页结构、枚举值）按第 5 节接口清单定死成文档，mock 只是契约的一个实现；切真实接口时前端一行不改
- **mock 收在 api 层一个开关里**：`VITE_LBA_MOCK=true` 时 `src/api/lba.js` 返回本地 mock 数据（含分页、筛选、时间序列的仿真生成），组件里不出现任何 if(mock)；开关一关即接真后端

页面开发顺序（按价值排序，用户已确认前端先行）：

1. **登录行为分析中心 + 用户详情页**——用户/设备/IP 三维看板是 LBA 的门面，先定「设备」「IP 变化」等关键口径
2. **风险事件列表 + 详情**（含溯源弹窗、一键封禁按钮、处置流程）
3. **风险策略 + ConditionBuilder**——schema 定型就锁死后端表设计
4. **行为分析大盘**——依赖事件数据结构，最后做刚好
5. 画像查询、采集状态页——结构简单，随手补

### Phase 1：最小可用（前端先行 → 后端按契约实现 → collector 收尾）

- **1a 前端先行（mock）**：API 契约文档 → 风险事件 + ConditionBuilder + 策略页 → 大盘 → 画像/采集状态；全部零信任语义 + `lba.*` i18n；走通 mock 下完整交互（筛选/处置/测策略/封禁按钮）
- **1b 后端按契约实现**：4 张表迁移脚本、`/api/v1/lba/*` 接口、简单规则引擎（先支持 401 连发、匿名访问两类）、消费 `lba:stream:event`（此时可先用脚本灌模拟事件验证引擎）
- **1c collector 接真**：`list_fields` 实测字段映射 → 三任务调度、独立检查点、全局 `_id` 去重、对账补偿 → 真实零信任日志跑一周，验证 1min 低延迟告警、5min 兜底、30min 对账补数

### Phase 2：运营闭环
1. 策略 CRUD + ConditionBuilder + 策略测试
2. 画像查询 + 快照落盘 + TOP 统计
3. 一键封禁联动、告警去重调优、RBAC 权限位
4. Excel 导出、全局通知（轮询版）

### Phase 3：压测与架构演进
1. 日千万级压测：验证 MCP 在三任务并发下的吞吐上限
   - 达标 → 加固采集链路 + 监控告警
   - 不达标 → collector sink 换 Kafka，上游零改动（这正是 collector 独立成容器的意义）
2. WebSocket 实时告警、批量处置、大屏视图
3. Grafana 大盘全量接入

---

## 10. 风险与取舍

1. **MCP 是实验接口**：所有 MCP 返回做结构校验，Schema 变动直接告警不静默；溯源功能在 MCP 故障时降级提示，不影响风险主链路（事件流是 collector 缓冲的）
2. **滑动窗口只放 Redis 不持久化**：重启丢失窗口统计属可接受降级，画像快照在 MySQL 有底
3. **一期不做图计算 / 机器学习**，只做规则引擎；AI 研判二期走 AegisSoc 插件接口
4. **Graylog 资源保护**：collector 控制并发与查询频率，错峰执行 30min 任务；对账优先用 `aggregate_messages` 计数而非全量拉取
5. **事件流的可靠性**：Redis Stream 有 MAXLEN 限幅 + consumer group ACK，引擎挂掉重启从上次 ACK 继续，不丢事件
6. **字段映射以实测为准**：零信任网关日志真实字段名以 `list_fields` 为准，collector 配置里做显式映射表，不做隐式猜测

---

## 11. 数据源决策（已确认，2026-11-21）

### 11.1 设备身份：来自网关日志的 UA 分类字段 ✅

Graylog 网关日志自带 UA 分类字段（`ua_pc` / `ua_mobile` / `ua_feishu` 等，实际字段名以 `list_fields` 实测为准，collector 做显式映射）。设备口径由此派生：

- **设备类型**：`ua_class` = feishu / mobile / pc / unknown（多字段同时命中时优先级 feishu > mobile > pc）
- **设备标识（2026-12-06 二次修订，三层口径）**：`device_key = sha1(username + platform)`，三层结构——
  - 一级 `terminal_class`：`pc / mobile / other / unknown`，报表大类；
  - 二级 `platform`：`windows / macos / linux / android / ios / harmony`，**参与台数**；
  - 三级 `channel`：`feishu / chrome / edge / safari ...`，只解释「怎么进来的」，**不参与台数**。
  **报表里的「识别终端数量」指物理终端**：一台 Windows 笔记本 + 一台 Linux 服务器 = 2 台 PC；同一台机器上装飞书客户端和 Chrome 仍是 1 台；浏览器与版本始终不进指纹。`platform` 未识别（other/unknown）时指纹回退 `terminal_class` 粒度，避免 UA 抖动把一台机器拆成两台。**能力上限**：两台同系统电脑仍并成 1 台——UA 没有硬件标识，除非部署终端 Agent
  - 旧口径含 `browser + browser_ver`，浏览器升一个小版本就算新设备，台数虚高；历史行里的旧指纹由读路径 `canonical_device` 重算归并，历史数据自愈
  - **升级路径（2026-12-06 决策：暂不解决，仅页面标注）**：同系统两台机器若要分开，唯一可靠来源是**设备唯一标识**，不是 UA。按可靠性排序：① aTrust 控制台【业务管理 → 终端管理 → 终端列表】的 `DeviceID`（客户端安装时生成并持久化；VDI 克隆机会重复，深信服自身就有「克隆机 DeviceID 一致触发抢占注销」的已知场景）；② AD 域控 4624 的 `WorkstationName`（域内计算机名）；③ DHCP / ARP 的 MAC↔IP（Win10/11 默认随机 MAC，换网卡会变）；④ UA-CH 的 `platform-version / arch / bitness`（只能分 Win10/Win11、x64/ARM，不解决同配置两台）。
    落地形态：契约加可选 `device_uid`，`device_key = sha1(username|device_uid)` 优先、缺失回退 `platform`；台账加 `device_uid` / `device_uid_source`（trust / derived）两列；存量按旧键继续累计，随访问自然收敛，无需强制 rebuild。
    关键前提：aTrust 的 `DeviceID` 在**终端 / UEM 日志**，L7 访问日志不带。要么在日志配置侧放开该字段，要么旁路关联（少量登录日志带 DeviceID → 按 `(username, src_ip, 时间窗)` 补到海量访问日志）。当前版本不改口径，概览设备卡与用户详情设备列表均已就地标注该上限，避免读数误判。
    不采用软推断：同一台笔记本「公司固定出口 / 家里宽带」两个 IP 长期不共现，IP 共现聚类会把它拆成两台，比现状更不准；该类推断只能用于「疑似同账号多机」提示，不得进台数。
  - 平台从 UA 的 OS 段解析（`parse_ua`）。两个易错点已修：iPhone 的 UA 带 "like Mac OS X"，旧顺序会判成 macOS；OpenHarmony/ArkWeb 的 UA 带 Linux 段，旧顺序会落到 PC 下的 Linux
- **设备台账（2026-12-06 新增）**：`lba_device_registry` 一台物理终端一行（`username + platform`），列含 `terminal_class / platform / channel`，采集每轮 upsert，`last_seen` 建索引。概览的设备数、平台分布、入口分布直接 `GROUP BY` 台账——这是**统计口径**该有的形态；此前从 `lba_user_hourly.devices` 的 JSON 现算，只能覆盖 `CANDIDATE_USER_LIMIT=300` 个候选用户，真机出现「6000 用户 / 300 设备」的口径打架
  - 概览 `device_tree` 为三层结构（终端 → 平台 → 入口）。入口按「这台终端用过的客户端」取并集，所以入口合计可能大于台数（一台机器同时算飞书端与浏览器），页面已标注，避免又读成「设备数对不上」
  - 台账未回填时概览回退候选集口径并在 `device_scope=candidates` 标明，页面 KPI 显示「候选集，待回填」，绝不把 300 当真实值
  - 老库升级后跑一次 `docker compose exec api python -m app.cli.backfill_lba_devices` 补齐（幂等，`--rebuild` 可清空重建）
- **两套口径并存（2026-12-06）**：报表台数按物理终端（含平台层），**风险信号仍按「终端大类 × 浏览器」指纹**。原因：正常员工一台手机就装飞书 + Safari 两个客户端，若风险指纹再叠加平台，阈值 3 太容易触发；而盗号者换浏览器、换机器都会改变指纹，这个信号才有区分度。因此 `risk_public_devices` 统计的是有公网足迹的指纹数，`device_count` 是终端台数，两者刻意不同
- **浏览器**：从原始 UA 解析（Chrome / Edge / Firefox / 飞书 / 企业微信 / WeChat 内置 / 其他），设备卡展示这台终端用过的浏览器集合
- **客户端判定树（2026-11-29 修订，ua_raw 优先）**：`feishu_mobile / feishu_pc / mobile / pc` 四类——UA 含 lark/feishu → 飞书系，再按 Mobile/iPhone/Android/OpenHarmony 细分移动/桌面；无飞书按移动词分 mobile/pc。不信管道配置值（真机 `ua_is_pc=true` 会把飞书客户端埋没）。仅 `ua_raw` 缺失时回退旧词表值
- **判定树换版自愈（2026-11-29）**：设备指纹含 `ua_class`，worker 滚动更新前后同一 UA 会以不同 class 落进不同小时桶（如旧桶 `feishu`、新桶 `feishu_mobile`），导致同一设备分裂两张卡。store 设备 JSON 存有 `ua_raw`，读路径 `canonical_device` 按判定树重算 class 并重算指纹归并，历史数据自愈，无需清表；跨小时桶设备 IP 明细同步 union
- **取数策略 store-only（2026-12-01）**：24h/7d 强制只读本地预聚合表，永不回落 Graylog——实时拉 24h/7d 必超前端 axios 15s 超时；表空时返回空集 + `window_desc.source=store_empty`（前端提示"数据生成中"），采集出错为 `store_error`。仅 1h 在预聚合不可用时回落实时（数据量小可秒回）
- **AI 预判常住地（2026-12-01）**：按用户历史 IP 归属频次取最高频为常住地（内网/中国/具体国家/未知），`home_region_mixed=true` 表示存在多个归属地——常驻用户一般单归属地，多地可能是异地登录/出差，前端标黄提示辅助研判（不自动判风险，仅展示层信号）
- **受管标记**：UA 只能推测——`ua_feishu=true` 视为受管（企业统一走飞书/零信任客户端），其余置 `unknown`；界面标签显示「受管(推断) / 未识别」，**不做绝对断言**

### 11.2 归属地：只用 ip2region ✅

不引入 ASN 库。IP 详情显示 **国家 / 省·市 / 运营商**（ip2region 的 ISP 字段），列名用「运营商」，不出现「ASN」。

### 11.3 「IP 变化」口径 ✅

统一为 **7 天窗口内 `N个IP / M个国家`**（窗口天数进 `sys_config` 可调），所有出现该指标的地方（登录行为中心列表、用户详情、画像）同一口径。

---

## 12. 加白规则（2026-12-02 用户确认）

### 12.1 决策

| 决策点 | 结论 |
|---|---|
| 作用点 | **读时匹配**：规则存库，读数时对 `lba_user_hourly` 快照匹配；不动采集链路 |
| 内置飞书预设 | 播种但**默认关闭**（`builtin=1, enabled=0`）；保留既有 `coop_only` 行为（跨 IP/跨国豁免、失败≥10 仍判高），用户点「一键加白飞书」才全豁免 |
| 客户端分布图 | **不隐藏**白设备，分布图继续展示窗口内全量设备；白名单只改风险信号 |
| 事实字段 | `device_count` / `ip_count_7d` / `timeline` / `client_breakdown` 保持全量，只写回 `risk_*` 字段供 `_classify_risk` 使用 |
| 生效方式 | 写接口 `cache.delete_prefix("lba:")`，前端保存后强制重读；历史数据自愈，无需 TRUNCATE / 回填 |

为什么读时而不是采集时：白名单口径会变（今天豁免飞书、明天豁免测试账号），写进预聚合表就要重跑历史；读时匹配 + 缓存键按规则失效，改动秒级生效。

### 12.2 表：`lba_whitelist_rule`

| 列 | 说明 |
|---|---|
| `name` / `field` / `operator` / `value` | 规则四要素；`in` 用英文逗号分隔 |
| `scope` | `device` / `ip` / `event`，由字段语义自动推导，前端可选 |
| `enabled` / `builtin` | 启停；内置预设可停用不可删 |
| `remark` / `created_by` / `created_at` / `updated_at` | 审计 |

支持字段：`ua_class`、`ua_raw`、`browser`、`browser_ver`、`username`、`managed`、`src_ip`、`country`、`city`、`isp`、`dst_domain`、`app_id`、`url`。
算子：`eq`（等于）、`in`（属于）、`contains`（包含子串）、`prefix`（前缀）、`regex`（正则）、`cidr`（IP 网段）。大小写不敏感。

内置预设：`field=ua_class, operator=in, value=feishu,feishu_mobile,feishu_pc, scope=device`。

### 12.3 生效口径

| 对象 | 判定 | 效果 |
|---|---|---|
| 白设备 | 设备上下文命中任一 `scope=device` 规则 | 不计入 `risk_public_devices` |
| 白 IP | IP 上下文命中 `scope=ip` 规则，或该 IP 只被白设备使用过 | 不计入 `risk_ip_count` / `risk_country_count` |
| 白事件 | 事件上下文命中 `scope=event` 规则，或 `src_ip` 已判白 | 失败数扣除该事件的 401/403 |
| 全白用户 | 所有设备均白（或全部 IP 白且无设备） | `risk_fails=0`、风险直接 `low` |

事件快照 `lba_user_hourly.events` 不含 `ua_class`/`ua_raw`，事件级只能按 IP / 域名 / app / URL 匹配；失败数减免是保守近似（events 封顶 200，宁可少减免、不多放行）。若将来需要精确到单条请求的 UA 豁免，给事件快照补 `ua_class` 即可，接口不变。

### 12.4 缓存与权限

- 写接口统一 `cache.delete_prefix("lba:")`，清掉 overview / anomaly / profile 全部缓存键；读键保持 `lba:overview:{range}` 等原结构。
- 读 `lba:read`，写 `lba:write`；`operator` 角色补 `lba:write`，`auditor` 只读，admin 通配。

---

## 13. 首屏 timeout 修复（2026-12-02 真机反馈）

### 13.1 根因

默认打开「用户行为分析」时 `onMounted → load()` 会**串行**调用两个接口：`loginOverview` 与 `anomalyUsers`。二者各自执行一遍 `_collect_users`，把 24h 窗口内 25 个小时桶的 `events`（每桶封顶 200 条）全部 JSON 解析后并入用户时间线再排序。真机 87 用户 × 25 桶 × 200 ≈ 43 万条事件的解析与排序跑两遍，前端 axios 默认 15s 超时先到，表现为「默认界面还是 timeout」。

### 13.2 三处修复

| 层 | 改动 |
|---|---|
| 后端 | `_users_from_store` 新增 `with_timeline` 参数；概览 / 异常列表传 `False`，跳过 `timeline.extend` 与排序（这两个接口只用设备/IP/风险/归属地字段）。用户详情 `profile` 保持 `True`，时间线完整。 |
| 后端 | `_collect_users` 每次实际读表打印 `LBA 取数 window=.. rows=.. users=.. timeline=.. cost=..ms`，真机可直接看耗时定位。 |
| 前端 | `load()` 把概览与异常列表改为 `Promise.all` 并发，首屏耗时取 max 而非 sum；LBA 三个接口单独把 timeout 从 15s 放宽到 60s。 |

### 13.3 口径影响（需知悉）

概览与异常列表路径不再构建时间线，因此**白名单的事件级失败减免在这两个接口不生效**（`timeline=[]` → `white_event_count=0`）。影响有限且偏保守：

- 全白用户仍 `fails=0`、风险直接 `low`，不受影响；
- 部分白用户的失败数不再按白事件扣减（宁可少减免、不多放行）；
- 用户详情页仍走完整时间线，事件级匹配与减免保持原行为。

若后续需要概览也做精确事件级减免，应把该减免下沉到采集器写预聚合时完成，而不是在读路径重建时间线。

---

## 14. 风险判定依据可解释化（2026-12-02 用户反馈）

### 14.1 问题

真机出现「1 个公网 IP / 1 台设备 / 1 个国家却判高危」。按现行阈值，这种场景唯一能触发 high 的条件是**窗口内 401/403 失败次数 ≥ 10**；但异常列表接口根本没返回失败次数，界面上没有任何线索，看起来像误判。

### 14.2 统一判定出口

`_risk_assessment(stats) -> (level, reasons)` 是唯一判定出口，`_classify_risk` 保留为只取等级的兼容入口。等级与展示文案共用同一组条件，不会漂移；多条信号同时命中时全部列出。

| 信号 | 阈值 | 依据文案 |
|---|---|---|
| 公网设备数 | ≥ 5 → high；≥ 3 → medium | `公网设备 N 台（阈值 5/3）` |
| 跨国家/地区数 | ≥ 2 → high | `跨 N 个国家/地区（阈值 2）` |
| 401/403 失败次数 | ≥ 10 → high | `401/403 失败 N 次（阈值 10）` |
| 飞书协同客户端 | 跨 IP/跨国豁免，仅失败 ≥ 10 判高 | `协同客户端豁免策略下仍有 401/403 失败 N 次（阈值 10）` |
| 全内网（公网 IP 数 = 0） | 直接 low | 无依据 |

阈值常量：`HIGH_DEVICE_COUNT=5`、`MEDIUM_DEVICE_COUNT=3`、`HIGH_COUNTRY_COUNT=2`、失败阈值 10。

### 14.3 顺带修复的两个缺陷

1. **加白启用后等级不重算**：`lba_whitelist.apply()` 只改 `risk_*` 字段，旧代码没有重算 `risk`，导致启用飞书预设后等级仍停在 high/medium。现新增 `finalize_risk(users)`，三个读路径在 `apply()` 后统一调用，重算 `risk` 与 `risk_reasons`。
2. **无规则时判定字段被改写**：没有启用任何规则时 `apply()` 会用空 `ip_7d` 明细重算 `risk_ip_count=0`，进而被 `_risk_assessment` 误判为「全内网」放行。现在无规则时 `risk_*` 直接用原统计值回填，判定行为与未加白前完全一致。

### 14.4 接口字段

`anomaly.items[]` 与 `profile` 新增：

| 字段 | 类型 | 说明 |
|---|---|---|
| `fails` | int | 加白后的 401/403 失败次数（`risk_fails`），无规则时等于 `fails_window` |
| `risk_reasons` | string[] | 命中的判定依据；low 时为空数组 |

前端异常列表新增「失败次数」「风险依据」两列，风险依据 hover 显示完整文案；用户详情页摘要区新增「401/403 失败」「判定依据」两项。

---

## 15. 首屏收窄：候选集 + SQL 聚合（2026-12-03 真机 1 万用户反馈）

### 15.1 问题

真机 24h 窗口有约 1 万用户、1.1 万台设备。`login_overview` 与 `anomaly_users` 并发调用 `_collect_users`，而 `_users_from_store` 用 `query.all()` 把窗口内**所有用户的所有小时桶**拉进内存（约 24 万行），并且**每一行都 `json.loads(events)`**——即使概览/列表根本不用时间线。两个接口各跑一遍，前端 loading 一直转直到 60s 超时。

### 15.2 三处优化

| 层 | 改动 |
|---|---|
| SQL 候选集 | `_candidate_usernames()` 双轨取用户：一半按 `SUM(fails)` 倒序（抓失败型异常），一半按 `MAX(last_active)` 倒序（抓最新登录），并集去重后上限 `CANDIDATE_USER_LIMIT=300`。`_users_from_store(limit_users>0)` 用 `username IN (...)` 收窄查询。用户详情传 0，精确查单用户全量桶。 |
| 按需解析 | `with_timeline=False` 时整桶行只取 `requests/fails` 列值，**不再解析 `events` JSON**；只有边界桶（窗口起点落在小时中间）才解析并按事件时间裁剪。 |
| 总数准确 | 新增 `_store_global_stats()`：`COUNT(DISTINCT username)` / `SUM(requests)` 走 SQL 聚合，`active_users`、`requests_total` 保持全量准确口径，不受候选集影响。查询失败回退候选集计算，不 500。 |

### 15.3 展示口径

- **概览指标卡**：`active_users`、`requests_total` 全量准确；`devices_total`、`client_breakdown`、`country_breakdown`、`high_risk_users`、`pending_anomaly_users` 基于候选集（最近活跃 + 失败倾向 TOP 300）。
- **异常列表**：候选集内算风险；高危/中危**全部保留**，低风险只补最新 `LIST_LOW_FILL=20` 条。显式 `risk_level=low` 筛选时不截断。列表 `total` 是候选集内数量，不是全量用户数。
- **用户详情**：不受影响，按 username 精确查全量桶，时间线完整。
- 诊断字段：`window_desc.candidates` 显示本轮候选用户数；取数日志 `LBA 取数 window=.. rows=.. users=.. limit=.. cost=..ms`。

### 15.4 局限与调参

候选集是"统计展示"的近似：若某高危用户既不在失败 TOP 150、也不在最近活跃 TOP 150，则不会进入概览分布图与异常列表。真机上绝大多数异常用户伴随失败次数或近期活跃，覆盖充分；若发现漏报，调大 `CANDIDATE_USER_LIMIT`（如 800）即可，代价是取数行数线性上升。需要 100% 精确的异常清单时，应把风险判定下沉到采集器写预聚合时完成，而不是在读路径全量重建。

---

## 16. 用户搜索与详情页可视化（2026-12-03 用户需求）

### 16.1 搜索

登录行为分析页顶栏新增搜索框（el-autocomplete 远程搜索，输入 ≥2 字符触发，防抖由组件内置）：

- 输入用户名/展示名 → `LIKE %q%` 模糊；
- 输入源 IP（`ipaddress` 校验通过）→ 在 `lba_user_hourly.ips` JSON 里按 key 边界匹配 `%"<ip>":%`，避免 IP 子串误命中；
- 选中结果跳转用户详情页（携带当前时间窗口）。

新增 `lba.search_users()` + `GET /lba/search`，只读本地预聚合；命中用户跨桶聚合一条、按最近活跃倒序、上限 50。

### 16.2 详情页两图（全部复用现有 profile 数据，无新表/新字段）

| 图 | 数据 | 形式 |
|---|---|---|
| 设备类型分布 | `devices[].ua_class` 汇总 | ECharts 环形饼图 |
| 访问路径图 | `timeline[]` 的 `ts + domain`（已清洗，无 URL） | 坐标图：x=访问时间、y=目标域名，按时间正序折线连线 |

路径图取最近 120 个带域名的访问点（时间正序），y 轴域名类目超宽截断，tooltip 显示完整域名与时间；时间窗口切换（1h/24h/7d/30d）后自动重渲染。

## 17. 空窗口判据：把「0 条」拆成六种（2026-12-13 用户实测）

用户报「近 24 小时有数据、近 1 小时完全无数据」。页面只给一个 `取回 0 条 · 数据跨度 - ~ -`，
这与「采集停摆」「上游没日志」「拉到了没入表」三种成因完全同形，只能靠人登机器念
`last_message` 猜——这正是需要消除的歧义。

### 17.1 判据字段

`lba_collect_state` 新增三列（幂等补列，老库自动加）：

| 列 | 含义 |
|---|---|
| `last_fetched` | 最近一轮上游取回条数（`total_fetched`） |
| `last_users` | 最近一轮入表用户数 |
| `last_anonymous` | 最近一轮**没有身份字段**的条数（进 `(anonymous)` 主体的那部分） |

`collect_status()` 据此产出 `verdict`，并附 `lag_minutes` / `fresh` / `data_last_bucket` / `data_last_seen`：

| verdict | 判据 | 页面动作 |
|---|---|---|
| `unconfigured` | 没有 state 行 | 橙：从未运行，查 worker/beat 与数据源 |
| `stale` | `now - last_run_at > 15min` | 红：采集停摆，空白≠没人登录 |
| `error` / `skipped` | `last_status` 原值 | 红/橙：附 `last_message` 原文 |
| `upstream_empty` | `fetched == 0` 且新鲜 | 蓝（中性）：该时段确实没有登录行为 |
| `anonymous_only` | `fetched > 0`、`users == 0`、`anonymous > 0` | 红：**全部匿名**，查 `username` 映射（ZTNA 默认取 `employee_id`） |
| `parse_lost` | `fetched > 0` 且 `users == 0` 且无匿名计数 | 红：时间戳解析 / 表结构故障 |
| `ok` | 其余 | 正常，空窗口时给「数据最新到 xx」 |

顺序不可换：`stale` 必须先判——`last_status` 会一直停在 `ok`（0 条也写 ok），照 status
读会把「一小时没跑」显示成健康。`anonymous_only` 也必须先于 `parse_lost`：两者都是
「拉到了、0 用户」，但前者改映射就能修，后者要查解析，指错方向会白查一天。

**真机佐证（2026-12-13）**：`fetched=4033 users=0`，表停在 19 小时前。事后查明
`employee_id` 这一列没被取回（映射据此取名），4,033 条全部匿名、全部静默跳过，
而 `fetched` 依然是 4,033——没有 `last_anonymous` 时，「全匿名」与「解析失败」同形。

**同日二次修复（匿名不再丢整条）**：只加计数只解决了「看得见」，没解决「数据没了」。
`merge_records` 原来对 `username is None` 直接 `continue`，于是身份缺失的访问日志
**整条不入表**，`lba_user_hourly` 从断点起再不增长，页面把一次采集事故如实呈现为
「该时段没有登录行为」。**同日三次修复（反写判空）**：映射配好时，反写仍会被
空占位挡住了。`norm-ztna` 预置 `username: ""`，而 `_apply_field_mapping` 用
`platform_key in record` 判「平台字段已存在」→ 键在、值为空，却跳过反写，
`employee_id` 永远写不进去。判据改为按值（`_blank()`），空占位即视为没给。
**同日四次修复（映射不能为空）**：现场库里的 `field_mapping` 是 `{}`——请求清单去要
`username` 这一列（设备根本没有），返回里就没有任何身份数据，反写与别名链都无从下手。
`normalize_streams` 改为「用户配置优先、缺的补设备实测默认」，空映射不再锁死。
现在的四层口径：

1. **归一阶段仍不补值**：`_record_username()` 返回 `None`，不伪造身份（见 §3 的原则）；
   解析按 `FIELD_ALIASES` 别名链兜底——`username` → `employee_id` → `employee_no` →
   `account`，**不含姓名**——姓名不是主键：拿它兜底会让同一个人分裂成两个用户、
2. **聚合阶段以 `(anonymous)` 承载**：流量、IP、域名、时段全部保留，只是不计入用户
   维度（`users` 返回值排除它，设备台账也不建）。这样「拿不到身份」和「没人访问」
   在图表上长得不一样，一次断流不会伪装成一条正常结论。

代价是用户列表会多出一个 `(anonymous)` 条目——这是**有意可见**的告警，不是脏数据。
按 src_ip 拆成假用户反而更糟：办公出口一个 NAT 能拆出几十人，用户数与风险榜一起虚高。


### 17.2 落地位置

- 采集器每轮把结构化条数写进 state；`_mark()`（error/skipped）把它们归零，避免页面拿
  上一轮的数字解释新故障。
- `login_overview()` 的 `window_desc.collect` 带精简判据（`_collect_hint`，`light=True`
  不数全表，避免首屏多一次 `COUNT(*)`）。
- 页面只在**窗口为空**或**判据异常**时提示，正常有数据时不打扰；`store_empty` 已有黄条
  时不重复说同一件事。

### 17.3 一并修正的过时表述

`STORE_FRESH_AFTER` 的注释写着「回落实时聚合」——该逻辑已于 2026-12-02 删除，
现在 100% 只读本地表。文档与注释同步改为「判采集已停并提示」，避免下一次误以为
系统会自愈。

### 17.4 断流之后：为什么必须手工回退水位

匿名落表只保证**从现在起**不再丢；断掉的那几小时不会自己回来。原因是水位的语义：
每轮取 `[watermark - 2min, now]`，成功后把水位推到本批最大 `seen_at`。断流期间
Graylog 一直有日志（`fetched=4033` 就是证据），但 `merge_records` 把它们全丢了，
水位却照样推进到「现在」——缺口落在水位**背后**，任何增量轮都不会再覆盖它。

回补动作（部署完成后执行一次）：

```bash
# 1) 先确认当前水位与断点（北京时间比 DB 里的 UTC 大 8 小时）
docker compose exec -T mysql sh -c \
  'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" -e \
   "SELECT source_code, watermark, last_run_at, last_fetched, last_users, last_anonymous
      FROM lba_collect_state;"'

# 2) 回退到断点之前的最后一个完整小时（示例：断在 12-12 09:15 北京时间 → UTC 01:00）
docker compose exec -T mysql sh -c \
  'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" -e \
   "UPDATE lba_collect_state SET watermark=\"2026-12-12 00:00:00\" WHERE source_code=\"ztna\";"'
```

回退后不要手工触发，等 Beat 下一轮（≤5 分钟），它会从断点开始回溯：
`CATCHUP_ROUNDS=10` × `FETCH_LIMIT` 决定单轮最多补多少，缺口大时要多轮才追平
（每轮 `last_message` 会带「回溯 N 轮」和「仍有缺口，下轮继续补」，可据此观察进度）。

去重靠每行 `event_keys`（`时间|身份|方法|URL|IP|状态码`），重叠窗口重复合并不会
虚增 `requests`。**不要**回退到比 Graylog 保留期更早的时间——取不到的日志会让
每轮都空转，水位反而被 `max(start, end-2min)` 推回去。

---

## 18. 采集状态查询全表扫描修复（2026-12-21 现场 timeout 诊断）

### 18.1 问题

现场诊断报告显示 `lba_user_hourly` 已增长到 23 万行 / 6.8GB，`performance_schema` 中最慢单次
语句为 8.5s：`SELECT MAX(bucket), MAX(last_active) FROM lba_user_hourly`。`bucket` 与
`last_active` 分属两个索引，写在同一条 SQL 里时 MySQL 无法各用各的索引，只能扫描整张表。

`collect_status(light=True)` 被 `lba.login_overview` 的 `window_desc.collect` 每次冷缓存调用，
而首页 `/dashboard` 每次 30s 缓存重建都会内嵌调用 `lba.login_overview`：一旦 LBA 的 120s 缓存
同时过期，首页冷重建就会带上这 8.5s 全表扫描（再叠加候选用户画像/全局统计），顶到前端
15s 超时；失败请求仍在后端占着 MySQL，导致同时间段打开的日志巡检页也跟着变慢/超时。

### 18.2 修复

- `lba_collector.collect_status` 拆成两条查询：
  `ORDER BY bucket DESC LIMIT 1`（走 `idx_lba_user_hour_bucket`）与
  `ORDER BY last_active DESC LIMIT 1`（走 `idx_lba_user_hour_last_active`），各自 O(log n)。
- 非 light 的采集状态页计数改为主键 `COUNT(id)`，不再 `Query(Model).count()` 包全列子查询。
- `light=True` 仍然跳过全表计数，概览接口响应字段不变。
- 回归：`backend/tests/test_lba_collect_status.py` 新增两列最大值来自不同行、非 light 计数用例。
- 现场诊断脚本 `scripts/diag_patrol_timeout.py` 增测 LBA 两个接口，并对 nginx 499 附带最近发生时间。
