# 集团安全日志标准 v1.1 对齐报告

> 对象：《集团安全日志标准字段表 v1.1》（检测类 26 字段 D1–D26、访问类 21 字段 A1–A21、关联逻辑 R-1…R-7、告警场景 S1–S7、质量校验 Q1–Q14）
> 结论日期：2026-12-12　适用平台：AegisSoc

## 0. 结论摘要

1. **集团标准可以直接当"语义基线"，但字段名必须由别名吸收，不能改我们的契约名**。改 `ts → event_time` 会牵动判定、封禁、跨窗累计、前端、二十多个测试文件，收益为零：名不同不影响任何逻辑，语义缺了才影响。
2. **26 + 21 条字段里，我们真正缺的是 13 个**，其中 4 个决定"关联分析能不能做"：`session_id`、`auth_result`、`event_outcome`、`direction`。其余是设备身份（device_id / site_id）、协议（protocol）、端口（src_port）、字节方向（in_bytes）、时长（duration）这类"有更好、没有也能跑"。
3. **平台不该把标准全量吃进来**。三条挡板：Graylog 负责全量告警与原文留存（`raw_message` 我们只存 `graylog_msg_id` 回跳）；一次 MCP 查询有 32 列预算，取不回 80 个字段；平台只做**攻击判定 + 关联**，不做全量日志检索。
4. **关联分析不需要新取数、不需要新表**。巡检每轮已经把告警类（ips/waf/nta）与访问类（ztna）的全部记录拉进同一个 `records` 列表，并带 `log_nature` 标记——R-1/S1/S2 这三条最值钱、最容易落地的关联，只是在归一后加一个 join 阶段。
5. **有一个现成的"空头承诺"要修**：`docs/log-source-spec.md` §3 写明归一流有 `rule_id / src_port / proto / threat_type`，而 `FIELD_ALIASES` 里一个都没认。文档承诺了、代码没接，等于设备给了我们也拿不到。

## 1. 三方分工：一条判定线

| 角色 | 职责 | 判据 |
|---|---|---|
| **设备** | 产出事件（告警、阻断、放行、认证） | 谁产生谁负责原始语义 |
| **Graylog** | 全量接入、全量告警规则、原文留存、检索 | "这条日志要不要**留**、要不要**报**"——Graylog 说了算 |
| **AegisSoc（我们）** | 攻击源判定、跨源关联、处置下发（封禁/锁账号） | "这个 IP/账号要不要**动**"——我们说了算 |

**判定线**：一条字段进平台的条件，是它参与"判定"或"关联"；只用于"取证展示"的，留在 Graylog，平台只存指针。

这条线正好回答了你的问题：不是"从 Graylog 要更多字段"，而是"要更少但更准的字段"。多要一列，就少一列真正能判的。

## 2. 取舍规则：三档 + 32 列预算

MCP 一次查询最多稳定取回 32 列（`_request_fields` 的硬预算），必填先占位，剩下的才给可选。所以字段必须有优先级，否则加字段的方式就是"挤掉时间列"——那正是过去静默失效的根源。

| 档 | 含义 | 字段 | 处理 |
|---|---|---|---|
| **A 判定/关联必需** | 缺了规则写不出来或关联做不成 | `ts` `src_ip` `action` `severity` `rule_id` `url`/`dst_ip` `session_id` `auth_result` `event_outcome` `username` | 进 `required_fields` 或 optional 最高优先，预算先保 |
| **B 行为判定增强** | 决定"哪一类"规则能写 | `method` `query` `status_code` `dst_port` `src_port` `protocol` `direction` `in_bytes` `out_bytes` `content_type` `ua_raw` `authorization` `cookie` `headers` `token` | optional，按优先级排队 |
| **C 只查证不判定** | 提升研判质量、压误报 | `duration` `device_id` `site_id` `client_type` `assigned_ip` `resource` `app_protocol` `http_host` `user_id` `user_type` | optional 末位，超预算先丢 |
| **D 刻意不进平台** | 平台不是存储 | `raw_message`（原文）、请求体、非攻击类全量访问行；**凭据值**（`cookie`/`token`/`authorization` 的原文） | 只留 `graylog_msg_id`，需要时回 Graylog 看原文 |

> **2026-12-30 修订（凭据四列）**：`authorization` / `cookie` / `headers` / `token`
> 从 D 档移到 B 档——「凭据盗用攻击」规则（`credential_replay`）必须看到它们才判得了
> 「已拦截的攻击请求还带着盗来的凭据」。**但 D 档的原则没变：平台不存凭据值**。
> 这四列只请求、只判定，`credential_probe` 输出的证据只有「载体名 + 类型 + `***`」，
> 原文不落库、不进告警/飞书、不外发 AI（含 `full` 档）。要核对原文仍回 Graylog。
> 零信任（访问类）不请求这四列：每条正常访问都带 Cookie，按 IP 判必然误伤。

`raw_message` 这条要说清：**不取全文不等于不能举证**。平台每条候选都带 `graylog_msg_id`，点开就回跳 Graylog 原文（含脱敏前底稿，按集团 §7 的 M-01…M-06 在采集端脱敏）。把 10KB 原文塞进每次查询，只会挤掉两列真正能判的字段。

## 3. 对齐矩阵

状态说明：`✓ 已有`＝别名池已认；`△ 半有`＝能取到但语义有偏差或另有承载；`✗ 缺`＝新补；`— 不取`＝刻意留在 Graylog。

### 3.1 检测类 D1–D26

| # | 集团字段 | 我们的契约 | 状态 | 说明 / 动作 |
|---|---|---|---|---|
| D1 | `event_time` | `ts` | ✓ | 别名已含 `event_time`；**必须是 UTC 毫秒**，时区不可判定会让跨窗规则整体偏移（集团 §2 也点了这条） |
| D2 | `device_id`/`device_name` | — | ✗ C | 新增 optional。Graylog 的 `source` 只说明"哪台机器发来的"，不等于资产台账里的设备身份 |
| D3 | `device_type` | `source_code` | △ | 由流类型推导（ips/waf/ztna/nta），只覆盖 4 类；edr/proxy/vpn/bastion 属后续扩展 |
| D4 | `site_id` | — | ✗ C | 新增 optional。多出口/多基地归位用，缺失不影响判定 |
| D5 | `source_ip` | `src_ip` | ✓ | 别名首位就是 `source_ip`；封禁主键 |
| D6 | `source_port` | `src_port` | ✗ B | **规范 §3 已写、代码没认**。新增别名并剥离 `1.2.3.4:5678` 形式的端口 |
| D7 | `destination_ip` | `dst_ip` | ✓ | 已是复核字段；边界分析 Top 榜的目标 IP 就靠它 |
| D8 | `destination_port` | `dst_port` | ✓ | 已是复核字段 |
| D9 | `protocol` | `protocol` | ✗ B | 规范 §3 写了 `proto`，代码没认。新增别名 `protocol/proto/ip_proto` |
| D10 | `application_protocol` | `app_protocol` | ✗ C | 与 `request_type` 不同：前者是协议（tls/dns），后者是应用请求类型 |
| D11 | `direction` | `direction` | ✗ B | **外联（C2 回连）判定的唯一前提**：分不清南北向/东西向，outbound 规则写不出来 |
| D12 | `event_action` | `action` | ✓ | 别名已含 `event_action`；值经 `value_mapping` → 标准词表 |
| D13 | `event_outcome` | `outcome` | ✗ A | **缺**。`action` 是"设备做了什么"，`outcome` 是"结果如何"。只有 action 时，"WAF 放行且后端 200"和"WAF 放行且后端 500"看起来一样 |
| D14 | `severity` | `severity` | ✓ | 设备原始值直传，平台不二次折算 |
| D15 | `rule_id` | `rule_id` | ✗ A | **规范 §3 已写、代码没认**。新增别名 `rule_id/signature_id/sid`；与 `rule`（名称）分开存，规则追溯靠 ID |
| D16 | `rule_name` | `rule` | ✓ | `rule` 的别名池含 `rule_name`；名称只展示，不参与判定 |
| D17 | `attack_type` | `threat_type` → 派生 | △ | 设备直给就采信（新增别名），没给由 `attack_cat` 从规则名/URL 归 8 类 |
| D18 | `session_id`/`request_id` | — | ✗ A | **关联首要主键，完全缺失**。有它 R-3 精确关联；没它只能"IP+时间窗"模糊关联并标待确认（集团 R-4 明写不得仅凭 IP 定性） |
| D19 | `user_name` | `username` | ✓ | 注意 `user_id` 也在别名池末位兜底——有 `user_name` 时不会被抢 |
| D20 | `http_method` | `method` | ✓ | 已是复核字段 |
| D21 | `http_host` | `domain` | △ | `domain` 别名含 `host`，能兜住 Host 头；但没有独立 `http_host`。暂不新增——同一份日志里 `host` 常同时是访问域名，拆开反而制造二义 |
| D22 | `http_uri` | `url` | ✓ | 路径部分；`query` 单独一列 |
| D23 | `http_status` | `status_code` | ✓ | 已是复核字段 |
| D24 | `bytes_in`/`bytes_out` | `out_bytes` | △ | 出向有，入向缺 → 新增 `in_bytes`。"小请求大响应"（数据外带）要靠入/出之比 |
| D25 | `duration` | — | ✗ C | 新增 optional。长连接与心跳判定用 |
| D26 | `raw_message` | `graylog_msg_id` | — | 不取全文，存指针回跳 |

### 3.2 访问类 A1–A21

| # | 集团字段 | 我们的契约 | 状态 | 说明 / 动作 |
|---|---|---|---|---|
| A1 | `event_time` | `ts` | ✓ | 同 D1 |
| A2 | `device_id`/`device_name` | — | ✗ C | 同 D2 |
| A3 | `device_type` | `source_code` | △ | 同 D3 |
| A4 | `site_id` | — | ✗ C | 同 D4 |
| A5 | `user_name` | `username` | ✓ | 访问类必备；`employee_id → username` 已由零信任默认映射落位 |
| A6 | `user_id` | `user_id` | ✗ C | 新增独立字段。现状是 `user_id` 混在 `username` 别名池末位，只在没有 `user_name` 时兜底——标准要求两者分开：变更账号名后靠 `user_id` 才能续上 |
| A7 | `source_ip` | `src_ip` | ✓ | 客户端地址；经代理时同样要走 IP 真伪研判 |
| A8 | `source_port` | `src_port` | ✗ B | 同 D6 |
| A9 | `destination_ip` | `dst_ip` | ✓ | 同 D7 |
| A10 | `destination_port` | `dst_port` | ✓ | 同 D8 |
| A11 | `protocol` | `protocol` | ✗ B | 同 D9 |
| A12 | `access_action` | `action` | ✓ | 新增别名 `access_action/auth_action`。访问类与告警类的动作词表本就不同（allow/deny vs block/alert），靠 `log_nature` 分流，不需要两个字段 |
| A13 | `auth_result` | — | ✗ A | **缺，且是当前最大的口径缺陷**。登录爆破目前用"WAF 对登录页 REJECT 次数"代判，设备一旦不给 REJECT 就判不出来；`auth_result=failure` 才是正解 |
| A14 | `session_id` | — | ✗ A | 同 D18。零信任会话 ID 是 R-3 精确关联的落点 |
| A15 | `assigned_ip` | — | ✗ C | 新增 optional。VPN/ZTNA 隧道内地址，还原"远程接入终端" |
| A16 | `client_type`/`device_id` | `client_type` / `device_id` | ✗ C | 新增。`ua_class` 只能分 PC/移动，`client_type` 是设备指纹类别 |
| A17 | `start_time`/`end_time`/`duration` | `duration` | ✗ C | 只收 `duration`；起止时间可由 `ts` + duration 推，多取两列不划算 |
| A18 | `bytes_in`/`bytes_out` | `out_bytes`/`in_bytes` | △ | 同 D24 |
| A19 | `url`/`domain` | `url`/`domain` | ✓ | 代理类日志的 URL 与域名都在 |
| A20 | `resource`/`app_name` | — | ✗ C | 新增 optional。授权范围与越权横向判定用 |
| A21 | `raw_message` | `graylog_msg_id` | — | 同 D26 |

### 3.3 汇总

| 类别 | 数量 | 明细 |
|---|---|---|
| 已有（别名可覆盖） | 14 | ts、src_ip、dst_ip、dst_port、action、severity、rule、url、domain、username、status_code、method、query、out_bytes |
| 半有（语义偏差/另有承载） | 5 | device_type、attack_type、http_host、bytes_in/out、access_action |
| **本轮新增** | **13** | session_id、auth_result、outcome、direction、rule_id、src_port、protocol、app_protocol、in_bytes、duration、device_id、site_id、client_type、assigned_ip、resource、user_id、user_type（部分为纯 payload 字段） |
| 刻意不取 | 2 | raw_message、cookie/token/请求体 |

## 4. 为关联分析准备的最小字段集

关联的本质是"把同一主体在不同设备上的行为串起来"。四条线索按优先级：

| 优先级 | 线索 | 字段 | 缺了的后果 |
|---|---|---|---|
| 1 | **会话/请求** | `session_id` | 只能模糊关联，必须标"待人工确认"（R-3/R-4） |
| 2 | **身份** | `username` / `user_id` / `user_type` | 不知道"是谁"，只能封 IP——而封 IP 在共享出口场景会打断整栋楼 |
| 3 | **地址** | `src_ip` / `dst_ip` / `assigned_ip` | 归因不了；`assigned_ip` 是把 VPN 内网地址还原到具体终端的关键 |
| 4 | **时间** | `ts` + 时区可定 | 时间窗整体偏移，**静默算错**（集团 §2 与 Q2/Q3/Q11 都强调） |

当前这四条的状态：3 和 4 已经可用；2 部分可用（`username` 有，`user_id`/`user_type` 无）；**1 完全不可用（`session_id` 缺失）**。

这就是为什么本轮先补字段而不是先写规则：没有 `session_id` 和 `auth_result`，S1/S2/S4 写出来也只能是"同 IP 同窗口"的粗关联，对着共享出口会成片误报。

## 5. R-1…R-7 与 S1–S7 的现状映射

| 集团条目 | 我们现在能做什么 | 差什么 |
|---|---|---|
| R-1 检测告警 × 访问记录（IP+时间窗） | **可做**：两流记录已在同一轮内存里 | 结论必须标"模糊关联" |
| R-2 访问异常反向关联告警 | 半可做（`acct_*` 4 条账号规则已按账号研判） | 反向证据链没合并输出 |
| R-3 会话 ID 精确关联 | **做不了** | `session_id` |
| R-4 共享出口不得仅凭 IP 定性 | 部分已遵守（IP 真伪研判 + 代理源单列） | 关联结果里要显式标"IP 不唯一" |
| R-5 关联输出字段 | 候选详情有证据样本；无"关联链"结构 | 需定义关联链 payload |
| R-6 阈值待基线校准 | 已在做（跨窗 1h/24h 留痕） | 关联窗口阈值同理待校准 |
| R-7 保留原始事件链 | `graylog_msg_id` 可回跳 | 关联链要带各条 msg_id |
| S1 告警命中同一用户/会话 | 半可做（`multi_stream` 只判"跨流出现"，不认身份） | `session_id`；`multi_stream` 升级为带身份的关联 |
| S2 登录失败后出现检测告警 | 半可做（用 WAF REJECT 代判登录失败） | `auth_result` |
| S3 代理访问恶意域名 × NDR | 做不了 | 代理/上网行为源未接入 |
| S4 同一账号多源 IP 后触发告警 | 半可做（`acct_multi_ip` 已有） | 与告警流的合并输出 |
| S5 堡垒机访问高危资源后告警 | 做不了 | 堡垒机源未接入 |
| S6 deny/异常放行双向印证 | 半可做 | `access_action` 已可别名吸收，需 `outcome` |
| S7 EDR 进程 × 远程会话 | 做不了 | EDR 源未接入 |

**排期建议**（按"能验、能收敛"排序，不按标准顺序）：

1. **字段层**（本轮）：13 个字段入别名池 + 32 列预算按优先级排 + 探针可见。零判定风险。
2. **同窗关联**：把 `multi_stream` 从"跨流出现"升级为"关联链"——同一 IP 在本窗口内打过哪些告警、同期哪些账号从该 IP 登录、认证失败几次。**不新增存储、不新增取数**。
3. **会话精确关联**：等 `session_id` 的填充率从探针回来再定。填充率 <30% 就不做，做了也是空转。
4. **源扩展**：vpn/bastion/proxy/edr 是新增 `source_code`，属配置扩展，不是改判定逻辑。

## 6. 数据质量 Q1–Q14 的对应

| 集团校验 | 我们的现状 | 差额 |
|---|---|---|
| Q1 必备字段非空 | ✓ 每源 `required_fields` + 缺失率 + `degraded` 判定 | 我们的"必备"比集团少（如 WAF 缺 `rule_id` 不判 degraded），本轮补别名后可加严 |
| Q2/Q3 时间格式与时区 | 部分：`_parse_time` 容错多种格式，但没有"事件时间 vs 接收时间"偏差监控 | 缺绝对时差指标 |
| Q4 IP 格式合法性 | ✓ `validate_ioc` + `is_public_ip` | — |
| Q5 端口范围 | ✗ | 新增字段时顺手校验 0–65535 |
| Q6 枚举合法 | ✓ `value_mapping` + 标准词表；非法值落 `unknown` 并留痕 | — |
| Q7 规则可追溯 | 半：`rule` 名称有，`rule_id` 无 | 本轮补 `rule_id` |
| Q8 原文留存 | 交给 Graylog（设计如此） | 平台侧只保证 `msg_id` 可回跳 |
| Q9 采集断流 | ✓ 每源 `stream_status` + 错误分类 + 三流覆盖 | — |
| Q10 去重 | ✓ `graylog_msg_id` 全局去重 + 事件键 | — |
| Q11 时区统一 | ✓ 平台内部一律 UTC | 展示层按本地时区 |
| Q12 关联键可映射率 | ✗ | `session_id` 到位后再做 |
| Q13 会话 ID 缺失率 | ✗ | 探针 `optional_present` 已能给出填充率，差一个统计项 |
| Q14 脱敏合规 | 交给采集端（集团 M-01…M-06） | 平台不落原文 = 天然少一类风险 |

结论：Q1–Q11 已覆盖或本轮可覆盖；**Q12/Q13 是关联分析的真实门槛**，它们的输出决定阶段 3 做不做。

## 7. 本轮落地（代码）

| 改动 | 位置 |
|---|---|
| 13 个字段入别名池（集团名 + 常见厂商名） | `backend/app/services/patrol.py` `FIELD_ALIASES` |
| 32 列预算按「关联必需 → 行为增强 → 查证」排序 | `patrol.py` `_request_fields` + `OPTIONAL_PRIORITY` |
| 各源默认复核字段按用途重组 | `patrol_settings.py` `DEFAULT_OPTIONAL` |
| 字段说明与来源建议 | `patrol_settings.py` `ROLE_LABELS` / `SOURCE_SUGGESTED_ROLES` |
| 页面字段标签与可选项 | `frontend/src/views/LogSources.vue` + i18n |
| 契约测试 | `backend/tests/test_patrol_fields.py` |

**没有做的事**（等证据）：

- 不加新判定规则。13 个字段里 10 个的填充率还没测过，写规则就是拍阈值。
- 不改契约字段名（不用 `event_time` 替换 `ts`）。
- 不接 EDR/代理/VPN/堡垒机。它们是新增 `source_code` 的配置扩展，要等现场有设备和日志。

## 8. 与 `docs/log-standard.md` 的关系

两份文档分工，不重复：

| 文档 | 回答什么 | 读者 |
|---|---|---|
| `docs/log-standard.md`（ULS v1.0） | **语义底线**：不管哪家设备，哪些语义必须有，缺了哪类规则写不出来 | 接入前与厂商/运维对齐 |
| 本文（对齐报告） | **落地取舍**：集团标准 v1.1 的 47 个字段，我们取哪些、放 Graylog 哪些、平台补哪些 | 平台开发与验收 |
| `docs/log-source-spec.md` | **契约实现**：归一流的确切列名、类型、必填与否 | Graylog 管道与采集配置 |

三者冲突时以 `log-source-spec.md` 的列名为准（那是代码真正读的东西），语义以 `log-standard.md` 为准，取舍以本文为准。

## 9. 下一轮需要的证据（一条命令）

在有设备的那台机器上，对每条源各跑一次试取，看「本流真实出现的列」：

- 若 `session_id`/`request_id` 有值 → 阶段 3 值得做，误报会大幅下降；
- 若 `auth_result` 有值 → S2 从"用 WAF REJECT 代判"升级为真判定；
- 若 `direction` 有值 → 外联（C2）规则可以立项；
- 若三个都没有 → 关联只做同窗 IP 模糊版，并明确标注"待人工确认"，不要假装精确。

探针入口：日志源 → 试取数据 → 「本流真实出现的列」/「复核字段填充情况」。列存在但全空 = 设备没开日志级别；列不存在 = 设备没这个能力，记缺口。
