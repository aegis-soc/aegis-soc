# 日志巡检（P0）

> 通过 MCP **只读**查询 Graylog 三流日志，用确定性规则找出 Graylog 告警规则漏掉的攻击源。
> P0 阶段只产出报告，**不创建黑名单、不下发封禁**——目的是先让"漏了什么"看得见，再谈自动处置。

## 1. 为什么要这一步

Graylog 的 Event Definition 是"已知模式"的匹配，写得再全也会漏：新攻击手法、跨流关联（同一 IP 在 IPS 被记录、在 WAF 被放行）、阈值差一点没触发。
这一类漏封不会告警，只会在日志里静静躺着。

日志巡检就是补这个缝：**每 5 分钟把最近一段窗口的日志重新看一遍**，用规则把可疑源筛出来。

| | Graylog 告警规则 | 日志巡检（本模块） |
|---|---|---|
| 延迟 | 秒级（Webhook 直推） | ≤ 5 分钟 |
| 依据 | 预设条件 | 窗口内重新聚合 + 跨流关联 |
| 作用 | 主链路，命中即封 | 补漏，产出候选与建议 |
| 失败模式 | 漏、阈值不当 | 慢、依赖日志字段质量 |

两者不是替代关系：巡检长期目标是**把反复补封的模式反哺成 Graylog 规则**，让补封量逐月下降。

## 2. 五个设计约束

1. **只读**：P0 的代码路径里没有任何 `create_ioc` / 任务下发调用，`blocked` 恒为 0；
2. **可降级**：MCP 超时、协议不兼容、返回结构变化，都只让本轮变成 `degraded / failed`，不抛异常、不影响告警主链路；
3. **窗口重叠**：起点 = 上一轮 `window_end - PATROL_OVERLAP_SECONDS`，防止日志入库延迟导致窗口缝隙；最多回看 6 小时，避免断流后一次拉爆 Graylog；
4. **非公网地址不落候选**：内网/环回/保留地址本就禁止封禁，只计入 `ignored_non_public`，避免内部扫描把候选表刷满；
5. **候选上限 200**：异常日志（如误配的高频源）不会把表撑爆。

## 2.1 两类日志，两套判定主体（2026-12-06 定稿）

三流日志不是同一种东西，**能计什么、能封什么完全不同**。数据源配置里的
`log_nature` 就是这个分流开关（默认按源类型推导，页面可改）。

| | 告警类 `alert` | 访问类 `access` |
|---|---|---|
| 典型来源 | IPS / WAF / 态势感知 | 零信任（远程办公接入） |
| 日志性质 | 每条都是一次已判定事件（告警 / 阻断 / 放行） | 全量访问记录，绝大多数是正常访问 |
| 条数含义 | 风险强度 | 业务活跃度，**不能用来判攻击** |
| 威胁模型 | 攻击流量是否被拦下 | 账号被盗用 / 共享 / 爆破 |
| 判定主体 | IP | **账号**（IP 只是证据） |
| 处置 | 防火墙封 IP | 锁定账号、强制 MFA、踢会话 |

为什么要分开：零信任日志里，一个办公出口 NAT 后面几十个人，一次后台操作就是
几十个接口请求——它们能轻松越过「同源 ≥ 50 条」「≥ 4 个域名」「≥ 20 个 URI」这些
阈值。按 IP 计频次只会得到两个结果：把整个公司出口判成攻击源，或者把正常员工
封在门外。反过来，账号被盗用这件事，在这些计数里完全看不见。

因此：

* **访问类流里的记录不参与任何 IP 计数规则**（高频、跨流、域名、URI 全部退出）；
* 访问类唯一的 IP 侧信号是 `ip_multi_account`：一个源 IP 对 ≥ 5 个账号发起访问，
  这是撞库/账号喷洒，风险确实在 IP，可以交给封禁链路；
* 其余全部转到账号维度（见 §4.1），**只提示、不产生 IP 封禁**
  （`run.blocked` 仍恒为 0）。

另外：访问类流最容易打满 `max_records`（默认 2000）。取满时 `streams[].truncated=true`，
页面在流状态里直接显示「已达单轮上限，其余未读」——这时条数与账号聚合只覆盖窗口的
一部分，需要调大上限或缩短窗口，而不是当成"本轮就这么多"。

### 2.1.1 同源多流与零信任认证前流（ZTNA-AUTH）

同一 `source_code` 允许配置多条流，**流名 `name` 是唯一键**（大写、≤16 字符）；数据源页
「新增数据源」按钮可新建流，编辑/试取按流名定位（旧 `PUT /log-sources/{source_code}` 路径
仍兼容，定位该源第一条流）。来源类型决定字段契约与默认值，`purpose` 决定消费方：

- `purpose` 只勾 `patrol`：只进日志巡检（不抢 LBA / 边界分析数据）；
- LBA 只读 `source_code=ztna` 且 `purpose` 含 `lba` 的流，`ZTNA-AUTH` 不会被 LBA 选中；
- 巡检遍历所有启用的流，按流名取 `log_nature` 与规则，健康度也按流名分别统计。

**典型场景：零信任认证前 302 扫描（`ZTNA-AUTH`）**。主流查询
`NOT _exists_:l7_app_request_type AND zt_policy_name:"7层无端应用"` 把带该字段的日志都排除了，
其中 `l7_app_request_type=redirect_auth`（302 认证重定向）正是爆破/路径扫描信号。新增一条同源流：

| 配置项 | 建议值 |
|---|---|
| 名称 / 显示名 | `ZTNA-AUTH` / `零信任接入-认证前` |
| 来源类型 | `ztna`（同一个 Graylog `stream_id`） |
| 用途 | 只勾 `patrol` |
| 日志性质 | **告警类（`alert`）** |
| 附加查询 | `l7_app_request_type:redirect_auth`（如需限定策略：`l7_app_request_type:redirect_auth AND zt_policy_name:"7层无端应用"`） |
| 必填字段 | `ts`、`src_ip`、`url`、`l7_app_request_type`、`dst_domain`（**不要**放 `username` / `display_name` / `ua_class`） |
| 复核字段 | `status_code`、`ua_raw`、`ua_class`、`display_name`、`method`、`query`、`session_id`、`dst_ip`、`dst_port` |
| 单轮上限 | 单独设 500~1000，避免挤占主流额度 |

设为告警类后的判定路径（复用现有封禁链路；新增 `auth_redirect_scan` 承接随机路径爆破）：

1. 源 IP 先过 `ip_verdict` 与 `validate_ioc`：**公网源 IP 才进候选**，私网/代理源、白名单跳过；
2. 每条日志按源 IP 计数并做 URL 扫描归类：
   - `auth_redirect_scan`：**认证重定向扫描**——`redirect_auth` 且不同 URL 路径 ≥6
     （不要求路径落入已知类别，随机路径也抓；噪音路径见下文统一说明）；
   - `scan_sensitive_file`：单条命中（`.env` / `.git` / 备份包 / 后台面板 / webshell 等）；
   - `scan_dir_bruteforce`：同一类别 ≥6 个不同路径；
   - `scan_multi_vector`：≥3 类且含配置/备份类；
   - `scan_db_panel`：≥2 个不同数据库面板；`web_attack_payload`：载荷单条即判；
   - `high_freq`：窗口内 ≥50 条（兜底「URL 互不相同但类别未知」的持续 302 洪流）；
3. 命中任一规则即成为 `Candidate`，走原有闸门（白名单 → 失效封禁 → 24h 重复 → **可封禁**），
   候选表出现「可封禁」，可复用现有单 IP 一键封禁。

注意：告警类流不进入账号研判（`build_account_findings` 只处理访问类），巡检摘要里它的命中归
告警类；跨流命中 `multi_stream` 只统计告警类流（`Candidate.alert_streams`），访问类主流
`ZTNA` 与 `ZTNA-AUTH` 同源不算两条流；若同时收 `anonymous_access`，普通匿名访问也会计入
告警扫描/高频，建议只取 `redirect_auth`（或另建一条低额度流单独统计）。

## 3. 处理流程

```
Celery Beat（默认 300s）
      │
      ▼
PATROL_MCP_URL + tools/call → 三流日志（IPS / WAF / ZTNA）
      │  取数窗口 = [上一轮终点 - overlap, now]；统计只认 [上一轮终点, now]
      │
      ├─ 告警类（IPS/WAF/态感）→ 按 IP 聚合 → 规则前留痕 → L1 规则 → 候选 IP
      │                                              │
      │                                              └→ 跨窗聚合（1h / 24h）→ 慢速规则补建候选
      │
      └─ 访问类（零信任等全量访问）→ 按账号聚合 → 账号规则 → 账号异常清单（只提示）
      │
      ▼
patrol_run + patrol_candidate（含跨窗快照）＋ patrol_ip_round（每轮留痕）
  → 安全闸门 → decision → 页面与接口
```

## 3.1 执行日志：这轮到底扫了什么

巡检原本是个黑盒——页面只有一个「候选 8」。运营回答不了三个最要紧的问题：
**19 条规则跑没跑？每条扫了多少条日志？「候选 0」是日志干净还是压根没扫到？**
2026-12-12 起每轮都留两份记录，页面折叠展示（**点标题才展开**，平时不占屏）。

### 两份记录，各答一个问题

| 落点 | 内容 | 回答什么 |
|---|---|---|
| `patrol_run.steps` | 按发生顺序的流水：`{i, ms, phase, level, msg}` | 这轮**跑到哪一步**（取数 → 裁剪 → 判定 → 闸门 → 落库 → 通知） |
| `summary.rule_scan` | 每条规则 `{name, scope, scanned, unit, hits, floor, floor_text, short, truncated}` | 每条规则**扫了多少、命中几个、够不够门槛** |
| `summary.scan` | `{records, alert, access, with_url, with_url_alert, streams, skipped{...}, window_seconds, per_stream_limit, streams_truncated}` | 送入判定的条数、**口径**（窗口多长/每流上限），以及**为什么有些没送进去** |

流水示例（页面上是终端风格，`+` 后面是相对开始的秒数）：

```
+ 0.01s [start ] 开始巡检（手动 · admin）：窗口 12-12 13:28 → 13:34（UTC），回看重叠 60s
+ 0.01s [config] 配置：3 个数据源 · 模式 dry-run · 单轮上限 500 条 · 阈值 IPS 3/4/3/8 · WAF 3/4/3/8
+ 0.01s [fetch ] 数据源 IPS：取回 8 条 · 0 ms
+ 0.01s [clip  ] 区间裁剪：13 条全部落在新增区间
+ 0.01s [judge ] 开始规则判定：21 条 IP 规则 + 4 条账号规则，送入 13 条日志
+ 0.03s [judge ] 判定完成：2 个候选 IP / 0 个异常账号；窗口 5.0 分钟 · 告警类 10 条 · 访问类 3 条 · 带 URL（告警/访问）10/13 条 · 跳过 0 条
+ 0.03s [judge ] 口径自检：3 条规则本轮原料未达门槛，命中 0 属预期，不代表日志干净 · 高频访问 10 条（同源 ≥50 条）；WAF 拒绝高频 5 条（同源 ≥5 次 REJECT）；登录爆破 5 条（同源登录页 REJECT ≥10 次）
+ 0.03s [rule  ] 命中 IPS 告警未阻断（多点/高频）：1 个 IP
+ 0.03s [gate  ] 闸门：可封 2
+ 0.03s [notify] 通知：未启用
+ 0.03s [done  ] 完成：拉取 13 条 · 候选 2 个 · 可封 2 个 · 耗时 32 ms · status=ok
```

### 规则扫描量：「扫了多少」≠「拉了多少」

`scanned` 是**该规则真正作用到的那批日志**，通过 `RULE_SCOPE` 映射：

| 作用域 | 规则 | `scanned` 的含义 |
|---|---|---|
| `stream:IPS` | `ips_observed` | IPS 流本轮条数 |
| `stream:WAF` | `waf_observed` / `waf_reject` / `bruteforce_login` / `waf_spoofed` | WAF 流本轮条数 |
| `alert` | `high_freq` / `multi_stream` / `intel_hit` | 告警类合计（IPS+WAF+态感） |
| `with_url_alert` | 四条 `scan_*` / `webshell_access` / `web_attack_payload` | 告警类里**带 url 或 query** 的条数 |
| `with_url` | `nemesiis_exploit` | **全部**带 url 或 query 的条数（告警类 + 访问类） |
| `with_credential` | `credential_replay` | 告警类里**已拦截**（block/ban/reject）且**取到凭据**（`authorization`/`cookie`/`headers`/`token` 任一有值，或四列全空时 `message` 报文兜底解析出请求头凭据）的条数 |
| `access` | `ip_multi_account` + 四条账号规则 | 访问类条数 |
| `ledger` | `slow_scan` / `slow_bruteforce` / `persistent_source` | 本轮留痕 IP 数（单位「个 IP」，不是日志条数） |

**URL 规则只吃告警类**：访问类（零信任全量日志）带 url 也一样在循环前面 `continue`，
一条都不会进扫描/载荷判定。所以 `with_url`（合计，展示用）和 `with_url_alert`
（规则原料）必须分开记——混成一个数会出现「六条 URL 规则扫 1,638 条命中 0」，
那 1,638 条其实一条都没进过 URL 规则，看着却像全站路径都干净。

**例外：`nemesiis_exploit`（CVE-2026-142748）同时扫访问类**——零信任全量日志里
同样能看到利用请求，它的判定放在访问类分流之前，扫描量取 `with_url` 而不是
`with_url_alert`。

**「未扫到」（`scanned = 0`）是这张表最有用的一格**：看到「WebShell 访问：未扫到」，
说明本轮没取到 `url` / `query` 列（去数据源页配字段映射），**不是没人访问后门**；
看到「扫 1200 条 · 命中 0」才是真的日志干净。两者处置完全不同，混在一起看就会
把「规则空转」当成「平安无事」。

**第三种状态：「原料不足」（`short = true`）**。扫到了，但条数低于该规则的门槛，
命中 0 是算术必然。典型场景是 5 分钟窗口内告警类只有 4 条，而 `high_freq` 要 50 条、
`waf_reject` 要 5 次、`bruteforce_login` 要 10 次——三条规则这轮根本没机会开口。
页面在命中列标「原料不足」并给出「实际条数 / 门槛」，流水里另起一行「口径自检」把
这类规则逐个点名。没有这一层，「扫 4 条 · 命中 0」会被读成「没有攻击」。

同理 `summary.scan.skipped` 把没进判定的原因拆开——无源 IP / 私网代理 / 非公网 /
白名单。「拉了 3000 条、只判了 40 条」这种状态，不拆开看和「设备没数据」长得一样。

### 口径自证：窗口、上限、截断

「扫描量为什么这么少」本身是可验证的，前提是把分母写出来：

| 字段 | 含义 | 页面位置 |
|---|---|---|
| `scan.window_seconds` | 本轮统计窗口长度（增量区间，不含 60s 回看） | 执行日志顶部芯片「窗口 N 分钟」 |
| `scan.per_stream_limit` | 单流单轮上限 | 芯片「每流上限 N 条」 |
| `scan.streams_truncated` | 打满上限的流名 | 该流规则行标「上限截断」+ 行底色，流水再报一行 |

三者配合才能区分三种「少」：窗口只有 5 分钟（正常）、流被上限打断（数据不完整）、
设备本来就没几条告警（正常）。只看一个数字，任何解释都只是猜测。

### 进度（running）

`patrol_run` 一开始就以 `status=running` 落库（拿 id），之后每取完一个数据源、
每次裁剪/判定都追加流水并提交。页面点「立即巡检」后另开一路轮询 `GET /patrols/latest`，
能看到「正在取哪条流」；POST 返回后轮询立即停止。

`running` 是唯一一个「非终态」：正常结束改回 `ok`，有流失败是 `degraded`/`failed`。
任何未预料的异常都会被兜底改写成 `failed`（流水最后一行是 `error` 级，写明炸在哪），
**不会永远停在 running**——否则页面会一直转圈，且没人知道是死在哪一步。

### 页面入口

**AI 巡检 → 统计卡下方「执行日志」**（折叠）。手动点「立即巡检」时自动展开；
其余时候保持收起。里面上半是规则扫描表（命中的排前面），下半是执行流水（终端框，
运行中自动滚到最新一行）。

### AI 异常研判（随轮次自动 + 手动重跑）

确定性规则只回答「哪条规则命中了多少」，AI 异常研判再回答「这些告警说明了什么异常」：
从边界安全产品（IPS / WAF / 零信任 / NTA）与访问行为视角，判断候选是真实攻击、误报还是需补齐验证。

- **触发**：每轮巡检结束后，若本轮有候选 IP 或账号异常（`patrol_ai.run_should_analyze`），
  自动执行 `patrol_ai.analyze_run(db, run, trigger="auto")`；也可在页面点「重新研判」调
  `POST /api/v1/patrols/{run_id}/ai-analysis`（`inspection:run`）重跑。未配置 AI 或档位
  `none` 记 `status=skipped`；`full` 档（全量，慎重）时候选附真实 IP、证据发原始文本、
  流错误原文与账号异常一并发送（出口复检命中只记录不拦截）；
- **落库**：结果存 `patrol_run.ai_analysis`（JSON），字段含 `status`（ok / skipped / failed /
  blocked）、`risk_level`（normal / suspicious / high）、`summary`、`behavior`、`findings[]`
  （`candidate` 编号、`ip` 页面回填、`label`、`reason`、`risk`）、`advice[]`、模型名与时间；
  页面不渲染原始解析过程以外的内容，解析失败保留模型原文供人工判读；
- **展示**：顶部「AI 异常研判」卡片展示最近一轮；「历史批次」表新增「AI 研判」状态列，
  展开任意行可看该轮完整结论并（有权限时）点「重新研判」重跑该轮，批次详情抽屉同样带
  「AI 异常研判」区块；公共展示组件 `frontend/src/components/PatrolAiResult.vue`。
- **数据边界**：候选只以 `c1` / `c2` … 编号发送，**不发** IP、账号、目标资产、报文、Cookie、
  错误原文；只发聚合计数、流名（不含 stream_id）、规则 key / 中文名 / 权重 / 次数、候选严重度 /
  条数 / 规则、路径模板（`feature` 档才附 query 参数名且值恒 `***`），单次最多 20 个候选；
  统一走 `services.ai.guard.send`（`purpose=patrol_analysis`），出口复检 + `ai_call_log` 审计；
- **边界**：AI 只解释、不计算、不执行封禁——不参与规则判定、候选生成与处置预判，结果仅供人查看；
  研判失败或拦截不影响本轮巡检状态与候选。

### 日报 / 周报 / 月报（巡检报告）

把一段时间的巡检结果收拢成可回看的运营报告，页面入口：左侧菜单「巡检报告」或 AI 巡检页顶部
「日报 / 周报 / 月报」按钮（`/patrol-reports`）。

- **周期口径**（北京时间，库内仍是 UTC）：日报 `YYYY-MM-DD`（自然日）；周报 `YYYY-Www`
  （ISO 周，周一~周日）；月报 `YYYY-MM`（自然月）。每周期一份（`patrol_report` 唯一键
  `report_type + period_key`），重新生成覆盖同一行。
- **聚合内容**（`services/patrol_report.py`）：巡检轮次与 ok/degraded/failed/skipped/running/other
  分布（分项之和 = 总数）、抓取条数、候选/过闸门/实际封禁数、去重 IP 数、账号异常数、封禁未生效 IP 数、
  巡检缺口轮次、候选判定分布、规则与账号规则命中 Top、重点候选 IP（内部页面展示，不外发）。
  轮次计数与总量由 SQL `GROUP BY status` 聚合，`summary` 大字段单独流式读——月报要覆盖近 9000 轮
  （5 分钟一轮），逐行搬数值列既慢又占内存。
- **重点候选「命中条数」口径**：取留痕表 `patrol_ip_round` 的「新增区间」计数按 IP 求和
  （相邻轮首尾相接、不重叠）。**不能**直接 `SUM(patrol_candidate.hits)`：跨窗补建候选
  （`history.from_history=true`）的 `hits` 存的是「近 1h 滚动累计」，只要达标每轮都补建一次，
  跨轮相加会把同一条日志按轮重复累加（曾出现真实 391 条被算成 4692）。留痕只保留约 2 天，
  覆盖不了周报/月报整段时退回「只累加单窗候选 hits」（排除补建累计）——宁可少算慢速 IP
  低于阈值的轮次，也不重复计数。
- **AI 总结**：输出 `risk_level / summary / highlights / advice`（与首页大盘总结同一结构）。
  只发聚合计数与规则名，**不含** IP / 账号 / 域名 / URL / 日志原文（`full` 档也不放宽）；
  统一经 `ai.guard.send`（`purpose=patrol_report_<type>`）。未配置 AI / 档位 `none` 时只落统计
  与跳过状态；周期内无巡检数据时不调用模型，报告状态 `empty`。
- **生成时机**：Beat 每天 00:10（`aegis.patrol_report`）生成昨日日报；昨日为周日顺带上周周报、
  为月末顺带上月月报；**AI 已出结论**（`ai_analysis.status=ok`）的报告不重复调模型，当时被跳过 /
  失败 / 拦截的报告下次定时会补算研判。页面右上角「生成最新日报/周报/月报」与详情
  「重新生成」强制重算（`POST /api/v1/patrols/reports/generate`，`inspection:run`，写审计
  `PATROL_REPORT_GENERATE`）。只允许生成**已结束**的周期（当天 / 本周 / 本月等未结束周期
  由后端拒绝并返回 400）：半截周期若落库并带上 AI 结果，周期结束后定时任务会按「已有结果
  不重复调模型」跳过，最终报告会永远停在半截数据上。定时任务里每份报告独立提交、互不拖累。
- **保留策略**：只保留近一个月左右——日报 30 天、周报 4 期、月报 2 期；每日清理任务
  （`retention.cleanup_hourly`）删除过期报告，不做长期归档。
  **依赖提醒**：报告是对 `patrol_run` / `patrol_candidate` 明细的事后聚合，月报要覆盖整月轮次
  （5 分钟一轮 ≈ 8900 轮）。这两张表目前**没有**清理任务；若将来给它们加保留期，必须不短于
  40 天（最长自然月 + 余量），否则月报/周报会因明细被删而统计不全。

## 4. L1 规则表（仅告警类）

| key | 名称 | 判据 | 权重 |
|---|---|---|---|
| `ips_observed` | IPS 告警未阻断（多点/高频） | 动作=observe/audit、严重度∉(1,2)，**且至少一个维度铺开**：≥3 个目标 IP / ≥4 个端口 / ≥3 个域名 / 本窗口 ≥8 条。**单条告警不算**——IPS 本身有误报 | 3 |
| `waf_observed` | WAF 放行/仅记录（多点/多目录） | 动作=pass/observe，**且至少一个维度铺开**：目标 IP / 端口 / 域名 / **不同 URL 数**（默认 3/4/3/3，页面可配）。第 4 维按归一化后的 URL 路径去重——同源撞 >3 个不同目录才算目录扫描；原「同窗条数 >8」误报太多已替换。**单条不算**——WAF 同样有误报 | 2 |
| `waf_reject` | WAF 拒绝高频 | 同 IP ≥ 5 次 REJECT/窗口。证据：窗口次数 · 不同 URL 数 · 不同目标数，并逐条列 `URL → 目标 IP:端口（域名）`（同一路径换参数只算 1 个 URL），值班员据此判断是否确实需要封禁 | 3 |
| `bruteforce_login` | 登录爆破 | 同 IP 登录页 REJECT ≥ 10 次/窗口；证据同 `waf_reject`，列登录页 URL 与目标 | 3 |
| `waf_spoofed` | WAF 伪造源 IP | XFF 链尾与直连 L3 不一致 | 2 |
| `high_freq` | 高频访问 | **告警类**同源 ≥ 50 条/窗口 | 2 |
| `multi_stream` | 跨流命中 | 同一 IP 出现在 ≥ 2 条**告警类**流（按 `log_nature` 判定，访问类流不计；同源 `ZTNA` 主流与 `ZTNA-AUTH` 不构成跨流）。证据按告警流逐行列出「流名 · URL 路径」（最多 2 个，归一化去 query，噪音路径与访问类 URL 不计），便于核对是否同一次扫描打到多个设备 | 2 |
| `ip_multi_account` | 同源多账号 | 一个源 IP 对 ≥ 5 个账号发起访问（撞库/账号喷洒） | 4 |
| `intel_hit` | 情报命中 | `tags` 含 intel/netpolice/malicious 或 `ti_score ≥ 60` | 4 |
| `scan_sensitive_file` | 敏感文件探测 | 请求 `.env` / `.git/config` / 整站备份包等正常业务不会访问的路径 | 4 |
| `scan_multi_vector` | 多向量扫描 | 同 IP 命中 ≥ 3 个探测器类别，且含配置或备份类 | 4 |
| `scan_dir_bruteforce` | 目录爆破 | 同一源 IP 对同一类别探测大量不同路径 | 4 |
| `auth_redirect_scan` | 认证重定向扫描 | 告警类 `redirect_auth` 日志同一公网源 IP 的不同 URL 路径 ≥ 6（不要求归类；任意路径下的 `favicon.ico` / `robots.txt` 对所有 URL 扫描规则统一不计，不排除 `.js` / `.css` / `.png`） | 4 |
| `web_attack_payload` | URL 攻击载荷 | 参数里出现 SQL 注入 / XSS / 命令执行等载荷特征，**单条即判** | 5 |
| `webshell_access` | WebShell 访问 | 请求已知后门文件名（`shell.php` / `cmd.jsp` / `c99.php` / 根目录 `1.php`…），**单条即判** | 5 |
| `nemesiis_exploit` | NemesIIS 漏洞利用（CVE-2026-142748） | URL 路径带 WinSxS 载具页 / VB 注入标记 / 三点穿越 / 反斜杠穿越，**单条即判**，WAF / IPS / 零信任三流共用 | 5 |
| `credential_replay` | 凭据盗用攻击 | 告警类（WAF / IPS / 态感）**已拦截**（`block`/`ban`/`reject`）的日志里，请求仍带身份凭据：`Authorization: Basic/Bearer/Digest`、JWT、身份/会话类 Cookie、`token`/`api-key` 头或 URL 参数。**单条即判**，命中后严重度提升到 **5（严重）**；凭据原文一律脱敏；可配排除条件滤掉访问控制类拦截等误报（§4.6.1） | 5 |

字段名通过 `FIELD_ALIASES`（`backend/app/services/patrol.py`）匹配，例如源 IP 依次尝试
`src_ip / source_ip / client_ip / remote_addr / srcaddr / attacker_ip / sip / ip`。
新设备字段不一致时**只改这张表**，不动规则逻辑。

### 4.1 为什么 IPS / WAF 单条「没拦住」不判

IPS 的 `observe` / `audit`、WAF 的 `pass` / `observe` 本来就会落在误报上：一条过期
签名、一次策略放宽、HTTP 正文里恰好出现像攻击的字符串，都会产出「有告警、没拦住」
的日志。凭一条就判「设备漏拦、应封源 IP」，候选表会被误报填满，真正该封的多点攻击
反而排在后面。两条规则都只做**采集**，判定在循环后按「铺开的形状」做，四者取**或**：

| 维度 | 默认阈值（可配） | 对应的攻击形状 |
|---|---|---|
| 目标 IP 数 | `targets = 3` | 横向移动 / 网段扫描 |
| 目标端口数 | `ports = 4` | 端口扫描 |
| 目标域名数 | `domains = 3` | 多站点探测 / 爬取 |
| 本窗口条数 | `hits = 8` | 高频持续打（单点但很凶） |

阈值在**「日志巡检 → 巡检设置 → 规则开关与阈值」**里调（`patrol_setting.thresholds`，
JSON 覆盖全部 21 条 IP 规则 + 4 条账号规则：每条规则 `enabled` 独立开关 + 可调维度，
形状两条即 `targets/ports/domains/hits|urls`；`DEFAULT_RULE_POLICY` / `DEFAULT_THRESHOLDS`
（`patrol_settings.py`）只是出厂默认，与 `patrol.py` 常量一致）。关闭某条规则只停该条
（不产生候选、不计账号异常、不参与跨窗补建），规则相互独立。旧配置只有形状两条时读取自动
补全其余规则为启用 + 默认阈值，无需迁移。
不同环境的资产密度差别很大：只开 443 的 DMZ 网关，源打 4 个端口就已经是扫描；多站点
托管区里 3 个目标域名可能只是正常巡检。调完刷新即生效（下一轮巡检按新值判定），
`GET /patrols/rules` 与规则说明弹层里的数字、启停状态同步跟着变。

四个维度都取自设备字段：`dst_ip` / `dst_port` / `dst_domain`（别名池按
`FIELD_ALIASES["dst_ip" / "dst_port" / "domain"]` 匹配）。**设备不给这些列就判不出来**——
目标 IP/端口在 IPS、WAF 的默认复核字段里，域名也在（`DEFAULT_OPTIONAL["ips"/"waf"]`），
列名不同请在数据源页做字段映射。

都不达标时：不进候选，但**留痕照旧**（`patrol_ip_round`），慢速攻击靠 24h 累计的
`slow_scan` / `persistent_source` 补回来。单条高置信告警（明确的后门访问、注入载荷）
由 `webshell_access` / `web_attack_payload` 单条即判，不依赖这两条规则。

**可核对性**：巡检摘要带 `summary.shape_observe = {ips_observed: {...}, waf_observed: {...}}`，
每个键下是 `{records, ips, judged, near_miss}`。候选表上方显示「IPS 告警未阻断：42 条 /
9 个源 IP，2 个因铺开达标」这样的芯片，悬停列出未达标 IP 的「条数 · 目标 · 端口 · 域名」。
调阈值时先看这一行，不要靠「候选 0」猜。诊断只用于展示与调参，不参与判定。

## 4.2 URL 扫描特征（IPS / WAF / 态感共用）

四条规则判的是**形状**，不是单条路径。管理员会访问 `/admin/login`，运维会看
`/phpinfo.php`，值班会开 `/grafana`，单条命中就判会误封自己人；而闸门只看
白名单 / 已封 / 重复，**没有分数阈值**，一旦命中就直接列成「可封」。所以精度
必须由规则自己守住。

| 类别 | 覆盖 | 典型路径 |
|---|---|---|
| `db` 数据库面板 | phpMyAdmin / Adminer / phpPgAdmin 等 | `/phpmyadmin` `/pma` `/adminer.php` `/mysql` `/mariadb` `/phpPgAdmin` `/phpsqladmin` `/dbadmin` |
| `admin` 后台探测 | 管理入口 | `/admin` `/manage` `/console` `/dashboard` `/wp-admin` `/dede` `/thinkphp` |
| `config` 配置泄露 | 配置、源码、版本库 | `/.env` `/.env.local` `/.git` `/.svn` `/.hg` `/.DS_Store` `/web.config` `/WEB-INF/web.xml` `/config.php` `/db.php` `/application-*.yml` `/composer.json` |
| `backup` 备份泄露 | 备份包与导出文件 | 任意 `.bak` `.old` `.swp` `.sql`；`/backup/` 下的压缩包；`/www.zip` `/backup.tar.gz` `/data.sql` |
| `probe` 框架调试探针 | Spring / Shiro / Swagger / PHP 信息页 | `/actuator` `/heapdump` `/shiro` `/rememberMe` `/v2/api-docs` `/swagger-ui.html` `/knife4j` `/doc.html` `/phpinfo.php` `/server-status` `/debug` `/index.php?s=/` |
| `ops` 监控运维面板 | 监控与目录服务 | `/zabbix` `/nagios` `/grafana` `/kibana` `/prometheus` `/elasticsearch` `/netdata` `/druid` `/phpldapadmin` |
| `script` WebShell | 一句话脚本 | `/shell.php` `/cmd.php` `/eval.php` `/c99.php` `/wso.php` `/1.php` |
| `cms` CMS 探测 | 建站系统固定路径 | `/wp-content` `/xmlrpc.php` `/uc_server` `/kindeditor` `/ecshop` `/discuz` |

> `admin` 类的 `/console` **只精确匹配入口本身**（`/console`、`/console?x=1`），
> `/console/...` 子路径不归类：零信任控制台自身的业务 API 挂在 `/console/console/v2/...` 下，
> 未认证时前端会并发拉十几个，按前缀匹配会被误判成「后台探测目录爆破」（2027-01-02 修复）。
> 其余入口（`/admin`、`/manage`、`/dashboard` 等）仍按目录前缀覆盖子路径，因为扫描器正是
> 拼这些前缀探测后台路径。

成立条件（四条独立，满足任一即产出规则）：

1. `scan_sensitive_file` 命中**强特征**——`.env*`、`.git/config`、`.svn/entries`、
   `.DS_Store`、`web.config`、`WEB-INF/web.xml`、整站备份包（`www.zip` / `backup.sql`
   / `backup.tar.gz`…）、配置文件的备份（`config.php.bak` / `application-prod.yml.old`）。
   这类请求正常业务几乎不可能发生，单条即判。注意 `composer.json` / `composer.lock`
   **只归类不单判**——它确实算泄露，但公开服务端有可能被正常拉取，单条就封会误伤；
2. `scan_multi_vector` 命中 **≥ 3 个类别且含 `config` / `backup`**——运维会点
   `/admin` 和 `/phpinfo.php`，但不会去拉 `.env`，敏感类正是扫描器与人工排查的分界；
3. `scan_dir_bruteforce` 同一类别内 **≥ 6 个不同路径**——目录爆破，人手不会点
   6 个不同后台/监控路径；
4. `scan_db_panel` **≥ 2 个不同数据库面板产品**——正常只用自己部署的那一个，
   挨个试 phpMyAdmin / Adminer / phpPgAdmin 就是扫描（按产品族算，`/phpmyadmin`
   与 `/phpmyadmin/sql.php` 是一族，不会因深链多算一个）。

另有一条独立于 `url_probe` 分类库的**认证重定向扫描** `auth_redirect_scan`：只针对告警类
`redirect_auth` 日志（如 `ZTNA-AUTH` 流），同一公网源 IP 窗口内请求的不同 URL 路径
≥ 6 即命中——未认证会话下反复被 302 到认证页且路径分散 = 路径爆破/扫描，随机路径
（`/x8f2k1`…）也抓，不要求落进上面的类别。

**噪音路径统一忽略**：任意目录下的 `favicon.ico` / `robots.txt`（按路径末段匹配，`/xx/favicon.ico`
也算）不计入任何 URL 规则——认证重定向路径数、探测器归类、目录爆破、数据库面板、WebShell、
强特征与候选样本都不含它们。**认证重定向告警类流（如 ZTNA-AUTH）里的这类日志整条不算告警**：
不计频次（`high_freq`）、跨流（`multi_stream`）、样本与跨窗留痕，也不进扫描量（移入
`scan.noise_redirect` 单列，页面执行日志显示「忽略认证重定向噪音 N 条」）；日志未返回
`request_type` 列时按「零信任（`source_code=ztna`）+ 告警类」认证前流兜底识别。非
`redirect_auth` 的 WAF/IPS 告警（如对 favicon 的告警）照常计数。账号维度同样跳过：`acct_auth_burst` 不计
这些路径的认证重定向次数、`ip_multi_account` 不计这些路径带来的账号，避免浏览器自动请求
把账号顶成「认证爆发」；但 query 里的攻击特征仍照常归类/判载荷（如
`/favicon.ico?s=/index/\think\app/invokefunction`），`redirect_auth` 噪音日志带攻击 query
时同样单条即判。仍**不排除** `.js` / `.css` / `.png`（AI 扫描器会主动抓取并扫描 js 文件）。

路径先归一化（去 query / fragment / 主机名、折叠重复斜杠、转小写、去尾斜杠），
避免扫描器混用大小写或带 query 时把同一路径算成多个、虚构出路径多样性。
**query 不丢**：`/index.php?s=/index/\think\app/invokefunction` 这种路径正常、
恶意全在参数里的探针，由 `STRONG_QUERY` 单条命中（证据串会带上参数）。

### 规则库怎么加路径

特征全部在 `backend/app/services/url_probe.py`，分三层，加特征不用改判定逻辑：

| 位置 | 用途 | 例子 |
|---|---|---|
| `PATH_RULES[类别]` | 普通路径与目录前缀，命中规则是「相等」或「以 `路径/` 开头」 | 加 `"/actuator"` 即覆盖 `/actuator/env`、`/actuator/gateway/routes` |
| `EXACT_ONLY_PATHS` | 只匹配入口本身、子路径是正常业务 API 的前缀（前缀遍历时跳过） | `"/console"`：只认 `/console`，不认 `/console/console/v2/...` |
| `REGEX_RULES` | 带变量的族 | `^/\.env(\.[a-z0-9_-]+)*$`、`adminer-4.8.1.php`、`*.bak` |
| `STRONG_PATHS` / `STRONG_PATTERNS` | 单条即判的强特征 | 只收配置本体与整站备份包，不收 `/phpinfo.php` 这类有真实访问的页 |

刻意不收的：`/api`、`/login`、`/health`、`/robots.txt`、`/metrics` 之外的常规
接口路径，以及 `/download/*.zip` 这种正常下载——外形像但没有判别力，收了只会
让办公出口被误判。

**只对告警类生效**：`log_nature=access` 的流（零信任等全量访问）在
`build_candidates` 里提前 `continue`，URL 完全不参与——那里的 URL 是真实业务
请求，判扫描必然误报。

**已知边界**：跨窗不累计扫描类别。极慢的扫描器（每 5 分钟只探 1 条 URL、持续
数小时）单窗凑不满 3 类 / 6 路径，只能靠 `slow_scan` 的条数累计兜底；若要精确，
需要把 `scan_categories` 一并写进 `patrol_ip_round`。

## 4.3 URL 攻击载荷（`web_attack_payload`，单条即判）

上面的四条判「路径像不像扫描」，这一条判「参数里带的是不是攻击载荷」。两者
必须分开：扫描可以是误操作（运维点 `/phpinfo.php`），而 `union select` 出现在
参数里没有任何正常业务解释——所以这条**不要求频次**，一条就进候选。

**与设备的关系**：设备（WAF/IPS）自己的规则命中时，这条只做交叉验证（设备说
XSS + 参数里真有 `<script>` = 确认）；设备没认出来或认出来却放行时，这条是唯一
依据——「WAF 放行了注入请求」正是最该处置的场景。

**特征库**在 `backend/app/services/url_payload.py`，归到 `attack_cat` 受控词表：

| 归类 | 标签（`label`） | 判据 |
|---|---|---|
| `sqli` | `union_select` / `select_from` / `tautology` / `time_based` / `db_meta` / `db_file` | `union…select`、`select…from`、`' or 1=1`、`sleep(5)`、`information_schema`、`load_file(` 等**组合**特征 |
| `xss` | `script_tag` / `js_proto` / `dom_handler` / `svg_tag` / `cookie_theft` | `<script`、`javascript:`、`onerror=`、`<svg`、`document.cookie` |
| `exploit` | `cmd_sep` / `cmd_subst` / `backtick` / `jndi` / `ssti` / `traversal` / `php_wrapper` / `ssrf_meta` / `java_serial` / `deser_obj` | `;whoami`、`$(…)`、`${jndi:`、`{{7*7}}`、`../../` 两次以上、`php://`、`169.254.169.254`、`ro0AB` |

**必须解码**：设备与攻击者都会编码，`union%20select`、`%253Cscript`（双重编码）、
`/**/` 插注释——只看原文永远匹配不到。这里做两次 `unquote` + 去注释 + 转小写，
**不循环到稳定**（三层以上编码几乎见不到，循环解码反而会让正常参数里的 `%25` 反复展开）。

**判定读哪几列（2026-12-13 实测对齐）**：

| 源 | 请求的 URL 列 | 请求的查询串列 | 说明 |
|---|---|---|---|
| WAF | `r_url`（默认映射） | `query` | 现场确认：这台 WAF 的 `r_url` **不含 `?参数`**，也没有参数列 |
| ZTNA | `request_uri`（默认映射） | `query` | 访问类流**不跑**载荷判定（见下） |
| IPS | `url` | `query` | 设备没有 URL 列时该规则自然空转，试取页会显示 `×0` |
| NTA | `url` | `query` | 同上 |

> **WAF 上的已知缺口（2026-12-13 现场确认）**：`r_url` 只有路径，取不到参数。
> 后果是**参数级载荷**（注入 / XSS / 命令执行）在这条流上看不见，只能依赖设备
> 自己的规则名（`r_protextion_name`）——设备认出来并放行的注入，平台无感。
> 路径级特征不受影响：`/../../etc/passwd` 照样命中 `web_attack_payload`，
> `/.env` 照样命中 `scan_sensitive_file`。
> 补法只有两条：设备开放参数列（`r_args` / `uri_query` 之类）并映射到 `query`，
> 或改从带完整请求行的日志源（反向代理 / 全流量）取 `url`。已确认「可以漏」，
> 不做近似推断——从路径猜参数只会造误报。

别名池（`FIELD_ALIASES`）：URL 认 `url / r_url / request_uri / uri / http_url /
cs_uri_stem`；查询串认 `uri_query / query_string / request_query / cs_uri_query /
url_query / args`，**裸 `query` 收在末位**——它正是复核字段默认请求的列名，
不收就成了「要了列、读不到」的死结（真机实测过这个失效）。

路径与查询串先拼成一份再判：`url_payload.join_url(url, query)`。扫描归类
（`classify_url`）与强特征（`strong_path`）也吃这份拼好的串，否则
`/index.php?s=/index/\think\app` 这类「路径正常、探针在参数里」的请求两头都漏。

**为什么不判零信任流**：零信任是全量访问日志（`log_nature=access`），主体是账号；
按 IP 判载荷会把办公出口 NAT 后面所有人的历史都拖成候选。这条规则只对告警类流
（IPS / WAF / 态感）生效。

## 4.4 WebShell 文件名（`webshell_access`，单条即判）

单独一条规则，不并进 `script` 类别——那个类别只在「多向量扫描」（≥3 类）里参与，
单条 `/shell.php` 凑不够类别数，等于看见了也不报警。而 webshell 文件名的处置含义
与扫描不同：`.env` 泄露是配置问题，`shell.php` 可能意味着这台机器已经被留过后门，
要按入侵事件查。

**判据只有文件名 + 后缀**（不看参数，WAF 上本来就取不到），分两档控制误报：

| 档 | 名单 | 适用范围 |
|---|---|---|
| 特征名 | `shell` `cmd` `eval` `exec` `assert` `passthru` `spy` `phpspy` `webshell` `backdoor` `hack` `hacker` `xiaoma` `dama` `c99` `r57` `b374k` `wso` `1ndex` `bypass`… | 任意目录（上传目录里的 `shell.php` 更不是巧合） |
| 极短泛名 | `1` `2` `3` `4` `5` `x` `xx` `abc` `id` `qq` `test2` | **仅站点根**，`/upload/1.php` 可能是正常上传产物 |

后缀限定 php / phtml / jsp / jspx / asp / aspx / cer 等动态脚本，`.bak` 之类不判。

**刻意排除的“看似后门、实为业务”**：`conn.php`（数据库连接）、`upfile.php` /
`upload.php`（上传处理器）、`system.php`（部分 CMS 系统设置页）。单条即判的规则里，
这类名字收一个就够毁掉整条规则的可用性。

**证据**：`shell.php · /upload/2024/shell.php` —— 文件名与完整路径一起给，才看得出
是站点根被扫，还是上传目录里已经落了文件。

**误报边界**（都有测试兜着）：搜索框里打 `select`、下载带 `../report.pdf` 单个相对
路径、外链跳转，均不命中；URL 短于 8 字符不判；单 URL 最多记 5 条命中。

**证据**：命中片段（前后 24 字符）写进候选的 `evidence`，页面上展开就能看到
`sqli/union_select: …union select 1,2,…`，不需要回 Graylog 也能判断。

## 4.5 NemesIIS 漏洞利用（`nemesiis_exploit`，CVE-2026-142748，单条即判）

IIS + classic ASP.NET 的未授权 RCE（CVSS 9.8，2026-12 已公开 PoC、列入 KEV）：
一个 GET 请求就能让 ASP.NET 把路径里的攻击者内容编译成 VB 代码并执行，不需要登录。
利用请求的**路径**里必然带下面几件道具，正常业务 URL 不会出现：

| 特征标签 | 匹配内容 | 说明 |
|---|---|---|
| `winsxs_carrier` | `netfx4-aspnet_webadmin` | WinSxS 里的 ASP.NET Web Administration 载具页（PSWA 等同理） |
| `vb_injection` | `#externalsource` / `shared sub new` | VB.NET 源码注入标记 |
| `unicode_break` | U+2028 或弯引号 `“ ”`（**仅路径段**） | 跳出 `#ExternalSource("…")` 字符串定界 |
| `dot_traversal` | 路径段是 3 个以上点（`.../`） | UseLegacyPathHandling 下的三点穿越 |
| `backslash_traversal` | `\..\` / `\..\..`（含查询串走私 `?\..\..`） | 反斜杠穿越 / 查询串进路径 |

**判据**：先按 `url_payload.decode` 同样的口径（URL 解码两次、去注释、小写）解码，
且**必须带 `.aspx`**（载具页是 IIS 上的 ASP.NET 页），命中任一标签即算；单条即判、
不看频次。与 `web_attack_payload` 的载荷（参数里的 SQLi/XSS）分开成独立规则，
候选表里能一眼看出「这是 NemesIIS 在打」而不是混在「URL 攻击载荷」里翻证据。

**覆盖三流**：WAF、IPS（告警类）与**零信任（访问类）**都扫。访问类原本在 URL 规则
之前就 `continue` 了，这条规则的判定点放在分流之前，命中同样进候选、可封。

**误报边界**（有测试兜着）：`/default.aspx`、`/oa/notice/detail.aspx?id=1`、
查询串里的省略号 / 中文弯引号（`/search.aspx?q=hello...world`）、不带 `.aspx` 的
`.../...` 路径都不命中。

**诚实边界**：这是 URL 特征命中，不是漏洞确认。命中只说明请求形状就是 NemesIIS
利用，是否成功要看响应码与后续 WebShell 行为。

## 4.6 凭据盗用攻击（`credential_replay`，单条即判 + 严重度提升）

**判据**：告警类产品（WAF / IPS / 态势感知）的日志，动作是**已拦截**
（标准词表 `block` / `ban` / `reject`），而这条被拦下的请求里还带着**身份凭据**：

| 载体 | 契约字段（别名池） | 命中类型 |
|---|---|---|
| `Authorization: Basic …` | `authorization`（`http_authorization` / `auth_header` / `proxy_authorization`…） | `authorization_basic` |
| `Authorization: Bearer …` / `Digest` / 其它方案 | 同上 | `authorization_bearer` / `authorization_digest` / `authorization_other` |
| JWT（`eyJ….eyJ….sig`，三段 base64url） | 任意凭据列 / `headers` / URL 参数 | `jwt` |
| 身份/会话类 Cookie（`JSESSIONID` / `PHPSESSID` / `session` / `connect.sid` / `remember_me` / `token`…） | `cookie`（`http_cookie` / `request_cookie`…） | `session_cookie` |
| 令牌请求头（`X-Auth-Token` / `X-Api-Key` / `Authentication`…） | `headers`（`request_header` / `http_headers`…） | `token_header` |
| 设备单列的令牌 | `token`（`access_token` / `auth_token` / `api_key` / `jwt`…） | `token_field` |
| URL 令牌参数（`?token=` / `?access_token=` / `?jwt=`） | `url` + `query` | `token_param` |

命中即进候选（默认门槛 `hits = 1`），并把候选严重度提升到 **5（严重）**——
通知与告警页据此判 `risk = critical`。提升取 `max`，设备本来就报 critical 时不会被降下来；
提升发生在**留痕之前**，所以 `patrol_ip_round.severity` 与跨窗补建出来的慢速候选同样是严重档。

**为什么单条即判**：匿名扫描器没有凭据；正常业务被 WAF 拦下的概率本来就低。
一条**已经被拦下**的攻击请求还挂着 `Authorization: Basic` / 会话 Cookie，最合理的
解释是攻击者手里有一份盗来的凭据（撞库 / 钓鱼 / 拖库 / 会话劫持所得）正在继续打。
处置因此不只是封 IP，还要**吊销那份凭据、改口令、踢会话**——封 IP 对盗用者往往
无效（代理池 / 移动网络），凭据本身才是根。

**不算凭据的几种情况**（有测试兜着，避免「凡是有 Cookie 就严重」）：

- 分析类 / 偏好类 Cookie：`_ga`、`Hm_lvt_*`、`theme`、`lang`；
- `Set-Cookie`：服务端下发的，不是客户端出示的凭据；
- CSRF / XSRF 令牌：每会话一次性防伪标记，泄露它不等于泄露身份；
- 口令参数 `password=`：那是登录尝试（爆破），不是凭据重放；
- 短值与占位符：`sid=1`、`JSESSIONID=deleted`、`-` / `null`（Cookie/令牌值要求 ≥8 字符）；
- 名字词边界：`sidebar` 不会被 `sid` 误命中。

**口径边界**：只吃**告警类 + 已拦截**。访问类（零信任全量日志）每条正常请求都带
Cookie，按 IP 判必然误伤整个办公出口；放行 / 仅记录（`pass` / `observe` / `audit`）
的攻击不在本规则口径内，由 `waf_observed` / `ips_observed` 等规则按形状判。
动作必须先经 `value_mapping` / 关键词启发翻成标准词表——设备给数字枚举而没配映射时
`action = unknown`，本规则不会触发（与 `waf_reject` 同一依赖）。

**脱敏纪律（硬约束）**：`app/services/credential_probe.py` **只输出载体名 + 类型 + `***`**，
任何函数都不返回凭据值本身。因此候选证据、`samples`、落库 JSON、告警记录、飞书卡片、
AI 外发（**含 `full` 档**）里都不可能出现 Authorization / Cookie / token 原文。
需要核对原文时回 Graylog 看那条消息，平台不留副本。

**前提：数据源要请求这几列**。`authorization` / `cookie` / `headers` / `token` 已进
IPS / WAF / NTA 的默认复核字段（`DEFAULT_OPTIONAL`）与 `OPTIONAL_PRIORITY` 第②档
（行为判定）。**老配置的复核字段清单是用户保存过的，不会自动回填**——升级后要在
「日志源」页把这四列加进复核字段（或点「填入推荐值」），设备列名不同（如 `http_cookie` /
`request_header`）就在字段映射里指过来。没请求时的表现是可自证的：

- 规则扫描量表里 `credential_replay` 显示「未扫到」（`with_credential = 0`）；
- 执行流水多一行口径自检：「已拦截告警 N 条，但一条都没取到凭据列……」；
- 数据源页「复核字段填充情况」里这几列恒为 0。

**设备没有独立凭据列时（message 兜底）**：四列全空、凭据只留在原始报文 `message`
里时，采集阶段会**只读** `message` 兜底解析请求头（`Authorization:` / `Cookie:` /
令牌头 / JWT，与 `credential_probe._header_hits` 同口径，先预检确实解析得出才启用；
普通描述文本不计）。**不需要也不该为此配字段映射**——尤其不要把四列都映射到
`message`：反写是 `pop` 语义，同一设备列只有第一个字段拿得到，且会消费掉 `message`
导致脱敏样本为空。兜底命中的条数同样计入 `with_credential`，样本仍从同一份
`message` 脱敏落库。设备返回的 `message` 是字符串（扁平/列式记录）时正文不再被
解析阶段丢弃（`_flatten` 只剥 dict 包装壳）。

`scan.blocked_alert`（已拦截告警条数）与 `scan.with_credential`（其中取到凭据原料的条数）
分开记，正是为了把「没请求列」与「没人盗凭据」区分开。

**页面可调**：「巡检设置 → 规则开关与阈值」里 `credential_replay` 有两个维度——
`hits`（已拦截且带凭据的条数门槛，默认 1，范围 1–1000）与 `severity`（命中后提升到的
严重度，默认 5，范围 1–5）。现场若发现大量正常用户被 WAF 误拦且都带会话 Cookie，
**首选配排除条件**（见下节）按告警性质过滤；调高 `hits` 压噪或整条关掉是兜底
（只停这一条，其它规则照常）。

### 4.6.1 排除条件：滤掉访问控制类拦截等误报

**误报来源**：WAF 的访问控制策略（部分 URL 禁止访问、禁止外网等）动作同样是
`block`，员工正常点击也会触发，而正常请求天然带着会话 Cookie / Authorization——
「已拦截 + 带凭据」分不清**策略拦的**和**攻击拦的**。数据源 query 加 `NOT` 是全流
生效，其它规则与扫描计数跟着一起瞎；规则级 IP 加白更不行——员工 IP 多且动态，
而且**盗凭据攻击恰恰骑着员工身份来**，按源 IP / 账号加白会把真攻击放掉。

**机制**：规则策略下挂 `exclusions` 列表（默认空），每行 = **字段 + 匹配方式 + 值**，
行之间 OR，上限 20 行、单值 ≤200 字符。判定点在采集循环「动作已拦截」之后、
凭据扫描之前：命中排除 → 本条不计 `credential_blocked`、不扫凭据，严重度提升
自然不发生；**其它规则照常判**（`waf_reject` 等不受影响）。

| 可选字段（契约名，设备列名不同走字段映射） | 用途 | 典型配置 |
|---|---|---|
| `threat_type` | 攻击类型（别名含 `attack_type` / `rule_category`），首选区分轴 | eq `访问控制` |
| `rule` | 告警名 / 策略名 | contains `禁止外网` |
| `rule_id` | 策略 / 签名 ID | eq `10023` |
| `dst_ip` | 目标 IP（唯一支持 cidr 的字段） | cidr `10.0.0.0/8` |
| `domain` | 目标域名（无独立列时从 URL 解析兜底） | contains `example.com` |
| `url` | 请求路径 | contains `/portal` |

匹配方式三种：`eq`（忽略大小写全等）、`contains`（忽略大小写子串）、
`cidr`（网段，仅 `dst_ip`）。

**配置与生效**：「巡检设置 → 规则开关与阈值 → 凭据盗用攻击」卡片下的排除条件
编辑区（字段下拉 + 匹配方式 + 值，行式增删），与 `enabled / hits / severity` 走同一套
存储与加载——保存进库，**每轮巡检读最新配置，热生效**，不用重启。可选项
（字段 / 匹配方式 / 行数上限）由 `rule_meta` 的 `exclusions` 块透出，前端不复制字典。

**保存校验（fail-safe）**：字段必须在允许清单、匹配方式合法、`cidr` 仅 `dst_ip`
且值能解析成网段、值非空、同 (field, match, value) 去重、行数截到上限。与数值阈值
「越界回默认」不同，**非法排除行是丢弃而不是回退**：丢弃 = 不排除 = 宁多报不漏报——
一条配错的排除若悄悄生效，会把真攻击静默放掉，比多几条误报危险得多。前端保存前
逐行校验并提示，后端 `patrol_settings._exclusions` 做防御性收敛（直接改库 / 老配置
脏数据不会污染判定）；匹配器 `_exclusion_hit` 对空值 / 未知字段 / 解析不了的 CIDR
一律跳过，同理。提交的是完整新列表（整体替换，不与旧值合并）。

**可观测**：`scan.credential_excluded` 单列被排除的已拦截告警条数，执行流水报
「排除条件过滤 N 条已拦截告警（不计入凭据盗用）；其它规则与扫描量口径不受影响」。
`blocked_alert` / `with_credential` 是**取数口径**，排除是**判定闸门**，三者分开计——
「没请求列」「没人盗凭据」「被过滤」各归各，原有口径自检 warn 不受影响。

**两条纪律**：
1. 排除按**告警性质 / 策略 / 目标**，不按账号或源 IP——盗凭据攻击就是拿着员工
   身份来的，按人加白等于自废武功；
2. 设备没有类型 / 策略字段时，先在 Graylog pipeline 给访问控制日志打标
   （同 `norm-ztna` 建流清洗套路），再排除该标记；没数据可区分时宁可留着误报
   人工核对，也不要按 IP 一刀切。

**诚实边界**：这是特征命中，不是盗用确认。命中只说明「拦截日志里有身份凭据」，
凭据是否真属他人、是否已泄露，要人工去 Graylog 核对原始请求与账号归属。

### 4.6.2 凭据盗用专属 AI 复核（看报文判误报，只标注不处置）

排除条件要运营先知道设备用哪个字段区分访问控制；在那之前（或字段缺失时），
**专属 AI 复核**是更直接的降噪手段：把命中候选的**原始报文上下文**交给模型，
逐候选判「真盗凭据攻击 / 访问控制误拦 / 存疑」。与整轮 AI 研判（发脱敏摘要、
看全局态势）独立：独立开关、独立审计 `purpose=patrol_credential`。

**链路**：
1. `credential_replay` 启用时，告警流请求清单自动附加 `message` 列（访问类不请求）；
2. 命中时捕获该条报文，**采集阶段即脱敏**：`credential_probe.mask_packet` 抹凭据值
   （方括号记法 `Authorization[Basic 已脱敏]` / `Cookie[JSESSIONID 已脱敏]`，保留载体
   与类型；Digest 的 `response=` 等认证材料整段抹掉），`redact.scrub_text` 再清洗
   内网 IP / 邮箱等；脱敏 + 清洗后仍被出口复检命中的样本**直接丢弃**（fail-closed）；
3. 每候选存 ≤3 条样本到 `patrol_candidate.credential_samples`（带 message_id / 时间 /
   流名，可回 Graylog 核对原文）——**落库的就是脱敏文本，凭据原文不落库**；
   样本另附 `cred` **凭据画像**（`credential_probe.profile_fields`）：服务端对
   `authorization` / `cookie` / `headers` / `token` 解码后的非机密事实——Basic
   能否解码 / 账号与口令长度 / 默认账号与弱口令布尔 / 占位符 / `empty_credentials`
   （解出空账号+空口令，如 `Proxy-Authorization: Basic Og==` 的 base64 就是 `:`,
   等于没带凭据）；JWT 的 `alg`（含 `none`）/ 声明名 / 是否过期 / 是否含身份声明；
   Cookie 的类别（session_id / remember / sso / token…）/ 值格式（hex32 / uuid /
   alnum…）/ 是否随机串 / 会话型 Cookie 是否自动生成的匿名会话号
   （`auto_generated_session`）。画像**不含任何凭据值、用户名或声明值**（`carrier`
   会标出 `Authorization` 还是 `Proxy-Authorization`），只用来回答「这份凭据有没有
   盗用价值」；
4. 开关 `ai_credential_review`（AI 接入页，**默认关**）开启且本轮有带样本的凭据候选
   时，自动发「脱敏报文 + 凭据画像 + 规则上下文」给模型（候选只有 c 编号，无真实 IP），
   逐候选返回 `verdict / category / confidence / reason / advice`（判误报时附排除
   条件建议）；指令明确要求：自动生成的匿名会话 ID（如 JSESSIONID 32 位十六进制）
   或空凭据/占位值（如 `Basic Og==` 解出空账号空口令）且报文无攻击特征时，不能当作
   盗用证据（倾向 `false_positive`），并须在 `reason` 点明画像里的具体线索；
5. 结论存 `patrol_run.credential_ai`，巡检页「凭据盗用 AI 复核」卡片与候选行标签展示，
   详情抽屉可看任意历史轮；`POST /api/v1/patrols/{run_id}/credential-ai` 手动重新复核
   （`inspection:run`，审计 `PATROL_CREDENTIAL_AI`）。

**只标注，不处置**：结论不改候选严重度、不改封禁判定、不自动排除——AI 判错也不能
放掉真攻击，封不封由人决定。判 `false_positive` 的候选仍按原严重度呈现，运营核对后
可自行加白 / 配排除条件 / 封禁。

**外发边界**：凭据值永不出网（`full` 档也不放宽）；报文上下文比摘要档多，故须显式
开启开关；统一走 `guard.send` 出口复检 + `ai_call_log` 审计。详见
`docs/ai-data-boundary.md`「凭据盗用报文复核」。

**诚实边界**：AI 复核是辅助判断不是裁决——模型看不到凭据值本身（只看脱敏报文与
服务端解码出的凭据画像），也无法确认凭据归属；置信度低的结论务必回 Graylog 核对原始请求。

## 4.1 账号规则表（仅访问类）

主体是 `username`（零信任真机字段 `employee_id`，由字段映射反写）。没有账号的
消息（匿名访问）只计入 `anonymous_records`，不猜、不归因。

| key | 名称 | 判据 | 权重 |
|---|---|---|---|
| `acct_multi_ip` | 账号多地登录 | 同账号 ≥ 3 个不同源 IP/窗口 | 3 |
| `acct_multi_ua` | 账号多设备 | 同账号 ≥ 3 个不同 UA/窗口 | 2 |
| `acct_auth_burst` | 账号认证爆发 | 同账号 `redirect_auth` ≥ 10 次/窗口（任意路径下的 `favicon.ico` / `robots.txt` 自动请求不计） | 3 |
| `acct_cross_domain` | 账号跨域访问 | 同账号 ≥ 8 个不同目标域/窗口（正常员工也开多个应用，阈值放宽） | 2 |

输出在 `summary.accounts`（前 20 条，`account_total` 给全量），每条带
`top_ips`、`ua_count`、`domain_count`、`auth_count`，并显式给出
`ip_block: null` 与 `action: 账号处置（锁定 / 强制 MFA / 踢下线）`，
避免被当成"另一种待封 IP"。巡检**不会**据此下发任何 IP 封禁。

阈值都在 `patrol.py` 顶部常量（`ACCT_*` / `IP_MULTI_ACCOUNT_THRESHOLD`），
调完下一轮生效。

## 4.2 跨窗判定：解决「每 5 分钟只判这 5 分钟」

**问题**：所有阈值都在单窗口内计算。攻击者把速率压到每 5 分钟 4 条，就同时
躲过 `high_freq`(50)、`waf_reject`(5)、`bruteforce_login`(10)；8 小时累计 384
条也不会触发任何一条。窗口切片把「累计强度」除成了 N 份，任何固定阈值都存在
一个可被稀释的速率。

**更隐蔽的一层**：低量 IP 由于没命中任何规则，在
`build_candidates` 末尾就被丢掉，`patrol_candidate` 里连记录都没有——跨窗累计
连原料都不存在。所以留痕必须发生在**规则阈值之前**。

### 三层结构

| 层 | 表/函数 | 作用 |
|---|---|---|
| 留痕 | `patrol_ip_round`（每轮每 IP 一行） | 本轮新增区间内 `hits ≥ 3` 就写，与是否进候选无关；访问类的「同源多账号」不写入（不是告警事件） |
| 聚合 | `patrol.load_history()` | 一次条件聚合算出每个 IP 的 `hits_1h / hits_24h / rounds_1h / rounds_24h / waf_1h` |
| 判定 | `patrol.apply_history()` | 给已有候选补统计；把「单窗未达标、跨窗达标」的 IP **补建成候选**，同样要过白名单/已封闸门 |

### 跨窗规则表

| key | 名称 | 判据 | 权重 |
|---|---|---|---|
| `slow_scan` | 慢速扫描（跨窗） | 24h 累计 ≥ 200 条 **且** 出现轮次 ≥ 24（≈ 持续 2 小时） | 5 |
| `slow_bruteforce` | 慢速爆破（跨窗） | 1h 内 WAF REJECT 累计 ≥ 15（单窗阈值只有 5） | 4 |
| `persistent_source` | 长驻攻击源（跨窗） | 24h 出现轮次 ≥ 48（≈ 4 小时）**且** 累计 ≥ 100 条 | 4 |

`rounds_24h`（出现过几轮）是比总条数更有判别力的形状特征：每轮 4 条但连续 96
轮都在（`persist_ratio = 0.33`），与一次性 200 条爆发是两种完全不同的攻击。
满值 288（24h ÷ 5min），页面展示为「N 轮 · P%」。

三条跨窗规则同样在「巡检设置 → 规则开关与阈值」里各自独立启停与调阈值：关闭
`slow_scan` 只停用这一条（不再叠加、不再因它补建候选），`slow_bruteforce` 与
`persistent_source` 仍按各自阈值判定；执行日志中停用规则标「已停用」。

### 不重复计数

取数窗口回看 `overlap` 秒（默认 60）兜边界与迟到日志，但统计只认
`seen_at >= agg_start`（`agg_start` = 上一轮成功巡检的终点）。相邻两轮的新增
区间首尾相接、互不重叠，24h `SUM` 不会虚增 20%（否则阈值 50 实际在 42 就触发）。
时间戳解析失败的记录按窗口终点处理即保留——宁可多算一条，也不让脏时间戳吃掉
真实攻击。若整轮日志全被裁掉，会打一条 `WARNING`（通常是设备时钟漂移）。

### 覆盖度（coverage）

`summary.coverage` 显式报告「本轮哪些时段没巡检到」，不再静默跳过：

| 字段 | 含义 |
|---|---|
| `status` | `full` / `partial` |
| `gap_seconds` / `gap_from` / `gap_to` | 被 6 小时回看上限截掉的区间（worker 停机、MCP 长时间不可用） |
| `missed_streams[]` | 本轮读取失败的单条流及其区间；`degraded` 轮次该流区间不会自动回补 |

`window.raw_fetched` 与 `window.clipped` 给出取数条数与被重叠裁剪的条数，
`fetched` 是实际参与判定的条数。

### 保留期

`patrol_ip_round` 只服务 24h 判定，默认保留 2 天（`PATROL_ROUND_RETENTION_DAYS`，
0 = 永久），由 Beat 每天 03:17 的 `cleanup_hourly` 清理。容量按每轮 20~200 个
留痕 IP 估算，约 0.6w~5.8w 行/天。



## 5. 处置预判（decision）

| decision | 含义 |
|---|---|
| `would_block` | 通过全部闸门；P0 只标记，不执行 |
| `skipped_whitelist` | 命中 IP 白名单（附匹配条目） |
| `skipped_existing` | 该 IP 已在生效黑名单中，且封后命中未达阈值（封前记录不计入） |
| `ban_ineffective` | **已在生效黑名单，且严格晚于封禁下发时间的命中 ≥ `PATROL_INEFFECTIVE_HITS` 次**：封禁没落到真正产生日志的设备（封错设备 / 规则未覆盖 / 设备侧仍是观察模式） |
| `skipped_repeat` | 24h 内已被本巡检标记过（`PATROL_REPEAT_HOURS`） |

闸门顺序：白名单 > 已封仍命中 > 已封 > 24h 重复 > 可封。

**「封后命中达到阈值」是判据**，不能只看窗口总次数：告警先到、封禁后到，本轮窗口里
必然读到几条封禁**之前**的日志（实测封禁 06:25:44、日志 06:25:36-37，差 8 秒）。
若把封前记录算进命中数，封前 2 条 + 封后 2 秒 1 条也会凑够 3 条被判「未生效」。判据：

```
# 逐条日志时间严格晚于生效封禁时间（同一 IP 多条 active 时取最近一次下发）
after = [t for t in candidate.hit_times if t > existing.created_at]
len(after) >= ineffective_hits   # 封后命中数达标才判 ban_ineffective
```

封后命中数与封后首/末时间随判定一起落库（`patrol_candidate.banned_at` /
`after_ban_hits` / `after_ban_first_seen` / `after_ban_last_seen`），后续再封不会改写
历史判定。理由里不写钟面时间——时间统一由「封禁下发」列展示，避免同一行出现 UTC 与
本地两个相差 8 小时的钟面。

`ban_ineffective` 回答的不是"要不要封"，而是"封了为什么没挡住"，因此不与
`skipped_existing` 合并：前者要在报告里单列（`summary.ineffective`），后者属于正常去重。
判据的命中次数在页面的「封禁失效阈值」里可调，默认 3 次。

## 5.1 按 IP 反查：这个 IP 每一轮被判了什么

候选是**每轮独立落库**的（`patrol_candidate.run_id`），24 小时近 288 轮。想知道
「这个 IP 上轮为什么没封」，逐轮点开历史批次既翻不动，也看不出「连续 20 轮都是
`skipped_repeat`」这种模式。所以候选表里的 IP 可点，打开
`GET /patrols/ip/{ip}/history` 聚合出来的抽屉：

| 字段 | 回答什么 |
|---|---|
| `timeline[]` | 每轮的时间 / 批次 / 判定 / 原因 / 命中数 / 命中规则（含跨窗补建标记），新的在前 |
| `decisions[]` | 判定分布（按数量倒序）——「为什么没封」多数时候就是一句「24h 内已标记」 |
| `bans[]` | 黑名单流水（**不合并**，逐次下发都有），含 `status` 与 `expire_at` |
| `runs_in_window` | 窗口内一共跑了多少轮。**必须与 `rounds` 分开看** |
| `currently_blocked` | `status=active` **且未到期**才算在封 |
| `dry_run_only` | 全部轮次都是 dry-run：判了「可封」也不会下发，属设计如此 |

两条容易读错的：

- **`rounds=0` 不等于「跑过但没攻击」**。`runs_in_window=0` 是巡检根本没跑（定时
  任务/开关），`runs_in_window=288` 才是「跑了两天、这个 IP 一次都没进候选」。
  页面按这个顺序给结论：没跑 > 白名单 > 当前在封 > dry-run 只读 > 真漏封。
- **`status=active` 不等于「现在还在封」**。到期解封是天级扫描，改状态之前行一直
  挂着 `active`；照 status 判会把「早就不封了」说成「还在封」，于是「为什么没再封」
  永远解释不通。抽屉里的状态列在 `expire_at` 已过时显示「已过期」并降级为灰色。

## 5.1.1 巡检页历史查询的性能约束（2026-12-19）

巡检每 5 分钟一轮（288 轮/天），单轮最多 200 条候选，`patrol_candidate` 与
`patrol_run` 会持续累积。页面打开会并发拉「最近一轮、历史候选 IP、历史批次、封禁分层、
规则说明」，以下约束必须保持，否则数据量上来后又会 30s 超时：

| 接口/查询 | 约束 | 原因 |
|---|---|---|
| `GET /patrols` 计数 | 单独 `count(patrol_run.id)`，不要把 `select(PatrolRun)` 整行塞进派生表 | 整行含 `steps`/`summary` 大 JSON，MySQL 优化器不保证合并/裁列，翻页会先物化整表 JSON |
| `GET /patrols` 列表 | SQL 层 `defer(steps)`，按已加载列组装 | 列表不展示执行流水；`.steps` 属性访问会触发懒加载再查一遍 |
| `GET /patrols/candidates/recent` | 先查窗口内 `patrol_run`（`idx_patrol_time`）→ 按 200 轮/批查候选 `run_id IN (...)`（`idx_patrol_run`），拿满 `CANDIDATE_SCAN_LIMIT=2000` 条即停；排序截断后**只**为最终返回的 ≤ limit 条捞明细 | 直接 JOIN + `ORDER BY patrol_run.created_at LIMIT 2000` 依赖优化器选驱动表，候选表大了可能全表扫 `patrol_candidate` + filesort；旧实现还会为窗口内全部 IP（最多 2,000 条）读大 JSON 明细，而响应只回 limit 条 |
| `GET /ioc/stats/ban-layers` | 依赖复合索引 `patrol_candidate(decision, created_at)`、`ioc_indicator(ioc_type, created_at)` | 原先按判定+时间窗过滤/分组无对应索引，巡检页和首页每次打开都全表扫 |
| `GET /patrols/latest`、`GET /patrols/{id}` | 支持 `?candidates=false` 只返回轻量头（统计卡/执行流水/状态，**不查 `patrol_candidate`**）；巡检页首屏先取轻量头，候选明细随后按 `run.id` 异步补拉，封禁分层/近 N 小时候选在首帧后加载 | 候选行含 `rules` / `samples` / `evidence` / `history` 多个 JSON，单轮最多 200 条时整包可达数 MB；首屏同时等 5 个接口既慢又互相抢 DB/连接 |
| `POST /patrols/run`、Beat `aegis.run_patrol` | Redis 互斥锁 `aegis:patrol:run:lock`（`SET NX`，TTL 900s 兜底，按 token 校验后释放）：手动触发遇锁返回 409「已有巡检正在执行，请稍后再试」；定时任务遇锁返回 `{"skipped": ...}` 且不新建批次 | Beat 每分钟唤醒 + 手动按钮在单轮取数慢时会叠加跑，两轮同时打 Graylog / 写候选，占满单队列与 DB |

索引由 `sql/init.sql`（新库）与 `sql/migrate_20261219_patrol_perf.sql`（老库，幂等，
`deploy.sh` 自动执行）维护；回归测试见 `tests/test_patrol_perf.py`。若页面仍慢，先在库上
`SHOW INDEX FROM patrol_candidate;` 确认索引存在，再用 `EXPLAIN` 看上述查询是否走
`idx_patrol_run` / `idx_patrol_time` / `idx_patrol_decision_created`。
同一批 P0 容量优化还通过 `sql/migrate_20261219_p0_perf.sql`（幂等，部署自动执行）补了
`alert_event(created_at)`、`alert_event(status, created_at)` 与 `lba_user_hourly`
覆盖索引 `idx_lba_user_hour_scan(bucket, username, requests, fails, last_active)`，
供首页/处置率指标/缺口归因与行为分析聚合走索引，详见 `lba-api.md` 与 `architecture-baseline.md`。

## 5.2 分层账本：两层封禁各封了多少

产品的封禁链路是两层，账必须分开算：

- **第一层（实时）**：IPS / WAF / 态势感知识别到特征明显的黑名单 IP，经 Graylog alert
  推送到本系统，立即入库下发。IOC 的来源分类会是具体设备类型（`IPS` / `WAF` / `ZTNA` /
  `NTA` ...），只有拿不到设备信息时才落到 `GRAYLOG`，所以第一层按**来源集合**归集；
- **第二层（窗口批量）**：AI 巡检过滤掉第一层已封的，再按规则组合与 IP 真伪研判补封，
  来源记为 `PATROL`。

`GET /api/v1/ioc/stats/ban-layers?days=7`（`ioc:read`）返回：

| 字段 | 含义 |
|---|---|
| `first_layer.ips` / `second_layer.ips` | 两层各自的去重封禁 IP 数 |
| `overlap_ips` | 第一层已封、巡检也命中的 IP 数 |
| `second_layer_unique_ips` | **巡检净增**：第一层没封、由巡检补上的 IP 数 |
| `second_layer_increment_share` | 净增占两层去重并集的比例，用来量化第二层贡献 |
| `decisions` / `ineffective_count` | 窗口内巡检决策分布与封禁未生效记录数 |
| `ineffective_ip_count` | 封禁未生效的**去重 IP 数**（卡片主数字用它，记录数只作副标题） |
| `ineffective_ips` | 已封仍命中的 IP 明细（按 IP 去重，最多 50 条，带时间线，见下表） |

`ineffective_ips[]` 每行的字段：

| 字段 | 含义 |
|---|---|
| `ip` / `hits` / `hits_total` / `rounds` | IP、**最新一轮**命中、窗口期累计命中、被判未生效的轮数 |
| `ban_at` / `ban_source_label` | 最近一次 active 封禁的**入库（≈下发）时间**与来源 |
| `ban_records` / `ban_active_records` | 该 IP 在黑名单流水里的**记录条数**（含到期/被拦截）/ 其中生效条数 |
| `first_seen` / `last_seen` | **封禁下发之后**的命中最早 / 最近时间（封前记录不计） |
| `after_ban_seconds` | `first_seen - ban_at`（**秒**）：正常应为正数（封后命中）；历史旧口径无法证实的行不再列出 |
| `after_ban_minutes` | 同上，分钟取整，仅作兼容 |
| `round_at` / `reason` | 最近一次判定时间与判定理由（**理由不含钟面时间**，时间只在独立列） |

三个数字是**三个维度**，不能互相校验：
- `ban_records` 是黑名单列表能逐条数出来的条数（封禁下发了几次）；
- `hits` / `hits_total` 是**日志命中条数**（这个 IP 又产生了几条日志），不是封禁次数；
- `rounds` 是被判「未生效」的巡检轮数（同一个 IP 连续 3 轮都命中就是 3 轮，
  但黑名单可能仍只有 1 条）。首页预览因此必须带标签展示，不能只给裸数字。

巡检页顶部「封禁来源分层」卡片直接读这个接口，可切近 7 / 30 天；「封禁未生效」
卡片显示的是 IP 数，**点击数字右侧卡片可下钻时间线明细**。
第一层漏封率可用 `second_layer_unique_ips / union_ips` 近似——这是把检测率从
70% 往上抬的那部分，也是判断「巡检该不该继续加规则」的依据。

**缓存与刷新**：本接口（以及首页调用的 `days=1`）结果在 Redis 缓存 **30s**（key 按 `days`
隔离），避免巡检页与首页在短时间内重复跑同一份全量聚合；新封禁/新巡检最多晚 30s 反映到账本，
需要立即看最新数可传 `refresh=true`（巡检页「刷新」/诊断脚本用）。写黑名单后可调用
`ban_layers.invalidate()` 清 `ban_layers:` 前缀立即失效（不调也只延迟 30s）。

### 封禁未生效的提示口径

`ban_ineffective` **只提示、不处置**，三处可见：

1. **首页顶部黄色提示条**：近 24h 存在封禁未生效的 IP 时出现，写明涉及哪几个 IP
   与窗口内命中次数，点「查看巡检明细」跳到巡检页；
2. **巡检页顶部提示条**：本轮存在即出现，说明这不是"要不要封"而是"封了没挡住"；
3. **巡检页明细表**：每行给出 IP、**封禁下发时间**、**封后首次/最近出现时间**、
   **间隔（封后 N 分钟 / 封前已在打）**、命中数、命中流与判定理由。

只给一个数字没法判断性质：一个 IP 在窗口内仍命中，可能是封禁没生效，也可能是
这一轮取数窗口早于下发时间（封前就在打的日志被本轮读到）。现在判定与展示都只认
**严格晚于封禁下发时间**的命中：封前记录不计入命中数、不参与阈值；旧口径落库、
无法证明封后命中的历史行也不再列出（不再出现「封前 2 分钟」的负间隔）。

时间口径的三个边界：
- `ban_at` 取的是黑名单**入库时间**，与实际下发到设备相差秒级（下发是同步调用，
  失败会落到 `rejected` 状态，不会成为 `active`）；
- 同一 IP 多次封禁时取**最近一次 active**：部分设备不支持覆盖式解封，重封会新增
  一条流水，旧记录仍是 active，按「最近一次」才对应现在生效的那条；判定与展示用
  同一排序（`created_at DESC, id DESC`），且历史行展示判定当时落库的 `banned_at`；
- 所有时间列都返回 UTC+`Z`，由前端统一转本地；判定理由里**不再嵌钟面时间**——
  曾经的「（12-06 22:25）」是 UTC，与旁边的本地 06:25 并排出现，直接被当成数据错误。

不做自动重下发的原因：封禁没生效可能是封错了设备、规则没覆盖这条链路、或设备侧
仍是观察模式，这三者的处置方式完全不同（重下发只会把错误放大一次）。
`/dashboard` 的 `ineffective_block` 字段承载首页提示数据（`ips` / `records` / `items`）。

P1 打开 `assist` / `auto` 后，`would_block` 会走已有 policy 链路（白名单优先、内网拒绝、
单次 ≤5 / 日 ≤20 配额、熔断开关、审计留痕），本模块不另写封禁路径。

### 规则级 IP 加白（历史候选 IP 行「加白」按钮）

历史候选 IP 表的「操作」列对命中过规则的 IP 提供「加白」按钮：弹窗列出该 IP 最近一轮命中的规则，
逐条选择「加白 / 取消加白」——**只豁免所选规则**（例如 `auth_redirect_scan` 抓到的正常业务出口），
后续巡检该规则不再把该 IP 列为候选；同一 IP 命中的其它规则（如 `high_freq`）仍照常判定，不做整 IP 屏蔽。

- 全局入口：巡检页右上「规则白名单」按钮打开管理弹窗，集中列出所有加白记录（IP / 规则 / 备注 /
  加白人 / 加白时间，可按 IP 模糊与规则筛选）；弹窗内可直接新增（选公网 IP + 多选规则 + 备注）
  或逐条取消加白，`auditor` 只读账号仅可查看不显示写操作；接口
  `GET /api/v1/patrols/rule-whitelist/items`（`inspection:read`，支持 `ip` / `rule_key` 筛选）。
- 接口：`GET/POST/DELETE /api/v1/patrols/rule-whitelist`（见 `docs/api.md`），权限 `inspection:run`；写审计
  `PATROL_RULE_WHITELIST_ADD` / `PATROL_RULE_WHITELIST_REMOVE`；
- 存储：独立表 `patrol_rule_whitelist`（唯一键 `rule_key + ip_value`，`remark`/`created_by` 留痕），
  老库由 `sql/migrate_20261220_patrol_rule_whitelist.sql` 或 bootstrap `create_all` 自动建表；
- 生效点：`run_patrol` 在 `apply_history`（跨窗补建）之后、`apply_gates`（闸门）之前调
  `load_rule_whitelist` + `apply_rule_whitelist`：被加白的规则从 `rule_counts/evidence` 剔除；一条规则都不剩
  的候选整行移除（不落库、不进可封禁计数）。执行日志记一行「规则白名单：剔除 N 条已加白规则命中；候选 A → B」；
- 只接受公网单 IP（与候选口径一致，拒绝 CIDR / 私网），重复加白幂等；历史候选行对已加白规则标「已加白」；
- 与其它白名单的区别：**不写**系统 `ip_whitelist`（那会让候选仍出现、只判 `skipped_whitelist`）、
  不改数据源级 `ip_whitelist`（那是在取数后入规则前整 IP 跳过，连其它规则/留痕一起跳过）；本白名单只影响
  巡检候选的对应规则，告警留痕（`ledger`）与其它规则不变。

### 候选单 IP 手动封禁（行内「封禁」按钮）

P0 dry-run 下 `would_block` 只标不下发。需要人工封禁时，巡检页**按单个 IP**提供
「封禁」按钮（本轮候选表、历史候选 IP 表、历史批次详情表三处，对 `would_block` 与
`skipped_repeat` 行出现——后者只是自动巡检的 24h 去重，IP 并未进黑名单，人工确认
可覆盖去重直接封禁），点击弹确认框选时长（2 小时 / 24 小时默认 / 7 天 / 永久）和备注，
确认后调用 `POST /api/v1/patrols/candidates/ban`：

- 权限 `ioc:*`（写黑名单并下发设备，不是只读的 `inspection:*`）；写审计
  `PATROL_MANUAL_BAN` + `IOC_MANUAL_DISPATCH`；
- 请求 `{ip, run_id?, duration_seconds?, remark?}`：`duration_seconds` 默认 86400，
  `0` 为永久；`run_id` 可选，指定时要求该批次里有这个 IP 且判定为
  `would_block` / `skipped_repeat`；
- 服务端复核（不信任前端）：只接受单个 IP（拒绝网段 / 内网 / 保留地址）→ 候选中判定
  必须为 `would_block` / `skipped_repeat` → 白名单优先（403）→ 已在生效黑名单则拒绝
  （不重复建流水）；
- 通过后复用黑名单手动新增链路：写 `IocIndicator`（`source_type=PATROL`、
  `source_detail=patrol:{run_id}:{operator}`、备注带批次）+ `IocIpDetail`，
  `create_block_tasks_for_ioc` 生成 `BLOCK` 任务并下发，归属地异步回填；
- **不改写巡检历史行**：下一轮巡检会自然把它判为 `skipped_existing`；若封后日志仍命中
  且达到 `patrol_ineffective_hits`，则判 `ban_ineffective`，正好验证封禁是否真的生效；
- 不自动批量封：按钮只按单 IP 操作，`assist/auto` 仍为 P1 预留，本入口是人工显式动作。

### 首页「日志巡检态势」（`/dashboard` → `patrol_overview`）

首页大盘在「边界防护态势」与「风险分布」之间新增「日志巡检态势」（`Dashboard.vue`），
标题右侧「巡检详情 →」跳 `/patrol`；最近一轮状态条「查看本轮 →」带 `?run=<id>` 直接打开该轮详情抽屉。
统一按近 24h、24 个整点桶统计（桶起点=当前整点往前 23h；所有指标同窗口，趋势柱之和与卡片对得上），
只读 `patrol_run` / `patrol_candidate`，**不新增表、不加索引**，复用首页整页 30s 缓存。

| 字段 | 前端指标 | 口径 |
|---|---|---|
| `runs` | 巡检轮次 | 窗口内 `patrol_run` 轮数，按 `status` 分 `ok/degraded/failed/skipped`；卡片副文案「成功（ok+degraded）· 异常（failed）· 跳过」+ 最近一轮时间 |
| `candidate_hits` / `unique_ips` | 可疑命中 | `SUM(patrol_run.candidate_count)`（各轮进入候选的 IP 次数，同 IP 多轮重复计次）+ 候选表去重 IP 数 |
| `would_block_ips` / `would_block_hits` | 可封禁候选 | `patrol_candidate.decision='would_block'` 去重 IP 数 + 累计判定次数；dry-run 下只预测不下发 |
| `account_findings` | 异常账号提示 | `SUM(JSON_EXTRACT(summary,'$.account_total'))`，账号规则命中轮次累计（非去重） |
| `rules_top` | 命中规则 Top5 | 各轮 `summary.rules[].count` 按 `rule_key` 求和，降序取前 5，带 `name/desc` 悬停说明 |
| `hourly` | 24 小时趋势 | 24 个整点桶 `{hour, runs, candidates, would_block}`，空小时补 0；ECharts 双柱（可疑命中 / 可封禁） |
| `latest` | 最近一轮 | 最新 `patrol_run` 的 `id/created_at/status/trigger/mode/fetched/candidate_count/would_block/duration_ms/window_*` |

- 规则级白名单已在 `run_patrol` 落库前剔除，`summary` 与候选均为生效后口径；
- 只投影必要列，`summary` 用 `json_extract` 只取 `account_total` / `rules` 两键（不把整包 summary 含 top_ips 证据读回）；
  若不支持 `JSON_EXTRACT` 或统计异常，`patrol_overview` 退化为空态，不影响首页其它模块；
- 窗口内无巡检（`runs.total == 0`）前端显示空态「近 24 小时暂无巡检记录」+「去巡检」入口，
  不把「没巡检」显示成「0 可疑」；跑了但没命中（`runs.total > 0`）仍显示卡片与最近一轮状态；
- 候选去重按 `run_id` 每 200 个一批查窄列 `(ip_value, decision)`，避免 IN 过长与大 JSON 回读。

## 6. 配置

```bash
PATROL_ENABLED=true                    # 关闭时定时任务直接跳过
PATROL_INTERVAL_SECONDS=300            # 5 分钟
PATROL_OVERLAP_SECONDS=60              # 窗口重叠
PATROL_MODE=dry-run                    # dry-run / assist / auto（后两者为 P1 预留）
PATROL_MCP_URL=https://graylog.example.com/api/mcp
PATROL_MCP_TOKEN=<Graylog 用户 API Token>
PATROL_MCP_AUTH=token                  # Graylog 用 Token；其它平台可 bearer / basic / raw
PATROL_MCP_TOOL=search_messages        # MCP 工具名
PATROL_MCP_STREAM_TOOL=list_streams    # 用于在页面上拉取流清单
PATROL_MCP_ARGS=                       # 留空 = 按工具 inputSchema 自动映射
PATROL_STREAMS=[{"name":"IPS","label":"IPS","stream_id":"<graylog-stream-id>","query":""}, ...]
PATROL_MAX_RECORDS=2000
PATROL_MCP_TIMEOUT=30
PATROL_REPEAT_HOURS=24
PATROL_INEFFECTIVE_HITS=3              # 已封 IP 窗口内仍命中 ≥N 次 → 判定封禁未生效
```

- **参数自动映射**：`PATROL_MCP_ARGS` 留空时，客户端先 `tools/list` 读目标工具的 `inputSchema`，
  再按角色匹配字段名（`query`/`search_query`、`stream_id`/`streams`、`from`/`start`、`to`/`end`、
  `range_seconds`/`range`/`interval`、`fields`/`columns`、`limit`/`size`），
  **只传服务端声明过的字段**——多传未知参数会被严格实现直接拒绝。填了模板则按模板渲染：
  `${limit}` 按数字替换，其余按字符串替换，因此字符串占位符**必须自带引号**；
- `PATROL_STREAMS` 里既没有 `stream_id` 也没有 `query` 的流会被跳过（计入 `skipped`）；
- 三流全部没配置时，本轮记为 `skipped`，不会报错。

## 6.1 接真实 Graylog（原生 MCP）

### 服务端三步

1. **建只读账号 + API Token**：Graylog 里新建用户，只给读权限（能看 stream 与 message 即可，
   不要给删改告警的权限）；在该用户设置里生成 API Token，作为 MCP 鉴权凭证；
2. **打开开关**：`System → Configurations → MCP` → 勾选 `Enable MCP` 并保存，
   端点即为 `https://<graylog-host>/api/mcp`；
3. **记住权限语义**：MCP 调用完全继承该用户 RBAC，每次调用都会写 Graylog 审计日志，可溯源。

### 客户端这边已经适配的形态

| 项 | 实现 |
|---|---|
| 鉴权 | `Authorization: Basic base64("<token>:token")`（官方约定：**username = API Token 字符串，password = 固定字面 `token`**，等价 `curl -u "<token>:token"`；`PATROL_MCP_AUTH=token`）；换平台可改 `bearer`/`basic`/`raw` |
| 权限前提 | API Token 所属用户需 **Streams:read**（列流）与消息检索权限——否则「测试连接」通过但流清单为空 |
| 流清单 | 四级兜底：`list_streams` → GRN 逐条 `describe_resource` 补全 → `list_resource(type=stream)` → **Graylog REST `GET /api/streams`**（不依赖 MCP）；每级结果可在「Graylog 流清单」弹窗的「为什么没拿到流」里看到 |
| 传输 | 先走 Streamable HTTP；若 POST 被 404/405/406 拒绝，自动降级为旧版 HTTP+SSE（GET 拿 `endpoint` → POST，响应从事件流按 `id` 收回） |
| 工具 | `search_messages` 取日志；`list_streams` 取流清单；其它工具（`list_inputs`/`list_events`/`list_pipelines`）只在连通性弹窗里展示 |
| 参数 | 默认按 `inputSchema` 自动映射，Graylog 改参数名不用改代码；设备字段名与平台契约对不上时，在数据源页配 **字段映射**（`field_mapping`，方向=平台字段→Graylog 字段），取数按映射名请求列、取回后反写回平台名，`timestamp`/`source` 自动附带（详见 log-source-spec §3.6）。真机 7.1 的形态是 `streams[] + range_seconds + limit + fields[]`：**时间窗用「过去多少秒」**，不指定列时只回 `source`/`timestamp` 两列，所以平台会按数据源的 `required_fields` 主动请求列（`ts` 换成真机字段名 `timestamp`）；带 `fields` 被拒时自动退回不指定列重试 |
| 响应 | 兼容 `structuredContent`、`content[].text`（JSON 字符串）、JSON 与 SSE 两种传输体；消息体同时支持 `messages` 对象列表与 **`schema` + `datarows` 列式**（列定义 + 行数组，按列顺序还原成字段） |

### 页面上的「MCP 连通性」现在能看到什么

- 服务端名称/版本、协议版本、**实际使用的传输方式**、鉴权方式与 token 尾号（便于核对用错 token）；
- 可用工具清单；
- **Graylog 流清单**：直接列出 `stream id + 标题`，点 id 复制即可填进 `PATROL_STREAMS`，
  并按标题关键词（IPS/WAF/零信任）给出建议角色；
- **当前配置核对**：配置里的 `stream_id` 若在流清单中不存在，会标红提示「流不存在」——
  这是最容易被忽略的错配（改完 Graylog 流后忘了同步配置，`fetched` 会一直是 0）。

## 6.2 页面配置（推荐，无需改环境变量）

页面右上 **「MCP 配置」** 打开配置抽屉，可维护：

| 项 | 说明 |
|---|---|
| 定时巡检开关 | 关掉后 Beat 仍每分钟唤醒，但任务直接跳过；手动「立即巡检」不受影响 |
| MCP 地址 | `https://<graylog-host>/api/mcp`；必须 http/https 开头 |
| API Token | 输入框只写不读：已保存时显示 `已保存 abcd***7890`，**留空表示不修改**，勾选「清除」才清空 |
| 鉴权方式 | 默认 `token`（Graylog），可切 `bearer` / `basic` / `raw` / 不鉴权 |
| 三流映射 | 每行一个角色（IPS/WAF/ZTNA）；点「从 Graylog 拉取流清单」后可下拉选，也可粘贴 stream id；选中的 id 不在清单里会提示 |
| 巡检节奏 | 间隔（60~3600s）、窗口重叠、重复标记小时数、单轮条数上限 |
| 通知 | 开关、飞书 Webhook、通知阈值（待处置 IP 少于 N 个不发）、最多列出几个；有「发一条测试卡片」 |
| 高级 | 检索/流清单工具名、参数模板、超时 |

保存前可点 **「测试连接」**：用当前表单草稿（不落库）真实握手一次，返回服务端名称、传输方式、工具清单，并把流清单灌进下拉框。

**生效方式**：配置存 `patrol_setting` 表（单行），下一轮巡检即读到，不需要重启后端或 Beat。
Beat 固定每分钟唤醒一次，真正的间隔由任务内部按「距上轮时间」判断，所以改间隔立刻生效。

**优先级**：数据库配置 > 环境变量。没保存过页面配置时，全部取 `.env`（页面会提示「当前值来自环境变量」）。

**权限**：查看配置需 `inspection:read`；**保存与试连仅管理员**（`system:*`）——token 与日志查询目标都属敏感配置，
每次保存都会写审计（`PATROL_CONFIG_UPDATE`，记录地址/鉴权/开关/三流，绝不记 token 明文）。

## 6.3 配置备份与恢复

「系统设置 → 备份与恢复」页签（`services/config_backup.py` + `api/v1/config.py`）把「让平台按同样配置跑起来」的人工设置做成可导出/导入的 JSON 信封：

| 范围 | 内容 | 不含 |
|---|---|---|
| `streams` | 数据源流全集：`stream_id` / `query`（附加查询）/ `required_fields` / `optional_fields` / `field_mapping` / `value_mapping` / `ip_whitelist` / `max_records` / `source_code` / `log_nature` / `purpose` / `enabled` | 无 |
| `patrol` | 21 条规则的 `thresholds`（含 `exclusions`）、巡检节奏 6 个整数、`mode`、`mcp_url` / `mcp_auth` / `mcp_tool` / `mcp_stream_tool` / `mcp_args`、`notify` 的 `enabled / min_would_block / max_items` | `mcp_token`、飞书 Webhook |
| `rule_whitelist` | `patrol_rule_whitelist` 行（`rule_key / ip_value / remark`） | 无 |

**信封**：`{format:"aegis-soc.config", version:1, exported_at, exported_by, app_version, commit, scope, secrets_included:false, checksum, payload}`；`checksum` = payload 规范 JSON（`sort_keys`、无空格）的 sha256。导入先做文件级硬校验（format / version ≤ 当前 / payload 为对象 / checksum 一致），不过即 400。

**导入流程**：`preview_import` 与 `apply_import` 共用 `_build_plan`（同一份校验与差异计算，预览不写库）：

- 流逐条走 `normalize_streams` + `validate_stream`（与页面保存同口径，只校验启用的流），`source_code` 必须为 `ips / waf / ztna / nta`；阻断错误收集后整份拒绝（`BizError` 400），不做部分导入；
- 模式 `merge`：同名流覆盖、新流追加、本机其它流保留；`replace`：最终流清单 = 文件流清单，并删除文件里没有的规则白名单行；
- 阈值走 `_thresholds(raw, None)` 整份替换（文件里缺的规则按出厂默认补，不沿用本机现值，保证恢复旧备份得到的是当时那份完整策略）；`notify` 只合并三个非密开关，Webhook 始终保留本机；
- `keep_mcp_url=true` 时忽略文件里的 `mcp_url`，保留本机地址；导入永不清空本机 `mcp_token` / Webhook；
- 应用前写一份 `config_snapshot`（`source=auto_before_import`，label 注明操作人）再 `patrol_settings.save` + 白名单 upsert；无变更（`changed=false`）时直接返回 `no_change`，不留快照。

**快照**：`config_snapshot` 表（`payload` JSON + `summary` 计数 + `created_by/source/label/created_at`），保留最近 `SNAPSHOT_KEEP=10` 份（超出的按时间从旧删）。下载时包装成与导出同结构的信封（含新算的 checksum），可直接再导入；回滚 = 以该快照信封按 `replace` 调 `apply_import`（因此回滚前同样先给当前配置留底，回滚可再回滚）。未知 id 一律 404。

**权限与审计**：`GET /config/export` 要 `inspection:read`（文件不含密钥）；`POST /config/import/preview`、`POST /config/import` 与全部 `/config/snapshots*` 要 `system:*`。审计动作：`CONFIG_EXPORT`、`CONFIG_IMPORT`（含 mode / checksum / counts / snapshot_id）、`CONFIG_SNAPSHOT_CREATE`、`CONFIG_SNAPSHOT_RESTORE`、`CONFIG_SNAPSHOT_DELETE`。

**配置体检（`services/config_health.py`）**：平台健康体检第 13 项 `check_config`（权重 1.5）调用 `config_health.collect(db)`，只读本地配置与最近一轮 `patrol_run.summary`（`streams` 统计与 `scan`），不联网不写库；findings 按 `fail/warn/info` 分级、每条带 `group/target/code/title/detail/fix/page`。检查范围见 `docs/design.md` §4.4 与 `docs/user-manual.md` §3.1；`check_config` 的 `data` 含 findings 明细给页面渲染，AI 总结只收到 name/status/summary/advice。

## 7. 接口与权限

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/api/v1/patrols/run` | `inspection:run` | 立即跑一轮（同步返回候选）；同一时刻已有巡检在跑时返回 409，不叠加执行 |
| GET | `/api/v1/patrols/latest` | `inspection:read` | 最近一轮含明细；`?candidates=false` 只返回轻量头（`candidates=[]`，不查候选表） |
| GET | `/api/v1/patrols` | `inspection:read` | 历史批次分页 |
| GET | `/api/v1/patrols/{id}` | `inspection:read` | 指定批次明细；`?candidates=false` 只返回轻量头 |
| GET | `/api/v1/patrols/mcp/status` | `inspection:read` | MCP 连通性、工具与流清单 |
| GET | `/api/v1/patrols/config` | `inspection:read` | 当前生效配置（token 只回掩码） |
| PUT | `/api/v1/patrols/config` | `system:*` | 保存配置（地址/token/三流/节奏/通知），写审计 |
| POST | `/api/v1/patrols/mcp/test` | `system:*` | 保存前试连（草稿不落库） |
| GET | `/api/v1/patrols/rules` | `inspection:read` | 规则清单：名称/权重/门槛/说明（页面「规则说明」用） |
| GET | `/api/v1/patrols/ip/{ip}/history` | `inspection:read` | 单个 IP 在 `hours`（默认 24）内的逐轮判定 + 黑名单流水 |
| POST | `/api/v1/patrols/notify/test` | `system:*` | 用已保存的飞书 Webhook 发一张测试卡片 |
| POST | `/api/v1/patrols/{id}/ai-analysis` | `inspection:run` | 手动重跑该轮 AI 异常研判，返回并保存 `ai_analysis`，写审计 `PATROL_AI_ANALYSIS` |
| GET | `/api/v1/config/export` | `inspection:read` | 导出配置备份（JSON 附件，`?scope=streams,patrol,rule_whitelist`，不含密钥），审计 `CONFIG_EXPORT` |
| POST | `/api/v1/config/import/preview` | `system:*` | 导入预览（校验信封 + 返回差异，不写库） |
| POST | `/api/v1/config/import` | `system:*` | 应用导入（`mode=merge\|replace`、`keep_mcp_url`；先自动快照再落库），审计 `CONFIG_IMPORT` |
| GET / POST | `/api/v1/config/snapshots` | `system:*` | 快照列表 / 手动创建（`{label}`），审计 `CONFIG_SNAPSHOT_CREATE` |
| GET | `/api/v1/config/snapshots/{id}/download` | `system:*` | 下载快照为可导入信封（404 不存在） |
| POST | `/api/v1/config/snapshots/{id}/restore` | `system:*` | 回滚到快照（按 replace，先给当前配置留底），审计 `CONFIG_SNAPSHOT_RESTORE` |
| DELETE | `/api/v1/config/snapshots/{id}` | `system:*` | 删除快照，审计 `CONFIG_SNAPSHOT_DELETE` |

页面入口：左侧菜单 **AI 巡检**（`/patrol`）。

### 通知（告警页 + 飞书）

开关打开后，一轮巡检结束时若「待处置 IP」（`would_block`）达到阈值：

1. 往 `alert_event` 写**一条**汇总告警（`source_system=patrol`，`alert_id=patrol-<run_id>`），
   `raw_payload` 里是结构化证据（IP / 规则 / 门槛 / 证据片段）；告警详情页直接摊成表；
2. 推一张飞书卡片（`patrol_notify.py`），带同样的证据；最多列 `max_items` 个 IP。

**只写一条而不是每 IP 一条**：5 分钟一轮，按 IP 写会把告警页刷成流。**`ioc_candidates`
刻意留空**：这批发已经过闸门判定，告警链路不得再封一次。**失败不影响判定**：飞书挂了
只写进 `summary.notify`（页面显示「已写入告警页，未推送飞书：原因」），`run.status` 不变。

## 8. 接真实 MCP 时先做这三件事

1. 点页面「MCP 连通性」——能列出工具名与流清单，才说明握手、鉴权、会话都正常；
2. 在流清单里对照 `PATROL_STREAMS`：`流不存在` 的红标会直接指出配错的那个；
3. 先用一个宽查询跑一次，看 `日志流状态` 里的 `fetched` 是否有数据；为 0 说明 `stream_id`/`query` 不对，
   或返回结构与 `extract_records` 的预期不符（把一条真实返回贴给我即可加别名）。

### 常见报错对照

| 现象 | 原因 | 处理 |
|---|---|---|
| `MCP HTTP 401 Unauthorized` | token 错，或鉴权格式不对 | Graylog 只认 `Basic base64("<token>:token")`——username 放 API Token，密码位是**固定字面 `token`**，别填真实密码、别写 `user:<token>`；确认 `PATROL_MCP_AUTH=token` |
| `MCP HTTP 404` | 端点写错，或 Graylog 没开 MCP 开关 | 端点是 `/api/mcp`（不是 `/api/mcp/` 或 `/mcp`），并确认 `Enable MCP` 已保存 |
| `MCP HTTP 403` | 该用户没有对应 stream 的读权限 | 给账号加 stream 读权限，或换只读管理员账号 |
| 传输显示 `sse` | 服务端只实现了旧版 SSE | 正常，客户端已自动降级；如长期使用可留意服务端升级 |
| `fetched` 一直为 0 | `stream_id` 配错 / 时间窗内确无日志 / 参数名不匹配 | 先点「MCP 连通性」看流清单，再用最长 6 小时的窗口验证 |
| `MCP 握手失败：protocolVersion` | 服务端协议版本更老 | 客户端已按 `2025-06-18 → 2024-11-05` 依次回退，仍失败请贴报错 |

返回值结构兼容：`messages` / `data` / `records` / `items` / `results` / `hits` / `documents`，
以及 Graylog 原生 `{"message": {...}}` 包装；也支持 JSON 字符串与 SSE 两种响应体。

## 9. 已知限制与下一步

| 项目 | 现状 | 计划 |
|---|---|---|
| 研判 | 确定性规则（L1）+ 脱敏摘要 AI 异常研判（随轮次自动 + 手动重跑，只解释不计算不执行） | AI 侧仅发候选编号，返回编号由页面回填真实 IP；后续可加跨轮趋势归纳 |
| 处置 | dry-run，`blocked` 恒为 0 | P1 接 policy：置信度分级 + 配额 + 熔断；**通知已就绪**（告警页 + 飞书，见 §7） |
| 账号处置 | 只出异常清单 | 需要对接零信任/IAM 的锁账号接口；当前平台只有 IP 封禁能力，故刻意只提示 |
| 账号阈值 | 代码常量（`ACCT_*`） | 按需迁到页面配置（与巡检阈值同表），量级稳定后再调 |
| 跨窗累计（IP） | 已实现：`patrol_ip_round` + 1h/24h 多尺度（见 4.2） | — |
| 跨窗累计（账号） | 仍是单窗口口径 | 慢速撞库（每窗换 1 个 IP）仍会漏，需 `patrol_account_round` 同构补齐 |
| 单流失败回补 | 只标记 `coverage.missed_streams` | 改成按流独立水位后，失败流下一轮能自动回补区间 |
| 规则反哺 | 未做 | P2 输出「漏封模式 → 建议的 Graylog 条件」周报 |
| 情报验证 | 只读日志里的情报标记 | P2 接微步 / netpolice 二次确认（带缓存，避免拖慢 5 分钟一次的节奏） |
