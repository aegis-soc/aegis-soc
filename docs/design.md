# AegisSoc（宙斯盾）系统设计文档

> 版本：v1.2 文档基线 ｜ 更新日期：2026-11-28 ｜ 配套用户手册见 `docs/user-manual.md`
>
> 本文档描述系统的整体架构、核心流程、数据模型与设计取舍。接口字段级细节见 `docs/api.md` 与各专项文档（§12 文档索引）。

---

## 1. 系统定位

AegisSoc 是一个**通用安全运营自动化 AI+SOC 平台**：不改造 Graylog，接收其告警，统一管理 IOC（失陷指标），通过插件化设备网关向 WAF / 防火墙 / IPS 下发封禁与解封，并叠加平台健康体检（原 AI 巡检）、AI 巡检（Graylog 日志巡检 + AI 异常研判）、登录行为分析（LBA）与人机对话四类运营能力。

### 1.1 职责边界（与 Graylog 的分工）

| 系统 | 负责 |
|---|---|
| **Graylog** | 日志采集、检索、分析、告警判定（产生 Event 并回调本平台） |
| **AegisSoc** | IOC 管理、策略编排、设备 API 联动、任务与审批、审计、巡检与行为分析 |

平台**不重复做日志采集与存储**——日志类能力全部通过 Graylog MCP 接口按需拉取（只读），聚合结果落本地 MySQL。

### 1.2 核心设计原则

1. **无侵入接入**：Graylog 只需配置一个 Alert Webhook 指向本平台，不需要装任何 Agent。
2. **白名单优先**：任何封禁动作前先过白名单检查（CIDR 级），内网/保留地址永不封禁。
3. **人机协同**：默认 dry-run / 需审批模式，AI 只提建议，下发动作始终可追溯、可撤销、可熔断。
4. **插件化设备接入**：新接一种安全设备 = 增加一个插件类，平台主体零改动。
5. **全链路审计**：所有写操作落 `operation_audit`，凭据永不入审计与日志。
6. **规则确定性优先**：巡检/对话/行为分析全部用确定性规则引擎，不依赖大模型（LLM 仅作可选的总结增强，失败自动回退）。

---

## 2. 总体架构

### 2.1 组件拓扑（docker compose 7 容器）

```
                    ┌──────────────────────────────────────────────┐
                    │                 宿主机 / WSL                  │
                    │                                              │
 Graylog ──Webhook──▶  nginx(:8080) ──▶ frontend (Vue3 静态资源)    │
 (IPS/WAF/零信任)    │      │                                        │
                    │      └─/api─▶ api (FastAPI, :8000) ─┐          │
 ElastAlert/Suricata│                                     │          │
 等通用告警 ─────────▶                                     ▼          │
                    │              ┌────── MySQL 8 (29 张表)        │
                    │              ├────── Redis 7 (队列/缓存/锁)    │
                    │              └────── worker (Celery, 并发 4)   │
 Graylog ──MCP──▶ [巡检/LBA/对话取数，只读]        └── beat (定时调度) │
                    └──────────────────────────────────────────────┘
```

| 服务 | 职责 |
|---|---|
| nginx | 统一入口（默认 8080），反代前端静态资源与 `/api` |
| api | FastAPI 应用（2 workers），REST 接口 + 告警接收 + MCP 客户端 |
| worker | Celery worker（队列 `aegis`），任务下发/到期解封/补偿/巡检/LBA 采集 |
| beat | Celery beat，定时调度（见 §7） |
| mysql | 业务库（utf8mb4），`sql/init.sql` 首次初始化 |
| redis | Celery broker、结果后端、告警去重、限流、幂等锁、LBA 结果缓存 |
| frontend | Vue3 构建产物（Nginx 镜像） |

另有 `docker-compose.2g.yml` 低内存裁剪档（≤2.5GB 环境）。

### 2.2 核心数据流

```
① 告警封禁链路（实时）
Graylog/ElastAlert ──▶ POST /alerts/* ──▶ engines/policy.py 处置引擎
  去重 → 熔断检查 → 白名单优先 → 校验 → 策略匹配(阈值) → IOC 入库
  → 设备能力匹配 → 幂等任务(device_task) → 异步派发(worker) → 插件 → 设备
  → 全链路审计

② AI 巡检链路（Graylog 定时只读 + 脱敏摘要 AI 研判）
beat(60s 唤醒) ──▶ run_patrol ──▶ 按配置间隔真跑 ──▶ mcp_client 拉三流日志
  ──▶ 字段归一(field_mapping→value_mapping→内置别名) ──▶ L1 规则聚合(19 条 IP + 4 条账号)
  ──▶ 闸门预判(白名单>已封>重复>would_block) ──▶ PatrolRun/Candidate 落库
  ──▶ (有候选) patrol_ai 脱敏摘要经 ai.guard 外发 ──▶ PatrolRun.ai_analysis 落库

③ LBA 行为分析链路（定时预聚合 + 页面秒开）
beat(每 5 分钟) ──▶ run_lba_collect ──▶ 水位增量(重叠 2min+事件键去重)
  ──▶ lba_user_hourly 小时桶合并 ──▶ 页面读本地表(store)；采集器不健康时
  回落实时聚合(live)，window_desc.source 标明来源

④ AI 巡检链路（每天 08:30）
beat ──▶ run_inspection ──▶ 12 检查项只读体检 ──▶ 加权健康分
  ──▶ (可选)LLM 总结(失败回退规则总结) ──▶ inspection_report 落库

⑤ 人机对话链路（同步）
POST /chat/ask ──▶ 规则意图路由 ──▶ DSL(护栏校验) ──▶ 编译
  ├─ 库数据 ─▶ SQLAlchemy SQL(强制 LIMIT/时间必选)
  └─ 日志数据 ─▶ Graylog MCP 检索(口径与巡检完全共用)
  ──▶ 模板结论 ──▶ answer+blocks+trace 落库
```

---

## 3. 技术选型（拍板记录）

| 层 | 选型 | 理由摘要 |
|---|---|---|
| 后端 | FastAPI + Python 3.12 | 原生 async 适合告警吞吐；Pydantic 做契约 |
| ORM | SQLAlchemy 2.0 (Mapped 风格) | 逻辑外键（不建物理 FK），便于分表演进 |
| 任务 | Celery + Redis | 成熟稳定；指数退避重试；beat 定时 |
| 前端 | Vue3 + Element Plus + vue-i18n | 中英文双语，枚举存英文 code 仅显示层翻译 |
| 库 | MySQL 8 (utf8mb4) | 运维熟悉；JSON 列存明细快照 |
| 归属地 | ip2region 离线 xdb | 纯离线、可降级、按 mtime 热加载 |

完整选型论证见 `docs/architecture-baseline.md`。

### 3.1 前端信息架构（2026-12-01 改版）

左侧菜单按产品数据流组织：**接入（Graylog）→ 分析（AI）→ 处置（封禁）**，登录后默认落地「产品引导」页（`/guide`）：

| 一级分组 | 内容 | 产品逻辑 |
|---|---|---|
| 🧭 产品引导 | `/guide` | 三步闭环引导（数据接入 / AI 分析 / 封禁处置）+ 四组功能地图 + 上手路径，数据源/封禁设备按真实配置打勾 |
| 📊 首页大盘 | `/dashboard` | 全局 KPI + 行为/边界/AI 巡检态势 + AI 大盘总结（聚合指标脱敏外发，按指纹缓存 10 分钟） |
| 📥 数据接入 | `/log-sources` | Graylog 连接、流映射、字段校验 |
| 🧠 AI 分析 | 用户行为分析（LBA）、边界产品分析（IPS / WAF / 态势感知）、AI 巡检（原日志巡检）、平台健康体检（原 AI 巡检）、恶意域名清单、AI 助手、AI 接入 | 分析层：用户接入网络/访问应用 + 边界产品日志 |
| 🚫 封禁处置 | 黑名单（IP/域名）、白名单、封禁设备、封禁策略 | 处置层：边界产品经 API 推送黑名单 → 系统下发封禁设备 |
| ⚙️ 系统管理 | 告警中心、任务日志、操作审计、插件、设置 | 支撑层 |

实现要点：菜单支持二级嵌套（`el-sub-menu` 嵌套渲染，如 AI 分析 > 用户行为分析 > 登录行为分析）；旧页面路由全部不变，仅菜单位置调整；边界产品分析为共享组件 `EdgeAnalysis.vue`（路由 props 传模块名，已接入 IPS / WAF / 态势感知本地预聚合数据）。

---

## 4. 核心业务流程设计

### 4.1 告警接入与自动封禁

**两个入口**：

| 入口 | 路径 | 鉴权 | 适用 |
|---|---|---|---|
| Graylog Event Webhook | `POST /alerts/graylog` | Secret + 可选 Bearer + 时间戳防重放（容差 300s）+ 来源 IP 白名单 | Graylog Event Definition |
| 通用告警 | `POST /alerts/generic` | 同上 | ElastAlert / Suricata 等任意系统 |

**处置引擎**（`app/engines/policy.py`）按固定管线执行：

```
告警去重(TTL 3600s) → 全局熔断检查 → 白名单优先(命中直接拒封)
→ IOC 校验(格式/去重) → 策略匹配(按 priority)
→ 阈值判断(threshold_count × window_minutes × min_confidence)
→ IOC 入库(ioc_indicator 流水) → 设备能力匹配(capability=BLOCK)
→ 幂等任务生成(同 ioc+device+operation+request_id 唯一)
→ 异步派发(celery) → 插件执行 → 结果留痕(device_task_log) → 审计
```

关键约束：
- 单告警封禁上限 `MAX_BLOCK_PER_ALERT=20`（防告警风暴打爆设备）；
- 任务失败按 `60s×2^n` 指数退避重试，最多 3 次；broker 抖动漏投递由补偿扫描每 2 分钟兜底；
- IOC 到期自动生成解封任务（beat 每分钟扫）；
- 删除黑名单记录自动联动解封同值兄弟记录。

### 4.2 IOC 生命周期

`ioc_indicator` 是**流水表**——同一 IP 被封多次不合并记录，每次都是独立一行（可追溯每次告警来源、每次解封原因）。状态机：

```
active ──到期──▶ expired(自动解封任务)
   ├──白名单命中──▶ whitelisted
   ├──人工删除──▶ (删除+联动解封)
   └──校验拒绝──▶ rejected(留痕不入黑名单，reject_reason 记原因)
```

来源枚举：IPS / WAF / ZTNA / TI / AV / FW / NTA / GRAYLOG / MANUAL / API。IP 归属地写入时用 ip2region 快照落库，后台任务对缺失记录回填。

### 4.3 设备插件网关

**注册式插件 + Manifest 能力声明**：

```python
class BasePlugin:            # backend/plugins/base.py
    plugin_code: str
    capabilities: {BLOCK, UNBLOCK, QUERY}
    manifest: {...}          # 配置字段声明，设备表单据此渲染
```

8 个内置插件：

| plugin_code | 设备 | 接入方式 |
|---|---|---|
| mock | 演示 | 只记录不下发（测试链路用） |
| http_generic | 通用 REST | 模板化 HTTP 调用 |
| ssh_firewall | H3C / 华为防火墙 | SSH CLI |
| sangfor_ips | 深信服 IPS | API |
| palalto_fw | PaloAlto PAN-OS | DAG Tag |
| qiming_fw | 启明天清汉马 USG | API |
| qiming_ips | 启明天清 IPS | REST v3 |
| aliyun_waf_v3 | 阿里云 WAF 3.0 | 读-改-写整表回写（200 条分片） |

设备凭据经 `credential_ref` 引用环境变量注入（`apply_credential`），**代码与配置文件中无真实凭据**。开发新插件见 `docs/plugin-dev.md`。

### 4.4 平台健康体检（原 AI 巡检）

每天 08:30 + 手动触发，13 个检查项加权健康分（ok=100 / warn=55 / fail=0），**安全效果层权重更高**：

| 层 | 检查项（权重） |
|---|---|
| 安全效果 | gap 封禁缺口(2.0)、detection 处置率(2.0)、persistent 跨日持续攻击(1.0)、attacks 攻击态势(0.5) |
| 平台健康 | devices 设备连通(1.5)、expire 到期解封(1.5)、config 配置体检(1.5)、sources 三流覆盖(1.0)、blacklist 黑名单健康(1.0)、tasks 任务队列(1.0)、policies 策略覆盖(1.0)、system 系统风险(1.0)、whitelist(0.5) |

**配置体检（`check_config` → `services/config_health.py`，权重 1.5）**：只读本地配置与最近一轮 `patrol_run.summary`（`streams` / `scan`），不联网、不写库，找「配错了、会静默失效」的地方。findings 统一结构 `{level, group, target, code, title, detail, fix, page}`，level 为 `fail / warn / info`：
- 数据源流（`group=stream`）：复用 `validate_stream`（缺 `ts`/`src_ip`→fail、非契约字段→fail、身份列/query 语法→warn）；启用但 `stream_id` 与 `query` 都为空；多条流 `(stream_id, query)` 相同；字段映射右侧为空 / 左侧不在该流契约 / 多个平台字段映射同一设备列；复核字段被 32 列预算挤掉（对比 `patrol._request_fields` 结果）；最近一轮 `fetched<=0` 且带 error；必填字段缺失比例 ≥99% → fail、>0.5% → warn（附同名列/映射提示）；复核字段被 `optional_skipped` 或 `optional_present==0` → warn；
- 规则策略（`group=patrol`）：全部规则 enabled=0；`credential_replay` 启用但告警流契约没有凭据四列；`scan.blocked_alert>0 and with_credential==0`；排除条件引用的字段在任何告警流上都取不到值（按 `_exclusion_satisfiable` 判断，rule/threat_type 看别名集合、domain 可退 url）；
- 巡检接入/通知（`group=patrol`）：未启用→warn；启用但缺 `mcp_url`→fail；鉴权非 none 但缺 token→fail；最近一轮 failed→warn / degraded→info；通知开启无 webhook→warn；未开通知 / dry-run→info；
- 白名单（`group=whitelist`）：`patrol_rule_whitelist` 的 `rule_key` 不在当前规则表 / IP 非法；流级 `ip_whitelist` 非法网段；
- AI（`group=ai`）：`ai_external_level=full`→warn；`ai_credential_review` 开但 AI 未配置→warn；AI 未配置→info。

判定与评分：有 fail 则 `check_config` 为 fail（0 分），仅 warn 为 warn（55 分），仅 info 为 ok（100 分）；按 1.5 权重计入整场健康分，任一 fail 使 `overall=fail`。`data` 带 findings 明细供页面逐条渲染并「去处理」跳转（`page` → 路由：`logSources` / `patrol` / `ai`→`ai-access`）；`_llm_summary` 只外发 name/status/summary/advice，**不发 findings 明细**。单项异常由 `run_inspection` 既有 try/except 降级为 fail，不拖垮整场体检。

「设计内豁免不算缺口」原则：如白名单命中、内网地址等按设计被跳过的，不计入处置率缺口。详见 `docs/ai-inspection.md`。

菜单更名（2026-12）：原「AI 巡检」→「平台健康体检」（`/inspection`）；原「日志巡检」→「AI 巡检」（`/patrol`）。

### 4.5 AI 巡检（Graylog MCP 确定性规则 + AI 异常研判）

**取数层**：最小 MCP 客户端（`mcp_client.py`），Streamable HTTP 与旧版 HTTP+SSE 双传输自动降级，Graylog token 鉴权。四级流发现（显式配置 → list_streams 工具 → 约定名匹配 → 环境变量兜底）。

**字段归一三层**（规则层零厂商感知）：

```
Graylog 原始列 → ① field_mapping(平台字段→厂商列, 页面可配)
              → ② 内置别名兜底(FIELD_ALIASES: ip/url/action/timestamp/domain...)
              → ③ value_mapping(厂商枚举值→标准动作词表, 页面可配)
标准动作词表: observe / audit / block / ban / pass / reject / unknown
```

> 设计要点：**数字枚举（如绿盟 IPS action 1/3/8）必须显式配置 value_mapping，不做启发式猜测**；时间列解析与巡检/LBA 同口径（ts → FIELD_ALIASES['timestamp'] 别名兜底），避免列名出入导致全部记录兜底成当前时间。

**L1 规则表（21 条 IP 规则 + 4 条账号规则，`RULES` / `ACCOUNT_RULES`）**：

| key | 名称 | 触发条件 |
|---|---|---|
| ips_observed | IPS 告警未阻断（多点/高频） | 动作=observe/audit 且 severity∉(1,2)，**并且** ≥3 目标 IP / ≥4 端口 / ≥3 域名 / 同窗 ≥8 条（任一）；单条告警不判 |
| waf_observed | WAF 放行/仅记录（多点/多目录） | WAF 动作=observe/pass，**并且** 目标 IP / 端口 / 域名 / 不同 URL 数（默认 3）任一达标；单条不判 |
| waf_reject | WAF 拒绝高频 | 同 IP REJECT ≥ 5；证据列 URL 数 / 目标数并逐条 `URL → 目标 IP（域名）` |
| bruteforce_login | 登录爆破 | 同 IP 登录页 REJECT ≥ 10；证据同上，列登录页 URL 与目标 |
| waf_spoofed | WAF 伪造源 IP | XFF 链尾 ≠ 直连 L3 |
| high_freq | 高频访问 | 同 IP 日志条数 ≥ 50 |
| multi_stream | 跨流命中 | 同 IP 出现在 ≥ 2 条告警类流（只统计 `log_nature=alert` 的流，访问类流不计）；证据按流逐行给出「流名 · URL 路径」 |
| intel_hit | 情报命中 | 情报标签/威胁分 ≥ 60 |
| scan_sensitive_file | 敏感文件探测 | `.env` / `.git/config` / 整站备份包，单条即判 |
| scan_multi_vector | 多向量扫描 | ≥ 3 类且含配置/备份类 |
| scan_dir_bruteforce | 目录爆破 | 同类 ≥ 6 条不同路径 |
| scan_db_panel | 数据库面板扫描 | ≥ 2 个不同面板产品 |
| auth_redirect_scan | 认证重定向扫描 | 告警类 `redirect_auth`（如 `ZTNA-AUTH`）同源不同 URL 路径 ≥ 6，不要求归类；任意路径下的 `favicon.ico` / `robots.txt` 对所有 URL 扫描规则统一不计（不进入类别、目录爆破、面板、WebShell、强特征与样本，仅 query 攻击特征照常判），不排除 `.js` / `.css` / `.png` |
| web_attack_payload | URL 攻击载荷 | 参数含 sqli/xss/rce 载荷特征，**单条即判**（`url_payload.py`） |
| webshell_access | WebShell 访问 | 请求已知后门文件名（`url_probe.webshell_of`），**单条即判**；泛名只认站点根 |
| nemesiis_exploit | NemesIIS 漏洞利用（CVE-2026-142748） | URL 路径带 WinSxS 载具页 / VB 注入标记 / 三点或反斜杠穿越，**单条即判**，告警类与访问类三流共用（`url_exploit.py`） |
| credential_replay | 凭据盗用攻击 | 告警类**已拦截**（block/ban/reject）日志里请求仍带身份凭据（Authorization Basic/Bearer/Digest、JWT、身份/会话 Cookie、token/api-key 头或 URL 参数），**单条即判**并把严重度提升到 5；证据只留载体名+类型+`***`，凭据原文不落库不外发（`credential_probe.py`）；可配 `exclusions` 排除条件（threat_type/rule/rule_id/dst_ip/domain/url × eq/contains/cidr，行 OR、上限 20）滤掉访问控制类拦截等误报，只作用于本规则，`scan.credential_excluded` 单列计数；专属 AI 复核（`patrol_credential_ai.py`，开关 `ai_credential_review` 默认关）把采集即脱敏的报文样本（`patrol_candidate.credential_samples` ≤3 条）交模型逐候选判 real_attack/false_positive/uncertain，结论存 `patrol_run.credential_ai`，**只标注不处置**，凭据值永不出网 |
| slow_scan / slow_bruteforce / persistent_source | 跨窗慢速 | 24h 累计条数/轮次、1h REJECT 累计（`patrol_ip_round`） |
| ip_multi_account | 同源多账号 | 一个源 IP 对 ≥ 5 个账号发起访问（访问类唯一 IP 侧信号） |

账号维度（访问类，只提示不封 IP）：`acct_multi_ip` / `acct_multi_ua` / `acct_auth_burst` / `acct_cross_domain`；任意路径下的 `favicon.ico` / `robots.txt` 自动请求同样不参与账号统计（`acct_auth_burst` 不计认证重定向次数、`ip_multi_account` 不计账号集合）。告警类认证重定向流（如 ZTNA-AUTH）里这些噪音路径的 `redirect_auth` 日志整条不计频次/跨流/样本/跨窗留痕，扫描量单列 `scan.noise_redirect`；query 攻击特征照常判。

**执行日志**：`patrol_run.steps`（JSON）按顺序记每一步（`{i, ms, phase, level, msg}`），
`summary.rule_scan` 记每条规则的 `{scope, scanned, unit, hits, floor, floor_text, short, truncated}`，
`summary.scan` 记 `{records, alert, access, with_url, with_url_alert, auth_redirect,
noise_redirect, blocked_alert, with_credential, credential_excluded, streams,
skipped{no_ip,proxy,non_public,whitelist}, window_seconds, per_stream_limit, streams_truncated}`。
规则作用域由 `RULE_SCOPE` 映射（`stream:IPS` / `alert` / `with_url_alert` / `access` / `ledger`），
所以「未扫到」（`scanned=0`）能区分「没取到列」与「日志干净」——这是解释「候选 0」的唯一依据。

`with_url` 与 `with_url_alert` 必须分开：URL 规则只对告警类生效，访问类（零信任全量日志）
带 url 也在循环前面 `continue`。混成一个数会让 URL 规则的扫描量虚高成访问日志总量，
把「一条都没扫到」显示成「扫了上千条、命中 0」——看起来像路径都干净。

`short`（原料不足）是「命中 0」的第三种解释：扫到了但条数低于规则门槛（`_rule_floor`
按阈值现算），命中为 0 是算术必然。页面据此标「原料不足」，流水另起一行「口径自检」
逐个点名。`window_seconds / per_stream_limit / streams_truncated` 给出扫描量的分母，
使「为什么只扫了几条」可在页面上自证，不必回头翻配置或代码。

`run` 一开始写成 `status=running` 并提前 commit，之后每阶段追加流水再提交，页面轮询
`/patrols/latest` 即可看到进度；任何未预料异常由兜底改写成 `failed` 并保留流水。
列表接口不返回 `steps`（20 份流水只是白占带宽），详情与 latest 才带。

**按 IP 反查**：`GET /patrols/ip/{ip}/history?hours=24` 把 `patrol_candidate` 与该 IP 的
`ioc_indicator` 流水聚合成一份：`timeline[]`（每轮判定与原因）、`decisions[]`（分布）、
`bans[]`（不合并的封禁流水）、`runs_in_window`（窗口内总轮数）、`currently_blocked`、
`dry_run_only`。两个判据必须是算出来的而不是猜的：

- `rounds=0` 有两种成因：`runs_in_window=0`（巡检没跑）与「跑了但没命中」。混在一起
  会把「系统停了」读成「平安无事」，所以分列返回，页面按「没跑 > 白名单 > 在封 >
  dry-run > 真漏封」顺序给一句结论。
- `currently_blocked` 按 `status=active` **且 `expire_at` 未过**算，不能只看 status：
  到期解封是天级扫描，改状态之前已过期的行一直挂着 `active`，会使「为什么没再封」
  永远解释不通。前端状态列同样在 `expire_at` 已过时显示「已过期」。

单 IP 一次 24h ≈ 288 轮，接口用 `limit`（默认 300）截断并回 `truncated`；判定筛选在
前端做，避免每点一次标签再请求一次。

每条规则带 `weight / desc / threshold`，页面悬停与「规则说明」弹层直接展示；候选的**证据**
（命中的路径 / 载荷片段 / XFF 原值 / 账号列表）按规则分桶存进 `patrol_candidate.evidence`，
展开行即可核对。巡检结束可写一条汇总告警（`source_system=patrol`）并推飞书卡片，
`ioc_candidates` 留空以避免二次封禁；推送失败只记 `summary.notify`，不影响本轮结果。

`ips_observed` / `waf_observed` 特殊：**采集在循环内，判定在循环后**（多目标 IP / 多端口 /
多域名 / 高频取「或」），因为这两类「没拦住」的告警含大量误报，单条不构成信号。
阈值可配：`patrol_setting.thresholds = {规则: {targets, ports, domains, hits}}`，
页面「巡检设置 → 判定阈值」，`DEFAULT_THRESHOLDS` 为出厂默认；`GET /patrols/rules`
与候选证据里的门槛文案都取生效值。摘要另带 `shape_observe = {规则: {records, ips,
judged, near_miss}}`，用于在「候选 0」时区分「没攻击」与「没达标」，便于按现场数据调阈值。

**闸门预判顺序**：白名单 → 已封存在 → 重复（repeat_hours 默认 24h）→ would_block。内网/保留地址（`ipaddress.is_global`）不计候选仅计数。单轮候选上限 200。

**模式**：`dry-run`（默认，只出建议）/ `assist` / `auto`。P0 阶段 blocked 恒 0，不实际下发。

> 注：封禁分级规则（如 R0–R7）定义在 Graylog 脚本侧，平台只迁移判断口径（如 R5 跨日持续攻击）；平台自身的字段硬规范为 R1–R8（见 `docs/log-source-spec.md`）。

### 4.6 LBA 登录行为分析

**两套读数路径，自动切换**：

| 路径 | 条件 | 特点 |
|---|---|---|
| store（预聚合） | 采集器 15 分钟内跑过 | 读 `lba_user_hourly` 本地表，秒开，不受单次拉取 5000 条上限约束 |
| live（实时） | 采集器未运行/失败/刚部署 | 实时拉 Graylog 聚合，window_desc.source=live 标明 |

**采集器**（`lba_collector.py`，beat 每 5 分钟）：
- 水位增量：`[watermark - 2min, now]`，重叠 2 分钟兜迟到记录，事件键去重保证不重复计数；
- 空轮也推进水位，防扫描窗口膨胀；首轮无水位回填 30 天（2026-12-02 扩，支持页面 30d 窗口）；
- 小时桶合并：requests/fails 计数 + ips(封顶 500)/devices(100)/domains(200)/events(200)/event_keys(1000) 明细快照——**防 TEXT 64KB 列被 NAT 出口型重度用户撑爆**；
- 状态与水位在 `lba_collect_state`（按源一行），`GET /lba/collect/status` 可查。

**风险分级**（启发式，仅提示不下结论）：

| 级别 | 条件（7d 窗口） |
|---|---|
| high | 跨 IP ≥ 5 或 跨国家 ≥ 2 或 窗口内失败 ≥ 10 |
| medium | 跨 IP ≥ 3 或 设备数 ≥ 3 |
| low | 其余 |

关键约束：内网 IP 不参与跨 IP/跨国风险（只留轨迹明细标 internal）；认证失败判定用 `l7_app_request_type=redirect_auth` 计数而非 status_code；匿名消息不进用户聚合；设备类型优先 `ua_is_pc` 布尔换算，false 时交 UA 派生（mobile/feishu 等）避免压平成 other。

### 4.7 人机对话（受控 DSL，不用大模型）

设计目标：运营人员用自然语言查「数据里有什么」，**确定性、可审计、不产生幻觉**。

管线：`POST /chat/ask` → 规则意图路由（router_intent，纯规则打分，低分转 clarify）→ DSL（Pydantic 模型，护栏：limit≤200、日志窗≤7 天、库窗≤365 天、单问句≤3 子查询）→ 编译（compiler_db→SQLAlchemy / compiler_log→MCP，全链路唯一生成 SQL 处）→ 模板结论（narrative，只说数据里有的）→ 落库+审计。

护栏要点：敏感表（system_user/patrol_setting 等）永不可查；限流 20 次/分/用户；日志查询口径与巡检**完全共用**同一套客户端/字段别名/动作判定，保证「对话查出的未拦截数」与「巡检说漏封的数」一致。详见 `docs/chat-nlq.md`。

### 4.8 配置备份与恢复

`services/config_backup.py` + `api/v1/config.py`，入口「系统设置 → 备份与恢复」页签。备份三块可勾选：`streams`（数据源流全集）、`patrol`（规则阈值含 `exclusions`、节奏、模式、MCP 非密接入参数、通知三个非密开关）、`rule_whitelist`（规则级 IP 白名单）。**密钥永不进文件**（`mcp_token`、飞书 Webhook、AI 密钥、Graylog/设备凭据），导入也不清空本机现值。

- **信封**：`{format:"aegis-soc.config", version:1, exported_at, exported_by, app_version, commit, scope, secrets_included:false, checksum, payload}`，`checksum` = payload 规范 JSON 的 sha256；导入硬校验 format / version（只认 ≤ 当前）/ payload / checksum，不过 400；
- **预览与应用同一路径**（`_build_plan`）：流走 `normalize_streams` + `validate_stream`（与页面保存同口径），阻断错误整份拒绝；阈值走 `_thresholds(raw, None)` 整份替换（缺项补出厂默认，恢复旧备份得到当时完整策略）；通知只合并三个非密开关、Webhook 保留本机；`keep_mcp_url` 保留本机 MCP 地址；模式 `merge`（同名覆盖、新流追加、本机其它流保留）/ `replace`（以文件为准并删多余流与白名单行）；预览不写库；
- **快照**：`config_snapshot` 表（`source=manual|auto_before_import`、`label`、`payload` JSON、`summary` 计数、`created_by`、`created_at`），保留最近 10 份；下载时包装为可再导入信封；回滚 = 以快照信封按 `replace` 走 `apply_import`，且回滚前同样先给当前配置留底（可再回滚）；
- **权限/审计**：导出 `inspection:read`，导入与快照操作 `system:*`；审计 `CONFIG_EXPORT / CONFIG_IMPORT / CONFIG_SNAPSHOT_CREATE / CONFIG_SNAPSHOT_RESTORE / CONFIG_SNAPSHOT_DELETE`。另修 `sysconf._text_of` 对 bool 字符串（`"0"`）的误判，避免新装环境 `ai_credential_review` 被当作开启。

详见 `docs/graylog-patrol.md` §6.3 与 `docs/user-manual.md` §3.6。

---

## 5. 数据模型（29 张表）

### 5.1 分组

| 组 | 表 | 说明 |
|---|---|---|
| 认证与权限 | system_role / system_user | 三角色 RBAC，权限 JSON |
| 告警 | security_event / alert_event | 原始事件 + 告警（dedupe_key 去重） |
| IOC | ioc_indicator / ioc_ip_detail / ioc_domain_detail / ioc_source / ioc_device_binding | 流水表 + 类型详情 + 来源追溯 + 设备绑定 |
| 白名单 | ip_whitelist | CIDR 级，ip_bin+prefix_len |
| 设备 | security_device / device_plugin / device_capability | 设备 + 插件 Manifest + 能力三元组 |
| 策略 | automation_policy / policy_device_rel | 条件/阈值/目标插件/审批要求 |
| 任务 | device_task / device_task_log / approval_record | 幂等任务 + 执行留痕 + 审批 |
| 巡检（AI） | inspection_report | 健康分 + 检查项 JSON |
| 巡检（日志） | patrol_setting / patrol_run / patrol_candidate / config_snapshot | 配置单行 + 批次 + 候选 + 配置快照（备份回滚） |
| 对话 | chat_session / chat_message | 会话 + 消息（blocks/dsl/trace） |
| 系统 | system_setting / operation_audit | 运行期配置 + 审计 |
| LBA | lba_user_hourly / lba_collect_state | 用户×小时预聚合 + 采集水位 |

### 5.2 建表与升级机制

- 全新部署：`sql/init.sql` + `sql/seed.sql` 初始化；
- **老库升级**：api 启动时 bootstrap 执行**幂等 `create_all` 自动补建新增表**（v1.2 加入；此前新表只写 init.sql 导致老库缺表 500）。已知边界：该机制只解决「新增表」，**已有表加列仍需手工迁移**（迁移文件放 `sql/migrate_*.sql`）；
- bootstrap 还幂等播种：角色权限（只加不减）、插件 Manifest、演示设备/策略/白名单、admin 账号（首登强制改密）。

---

## 6. API 设计

- 统一前缀 `/api/v1`，统一返回 `{code, message, data}`（code=0 成功）；Swagger 在 `/api/docs`；
- 14 个路由模块：auth / alerts / ioc（含 whitelist）/ devices（含 plugins）/ policies / tasks / audit / dashboard / inspections / patrols / log_sources / lba / chat / system；
- 鉴权：JWT（HS256，默认 480 分钟），接口级 `require_perms` 权限点（如 `lba:read`、`system:*`）；
- 告警接收接口不走 JWT（机器对机器），用 Secret + 防重放 + 来源 IP 白名单；
- 完整端点清单见 `docs/api.md`。

---

## 7. 定时任务（Celery beat）

| 计划 | 任务 | 周期 | 说明 |
|---|---|---|---|
| expire-iocs | aegis.expire_iocs | 60s | 过期 IOC 生成解封任务 |
| compensate-pending | aegis.compensate_pending | 120s | 补偿 broker 抖动漏投递的任务 |
| daily-ai-inspection | aegis.run_inspection | 每天 08:30 | AI 巡检 |
| graylog-patrol | aegis.run_patrol | 60s 唤醒 | 内部按页面配置间隔真跑（改间隔无需重启 beat） |
| lba-collect | aegis.run_lba_collect | 300s | LBA 预聚合采集 |

---

## 8. 安全设计

| 机制 | 实现 |
|---|---|
| 认证 | JWT；首登强制改密；密码强度校验 |
| 授权 | RBAC 三角色（admin `*` / operator 运营 / auditor 只读）+ 接口级权限点 |
| 告警接口 | Secret + Bearer + 时间戳防重放（300s 容差）+ 来源 IP 白名单（system_setting 运行期可改，开启+空列表被拒绝） |
| 封禁安全 | 白名单优先 → 内网禁封 → 全局熔断 kill-switch → 单告警封禁上限 → 任务幂等 → 审批门（策略可要求人工 approve） |
| 审计 | 所有写操作落 operation_audit（操作人/角色/类型/目标/IP）；凭据与 token 永不入审计与日志 |
| 凭据管理 | credential_ref 引用环境变量，运行时注入 |
| 脱敏 | 配置返回 token 只回掩码尾号，留空=不修改；开源自查清单见 `docs/security.md` |

---

## 9. 部署与环境变量

- 7 容器 compose，入口 8080；一键脚本 `scripts/install.sh`；冒烟验收 `scripts/smoke_test.py`（18 项）；
- MySQL 连接**二选一**：`DB_HOST/DB_USER/DB_PASSWORD/DB_NAME` 分量式（推荐，密码特殊字符自动 URL 编码）或 `DATABASE_URL` 显式串（特殊字符须自行编码）；
- 关键环境变量分组：镜像源（AEGIS_PIP_INDEX 等，境内加速）、JWT、告警（GRAYLOG_WEBHOOK_SECRET）、策略（GLOBAL_KILL_SWITCH / DEFAULT_BLOCK_DURATION）、巡检（PATROL_*）、更新检查（AEGIS_UPDATE_CHECK）——全量见 `.env.example`；
- CI（ci.yml）：compileall + pytest + 前端 build + compose 校验；release.yml：tag 触发 amd64/arm64 镜像发布 ghcr。

## 10. 版本机制

版本信息单源（version_info.py）：构建注入 → 本地 git → 文件时间回退；`GET /system/update/check` 按**提交**判定是否有新版（远端分支 head vs 正在跑的 `AEGIS_GIT_COMMIT`，落后列出提交标题；超时 5s 降级、缓存 10 分钟、可换镜像 `AEGIS_GITHUB_API_BASE`、分支可配 `AEGIS_UPDATE_BRANCH`）。比版本号没意义——本项目不发 Release，`__version__` 长期不变。

## 11. Roadmap

- v1.0（已发布）：告警接入/IOC/插件下发/任务审批/审计/AI 巡检/日志巡检/对话
- v1.1：AI 巡检插件化、审批流增强、DAG 工作流
- v1.2：域名/URL/Hash 真实下发、插件市场
- v2.0：报表、威胁情报

## 12. 文档索引

| 主题 | 文档 |
|---|---|
| 用户操作 | `docs/user-manual.md`（本设计文档的姊妹篇） |
| API 字段 | `docs/api.md`、`docs/lba-api.md` |
| 安装部署 | `docs/install.md`、`docs/deploy-cloud.md` |
| 日志源与字段规范 | `docs/log-source-spec.md` |
| **数据源配置怎么做（映射/必填/query、换环境 Checklist）** | `docs/log-source-config.md` |
| 统一日志标准（跨产品字段需求 P0/P1/P2） | `docs/log-standard.md` |
| 集团日志标准 v1.1 对齐（取哪些/放弃哪些/关联落地矩阵） | `docs/log-standard-align.md` |
| 日志巡检 | `docs/graylog-patrol.md`、`docs/graylog-config-guide.md` |
| LBA 设计 | `docs/lba-design.md` |
| 边界分析（IPS/WAF/NTA） | `docs/edge-analysis.md` |
| AI 巡检 | `docs/ai-inspection.md` |
| 对话 DSL | `docs/chat-nlq.md` |
| 插件开发 | `docs/plugin-dev.md` 及 plugins-*.md |
| 其他 | `docs/geoip.md`、`docs/i18n.md`、`docs/blacklist-history.md`、`docs/security.md`、`docs/verify.md` |
