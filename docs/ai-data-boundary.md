# AI 外发边界（哪些日志能交给大模型）

平台可以接任何 OpenAI 兼容接口（豆包/火山方舟、OpenAI、DeepSeek、本地
vLLM/Ollama 都行），但**能不能接**和**能发什么**是两件事。这份文档只解决
第二件：哪些字段可以出网、哪些默认不出、出网前后各有一道什么闸门。

一句话结论：**判断依据是字段，不是日志类型。** 「WAF 日志可以外发」这句话
是错的——同一条 WAF 记录里 `rule_name` 可以出，`Cookie`、登录账号、被攻击的
内网目标不能出。

## 为什么不能按日志类型分级

三流日志（IPS / WAF / 零信任）的字段构成完全不同：

| 流 | 天然敏感的字段 | 天然可外发的字段 |
|---|---|---|
| IPS | 内网目标 IP、受影响的资产 | 签名名、严重度、源国家 |
| WAF | Cookie、POST body、登录账号、后台路径 | 规则名、动作、URL 形状 |
| 零信任 | 员工身份、DeviceID、访问的内部系统 | 请求类型、结果、时段 |

按流分级会得出「零信任日志一律不能发」，但零信任里「某时段登录失败次数」
其实完全无害；反过来按流放行 WAF，就等于把 Cookie 放出去了。

## 三档字段（另有可选的 `full` 全量档）

代码位置：`backend/app/services/ai/redact.py` 的 `SAFE_FIELDS` /
`MASKED_FIELDS` / `FORBIDDEN_FIELDS`。

### A 档 · 可直接外发（`summary` 档位就发这些）

| 字段 | 说明 |
|---|---|
| `stream` / `action` / `severity` | 哪条流、什么处置、多重 |
| `rule` / `request_type` | 签名名、请求类型 |
| `scan_categories` | 扫描器分类（后台探测/备份泄露…） |
| `country` / `asn` | 来源国家与 ASN |
| 计数 / 比率 / 分钟级时间桶 | 聚合结果，不含单条明细 |
| `url` 的**路径部分** | 扫描器判定全靠形状，路径本身是特征 |

外网攻击源 IP 单独说明：它属于**公开威胁情报**，不是企业隐私，所以放在
A 档；但可以用 `AI_ALLOW_SOURCE_IP=false` 关掉，关掉后只留国家。真正敏感的
是被攻击目标 IP 和内网 IP——那是资产清单，属 C 档。

### B 档 · 脱敏后可外发（仅 `feature` 档位）

| 字段 | 脱敏方式 | 例子 |
|---|---|---|
| `url` | query 值一律 `***`，路径实例段模板化 | `/admin/login.php?u=***&p=***`、`/user/{id}/order` |
| `username` | HMAC-SHA256 截 6 位，别名 `u_xxxxxx` | `zhangsan` → `u_7f3a1c` |
| `domain` | 只留可注册域，自有后缀压成「内部域名」 | `a.b.example.com` → `example.com`；`oa.corp.local` → `内部域名` |
| `ua_raw` | 只留平台 + 入口，原文丢弃 | `Windows · chrome`、`ios · feishu` |
| `ip` | 外网保留，关开关则替换为「外网地址」 | `8.8.8.8` / `外网地址` |

### C 档 · 默认不出网（仅 `full` 全量档可显式开启）

内网 IP 与网段、被攻击目标 IP、内网域名、Cookie / Session / Authorization /
JWT、账号口令与 POST body、原始日志全文、员工姓名手机号身份证、aTrust
DeviceID 与设备指纹、`.env` / `web.config` 等配置原文、数据库连接串。

这份清单在代码里是 `FORBIDDEN_FIELDS`，在 `none` / `summary` / `feature` 档
是**断言**：一旦有字段出现在待发结构里就抛 `ValueError`，说明上游把原文塞
进来了，应当在开发阶段就炸掉，而不是悄悄发出去。

**`full` 档（全量，慎重）**：管理员在「AI 接入」显式选择后，C 档才允许出网——
`redact_record(level="full")` 原样放行全部字段（不再抛错、不再脱敏）；
`guard.send` 的出口复检命中项只写入 `ai_call_log.sensitive` 供审计，不拦截；
巡检 AI 研判还会附上真实 IP、原始证据、流错误原文与账号异常（见下节）。
保护措施：默认值仍是 `summary`；页面选 `full` 后持续显示红色警示，保存时强制
二次确认；`/api/v1/ai/status` 返回 error 级提示；每次调用 `ai_call_log.level=full`
且记录复检命中项。只确认合规且模型可信时使用，研判完建议尽快切回。

## 巡检告警摘要（`purpose=patrol_analysis`）

日志巡检的 AI 异常研判不把日志记录交给模型，只发一份**脱敏后的聚合摘要**
（`backend/app/services/patrol_ai.py` 的 `build_payload`）：

| 发什么 | 怎么处理 |
|---|---|
| 候选 | 只以 `c1` / `c2` … 编号引用，**不发** IP、账号、目标资产、报文、Cookie、错误原文 |
| 窗口与总量 | 时间窗、取回条数、命中条数、各类噪声计数（纯数字） |
| 流 | 只发流名、取回数、日志性质、状态；**不发** `stream_id` 与报错原文 |
| 规则 | 规则 key、中文名、权重、次数 |
| 候选证据 | 严重度、条数、命中的规则 key、跨窗统计白名单字段（`hits_1h / hits_24h / rounds_24h / persist_ratio`） |
| 路径 | 模板化 URL 路径（数字 / UUID / 长十六进制折叠，路径内 IPv4 → `{ip}`）；`feature` 档才附 query **参数名**，值一律 `***` |

统一经 `ai.guard.send`（档位闸门 → 字段闸门 → `scrub_text` → 出口复检 → `ai_call_log`）。
`summary` / `feature` 档下模型返回的发现用 `c1` 编号，页面再回填真实 IP 展示，**外发 payload 中始终没有真实 IP**。
单次最多发送前 20 个候选，每条最多 8 条规则 / 6 条路径。

**`full` 档（慎重）**：候选附 `ip`（真实 IP）；`paths` 改为原始证据文本（不模板化、
保留 query 原值与目标信息，每条截断 200 字、最多 6 条）；流状态附 `stream_id` 与
`error` 原文；附 `account_findings`（账号异常原文，最多 10 条）；指令同步改为全量
口径，审计字段追加 `candidates.ip` / `candidates.raw_paths` / `streams.error` /
`account_findings`。

**凭据盗用规则（`credential_replay`）的证据在采集阶段就已脱敏**：
`app/services/credential_probe.py` 只输出「载体名 + 类型 + `***`」（如
`Authorization: Basic ***（Basic 账号口令·凭据已脱敏）`、`Cookie: JSESSIONID=***`），
**任何函数都不返回凭据值本身**。因此候选 `evidence` / `samples`、落库 JSON、告警记录、
飞书卡片里都没有 Authorization / Cookie / token 原文；`summary` / `feature` 档只发
规则 key/名称/次数（证据非路径形状，根本进不了 payload），**`full` 档即使把原始证据
发出去也不会带出凭据原文**——这是上游脱敏，不是靠出口闸门兜底。
平台不留凭据副本，要核对原文只能回 Graylog 看那条消息。

## 凭据盗用报文复核（`purpose=patrol_credential`，独立开关）

凭据盗用是特征命中，访问控制类拦截（URL 禁访 / 禁止外网，员工正常点击也带
Cookie）会造成误报。专属 AI 复核（`app/services/patrol_credential_ai.py`）把
**脱敏后的原始报文**交给模型，逐候选判 `real_attack / false_positive / uncertain`，
比调阈值更对症。这是摘要档之外**唯一**会外发报文上下文的通道，因此单独管控：

| 约束 | 实现 |
|---|---|
| 独立开关，默认关 | `ai_credential_review`（AI 接入页 / 运行配置 ai 分组）；档位 `none` 或未配置 AI 同样跳过 |
| 凭据值永不出网 | 报文在**采集阶段**经 `credential_probe.mask_packet` 抹掉凭据值（方括号记法 `Authorization[Basic 已脱敏]` / `Cookie[JSESSIONID 已脱敏]` 保留载体与类型），再经 `redact.scrub_text` 清洗内网 IP / 邮箱 / 手机号等；落库的 `patrol_candidate.credential_samples` 与外发是同一份脱敏文本，**`full` 档也不放宽凭据值** |
| 凭据画像（解码派生） | 每条样本可附 `cred`（`credential_probe.profile_fields`）：服务端对 `authorization` / `cookie` / `headers` / `token` 解码后的**非机密**事实——Basic 能否解码、账号/口令长度、常见默认账号与弱口令/占位符布尔、`empty_credentials`（空账号+空口令，如 `Proxy-Authorization: Basic Og==` 解出 `:`，等于没带凭据）；JWT 的 `alg`（含 `none`）、声明**名**、是否过期、是否含身份声明；Cookie 类别（session_id 等）、值格式/长度、是否随机串、是否自动生成的匿名会话 ID。**不含任何凭据值、用户名、口令或 JWT 声明值**；旧轮次样本无此键 |
| fail-closed | 采集时脱敏 + 清洗后仍被 `scan_sensitive` 命中的样本**直接丢弃**，不落库；外发统一走 `guard.send` 出口复检，命中即拒发 |
| 只标注不处置 | 结论随轮次存 `patrol_run.credential_ai`，不改候选严重度 / 封禁判定 / 不自动排除——AI 判错也不能放掉真攻击 |
| 候选匿名 | 外发只有 `c1/c2…` 编号与报文样本，真实 IP 仅在解析后回填给页面 |
| 审计 | 每次外发记 `ai_call_log`（`purpose=patrol_credential`）；手动复核写审计 `PATROL_CREDENTIAL_AI` |

**为什么用方括号记法而不是 `Authorization: Basic ***`**：出口复检的凭据键值模式
认的是 `关键词[=:]值` 形状，`Authorization: Basic ***` 这种已脱敏载体也会被误命中
而拒发。方括号记法不是键值对，既保留「什么载体、什么方案」的判断信息，又不触发
复检——值确实已经没了，复检该拦的是真值不是载体名。

**为什么还要「凭据画像」**：只给载体名，模型分不清「这是真身份凭据」还是
「JSESSIONID 这种首次访问就自动下发的匿名会话号」（后者任何未登录访客都会带，
算不得盗用证据）。但凭据原文不能出网，于是由**服务端**在采集阶段把
`authorization` / `cookie` / `headers` / `token` 解码成非机密派生事实
（`profile_fields`：长度、格式、弱口令/默认账号/占位符布尔、JWT 的 `alg`/声明名/
是否过期、会话 Cookie 是否随机串 → `auto_generated_session`），随样本落库与
外发。任何画像都不含凭据值或账号原文，解码后的值只用于产出布尔/枚举即丢弃；
采集时的脱敏/清洗/复检流程不变，画像另外随整体 payload 过一遍出口复检。
复核指令据此要求模型先判「凭据有没有盗用价值」，自动生成的匿名会话 ID、空凭据
（`empty_credentials`）或占位值且报文无攻击特征时倾向 `false_positive`。

**取数前提**：`credential_replay` 启用时告警流请求清单自动附加 `message` 列
（访问类不请求）；设备没有独立凭据列、头整坨在 message 里时，规则由 `message`
兜底解析请求头（2027-01-01 起，无需 `headers → message` 映射），报文只作复核
上下文与画像来源。

## 首页大盘摘要（`purpose=dashboard_summary`）

首页「AI 大盘总结」只发**大盘聚合指标**（`backend/app/services/dashboard_ai.py` 的 `build_payload`）：

| 发什么 | 怎么处理 |
|---|---|
| 告警 | 今日 / 累计条数、风险等级分布（critical / high / medium / low 计数） |
| 黑名单 / 设备 / 任务 | 活跃 / 过期 / 拒绝 / 白名单计数；设备在线 / 总数；任务待处理 / 成功 / 失败 / 总数 |
| 用户行为（24h） | 活跃用户 / 设备 / 高危用户 / 待核查异常计数 + 是否有数据 |
| 边界防护（24h） | 每个源的 `source`（ips / waf / nta）、是否有数据、事件量、攻击 IP 数；**不发**设备标签与名称 |
| AI 巡检态势（24h） | 轮次分类计数、候选 / 去重 IP / 可封禁 / 异常账号计数、规则 Top5（规则 key、名称、次数）、最近一轮状态与数字 |
| 封禁未生效 / 熔断 | `ips` / `records` 两个计数；熔断开关布尔值。**不发**涉及 IP 明细 |
| 绝不发送 | `recent_alerts`（告警标题/来源/内容）、IP、账号、域名、URL、员工身份、日志原文、`stream_id`、错误原文 |

统一经 `ai.guard.send`（档位闸门 → 出口复检 → `ai_call_log`）；页面按指标指纹缓存 10 分钟，
「重新生成」传 `force=1` 强制重算。模型只解释数字、给建议，不改任何统计口径、不执行封禁。

## 巡检报告摘要（`purpose=patrol_report_daily / weekly / monthly`）

巡检日报 / 周报 / 月报的 AI 总结只发**聚合统计**（`backend/app/services/patrol_report.py` 的 `build_payload`）：

| 发什么 | 怎么处理 |
|---|---|
| 周期与状态 | 报告类型（daily / weekly / monthly）、周期 key；轮次总数与 ok / degraded / failed / skipped / running / other 计数（分项之和 = 总数） |
| 总量 | 抓取日志条数、候选 IP 数、过闸门可封数、实际封禁数、去重 IP 数、账号异常数、封禁未生效 IP 数、巡检缺口轮次数 |
| 判定分布 | 只发已知判定枚举（`would_block` / `skipped_whitelist` / `skipped_existing` / `skipped_repeat` / `ban_ineffective`）与次数；未知键统一归入 `other`、丢弃 ≤0 的项——脏值可能夹带 IP 等明细，不该原样出网 |
| 规则 Top | 规则 key、名称、命中次数（前 8）；账号规则前 6 |
| 绝不发送 | 重点候选 IP 列表（`top_candidates`）、任何 IP、账号、域名、URL、日志原文、错误原文；`full` 档同样不发送这些明细 |

统一经 `ai.guard.send`（档位闸门 → 出口复检 → `ai_call_log`）；无巡检数据时不调用模型。
报告只保留一个月左右历史（日报 30 天 / 周报 4 份 / 月报 2 份），过期直接删除。

## 平台健康体检总结（`purpose=inspection_summary`）

`inspector._llm_summary` 只把每个检查项的 `name / status / summary / advice`、总分与聚合指标发给模型；**各检查项的 `data` 明细一律不发**。因此平台健康体检第 13 项「配置体检」的逐条 findings（`target / title / detail / fix`，可能含流名、字段名、配置提示）只在本机页面渲染与跳转修复，不会进入外发报文（`full` 全量档也不改变这一条）。

## 档位开关

| 值 | 行为 |
|---|---|
| `none` | 完全不外发，只用规则模板。**审计表也只在真正尝试发送时写**，所以这里一行不写 |
| `summary` | 只发 A 档（默认）。与改造前「巡检 AI 总结」的实际发送内容一致 |
| `feature` | A 档 + 脱敏后的 B 档，用于扫描器归类、告警聚类这类需要 URL 形状的分析 |
| `full` | **全量（慎重）**：A + B + C 全部原样外发（含内网 IP、账号原文、Cookie / 凭据、报文原文、错误原文）；仅管理员显式选择并二次确认后生效，出口复检命中只记录不拦截 |

```bash
# 豆包（火山方舟）：OpenAI 兼容协议，改 base_url 与 model 即可
AI_LLM_BASE_URL=https://ark.cn-beijing.volces.com/api/v3
AI_LLM_API_KEY=<方舟 API Key>
AI_LLM_MODEL=doubao-seed-2-1-pro-260915    # 或推理接入点 ID（ep- 开头）
AI_EXTERNAL_LEVEL=summary
AI_REDACT_SALT=<随机 32 字节，用于账号别名>

# OpenAI
# AI_LLM_BASE_URL=https://api.openai.com/v1
# AI_LLM_MODEL=gpt-4o-mini

# 完全关闭
# AI_EXTERNAL_LEVEL=none

# 全量档（含 C 档敏感原文，慎重；仅合规与模型可信时短期使用）
# AI_EXTERNAL_LEVEL=full
```

未配置 `AI_LLM_BASE_URL` 或 `AI_LLM_API_KEY` 时，所有 AI 调用直接跳过，
回退规则结果——「AI 挂了」永远不会变成「巡检挂了」。

## 出口的五道闸门

所有 AI 调用必须走 `services/ai/guard.send()`，业务代码不得自己拼 HTTP。
顺序固定，不能调换：

1. **档位闸门**：`none` 或未配置 → 返回 `skipped`；
2. **字段闸门**：`redact.redact_record()` 按白名单裁剪，未登记字段丢弃；
3. **文本清洗**：自由文本（巡检摘要、建议）过 `scrub_text()`，把内网网段、
   邮箱、手机号换成占位符。必要性来自实测：「白名单风险」项的摘要会带
   `192.168.0.0/16`，不过这一步会永久被拦；
4. **出网复检**：对最终报文跑 `scan_sensitive()`，命中**拒发**（fail-closed）。
   这里刻意**不做自动替换**——命中说明上游脱敏有漏洞，应该在源头修，
   在出口打补丁只会把漏洞掩盖掉。唯一例外是 `full` 档：命中项写入审计
   `ai_call_log.sensitive` 供核对，不拦截（该档本就允许 C 档原文）；
5. **审计落库**：先写 `ai_call_log` 再返回。没有审计会话（`db=None`）时
   直接抛错拒绝外发，避免出现「发出去了但查不到」。

## 连接测试为什么不走 `send()`

「运行配置 → 测试连接」与「AI 接入 → 接入配置 → 测试连接」调的是 `guard.probe()`，它绕开了上面的档位闸门与字段闸门。
这不是例外，而是因为**它没有业务数据可发**：消息固定为 `Reply with exactly: pong`，
一个字段也没有，脱敏与复检都无从谈起。

两处刻意的差别：

- **档位为 `none` 也能测**。测试的目的是回答「配置对不对」，如果把档位闸门套上去，
  关掉外发的人反而没法验证自己的接口，排障时只能靠猜。测通后页面会补一句
  「档位是『不外发』，调用不会发生」；
- **允许测还没保存的地址与密钥**。运维改完想先验证再落库，不该被迫先保存一个可能
  是错的配置。临时端点只活在这一次请求里，不写库、不进审计、不回显（只回尾号 4 位）。

它仍然**必须留痕**：每次测试写一条 `ai_call_log`（`purpose=connectivity_test`）和一条
审计 `AI_CONNECTION_TEST`。测不通的记录比测通更有价值——那是配置被改坏的第一个证据。

## 审计表 `ai_call_log`

| 字段 | 用途 |
|---|---|
| `purpose` | 用途，如 `inspection_summary` |
| `level` / `provider` / `model` | 用哪个档位、发给了谁 |
| `status` | `ok` / `blocked` / `failed` / `skipped` |
| `fields` | 发送字段的**逻辑名**（不记值） |
| `chars_in` / `chars_out` | 双向字符数 |
| `redactions` | 本次脱敏处数 |
| `sensitive` | `blocked` 时命中的模式名 |
| `duration_ms` / `prompt_hash` / `reply_hash` | 耗时与双向哈希，便于事后校对 |

字段清单只记逻辑名不记值——审计表本身不能变成第二个泄露点。

## 界面上在哪看

左侧菜单 **AI 分析 → AI 接入**（`/ai`），查看权限沿用 `inspection:read`：

- 顶部四张卡：是否已接、当前档位、24h 调用（成功/失败/拦截）、24h 字符进出；
- 诊断提示条：按配置组合直接给结论——没配接口、档位被设成 `none`、没设
  别名盐、以及「当前只发 A 档」的说明。运维问「为什么总结没有 AI 标签」
  时，这里能直接回答，不用翻日志；
- 接入配置（仅管理员可见可改，权限 `system:*`）：直接改接口地址、API Key、
  模型、外发档位与脱敏盐，复用 `/system/config` 与 `/system/config/ai/test`，
  密钥加密落库、只回尾号；保存即生效，不用改 `.env` 重启；
- 外发字段范围：A / B 档字段名逐个列出，C 档默认只给数量（字段名本身就是线索）；
  切到 `full` 档时该项与档位选择处会显示红色警示，保存需二次确认；
- 外发记录表：时间、用途、状态、模型、发送字段、字符进出、脱敏处数、耗时、
  失败原因或复检命中项。

配置与「系统 → 运行配置 → AI 与回调凭据」是同一批 key（`ai_llm_base_url`、
`ai_llm_api_key`、`ai_llm_model`、`ai_external_level`、`ai_redact_salt`），
两处改哪边都一样，保存后运行期立即读取新值。

## 哪些分析值得做

| 场景 | 需要的数据 | 档位 | 结论 |
|---|---|---|---|
| 巡检总结 / 周报 | 指标 + 检查结论 | `summary` | **已实现** |
| 巡检告警异常研判（边界/访问行为） | 脱敏后的候选 / 规则 / 路径摘要 | `summary`（`feature` 附参数名） | **已实现**（`patrol_ai.py`，有候选自动 + 手动重跑） |
| 首页大盘态势总结 | 大盘聚合计数与固定状态 | `summary` | **已实现**（`dashboard_ai.py`，按指标指纹缓存 10 分钟 + 手动重新生成） |
| 扫描器字典扩充 | URL 路径清单 | `feature` | 云端可做，收益最快 |
| 告警聚类命名 | 规则名 + 路径模板 + 计数 | `feature` | 云端可做 |
| 自然语言查询（NLQ → DSL） | 表结构 + 用户问题 | `summary` | 云端可做，但问题里可能带内网 IP，要过 `scrub_text` |
| 未知 payload 研判 | 报文原文 | `full`（慎重） | 默认不出网；仅 full 档可外发，优先本地模型 |
| 撞库 / 异常登录研判 | 账号 + 结果 | `full`（慎重） | 默认不出网；仅 full 档可外发，优先本地模型 |
| 封禁未生效根因 | 设备侧状态 | — | 不该给 AI（它看不到防火墙状态） |
| 自动决定封谁 | — | — | **不该给 AI**（不可逆动作） |

两条纪律比选模型重要：

1. **AI 只解释，不计算。** 计数、比率一律由 SQL / 规则产出，模型只负责归纳
   与措辞。让模型算「处置率 82%」它会编。
2. **AI 只建议，不执行。** 封禁是不可逆的外部动作，AI 的输出只能出现在
   `dry-run` 与 `assist` 两种模式下，`auto` 模式必须完全由规则逻辑决定。

## 扩展新字段的正确姿势

1. 判断它属于 A / B / C 哪档。拿不准就按 C 处理——不发不会有损失，误发不可撤回；
2. A 档加进 `SAFE_FIELDS`，B 档加进 `MASKED_FIELDS` **并同时写 mask 函数**（不能只登记不脱敏）；
3. 加一条测试到 `tests/test_ai_boundary.py`，断言脱敏后的样子；
4. 若字段来自自由文本而非结构化记录，改用 `scrub_text()` 路线，并在文档这里补一条规则。

## 已知边界

- **账号别名可穷举**：工号/邮箱空间只有几百到几万人，拿到 `AI_REDACT_SALT`
  就能反查。盐只存后端环境变量、不落库不下发前端，够用于「防止随手外泄」，
  不够对抗已拿到配置的攻击者。要求更高时把盐换成随机 32 字节并单独保管；
- **UA 只留平台与入口**：放弃浏览器小版本，因为 UA 里常带定制客户端标识与
  工号；这会让「同一平台不同版本」的对比做不了，需要时另走本地模型；
- **合规**：OpenAI 属境外调用，涉及数据出境评估；豆包在境内路径更短，但仍
  受《个人信息保护法》约束。所以 **C 档默认不分境内境外，一律不出网**；
  若显式选择 `full` 档放行，需自行完成数据出境/个保法合规评估；
- **审计不自动清理**：`ai_call_log` 每次分析约 1 行，量级很小，长期保留反而
  是等级保护测评要的材料。
