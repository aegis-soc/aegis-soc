# Changelog

本项目遵循 [Semantic Versioning](https://semver.org/)。

## [Unreleased]

### 新增
- **凭据盗用 AI 复核新增「凭据画像」（服务端解码，凭据原文仍不出网）**：此前外发的报文已把凭据值抹成 `Authorization[Basic 已脱敏]` / `Cookie[JSESSIONID 已脱敏]`，模型只见载体名，分不清「真身份凭据」与「首次访问自动生成的匿名会话号」（如 `JSESSIONID` 随机串，任何未登录访客都会带），复核结论常答不到点上。现采集样本时由 `credential_probe.profile_fields` 在**服务端**解码 `authorization` / `cookie` / `headers` / `token` 并生成 `cred` 画像随样本落库（`patrol_candidate.credential_samples[].cred`）与随复核 payload 外发（报文 `packets[].cred`）：Basic 是否能解码、账号/口令长度、常见默认账号/弱口令/占位符布尔（**不含账号与口令**）；JWT 的 `alg`（含 `alg=none`、是否签名）、payload 声明**名**、是否含身份声明、过期状态（`expired/valid/absent`，**不含声明值**）；Cookie 的类别（session_id / remember / sso / token / auth）、值格式（hex32 / uuid / alnum / base64url…）、长度、是否随机串、`auto_generated_session`（会话型 Cookie 的随机值＝匿名会话 ID）；令牌头/URL 参数同理。画像不返回任何凭据值/用户名/口令/声明值，且随整体 payload 照常过 `guard.send` 出口复检。复核指令重写：先看 `cred` 判断「凭据有没有盗用价值」再判 `real_attack / false_positive / uncertain`，明确「自动生成的匿名会话 ID 且报文无攻击特征 → 不能当盗用证据（倾向误报）」「`alg=none` / 过期 JWT 被重放 / 默认弱口令配合探测 → 倾向真攻击」「无 `cred` 不臆测」，并要求 `reason` 点明画像线索；`audit_fields` 追加 `candidates.packets.cred`。`_packets` 透传 `cred`（旧轮次样本无此键，按无画像处理）。新增 4 项测试（解码事实与不泄露原文、`alg=none`/占位符、乱码 Basic 与空输入、采集与 payload 携带画像且出口复检通过）；`test_capture_stores_masked_samples` 同步断言 `cred` 键。文档同步 `docs/ai-data-boundary.md`（凭据画像约束行与说明，同时修正 `headers → message` 映射的过期表述）、`docs/graylog-patrol.md` §4.6.2。画像的 Basic 另标 `empty_credentials`（解出空账号+空口令，如 `Proxy-Authorization: Basic Og==` 的 base64 就是 `:`）、指令写明 `Proxy-Authorization` 是代理认证头且空凭据/占位值不算盗用证据，模型据此可直接判误报而非对着 `user_len=0` 猜。
- **配置备份与恢复（系统设置 → 备份与恢复）**：面向「把平台配置搬到另一套环境 / 升级前留底」的导入导出。备份范围三块可单独勾选：① 数据源流配置（`streams` 全集：字段契约、字段映射、值映射、附加查询、流级 IP 白名单、单流取数上限等）；② 巡检策略与接入（21 条规则的开关/阈值/凭据排除条件、巡检节奏、模式、MCP 地址/鉴权方式/工具名、通知三个非密开关）；③ 规则级 IP 白名单（`patrol_rule_whitelist`）。**密钥永不出现在文件里**：`mcp_token`、飞书 webhook、AI 密钥（`ai_llm_api_key` / `ai_redact_salt`）、Graylog 与设备凭据一律不导出，导入也不清空本机现值（与「token 留空=不修改」同一约定）。导出为 JSON 信封 `{format, version, exported_at, exported_by, app_version, commit, scope, secrets_included:false, checksum, payload}`，`checksum` = payload 规范 JSON 的 sha256；导入先**预览**（文件级 format/version/checksum 硬校验，流走与页面保存同一 `normalize_streams` + `validate_stream` 口径，阻断错误整份拒绝；`thresholds` 按整份策略收敛、缺项补出厂默认；`notify` 只合并三个非密开关；白名单校验 `rule_key` 与 IP）并给出逐流/逐策略/逐阈值/白名单差异，**预览不写库**；支持 `merge`（同名覆盖、新增追加、保留本机外部流）与 `replace`（以文件为准删流/删白名单），`keep_mcp_url` 可保留本机 MCP 地址。应用前自动写一份 `config_snapshot`（`source=auto_before_import`）再落库；快照保留最近 10 份，支持手动创建、下载（可直接再导入）、回滚（按 `replace` 走同一校验路径且回滚前同样先给当前配置留底）、删除。接口 `/api/v1/config/*`：`GET /config/export` 仅需 `inspection:read`（文件无密钥），`POST /config/import/preview`、`POST /config/import` 与快照的列表/创建/下载/回滚/删除需 `system:*`；审计 `CONFIG_EXPORT` / `CONFIG_IMPORT` / `CONFIG_SNAPSHOT_CREATE` / `CONFIG_SNAPSHOT_RESTORE` / `CONFIG_SNAPSHOT_DELETE`。新表 `config_snapshot`（`sql/init.sql` + `models.ConfigSnapshot`，bootstrap `create_all` 自动补建，无需手工迁移）。前端「系统设置」新增「备份与恢复」页签（范围勾选导出、选文件→模式→预览差异→确认应用、快照表带下载/回滚/删除），中英文案同步。新增 `tests/test_config_backup.py` 12 项（信封无密钥、scope 过滤、篡改/版本超前/缺 payload 拒绝、预览不写库、冲突/合并/替换、非法流阻断、策略与通知往返、白名单 upsert/replace、快照创建/下载/回滚/删除与裁剪、权限 403 与审计）。
- **平台健康体检新增第 13 项「配置体检」（`check_config`，权重 1.5，纳入健康分）**：只读本地配置与最近一轮巡检已落库统计（`patrol_run.summary.streams/scan`），不联网、不写库，回答「配置本身对不对、会不会静默失效」。覆盖：**数据源流**——契约校验（复用 `validate_stream`：缺 `ts`/`src_ip`、非契约字段、身份列等）、启用但 `stream_id`/附加查询都为空、多条流采集条件相同或重复、字段映射右侧为空/左侧不在该流契约/多个字段映射到同一设备列、复核字段被 32 列预算挤掉、最近一轮采集失败、必填字段 100% 缺失（fail）或部分缺失（warn，附「按同名列请求」或「映射 x → y」提示）、复核字段被服务端跳过或整轮从未取到值；**规则策略**——全部规则关闭、`credential_replay` 启用但告警流契约无凭据四列、最近一轮已拦截告警有量却一条凭据列都没取到、排除条件引用的字段在所有告警流上都取不到值；**巡检接入/通知**——未启用、启用但缺 MCP 地址（fail）、缺 token（fail）、最近一轮失败/降级、通知开启但无 webhook、模式为 dry-run；**白名单**——引用不存在的规则 key、非法 IP、流级白名单非法网段；**AI**——外发档位为 `full`、凭据复核已开但 AI 未配置、AI 未配置（info）。findings 分 `fail/warn/info`，每条带 `group/target/code/title/detail/fix/page`；有 fail 则该项 fail、仅 warn 则 warn、仅 info 不影响状态；`data` 含 findings 供页面逐条渲染与「去处理」跳转（数据源 / AI 巡检 / AI 接入），**不进 AI 总结外发内容**（只发 name/status/summary/advice）。前端平台健康体检页渲染配置体检卡片，中英文案同步。新增 `tests/test_config_health.py` 16 项（清洗后配置为 ok 且 info 不影响状态、权重与注册、纳入整场巡检评分、缺地址/缺 token、未启用/通知/最近一轮失败降级、契约/映射/预算/重复源、必填缺失阈值边界、复核字段跳过/为空、采集失败、全部规则关闭、凭据列与数据、排除条件字段、白名单三类、AI 三种状态）。
- **凭据盗用专属 AI 复核（看脱敏报文判误报，只标注不处置）**：`credential_replay` 是特征命中，WAF 访问控制类拦截（URL 禁访/禁止外网，员工正常点击也带 Cookie）误报较多。新增独立 AI 复核通道 `services/patrol_credential_ai.py`（`purpose=patrol_credential`，与整轮摘要研判互不替代）：`credential_replay` 启用时告警流请求清单自动附加 `message` 列（访问类不请求），命中时捕获原始报文并**采集阶段即脱敏**——`credential_probe.mask_packet` 抹凭据值（方括号记法 `Authorization[Basic 已脱敏]`/`Cookie[JSESSIONID 已脱敏]` 保留载体与类型，Digest 的 username=/response= 认证材料整段抹掉，JWT→{令牌}，令牌头/URL 参数抹值留名），`redact.scrub_text` 再清洗内网 IP/邮箱/手机号等；脱敏+清洗后仍被 `scan_sensitive` 命中的样本**直接丢弃**（fail-closed）。每候选存 ≤3 条样本到 `patrol_candidate.credential_samples`（新 JSON 列，带 message_id/ts/stream，落库即脱敏文本，凭据原文不落库）。独立开关 `ai_credential_review`（sysconf ai 分组，AI 接入页 el-switch，**默认关**；档位 none/未配置同样跳过）开启且本轮有带样本的凭据候选时自动复核：外发只有 c 编号+报文样本+规则上下文（无真实 IP），模型逐候选返回 `verdict(real_attack/false_positive/uncertain)/category/confidence/reason/advice`（中文别名与百分制置信度归一），判误报附排除条件建议；结论存 `patrol_run.credential_ai`（新 JSON 列），**只标注不处置**——不改候选严重度/封禁判定/不自动排除，AI 判错也不能放掉真攻击。手动复核 `POST /api/v1/patrols/{run_id}/credential-ai`（`inspection:run`，审计 `PATROL_CREDENTIAL_AI`），列表/详情经 `PatrolRunOut`/`PatrolCandidateOut` 自动透出。前端：巡检页「凭据盗用 AI 复核」卡片（状态标签/总结/逐 IP 结论表：结论/置信度/依据/建议）+ 本轮与详情候选行结论标签（danger/success/warning）+ 详情抽屉复核区块 + 重新复核按钮；公共组件 `PatrolCredentialAiResult.vue`；AI 接入页开关与中英文案同步。数据库：`sql/init.sql` 两列、MySQL `bootstrap.ensure_columns`、SQLite `migrations` 老库自动补。新增 `tests/test_patrol_credential_ai.py` 24 项（报文脱敏各载体/Digest 整段/JSON 压扁/复检通过/截断、样本采集落库无原文/上限 3/无 message 仍命中、message 列条件请求、开关闸门、payload 无 IP 无原文、结论归一与 IP 回填、只标注不改判定、非 JSON 保留原文、blocked 状态、整轮自动复核/开关关闭不复核、手动 API 与 404），相关测试 93 passed。文档同步 `docs/ai-data-boundary.md`（新通道专节）、`docs/graylog-patrol.md` §4.6.2、`docs/user-manual.md`、`docs/design.md`。
- **「凭据盗用攻击」规则新增可配排除条件（滤掉访问控制类拦截等误报）**：WAF 访问控制策略（部分 URL 禁访、禁止外网等）动作同样是 `block`，员工正常点击也带会话 Cookie / Authorization，造成误报。现 `credential_replay` 规则策略下新增 `exclusions` 列表（默认空）：每行 = 字段 + 匹配方式 + 值，行之间 OR，上限 20 行、单值 ≤200 字符。可选字段为契约名 `threat_type`（攻击类型，首选区分轴）/ `rule`（告警名/策略名）/ `rule_id`（策略/签名 ID）/ `dst_ip`（目标 IP）/ `domain`（目标域名，无独立列时从 URL 解析兜底）/ `url`（请求路径），设备列名不同走字段映射；匹配方式 `eq`（忽略大小写全等）/ `contains`（忽略大小写子串）/ `cidr`（网段，仅 `dst_ip`）。判定点在采集循环「已拦截」之后、凭据扫描之前：命中排除则本条不计凭据盗用、不扫凭据、严重度不提升，**其它规则照常判**。与 `enabled/hits/severity` 同一套存储加载，保存进库每轮热生效；可选项由 `rule_meta.exclusions` 透出，前端「巡检设置 → 规则开关与阈值 → 凭据盗用攻击」卡片新增行式编辑区（字段下拉+匹配+值+增删），中英文案同步。**保存校验 fail-safe**：非法行（字段/匹配非法、cidr 非 dst_ip 或解析不了、空值）丢弃而非回退——丢弃=不排除=宁多报不漏报，配错的排除若悄悄生效会静默放掉真攻击；同 (field,match,value) 去重、行数截上限、整体替换不合并；匹配器对空值/未知字段/坏 CIDR 一律跳过。**可观测**：`scan.credential_excluded` 单列被过滤条数，执行流水报「排除条件过滤 N 条已拦截告警（不计入凭据盗用）；其它规则与扫描量口径不受影响」；`blocked_alert`/`with_credential` 取数口径不变，与判定闸门分开计。**纪律**：排除按告警性质/策略/目标，不按账号或源 IP——盗凭据攻击恰恰骑着员工身份来，按人加白等于自废武功；设备无类型/策略字段时先在 Graylog pipeline 打标再排除。新增 `tests/test_patrol_credential.py` 15 项（匹配器三方式/大小写/坏 CIDR/空值跳过、访问控制拦截+凭据被排除且严重度不提升、其它规则与 scan 口径不受影响、配置校验与上限/去重/整体替换、热生效、流水行、catalog 暴露），凭据+策略测试共 60 passed。文档同步 `docs/graylog-patrol.md` §4.6.1、`docs/user-manual.md`、`docs/design.md`。
- **AI 巡检新增「凭据盗用攻击」规则（`credential_replay`，单条即判 + 严重度提到 5）**：WAF / IPS / 态势感知等**告警类**产品**已拦截**（标准动作 `block` / `ban` / `reject`）的日志里，若被拦下的请求仍带着**身份凭据**——`Authorization: Basic/Bearer/Digest`、JWT（三段 base64url）、身份/会话类 Cookie（`JSESSIONID` / `PHPSESSID` / `session` / `connect.sid` / `remember_me` / `token`…）、令牌请求头（`X-Auth-Token` / `X-Api-Key`）、设备单列 `token` 或 URL 令牌参数（`?token=` / `?access_token=` / `?jwt=`）——即判为凭据盗用：攻击者拿的是盗来的凭据（撞库/钓鱼/拖库/会话劫持所得），不是匿名扫描。命中一条即进候选（权重 5），候选严重度提升到 **5（严重）**，通知与告警页按 `risk=critical` 着色；提升取 `max` 且发生在**留痕之前**，`patrol_ip_round.severity` 与跨窗补建的慢速候选同为严重档。处置提示不只是封 IP，还要吊销凭据/改口令/踢会话。**误报边界**：分析类与偏好类 Cookie（`_ga` / `Hm_lvt_` / `theme` / `lang`）、`Set-Cookie`（服务端下发）、CSRF/XSRF 令牌、`password=` 登录参数、短值与占位符（`sid=1` / `JSESSIONID=deleted`）一律不算；名字按词边界匹配（`sidebar` 不会被 `sid` 误命中）；访问类（零信任全量日志，每条正常请求都带 Cookie）与放行/仅记录（`pass` / `observe` / `audit`）不参与本规则。**脱敏硬约束**：新增 `services/credential_probe.py` 只输出「载体名 + 类型 + `***`」，任何函数都不返回凭据值，因此候选证据 / `samples` / 落库 JSON / 告警记录 / 飞书卡片 / AI 外发（**含 `full` 档**）都不含 Authorization、Cookie、token 原文，平台不留凭据副本。**取数前提**：新增契约字段 `authorization` / `cookie` / `headers` / `token`（`FIELD_ALIASES` 收 `http_authorization` / `http_cookie` / `request_header` / `access_token` 等厂商叫法，裸 `headers`/`header` 末位兜底），进 IPS/WAF/NTA 的 `DEFAULT_OPTIONAL` 与 `OPTIONAL_PRIORITY` 第②档（行为判定），零信任不请求；**老配置保存过的复核字段清单不自动回填**，升级后需在日志源页补选这四列或点「填入推荐值」，列名不同做字段映射。**命中 0 可自证**：`scan.blocked_alert`（已拦截告警条数）与 `scan.with_credential`（其中取到凭据列的条数）分开记，规则作用域 `with_credential`；拦截有量而凭据列为 0 时执行流水报口径自检「已拦截告警 N 条，但一条都没取到凭据列……」。**页面可调**：「巡检设置 → 规则开关与阈值」新增该规则，两个维度 `hits`（默认 1，1–1000）与 `severity`（默认 5，1–5），可独立停用；巡检页与全局搜索的规则标签为 danger，中英文案同步。新增 `tests/test_patrol_credential.py` 38 项（检测器各载体与噪音排除、三流已拦截命中、未拦截/访问类不命中、开关与阈值、严重度不降级、留痕同档、扫描量口径、别名归一、复核字段归一化不截断、AI 三档与通知卡片均无凭据原文，以及 2 项整轮巡检：候选/留痕落库严重度 5 + 执行流水命中行、凭据列缺失时的口径自检），`tests/test_patrol_policy.py` 常量一致性补 2 项。文档同步 `docs/graylog-patrol.md` §4.6、`docs/ai-data-boundary.md`、`docs/log-source-spec.md` §3.6.1、`docs/log-standard-align.md`（凭据四列 D→B 档修订）、`docs/design.md`、`docs/user-manual.md`。
- **AI 巡检新增日报 / 周报 / 月报（只保留一个月左右历史）**：新增「巡检报告」页（菜单 `/patrol-reports`，AI 巡检页顶部「日报 / 周报 / 月报」入口）：按北京时间自然日 / ISO 周 / 自然月聚合巡检轮次、抓取量、候选与待封禁/封禁数、判定分布、规则命中 Top、账号异常、封禁未生效与重点候选 IP，并调用 AI 生成风险等级、总体结论、关键要点与处置建议。日报保留 30 天、周报 4 期、月报 2 期，过期由每日清理任务删除（无需长期归档）。Beat 每天 00:10 生成昨日日报，昨日为周日 / 月末时顺带生成上周周报 / 上月月报（`aegis.patrol_report`），已存在则不重复调用模型；页面可随时「生成最新 / 重新生成」（`POST /api/v1/patrols/reports/generate`，`inspection:run`，审计 `PATROL_REPORT_GENERATE`），列表 `GET /api/v1/patrols/reports?type=daily|weekly|monthly`（`inspection:read`，列表直接带统计与 AI 结论）。外发只含聚合计数与规则名，**不含** IP / 账号 / 域名 / URL / 日志原文（`full` 档也不放宽），统一经 `ai.guard.send`（`purpose=patrol_report_<type>`）；无巡检数据时只存空报告不调模型。新增 `services/patrol_report.py`、`models.PatrolReport`、`sql/init.sql` 表、`tests/test_patrol_report.py` 9 项；文档同步 `docs/graylog-patrol.md`、`docs/ai-data-boundary.md`、`docs/api.md`、`docs/user-manual.md`。
- **AI 巡检「历史批次」清单可回看每轮 AI 研判**：此前历史批次表只显示状态/候选数/耗时，AI 研判仅在页面顶部「本轮」卡片可见，历史轮次的结果看不到。现历史批次表新增「AI 研判」状态列（风险等级 / 已跳过 / 调用失败 / 外发被拦截），每行可展开直接查看该轮完整结论（总结、行为判断、逐条发现、处置建议），带 `inspection:run` 权限者还能在展开区对任意历史轮次点「重新研判」（沿用 `POST /api/v1/patrols/{run_id}/ai-analysis`，结果同步回清单、详情抽屉与本轮卡片）；批次详情抽屉同步增加「AI 异常研判」区块。AI 结果展示抽成公共组件 `frontend/src/components/PatrolAiResult.vue`（本轮卡片 / 历史展开 / 详情抽屉三处复用）。列表接口本就随每轮返回 `ai_analysis`，后端无改动，仅补 `tests/test_patrol_ai.py` 一条列表断言。
- **AI 接入新增「全量」外发档位（`full`，慎重可选）**：原三档 `none / summary / feature` 中 C 档数据（内网 IP、账号原文、Cookie / 凭据、报文原文、错误原文）硬编码永不出网，现改为**默认仍不外发，但管理员可显式选择 `full` 档**（`sysconf` choices 增加 `full`，默认值仍为 `summary`）。选中 `full` 时：`redact.redact_record(level="full")` 原样放行全部字段；`guard.send` 出口复检命中项不再拦截但写入 `ai_call_log.sensitive` 供审计核对；巡检 AI 研判在 full 档附候选真实 IP（`ip`）、原始证据（不模板化）、流 `stream_id` / `error` 原文与 `account_findings`，指令同步改为全量说明；`/ai/status` 返回 error 级提示；前端「AI 接入」档位下拉新增「全量（含 C 档，慎重）」，选择后持续显示红色警示，保存时强制二次确认，外发记录对 full 档命中项标注「全量档已放行」。`summary` / `feature` / `none` 行为与拦截逻辑不变。测试新增 `tests/test_ai_boundary.py` 4 项（full 档放行 C 档字段、出口复检记录不拦截、状态警示）与 `tests/test_patrol_ai.py` 2 项（full 档摘要含 IP / 原文 / 账号、使用全量指令），共 `72 passed`。文档同步 `docs/ai-data-boundary.md`、`docs/ai-inspection.md`、`docs/graylog-patrol.md`、`docs/user-manual.md`。
- **首页大盘「最近告警」改为「AI 大盘总结」**：进入大盘后自动把本页**脱敏聚合指标**（告警量/风险分布、黑名单/白名单、设备在线、任务成功失败、用户行为、边界防护、AI 巡检态势、封禁未生效计数、熔断开关；不含 IP、账号、域名、URL、告警标题、设备标签与日志原文）交给已配置的 LLM，生成风险等级（`normal / suspicious / high`）、总体结论、最多 4 条关键发现与 3 条处置建议，展示在首页最下方卡片；有「重新生成」按钮强制重跑。新接口 `POST /api/v1/dashboard/ai-summary`（`dashboard:read`），统一经 `ai.guard.send`（`purpose=dashboard_summary`）出口复检并写 `ai_call_log`；同一份指标按指纹缓存 10 分钟，数字变化自动重算；未配置 / 档位 `none` / 拦截 / 失败均只影响卡片状态，不影响大盘。新增 `services/dashboard_ai.py`、`tests/test_dashboard_ai.py` 6 项；文档同步 `docs/ai-data-boundary.md`、`docs/api.md`、`docs/user-manual.md`、`docs/design.md`。
- **「产品引导」页按最新功能重构**：三步卡片更新为 数据接入（Graylog 数据源 + 全局搜索）/ AI 分析（AI 巡检、平台健康体检、首页大盘与 AI 总结、登录行为分析、边界产品分析、恶意域名清单、AI 助手、AI 接入）/ 封禁处置（黑名单、白名单、封禁设备、封禁策略、任务日志），移除「建设中」等过期描述；新增「功能地图」四组直达入口与五步上手路径（第 1/3 步按真实数据源/设备配置打勾）；数据流转改为自适应 CSS 流程条，中英文文案同步。
- **跨流命中（`multi_stream`）证据补充各告警流 URL 路径**：命中时不再只列流名，改为每个告警流一行「流名 · URL 路径（最多 2 个，归一化去 query）」，如 `WAF · /admin/login, /api/user`、`ZTNA-AUTH · /scan/10`；该流日志没带 URL 时标「无 URL」。`Candidate.alert_stream_urls` 只收告警类流、排除 `favicon.ico` / `robots.txt` 与访问类流，仅用于展示、不参与判定；`tests/test_patrol_auth_redirect.py` 新增 2 项、更新 1 项断言。
- **新增 MySQL 口令自愈脚本 `scripts/reset_mysql_password.py`**：解决部署升级后 api 报 `(1045, "Access denied for user 'aegis'@...")` 的问题（mysql 数据卷里保存的账号口令与当前 `.env` 不一致）。脚本读取 `.env`（自动去 CRLF / BOM，若 `DATABASE_URL` 里口令与 `MYSQL_PASSWORD` 不一致先备份 `.env` 再同步）、优先用当前 root 口令直连执行 `ALTER USER`，失败则停 mysql 后挂同一数据卷起 `--skip-grant-tables --skip-networking` 临时实例（`mysql:8.0`）重置 `root@localhost` 与 `aegis@%` 口令，随后重建 mysql 并重启 api/worker/beat/frontend，并以 root + 业务账号实连与 `/api/healthz` 双重验证（不依赖会误报 healthy 的 `mysqladmin ping`）。只改账号口令与容器环境，不动表结构和业务数据。用法：`python3 scripts/reset_mysql_password.py --yes`；文档同步 `docs/install.md` §8。
- **日志巡检融合 AI 异常研判；菜单更名：原「日志巡检」→「AI 巡检」，原「AI 巡检」→「平台健康体检」**：
  巡检每轮结束后，若本轮有候选 IP 或账号异常（`patrol_ai.run_should_analyze`），自动把
  **脱敏后的告警摘要**交给已配置的 LLM，从边界安全产品（IPS / WAF / 零信任）与访问行为视角输出
  `risk_level / summary / findings / behavior / advice`，随巡检轮次存 `patrol_run.ai_analysis`
  （JSON），在「AI 巡检」页统计卡下方「AI 异常研判」卡片展示（风险等级、结论、行为判断、
  逐条发现与处置建议），有 `inspection:run` 权限者可点「重新研判」重跑
  （`POST /api/v1/patrols/{run_id}/ai-analysis`，写审计 `PATROL_AI_ANALYSIS`）。AI 只解释、
  不计算、不执行封禁：规则判定与候选生成不变；未配置 AI / 档位 `none` / 被出口复检拦截 /
  解析失败只影响该卡片状态（`skipped / blocked / failed`），不影响巡检结果。
  外发边界沿用 `docs/ai-data-boundary.md`：候选只用 `c1/c2…` 编号（真实 IP 仅页面回填展示，
  payload 不含 IP / 账号 / 目标资产 / 报文 / 错误原文），只发聚合计数、流名（不含 stream_id）、
  规则 key / 名称 / 权重 / 次数、候选严重度 / 条数 / 规则、路径模板（`feature` 档才附 query
  参数名，值恒 `***`），统一经 `services.ai.guard.send`（`purpose=patrol_analysis`，出口复检 +
  `ai_call_log` 审计），单次最多研判前 20 个候选、每条最多 8 条规则 / 6 条路径。数据库：
  `patrol_run.ai_analysis` JSON 列（SQLite `upgrade_sqlite_schema`、MySQL 老库由
  `bootstrap.ensure_columns` 自动补，`sql/init.sql` 同步）；`PatrolRunOut.ai_analysis` 透出。
  回归新增 `tests/test_patrol_ai.py` 7 项（脱敏摘要不含 IP / 账号 / 原文、`feature` 档只脱敏
  query 值、解析与候选 IP 回填、非 JSON 保留原文、未配置即 `skipped`、巡检有候选自动挂载研判、
  手动重跑接口更新轮次），`tests/test_patrol*.py` 316 passed，前端 `vite build` 通过。文档同步
  `docs/graylog-patrol.md`、`docs/ai-data-boundary.md`、`docs/ai-inspection.md`、
  `docs/user-manual.md`、`docs/design.md`。

### 修复
- **`/console` 前缀误伤控制台自身 API，产生「目录爆破」假告警**：`url_probe.PATH_RULES["admin"]` 的 `/console` 原先按前缀匹配，`/console/console/v2/...` 这类零信任控制台业务 API（未认证时前端并发拉十几个）全部被归入 `admin` 类，再触发 `scan_dir_bruteforce`（同类 ≥6 路径）；证据里的 `admin` 正是类别内部键（中文名「后台探测」），并非账号。现新增 `url_probe.EXACT_ONLY_PATHS = {"/console"}`，`_lookup` 前缀遍历时跳过：`/console`、`/console/`、`/console?x=1` 仍归 `admin`，`/console/...` 子路径不再归类；`/admin`、`/manage`、`/dashboard` 等仍按目录前缀匹配（扫描器就是拼这些子路径探测后台）。注意 `auth_redirect_scan` 只看路径多样性、不依赖分类，这类路径仍会命中「认证重定向扫描」，本次未改。新增 `tests/test_patrol_scan.py` 2 项、`tests/test_patrol_auth_redirect.py` 1 项回归（11 个 `/console/console/v2/...` 路径不再出目录爆破）。文档同步 `docs/graylog-patrol.md` §4.2 规则库说明。
- **凭据盗用报文样本一直为空（扁平记录的 `message` 正文在解析时被丢弃）**：`_flatten` 原先把 `message` 键无条件排除（意图只剥 `{"message": {...}}` 包装壳），设备返回 `{"message": "GET /... HTTP/1.1", "authorization": ...}` 这类扁平/列式记录时把原始报文正文也丢了——凭据规则照常命中，脱敏样本恒空，复核永远显示「本轮没有带报文样本的凭据盗用候选」。现 `message` 为 dict 时仍按包装壳拍平，为字符串/标量时原样保留。`tests/test_patrol.py` 新增 2 项（两种形状均保留正文）。
- **凭据只留在原始报文时 `credential_replay` 恒不命中（新增 message 兜底解析）**：设备没有 `authorization`/`cookie`/`headers`/`token` 独立列时四列全空。现在四列全空且 `message` 能解析出请求头凭据（`Authorization:` / `Cookie:` / 令牌头 / JWT，与 `credential_probe._header_hits` 同口径）时，只读报文兜底：先预检确实解析得出凭据才启用（普通描述文本如 `sql-injection from 1.2.3.4` 不计入 `with_credential`），不写回也不消费 `message`——脱敏样本照常从同一份 `message` 取；凭据来自兜底时同样计入 `scan.with_credential` 与规则扫描口径。**字段映射注意**：`authorization`/`cookie`/`headers`/`token` 不要全映射到 `message`（反写是 `pop` 语义，同一设备列只有第一个字段拿得到，且会消费掉报文样本）；凭据只在报文里时**无需映射**。配置体检 `credential_no_columns` / `credential_no_data` 的建议文案同步（不再引导把 `headers` 映射到 `message`）。新增 `tests/test_patrol_message_fallback.py` 2 项（兜底命中、样本保留且不泄露凭据原文；普通描述报文不误计）。
- **凭据 AI 复核跳过时看不出差在哪、成功时不显示分析条数**：`review_run` 跳过文案改为带诊断计数「（候选 N 个，其中凭据盗用命中 M 个、留下样本 K 条、AI 分析 0 条）」，并落到结果字段 `candidates_total / credential_hits / sample_packets / ai_analyzed`；成功结果补 `ai_analyzed`，巡检页「凭据盗用 AI 复核」卡片元信息与详情/历史组件显示「AI 分析 N 条」（中英文案同步）。`tests/test_patrol_credential_ai.py` 补相应断言。
- **新装环境 `ai_credential_review` 被误判为开启、配置体检误报「AI 复核未配置」**：`sysconf._text_of` 的 bool 分支只写 `"1" if value else "0"`，而 `values_from_env` 传入的是 Spec 默认字符串 `"0"`（非空字符串按真值处理）→ 新装环境（库里没有该 key、回退环境变量默认）`runtime.ai_credential_review` 为 True，`patrol_credential_ai.enabled()` 误判开启，配置体检随之报 `ai_review_unconfigured`。现 bool 分支识别字符串（`"1"/"true"/"yes"/"on"` 才是真），`"0"/"false"/""` 等一律为假；相关 5 个测试文件 78 项通过。
- **数据源复核字段清单保存时被静默截到 16 项（新增列永远配不上）**：`patrol_settings.normalize_streams` 用 `_string_list` 的默认上限 16 收敛 `optional_fields`，而 IPS 默认清单正好 16 项——**再往清单里加任何一列，都会在下一次保存时被截掉**，哪怕那次保存只改了 `value_mapping`（局部更新同样整体回写）。表现是「页面勾了新列、保存成功、请求清单里却没有」，依赖该列的规则从此空转且不报任何错。本次加凭据四列（`authorization`/`cookie`/`headers`/`token`）即触发，`tests/test_log_sources_api.py::test_partial_update_keeps_other_fields` 抓出。现上限改为 **32**，与 `patrol._request_fields` 的请求列预算同口径：清单长度不该比预算还小，超出预算的列由 `OPTIONAL_PRIORITY` 显式排队丢弃，不在归一化阶段暗截。`tests/test_patrol_credential.py` 新增 1 项锁「归一化与回写再归一化都不丢列，且四列真进请求清单」。
- **巡检报告「重点候选 IP」命中数虚增（跨轮重复求和滚动累计）**：日报里某 IP 命中数显示 4692，但 Graylog 实际只有几百条。根因是报告直接 `SUM(patrol_candidate.hits)`，而**跨窗补建候选**（`history.from_history=true`）的 `hits` 存的是「近 1h 滚动累计」，只要达标每 5 分钟补建一次，一天 288 轮把同一批日志按轮重复累加（真实 391 条 × 12 轮 = 4692）。现命中数改取**留痕表 `patrol_ip_round` 的「新增区间」计数**按 IP 求和（相邻轮首尾相接、不重叠，正是为跨窗 SUM 设计的口径）；留痕只保留约 2 天，覆盖不了周报/月报整段时退回「只累加单窗候选 hits」（用 `history.from_history` 排除补建累计）——宁可少算慢速 IP 低于阈值的轮次，也不重复计数。慢速 IP（从不进单窗候选、只被补建）也能凭留痕拿到真实累计而非 0。`tests/test_patrol_report.py` 新增 3 项（补建不重复计数、无留痕兜底、慢速 IP 取留痕累计），共 19 项。已生成的旧报告数字不会自动变，需在报告页「重新生成」覆盖。
- **「24h 内已标记」候选只能加白不能封禁**：历史轮出现过的 IP 被判 `skipped_repeat`（自动 dry-run 的 24h 去重），但它**并未进黑名单**，原先前端只给「加白」按钮、后端手动封禁也只认 `would_block`，处置方向反了。现「封禁」按钮对 `would_block` / `skipped_repeat` 都出现（本轮候选、历史候选 IP、历史批次详情三处），后端 `patrol_ban` 同步放行 `skipped_repeat`（白名单优先 403、已在生效黑名单拒绝等复核不变，历史判定不改写）；历史候选 IP 表的「加白」按钮收敛为只给**已在黑名单**的 IP（`skipped_existing` / `ban_ineffective` / 实时已封），其余误报加白走右上「规则白名单」弹窗。按钮口径抽到 `utils/patrolTags.js`（`canManualBan` / `isBlacklistedDecision`）。`tests/test_patrol_manual_ban.py` 新增 2 项（skipped_repeat 可封且不改写判定、skipped_existing 拒绝）。
- **巡检日报 / 周报 / 月报 review 修正**：`POST /patrols/reports/generate` 只允许**已结束**周期（未结束 / 未来周期返回 400）——避免手动生成半截周报后，周期结束时定时任务按「已有 AI 结果不重复调模型」跳过、最终报告停在半截数据；判定分布聚合按归一化 key **累加**（原先后一条同 key 会覆盖前一条）；定时任务 `generate_due` 每份报告独立提交、单份失败只记 `failed` 不回滚其它报告（清理失败同样不拖累）；并发插入同一周期改为回滚后更新同一行；无数据报告的 `purpose` 补齐为 `patrol_report_<type>`。前端 AI 风险标签口径（`aiTagType` / `aiRiskText`）抽到 `frontend/src/utils/patrolTags.js`，AI 巡检页 / 历史展开 / 巡检报告页共用。`tests/test_patrol_report.py` 新增 3 项（判定累加、未结束周期拒绝、定时任务失败隔离）。
- **巡检报告第二轮 review：口径自洽、外发枚举收敛与聚合性能**：① AI 报文补 `runs.other` 分项（原先未知状态轮次只进总数不进分项，模型会算出错误的失败率）；② 判定分布只发已知枚举（`would_block` / `skipped_*` / `ban_ineffective`），未知键统一归入 `other`，与 `docs/ai-data-boundary.md` 的「固定枚举」口径一致，避免脏值夹带明细出网；③ 定时幂等条件改为「AI 真出了结论（`status=ok`）才跳过」——原先只要 `ai_analysis` 非空就跳过，导致 AI 未配置 / 调用失败 / 被拦截时生成的报告永远补不上研判；④ `build_stats` 的轮次计数与总量改由 SQL `GROUP BY status` 聚合（月报覆盖近 9000 轮时不再逐行搬 5 个数值列），`summary` 大字段单独流式读，候选去重 / 封禁未生效统计统一用 join 取代 `run_id IN (子查询)`；⑤ 并发唯一键冲突回滚后改用 `first()` 查回同一行（对方若回滚则重新插入），不再让 `NoResultFound` 冒成 500；⑥ 列表接口 limit 由固定 60 改为按类型取保留期 +1（日报 31 / 周报 5 / 月报 3），少传整月聚合 JSON；⑦ 前端把处置判定标签（`DECISION_TYPE` / `decisionText` / `decisionType`）与文案回退 `pickLabel` 一并收进 `utils/patrolTags.js`（原 `patrolAi.js` 更名），消除巡检页与报告页的重复映射；报告页「生成 / 重新生成」按钮按 `inspection:run` 门控（只读审计员不再看到点了会 403 的按钮）。`tests/test_patrol_report.py` 再增 4 项（other 分项与未知判定归并、AI 跳过后定时补算、并发插入回退更新、只读角色权限），共 16 项。
- **SQLite 老库启动时不补后加列，全局搜索等页面 500**：`bootstrap.run_bootstrap` 原只在非 SQLite
  分支调用 `_create_missing_tables()`，SQLite 走 `init_db` 里的 `upgrade_sqlite_schema` 只补了
  `edge_event_hourly` / `patrol_run.ai_analysis` 等少数列；旧本地库（如 11 月的 `_local.db`）缺
  `patrol_setting.ineffective_hits / notify / thresholds`、`patrol_candidate` 封禁判定列、
  `lba_collect_state` 计数列，打开全局搜索读巡检配置直接报 `no such column:
  patrol_setting.ineffective_hits`（500）。现 SQLite 分支同样执行 `_create_missing_tables()`
  （幂等，缺列自动 `ALTER TABLE ADD COLUMN`）；`tests/test_migrations.py` 新增 SQLite 老库补列
  回归 1 项（4 passed）。
- **全局搜索「关联关系」在仅零信任 ZTNA_AUTH 命中时被压成一小块**：本地 5 层不含零信任流，
  初始关系为空时关系图容器 `v-show=false`（隐藏），实时日志结果回来才有关联边；`watch(relations)`
  在 DOM 更新前触发，容器尺寸为 0 时 `echarts.init` 按 0/默认小尺寸建了画布，之后显示出来图仍
  缩在卡片左侧小长方形里、旁边大片空白。现容器无有效宽高时不初始化，等显示后再画；
  `watch(relations)` 改为 `flush: 'post'`；每次重绘前 `resize` 到容器当前尺寸；新增
  `ResizeObserver` 跟随侧边栏/布局变化（卸载时断开）。不改力导向布局与视觉样式。
- **跨流命中 `multi_stream` 把同源访问类流也算进去**：判定原用 `candidate.streams`，
  其中会混入访问类流（如零信任 ZTNA 主流经 `nemesiis_exploit` 单条命中或
  `ip_multi_account` 合并带入），与告警类 `ZTNA-AUTH` 凑成 2 条流即误报跨流。现新增
  `Candidate.alert_streams` 只收集告警类流，`multi_stream` 按它计数（访问类流仅保留在
  展示用 `streams`）；规则说明与前端维度文案同步为「告警类流」。回归
  `tests/test_patrol_auth_redirect.py` 新增 1 项（ZTNA 访问类 + ZTNA-AUTH 告警类不判跨流，
  再加 WAF 告警类才命中），`tests/test_patrol*.py` 309 passed。
- **告警类 ZTNA-AUTH 流的 favicon 自动 302 被算成高频访问**：ZTNA-AUTH 配置为告警类后，
  认证前流里每次未认证请求都会产生 `redirect_auth` 日志；`/admin-app/favicon.ico` 被浏览器
  重复请求 58 次，虽已忽略 URL 路径，仍计入 `candidate.hits`，触发 `high_freq`（≥50 条）
  误报候选，样本全是 favicon。现 `_is_noise_redirect` 识别「噪音路径 + `redirect_auth`」的
  告警类记录，整条不计频次/跨流/样本/跨窗留痕与 URL 路径规则（`scan.alert`/`with_url` 同步
  剔除，新增 `scan.noise_redirect` 单列，执行日志显示「忽略认证重定向噪音 N 条」）；日志
  未返回 `request_type` 列时按「零信任 + 告警类」认证前流（`_preauth_stream_names`）兜底；
  query 里的攻击特征/载荷仍单条判定；非 `redirect_auth` 的 WAF/IPS 告警照常计数。回归
  `tests/test_patrol_auth_redirect.py` 新增 4 项，`tests/test_patrol*.py` 308 passed，
  前端 `vite build` 通过，文档同步 `docs/graylog-patrol.md` §4、`docs/user-manual.md` §3.3、
  `docs/design.md`。
- **账号认证爆发把 `favicon.ico` / `robots.txt` 自动请求算成认证尝试**：`/admin-app/favicon.ico`
  这类噪音路径在 IP 侧 URL 扫描规则已忽略，但访问类账号规则 `acct_auth_burst` 仍按
  `redirect_auth` 逐条计数，浏览器自动请求反复 302 即可把同账号顶成「认证爆发」（如 58 次）。
  现 `build_account_findings` 与 `build_candidates` 的访问类分支统一用 `_is_ignored_url`
  （先归一化再按路径末段匹配）跳过噪音路径：不计认证重定向/访问量/IP/UA/域名，
  `ip_multi_account` 也不把它们计入账号集合；`account_stats` 新增 `ignored_records` 供口径核对
  （`records` 仍为访问类日志总数，不影响告警类条数拆分）。回归
  `tests/test_patrol_auth_redirect.py` 新增 2 项，文档同步 `docs/graylog-patrol.md` §4.1、
  `docs/user-manual.md` §3.3、`docs/design.md`。
- **全量搜索所有流「取回 0 / 命中 0」**：两个原因叠加——① MCP 工具级 `isError` 被
  `parse_tool_result` 当普通文本解析成空记录，参数越界/列被拒时全部流静默显示取回 0；
  ② 上一版整窗单次查询传 `limit=20000`、`range_seconds=7d`，超出真机服务端允许范围即
  返回 `isError`。现：`_mcp_search` 识别 `isError` 并抛错（带服务端错误文本；`fields`
  被拒自动退回不指定列重试）；`limit` 默认改为 `LIVE_SLICE_LIMIT=5000` 且受 schema
  `maximum` 约束，`range_seconds` 受 schema `maximum` 约束；工具级参数错误按阶梯降级重试
  （`limit` 5000→1000，窗口 24h→6h→1h），窗口缩短时 `truncated` 置真并带
  `window_seconds`，全失败则流 `status=error` 显示原因。回归 `tests/test_trace_search.py`
  （27 passed），文档同步 `docs/trace-search.md` §4、`docs/user-manual.md` §3.5。
- **全局搜索同源多流（共用 `stream_id`）的子流不再消失**：上一版对共用 `stream_id` 的流
  只要存在无附加 `query` 的通配流就跳过子流，导致零信任主流 + `ZTNA-AUTH` 时页面上的
  `ZTNA-AUTH` 流整体消失（其日志被并入主流标签）。现改为**所有流都保留并独立统计**：
  完全相同的 `(stream_id, query)` 只查一次；存在带 `query` 的子流时，给通配流查询追加
  `AND NOT (子流 query)`，通配流与子流查询互斥、同一批日志不重复计入，`ZTNA-AUTH`
  恢复为独立的流统计（如仅它命中的 2 条单独显示）。回归 `tests/test_trace_search.py`，
  文档同步 `docs/trace-search.md` §4。
- **全局搜索全量模式同一日志重复 7 次（Graylog `range_seconds` 被当切片用）**：真机
  Graylog 7.1 MCP `search_messages` 只声明 `range_seconds`（过去 N 秒）而无 `from`/`to`，
  但 `collect_stream_records` 仍按时间切片循环，`map_arguments` 把每片时长填进
  `range_seconds` —— 每片都实际查「最近 N 秒」：默认 7d 切 7 片（每片 1 天）时，最近 24h
  的命中被同一流重复返回 7 次（7 条同一时间），更早的日志则永远取不到。现按 schema
  区分：声明 `from`/`to` 才切片；只有 `range_seconds` 时**整窗单次查询**（limit 取
  `LIVE_MAX_PER_STREAM` 与 schema `maximum` 较小值，达上限标 `truncated`）。同时：
  查询拼装补上数据源自带 `query`（`(base) AND (...)`）；同一 `stream_id` 用查询排除
  避免通配流与子流重复计入（详见上一条，初版为跳过子流，已改为互斥查询并保留子流统计）；
  两种模式都按 Graylog
  消息 ID（`_id`/`gl2_message_id`/`graylog_msg_id`）去重（无 ID 不按内容误删）。回归
  `tests/test_trace_search.py`，文档同步 `docs/trace-search.md` §4、`docs/user-manual.md` §3.5。
- **favicon / robots 噪音路径对全部 URL 规则生效**：`c7fb0ba` 只从 `auth_redirect_scan`
  的路径计数里排除了 `favicon.ico` / `robots.txt`，但 `/admin/favicon.ico` 这类任意目录下
  的同名文件仍会被 `classify_url` 归进 `admin` 类，继续计入 `scan_dir_bruteforce`
  （目录爆破计数与证据）并出现在候选样本里，甚至顶高 `scan_multi_vector` 类别数。现统一为
  `patrol.SCAN_IGNORE_NAMES`（按路径末段匹配，不限目录）：噪音路径不归类、不记路径、
  不计面板/WebShell/强特征与样本；query 里的攻击特征仍照常归类与判定
  （如 `/favicon.ico?s=/index/\think\app/invokefunction`）。回归
  `tests/test_patrol_auth_redirect.py`、`tests/test_patrol_scan.py`。
- **首页 / 巡检 timeout（LBA 采集状态全表扫描）**：`lba_collector.collect_status` 原先用一条
  `SELECT MAX(bucket), MAX(last_active)` 取数据水位，两列分属不同索引导致 MySQL 无法各走索引，
  在真机 6.8GB 的 `lba_user_hourly` 上单次全表扫描 8.5s；而首页 `/dashboard` 每次 30s 缓存重建
  都会内嵌调用 `lba.login_overview`（其 120s 缓存冷时触发 `collect_status(light=True)`），
  叠加其它聚合后顶到前端 15s 超时，失败请求又继续占着 MySQL 拖慢巡检接口。现拆成两条
  `ORDER BY ... LIMIT 1` 分别走 `idx_lba_user_hour_bucket` / `idx_lba_user_hour_last_active`
  （O(log n)），非 light 的采集状态页计数也改为主键 `COUNT(id)`。回归
  `tests/test_lba_collect_status.py`。
- **诊断脚本补充**：现场诊断增测 LBA 两个接口（与首页内嵌同一计算），nginx 499 按路径附
  首次/最近发生时间（区分历史 499 与本次），登录失败提示明确 `.env` 的
  `BOOTSTRAP_ADMIN_PASSWORD` 只是首次口令、改过需 `--password` / `DIAG_PASSWORD`。

### 诊断脚本
- **首页 / 日志巡检 timeout 现场诊断脚本** `scripts/diag_patrol_timeout.py`（仅标准库、只读）：
  在部署机一次跑完经 nginx 的 `/dashboard`（等 30s 缓存自然过期测冷重建 + 热缓存对照）、
  巡检页首屏串行/并发、首帧后异步加载并发、历史候选 24h/2h/3d/7d、封禁分层等接口耗时；
  同步采集 `healthz`（缓存是否 redis）、Redis 缓存键/TTL、MySQL 变量/状态/表规模/真实行数/
  关键索引（2026-12-19 两项迁移是否生效）、`performance_schema` 测试期间慢 SQL 增量、
  当前长查询、nginx 499/5xx 与 access/error 日志、api/nginx 容器日志、容器内代码与前端
  构建标记、api 容器内直连对照，并自动给出「先看这里」判定；输出
  `diag_timeout_report_<主机>_<时间>.txt`（已 gitignore，不含口令/token）。文档同步
  `docs/user-manual.md` §7.4/§7.6。

### 新功能
- **日志巡检全量规则独立开关与阈值可配**：`patrol_setting.thresholds` 从仅两条形状规则扩展为
  全部 20 条 IP 规则 + 4 条账号规则（每条 `enabled` 0/1 + 可调维度：高频、爆破、扫描类、
  慢速扫描/慢速爆破/长驻、同源多账号、账号类多地登录/多设备/认证爆发/跨域等，默认值与既有
  常量一致；旧配置自动补全为启用 + 默认值，无需迁移）。规则相互独立：关闭 `slow_scan` 只停
  该条（不产生候选、不计账号异常、不参与跨窗补建），`slow_bruteforce` / `persistent_source`
  照常生效。`/patrols/rules` 返回每条规则 `enabled` 与生效门槛；执行日志标「已停用」；
  保存审计 `PATROL_CONFIG_UPDATE` 记录完整策略。前端「巡检设置」新增按 IP / 账号分组的
  「规则开关与阈值」控件（单条即判类规则只给开关），规则说明弹层增加「状态」列。回归
  `tests/test_patrol_policy.py`，文档同步 `docs/graylog-patrol.md`、`docs/user-manual.md` §3.2。
- **全局搜索补齐巡检命中「为什么」信息**：巡检层（`trace_search._layer_patrol`）返回规则
  `evidence` / `threshold` / `desc` 与候选 `samples`，新增 `stream_labels`（命中流可读标签），
  利用已有的 `total` / `truncated` 提示超过 200 条截断；`Trace.vue` 巡检历史表新增展开列
  （复用 `RuleEvidence` 展示规则证据与样本）、命中流显示「标签（原始流名）」、超限提示；
  仅黑名单/巡检命中时在空关联图下说明这两层不产生关联边、零信任流不在边缘聚合层（需切
  全量搜索）。仅改查询返回与前端展示，不改表结构；回归 `tests/test_trace_search.py`
  （证据/样本/标签/截断）。文档同步 `docs/trace-search.md`、`docs/user-manual.md` §3.5。
- **巡检页候选行「全局搜索」一键溯源**：日志巡检页的「最近一轮候选明细」与「历史候选 IP」两张表
  操作列新增「全局搜索」按钮，点击在**新标签页**打开 `/trace?q=<IP>&range=<范围>&focus=timeline`；
  全局搜索页读取 query 自动填入 IP 与范围并搜索，结果渲染后滚动到「时间线」卡片并短暂高亮
  （`Trace.vue` 新增 `useRoute` 读参、watch 同页改参、`focusTimeline` 定位）。范围映射：最近一轮
  固定 `24h`；历史候选跟随 `24h/3d/7d` 选项映射为 `24h/7d/7d`（3d 向上取 7d 覆盖 72h）。
  仅改前端（`Patrol.vue`、`Trace.vue` 与中英文 i18n），后端接口/表结构不变；文档同步
  `docs/user-manual.md` §3.2。
- **日志巡检「规则白名单」全局管理弹窗**：巡检页右上新增「规则白名单」按钮，集中列出全部
  规则加白记录（IP / 规则名 / 备注 / 加白人 / 加白时间），支持按 IP 模糊与规则筛选；有
  `inspection:run` 权限可在弹窗内直接新增（公网 IP + 多选规则 + 备注）或逐条取消加白，
  `auditor` 只读仅查看；新增接口 `GET /api/v1/patrols/rule-whitelist/items`（`inspection:read`，
  支持 `ip` / `rule_key`），不改表结构。文档同步 `docs/api.md`、`docs/graylog-patrol.md`、
  `docs/user-manual.md`，回归 `tests/test_patrol_rule_whitelist.py`。
- **首页大盘新增「日志巡检态势」**：位于「边界防护态势」与「风险分布」之间，按近 24h / 24 个整点桶统计——
  巡检轮次（成功/异常/跳过）、可疑命中（轮次累计 + 去重 IP）、可封禁候选（去重 IP + 累计判定）、
  异常账号提示（轮次累计）、命中规则 Top5（悬停看规则说明）、24 小时趋势柱状图、最近一轮状态条；
  只读 `patrol_run` / `patrol_candidate`，summary 用 `json_extract` 只取两个键，不新增表/索引，复用首页 30s 缓存；
  `DashboardOut` 新增 `patrol_overview` 字段；最近一轮「查看本轮 →」带 `?run=<id>` 直达巡检页详情抽屉；
  统计异常时仅该模块退化为空态，不影响首页其它模块。文档同步 `docs/api.md`、`docs/graylog-patrol.md`、
  `docs/user-manual.md`，回归 `tests/test_dashboard_patrol.py`。
- **历史候选 IP 行「加白」（规则级 IP 白名单）**：历史候选 IP 表操作列新增「加白」按钮，
  弹窗按该 IP 命中的规则逐条加白/取消——只豁免所选规则（如 `auth_redirect_scan`），后续巡检
  该规则不再把它列为候选，同一 IP 命中的其它规则照常判定；已加白规则标签标注「已加白」。
  新增表 `patrol_rule_whitelist`（唯一键 `rule_key + ip_value`，`sql/migrate_20261220_patrol_rule_whitelist.sql`
  / bootstrap 自动建）与 `GET/POST/DELETE /api/v1/patrols/rule-whitelist`（权限 `inspection:run`，
  审计 `PATROL_RULE_WHITELIST_ADD/REMOVE`）；`run_patrol` 在跨窗补建后、闸门判定前按白名单剔除对应
  规则命中（只接受公网单 IP、幂等、执行日志留痕）；不写系统白名单、不下发设备。文档同步
  `docs/api.md`、`docs/graylog-patrol.md`、`docs/user-manual.md`，回归 `tests/test_patrol_rule_whitelist.py`。
- **认证重定向扫描规则（`auth_redirect_scan`，权重 4）**：针对零信任认证前流
  （`ZTNA-AUTH`，`l7_app_request_type=redirect_auth`）——同一公网源 IP 在窗口内请求的
  **不同 URL 路径 ≥ 6** 即命中进候选 / 「可封禁」，不再要求路径落入已知分类库
  （随机路径爆破可抓）；忽略任意路径下的 `favicon.ico` / `robots.txt`（如 `/xx/favicon.ico`，按路径末段匹配），**不排除** `.js` / `.css` /
  `.png`（AI 扫描器会主动扫 js 文件）。仅统计带 `url` 的告警类 `redirect_auth` 日志；
  规则说明弹层自动列出，执行日志规则表新增作用域 `auth_redirect`（扫描量
  `scan.auth_redirect`，门槛/原料不足自证可用）。回归 `tests/test_patrol_auth_redirect.py`。
- **同源多流与零信任认证前流（ZTNA-AUTH）**：数据源配置改为按**流名**去重，同一
  `source_code` 允许再建过滤流（如零信任主流排除 `l7_app_request_type` 后，另建
  `ZTNA-AUTH` 只取 `redirect_auth` 的认证前 302 流量）。新增 `POST /api/v1/log-sources`
  与数据源页「新增数据源」入口（创建模式可选来源类型、填流名、自动套用字段契约与默认
  日志性质）；`PUT/POST .../probe` 支持按流名或 `source_code` 定位；单流校验按流名范围
  执行（`save(validate_name=...)`），认证前零信任流（`ztna` + `alert`）默认契约不含身份列、
  校验不提示 `username`，`lba._ztna_stream` 只读 `purpose` 含 `lba` 的零信任流。`ZTNA-AUTH`
  设为**告警类**后复用现有 URL 扫描规则（敏感文件单条、目录爆破同类 ≥6 路径、多向量、
  载荷、高频 ≥50）产出 IP 候选与「可封禁」建议，复用现有单 IP 一键封禁与闸门；公网源才
  进候选、私网源按代理统计跳过。文档同步 `docs/api.md`、`docs/log-source-spec.md`、
  `docs/graylog-patrol.md`、`docs/user-manual.md`，回归测试 `tests/test_same_source_streams.py`。

- **边界安全产品（IPS / WAF / 态势感知）Top IP 增加目标域名**：Top 攻击源 IP 原先只带
  「目标 IP」，现新增「目标域名」维度（`dst_domains`，与目标 IP 并列为独立表格列）。
  采集侧从契约字段 `dst_domain`（经数据源字段映射 / 别名 `domain`、`hostname`、`host`）
  归一，按源 IP 计数写入 `ip_detail` 的 `h` 维（每 IP 留计数最高的 3 个域名，落库前按
  JSON 容量裁剪）；**设备没给就空着**，不从 URL 派生、不猜。读数侧 `/edge/overview` 的
  `top_ips` 每项返回 `dst_domains: [{domain, count}]`，前端「边界分析」三张源报表的
  Top IP 表新增「目标域名」列；老数据 / 无域名的桶显示「—」（`dst_domains: []`）。
  口径同步 `docs/edge-analysis.md`，回归测试 `tests/test_edge.py`。

- **全局搜索关联关系补齐域名**：此前本地「关联关系」只有源 IP / 目标 IP 节点，IP 聚合里
  的目标域名不显示。现在 `GET /api/v1/trace/search` 的 `edge` 层每项新增 `dst_domains`
  （来自 `ip_detail[ip].h`，仅攻击源/代理源角色；没给 `dst_domain` 即为空），关联图把
  目标域名作为 `domain` 节点连到中心 IP（关系 `domain`），域名台账查子域命中的父域也作为
  `domain` 节点（关系 `threat`）入图；边界层表格新增「目标域名」列、时间线明细带「域名」；
  实时聚合原本就按 `dst_domain` 生成域名节点，不变。口径同步 `docs/trace-search.md`。

- **巡检候选单 IP 一键封禁**：巡检 P0 dry-run 下判定为「可封禁」（`would_block`）的候选
  原先只能复制 IP 到黑名单页手动新增；现在本轮候选表、历史候选 IP 表、历史批次详情表
  都在可封禁行提供「封禁」按钮，按单个 IP 弹窗确认（2h / 24h 默认 / 7d / 永久 + 备注），
  调用新增接口 `POST /api/v1/patrols/candidates/ban`（权限 `ioc:*`）。服务端逐项复核：
  仅单 IP（拒绝网段/内网/保留地址）、指定批次或最近候选判定必须为 `would_block`、
  白名单命中 403、已在生效黑名单拒绝；通过后复用黑名单手动新增链路写入
  `source_type=PATROL` 的 IOC（备注带批次、`source_detail=patrol:{run_id}:{operator}`）、
  生成并下发 BLOCK 任务、写审计 `PATROL_MANUAL_BAN`，不改写巡检历史行（下一轮巡检
  会自然判为 `skipped_existing`，封后仍命中则判 `ban_ineffective`）。不改自动巡检逻辑。

- **全局搜索（本地优先的 IP/域名溯源）**：新增独立菜单「全局搜索」（`/trace`），输入任意 IP、
  域名或 URL（自动取 host），先查本地 5 层——黑名单（IOC 精确 / CIDR / 通配域名、白名单、
  封禁任务）、巡检历史（候选判定 + 48h 逐轮留痕，仅 IP）、IPS/WAF/NTA 小时聚合（来源命中、
  目标明细与按目的 IP 反查，仅 IP）、告警记录（标题/载荷/来源 IP/候选 IOC，带命中字段）、
  恶意域名台账（精确/父域/子域，仅域名）——同步返回统计、时间线、关联关系和各层明细，
  缺口按层如实标注；新增配置项 `trace_search_mode`（`local` 默认 / `full` 全量，落
  `system_setting`，改配置走 `system:*` 并写审计 `TRACE_SEARCH_CONFIG_UPDATE`）。全量模式
  再异步向每条已启用日志流查 Graylog 实时日志：按流字段映射拼 Lucene、按时间从新到旧切片
  取数、单片 5000 条打满二分、单流上限 20000 条/调用上限 80 次/最小分片 60 秒、单流失败
  隔离、可取消、状态与结果放缓存 1 小时不落长期表；新增接口 `/api/v1/trace/{config,search,
  jobs/{id},jobs/{id}/cancel}`（只读，不改任何表结构、不触发封禁）；页面含时间线、ECharts
  力导向关系图（节点可点击重搜）与实时任务进度；诊断脚本 `scripts/diag_trace_search.py`，
  口径见 `docs/trace-search.md`。

- **恶意域名清单（只备查、不封禁）**：新增「AI 分析 → 恶意域名清单」（`/threat-domains`），
  把微步 IPS 出向 DNS 威胁日志里的恶意域名定时归档：复用日志巡检的 Graylog MCP 连接与 IPS
  源的 `stream_id`（不新建数据源、不改巡检取数、不做 Graylog Pipeline 字段归一），按本模块
  配置的原始列名（默认 `onesig_object` / `onesig_threat_name` / `onesig_app_name`）拉取，
  按域名去重累计命中次数、首末时间、威胁分类、最近来源 IP 与最近原始记录样本；首轮/回填按天
  切片、之后按 `cursor_end` 增量，MCP 失败不推进水位下轮重试。新表 `threat_domain` /
  `threat_domain_setting`（`init.sql`），接口 `/api/v1/threat-domains`（列表/概览/导出/配置/
  立即采集），Beat 新增 `aegis.run_threat_domain_collect`。全程不建 IOC、不生成任务、不写
  黑名单表；口径见 `docs/threat-domain-ledger.md`。

### 规则调整
- **WAF 拒绝高频 / 登录爆破证据补全**：原先 `waf_reject` / `bruteforce_login` 只留首个 URL，设备没给 URL 时页面仅显示「x 次 REJECT · 无样本」，看不到打的是哪个站点哪条路径，值班员没法判断是否该封。现在证据首行列「窗口次数 · 不同 URL 数 · 不同目标数」，其后逐条列出 `URL → 目标 IP:端口（域名）`（按归一化路径+目标去重，最多 6 条样本、展示 3 条；无 URL 时退化为 `（无 URL）→ 目标`，超长 URL 截断但公式内保住目标字段）；规则说明同步提示按证据确认后再封禁。
- **WAF 放行/仅记录第 4 维改为「不同 URL 数」**：原先按同窗条数 ≥8 判高频，正常用户/代理
  连续放行就会误报。WAF 改为按归一化 URL 路径去重，同源命中 ≥3 个不同 URL（目录扫描）才达标；
  IPS 仍保留同窗条数 ≥8。阈值页面可配（`waf_observed.urls` 默认 3），规则说明、诊断近失与
  前端配置表单同步更新；已保存的旧 `waf_observed.hits` 配置在读取时自动忽略并回落新默认。

### 改进
- **P0 容量与页面卡顿优化（不改表结构、不动封禁链路）**：按真机瓶颈先修四处低风险项——
  ① **大查询瘦身**：行为分析非时间线查询只取需要的窄列（不再把 `events` / `event_keys` /
  `domains` 大 JSON 整列读进内存），窗口边界桶单独批量补取 `events` 精确裁剪；边界分析概览
  主查询排除 `ip_detail` / `event_keys`，Top IP 明细按主键单独补取一次；候选用户改为一次
  `GROUP BY` 取 `SUM(fails)` / `MAX(last_active)` 后在内存双轨截断，不再对窗口扫两遍。
  ② **索引与分页/指标**：新增 `alert_event(created_at)`、`alert_event(status, created_at)` 与
  `lba_user_hourly` 覆盖索引 `idx_lba_user_hour_scan(bucket, username, requests, fails, last_active)`
  （`sql/init.sql` + 幂等迁移 `sql/migrate_20261219_p0_perf.sql`，部署自动执行）；分页计数
  单实体单表改 `count(主键)` 不再把整行包进派生表；告警列表/巡检报告列表 SQL 层
  `defer(raw_payload/checks)` 且响应剔除该键；任务指标改 SQL `GROUP BY task_status`；恶意域名
  列表计数只数主键。③ **缓存与上限**：首页大盘整页结果 Redis 缓存 30s（熔断开关每次实时读取，
  不随缓存延迟）；封禁分层账本缓存 30s（`/ioc/stats/ban-layers?refresh=true` 跳过缓存，写后可
  `invalidate()`）；封禁缺口归因告警扫描上限 20000 条并返回 `truncated` / `alert_scan_limit`，
  告警暴增不再拖垮同步巡检。④ **巡检首屏与互斥**：`GET /patrols/latest`、`GET /patrols/{id}`
  新增 `candidates=false` 轻量头参数（不查候选表），巡检页首屏先出统计卡/执行流水，候选明细、
  封禁分层、历史候选在首帧后异步加载；`POST /patrols/run` 与定时任务共用 Redis 互斥锁
  （`aegis:patrol:run:lock`，TTL 900s），手动遇锁 409、定时遇锁返回 `skipped`，不再叠加两轮
  巡检。回归测试 `tests/test_perf_p0.py`，口径同步 `docs/api.md` / `docs/graylog-patrol.md` /
  `docs/lba-api.md` / `docs/architecture-baseline.md` / `docs/user-manual.md`。
- **巡检页打开慢/历史候选与历史批次超时**：现场表现为 AI 分析 → 日志巡检打开后
  「历史候选 IP」「历史批次」一直转圈，很久才报超时；候选切 3d 偶发能出。排查出三处
  随巡检累积数据量放大的查询缺陷并修正——① 历史批次计数不再把 `patrol_run` 整行
  （含 `steps`/`summary` 大 JSON）塞进派生表做 `count(*)`，改为只数主键、列表仍不读
  `steps`；② 历史候选改为「先取窗口内轮次（走 `idx_patrol_time`）→ 按 200 轮/批查候选
  `run_id IN (...)`（走 `idx_patrol_run`）拿满 2,000 条即停 → 排序截断后只按主键捞最终
  ≤ limit 条的完整明细」，不再依赖 MySQL 为 JOIN+ORDER BY 选驱动表（候选表大了会退化成
  全表扫 `patrol_candidate` + filesort），也避免为未返回的 IP 读出最多 2,000 行 JSON 明细；
  ③ 新增 `patrol_candidate(decision, created_at)` 与 `ioc_indicator(ioc_type, created_at)`
  复合索引（`sql/init.sql` + 幂等迁移 `sql/migrate_20261219_patrol_perf.sql`），封禁分层
  统计（巡检页与首页都会调）不再全表扫两张流水表；前端封禁分层读接口超时 15s→30s。
  回归测试 `tests/test_patrol_perf.py`（跨批聚合、明细只给 limit、计数/列表 SQL 不读
  `steps`、索引与迁移存在性）。
- **「AI 接入」页可直接编辑接入点**：此前该页为只读，提示仍写着「配置只在环境变量里」，
  未接入时只能去「系统 → 运行配置」改；现在管理员可在页面「接入配置」里直接改接口地址、
  API Key、模型、外发档位与脱敏盐，并支持「测试连接」（可测未保存的值）、清除密钥、
  未生成主密钥时一键生成；复用 `/system/config` 与 `/system/config/ai/test`（同一批 key、
  加密落库、只回尾号、保存即生效），非管理员仍只读展示。
- **AI 连通性失败诊断补充连接被断开的情况**：`Remote end closed connection without
  response`、`Connection reset by peer`、`EOF occurred in violation of protocol` 等原先只回
  原始错误，现在翻译为「对端关闭/重置连接、TLS 握手中断」并给出排查方向（地址/端口协议、
  出网代理、先在能出网的机器 curl）；状态页诊断提示文案也改为引导在页面配置而不是改 `.env`。

### 修复
- **封禁未生效逻辑纠正（封前记录不再算命中）**：原先阈值用窗口总命中数、时间线用整轮
  `first_seen`，封前记录（告警先到、封禁后到）也凑阈值并导致明细显示「封后首次出现
  14:39:34 / 封前 2 分钟」这类负间隔，实测误报 `162.243.23.150`、`114.80.200.131`。
  现在逐条日志按封禁下发时间切分：只有**严格晚于**生效封禁时间的命中才计数，且需达到
  `ineffective_hits`（默认 3）才判 `ban_ineffective`；同一 IP 多条 active 流水统一取
  最近一次下发（判定与展示同排序）。判定当时的 `banned_at/banned_source/after_ban_*`
  落库（`patrol_candidate` 新列，自动迁移 + `sql/migrate_20261217_patrol_after_ban.sql`），
  后续重封不改写历史行；旧口径落库无法证明封后命中的行不再列出/计数。
- **LBA 用户详情域名恒空（抢列映射）**：真机零信任流 `field_mapping` 里配了
  `dst_ip → dst_domain`，请求列与 Graylog 原始记录里 `dst_domain` 都有值（100/100），
  但 `_apply_field_mapping` 反写时把 `dst_domain` 这列 `pop` 进 `dst_ip`，契约字段
  `dst_domain` 在记录里消失 → `lba_user_hourly.events[].domain` 恒空、路径图无目标域名。
  修复：字段映射右侧若是**另一条契约字段同名设备列**则视为抢列，反写层忽略该行
  （`mapping_steals_contract`），`validate_stream` 给出明确警告点名删除；诊断脚本第 1 段
  也会直接报出抢列映射。已入库的老事件仍为空，需跑 `scripts/repair_lba_domain.py --apply`
  回补（或等新采集小时桶）。

### 工具
- **诊断脚本在容器内可直接运行**：`docker compose exec -T api python scripts/diag_lba_domain.py`
  之前报 `can't open file`——后端镜像只 COPY 了 `app/plugins/workers/data`，没有 `scripts/`。
  改为 compose 只读挂载 `./scripts:/app/scripts:ro`（锚点 + api 服务级 volumes 都声明，
  因为 api 的 volumes 会整体覆盖锚点）；同时脚本的 `sys.path` 引导不再写死
  `parent.parent/"backend"`（容器里没有 `/backend`），改为探测「哪个候选目录直接有
  `app/` 包」——宿主机走 `<repo>/backend`，容器走 `/app`。改脚本不用重建镜像。
- **LBA 域名排查/回补脚本**：`scripts/diag_lba_domain.py` 新增第 5 段——打印
  api 与采集器（worker）运行版本、`last_message` 里的 `domain=X/Y`，并用当前
  代码实跑一次「取数→映射→归一」，把「worker 还是旧镜像」「设备不给」
  「库里都是部署前老事件」三种原因当场分开。新增 `scripts/repair_lba_domain.py`：
  按整点小时回看 Graylog、用同一 `_event_key` 给已入库 `lba_user_hourly.events`
  里空的 `domain` 补值（默认只读 dry-run，`--apply` 才写库）。
- **第 5 段对齐原始记录与映射后记录**：实跑 `_fetch_stream` 前先用同一参数直取一次
  原始记录，打印 `field_mapping`、原始键普查，以及 `dst_domain` 的值在映射后落到
  哪个键——专门定位「请求列含 dst_domain、原始记录也有值，但映射反写后消失」
  这类被映射抢列的配置问题。

### 新增
- **NemesIIS 漏洞巡检规则（CVE-2026-142748）**：IIS + classic ASP.NET 未授权 RCE，
  载荷在 URL 路径里。新增独立规则 `nemesiis_exploit`（权重 5，单条即判），
  **WAF / IPS / 零信任三流共用**——访问类原本在 URL 规则之前就 `continue`，
  该规则的判定点放在分流之前，零信任里的利用请求同样进候选、可封。特征：
  WinSxS 载具页（`netfx4-aspnet_webadmin`）、VB 注入标记（`#ExternalSource` /
  `Shared Sub New`）、路径段 U+2028 或弯引号、三点穿越（`.../`）、反斜杠穿越
  （`\..\`，含查询串走私）；要求带 `.aspx`，URL 解码两次后再匹配，查询串里的
  省略号 / 中文引号不误判。新模块 `backend/app/services/url_exploit.py`。
- **历史候选 IP（按 IP 聚合，`GET /patrols/candidates/recent`）**：历史批次一轮一行，
  而绝大多数轮次候选为 0，想回答「这两天到底有没有 IP 命中过、被判成什么」得翻好几页
  才碰上一个非零行。巡检页在「历史批次」上方新增一张只列候选 IP 的表：窗口 24h/3d/7d
  可切，同一个 IP 跨轮合并成一条（轮数、窗口内累计命中、严重度取最大、命中流取并集），
  **处置预判与命中原因取最近一轮**（它随时间会变：先 `skipped_repeat`、24h 后再打就是
  `would_block`），点 IP 仍走逐轮判定、点批次直达详情。0 候选时明确区分「跑了 N 轮
  但没命中」与「一轮都没跑」，并把窗口内轮数一并返回。
  - 只读 `patrol_candidate`：只留痕未进候选的 IP（`patrol_ip_round`）不混入，
    否则「0 候选」又会被噪音填满。
  - 单次扫描上限 2,000 行，触顶时页面黄条提示缩短时间范围（不静默截断）。
- **单流取数上限**（`streams[].max_records`，0 = 跟随全局）：访问类流（零信任全量日志）
  每轮都会打满全局 2,000 条，而 IPS/WAF 几千条就到顶。共用一个值时想给零信任加样本
  只能全局调大，代价是每轮把所有流都拉一遍。现在只在数据源抽屉调这一条流即可；
  执行日志的扫描量 chip 会把覆盖项列出来（`每流上限 2,000 条（ZTNA 6,000）`），
  避免拿全局值当单流分母。

### 修复
- **`LogSourceUpdate` 漏接 `max_records` / `purpose`**：pydantic 静默丢弃，页面「保存
  成功」而库里没变——与 `value_mapping` / `log_nature` 是同一个坑（2026-12-14 实测
  踩到：PUT 只有 `max_records` 时保存后仍是 0）。
- **空配置回退默认流时补走同一条归一化**：`DEFAULT_STREAMS` 缺 `max_records` 键会让
  前端数字框与扫描量口径各读一套。
### 修复
- **必填/复核字段改成「只能选、不能写」，保存时校验**：页面原来是 `allow-create`
  自由输入，把设备列名 `employee_id` 写进必填也能存。取数是「未知列原样请求」，
  所以请求成功、值也回得来，但反写阶段没有对应的平台字段可写，`username` 永远空
  → 整条流判匿名（2026-12-13 真机 4,927 条全丢，且全程无报错）。
  - 新增 `CONTRACT_FIELDS`（= `ROLE_LABELS` 的键，唯一真源）与 `field_catalog()`，
    经 `GET /log-sources/field-catalog` 下发下拉数据与各源推荐清单。
  - `validate_stream()` 增加契约校验：必填 / 复核 / 字段映射左侧 / 值映射的键，
    出现非契约名即 400 阻断，错误信息直接给出改法（「`employee_id` 是 `username`
    的映射目标，请改成 `username`」）。
  - 前端去掉三处 `allow-create`；已选但非法的值显示「不是平台字段」并提供
    **一键修正**（把设备列名还给映射、清单换回契约字段）；新增**填入推荐值**，
    接入新产品时按源回填默认清单。
  - 前端不再硬编码字段清单——那份清单少了 `display_name`、`dst_domain`、
    `l7_app_request_type` 三项，若先关自由输入会直接把零信任姓名列锁死。
- **WAF 默认必填里的设备列名清掉**：`waf_action` / `r_url` / `xforwardedfor` 被当成
  平台字段写进必填（与零信任事故同型），改为 `action` / `url` + 映射，
  `xff_raw` 进复核并补映射 `xff_raw → xforwardedfor`。
- **撤销「用姓名兜底当用户名」：它会让同一个人分裂、两个同名同事合并**。这是
  2026-12-13 排查中引入的错误修复——当时为了让 `users` 尽快非零，把 `display_name`
  也当成身份来源。但姓名的语义不是主键：部分消息只带姓名时同一人会分裂成两个用户，
  同名同事被合并后行为/封禁/画像全串，改名后历史与新数据各成一人；表结构的唯一键
  是 `(username, bucket)`，`display_name` 可空且不参与聚合，本就拒绝这种用法。
  现在 `_record_username()` 只认契约 `username`，取不到就判匿名（匿名落
  `(anonymous)` 主体，流量不丢）。
- **`display_name` 回到 ZTNA 默认必填，复核字段只放契约名**：必填被削到 4 项时姓名列
  一起消失，用户列表只剩工号；同时复核字段里曾直接写设备列名 `employee_name`，
  反写会把它 `pop` 掉，契约页按该键统计恒为 0，看起来像「设备不给姓名」。
- **新增 `docs/log-source-config.md`**：三层模型（契约 / 适配 / 选择）、零信任最小
  配置、映射怎么查、query 两个坑、换环境 Checklist、七种典型错误与修法。2026-12-13
  的 29 小时断流是三处配置同时写错且全程无提示，这份文档用于在配置阶段发现同类问题。
- **「保存成功、试取成功、采集照跑，但数据全丢」现在会当场提示**：真机 ZTNA 的
  必填被削成 `ts/src_ip/ua_raw/dst_domain`，`username` 从此不在请求清单里——映射
  配得再全也不执行（`_request_fields` 只对清单里的平台字段套映射），4,927 条全判
  匿名、整条丢弃，页面显示成「该时段没人登录」，三天后才被发现。
  - 新增 `validate_stream()`：在必填建议之外，再查「身份列是否真的会被请求」与
    「query 语法是否让条件失效」，结果通过 `public()` / 数据源列表 / 保存返回
    三处暴露，页面直接显示，不阻断保存。
  - 身份列判据只看请求清单：`required/optional` 里有 `username`（或映射目标列）
    才算会被请求；只有映射、没有平台字段时明确提示「映射不会被执行」。
  - 必填里直接写设备列名（如 `employee_id`）时提示改回 `username`：反写会把它
    `pop` 掉，字段契约会把它算成 100% 缺失。
  - query 里 `_exists_` 没有跟 `_:` 时提示：这不是字段存在判断，那半段条件静默
    失效——想排除 302 认证与匿名访问时一条都排除不掉，认证前流量全混进来。
  - `anonymousOnly` 文案改为按顺序指向两处：先查必填清单有无 `username`，再查
    query 是否筛掉了带身份的日志（原来只让人「查映射」，把排查带偏两轮）。
  - 测试 +11（`test_patrol_stream_warnings.py`），全量 775 passed。
- **零信任映射不再被「空表单保存」锁死**：现场 `field_mapping` 变成 `{}` 之后，
  请求清单去要 `username` 这一列（设备根本没有）→ 返回里没有任何身份数据 →
  采集器判全匿名、整条丢弃，而「映射为空」不产生任何可报的错误，页面看着一切正常。
  - `normalize_streams` 对 ztna / waf 改为**用户配置优先、缺的补设备实测默认**
    （`DEFAULT_FIELD_MAPPING` + 合并）。旧语义「显式 `{}` 视为用户清空、不覆盖」
    会让一次空表单保存永久生效，且无法从界面上看出问题。
  - 前端 `LogSources` 保存时空映射传 `null` 而非 `{}`：`{}` 的语义应是「没配」，
    不是「配了个空的」。
  - 代价：无法单独删掉某条默认映射。对这两类源，删掉它本就等于该字段不可用，
    不值得为它保留一个静默失效的口子。
  - 测试 +2（空映射补全 6 条、部分映射合并后用户值优先），全量 764 passed。

- **只升一半第三次复发：`deploy.sh` 现在强制重建 worker/beat**：`docker compose up -d`
  只在「容器配置变化」时重建，而镜像 tag 恒为 `:local`，内容变了 tag 没变，compose
  判定无事可做 → worker/beat 继续跑旧容器。上一轮只做到「自证发现不一致就退出」，
  没修根；现在第 4 步直接 `--force-recreate api worker beat frontend`。
  真机表现：前端显示 `f469b00`、页面提示「{anon} 条没有身份字段，全部未入表」，
  而该版本本应把匿名落表——「窗口内 0 行」正是 worker 还是旧代码的证据。
- **采集器自报代码版本**：`last_message` 前缀加 `rev=<commit>`（成功轮与失败轮都带）。
  只升一半时页面戳来自 api、采集结果来自 worker，此前没有任何一处能看出两者不同。
- **`anonymous_only` 文案去掉「全部未入表」**：匿名记录自 `f469b00` 起落 `(anonymous)`
  主体，旧文案把「已入表但不计用户数」说成「没入表」，会再制造一次误判。

- **映射一直在，是「空占位」挡住了反写（更正上一轮「employee_id 没取回」的判断）**：
  `norm-ztna` 归一流会预置 `username: ""`，真实身份在 `employee_id`。
  `_apply_field_mapping` 原判断是 `platform_key in record`（键存在即跳过反写），
  于是几千条记录的 `username` 永远是空 → 采集器判全匿名 → `merge_records` 整条丢弃。
  更隐蔽的是字段契约按「键存在」统计，页面显示**字段齐全**，连黄条都不出——
  一次断流被伪装成「字段都给了，只是没人登录」。
  - 判据改为按**值**：平台字段已有有效值才跳过（不覆盖服务端标准字段），
    空串/`-`/null/none/n/a 视为没给，用映射值填入（`BLANK_VALUES` / `_blank()`）。
  - 同一处同时修复 `url` / `status_code` / `ua_raw` / `ua_class` / `display_name`：
    这些契约字段此前同样可能被空占位挡住，表现为时间线 URL 空、状态码恒 0、
    设备类型全 `other`——都是同一个原因，不必分开查。
  - 测试 +1（`test_mcp_client`：空串 / `-` / `None` / 缺键 四种形态均反写成功）。

- **身份字段缺失导致预聚合表长时间不涨（真断，不只是显示问题）**：上一版只把
  「全匿名」显示出来了，没让它落库。`merge_records` 对 `username is None` 仍是
  `continue`，于是身份缺失的访问日志整条消失，`lba_user_hourly` 从断点起再不增长，
  页面上与「没人登录」完全同形。三层修正：
  - `lba._record_username()` 按别名链兜底：`username` → `employee_id` →
    `employee_no` → `account` → 工号/姓名。真机 `employee_id` 是**消息级字段**，
    只有部分消息携带，只认一个键必然大面积丢。
  - `merge_records` 不再丢弃匿名记录，改为落 `(anonymous)` 占位主体：流量、IP、
    域名、时段全部保留，但 `users` 返回值排除它（用户数不虚高），设备台账也不建。
    代价是用户列表多一个 `(anonymous)` 条目——**有意可见**，按 src_ip 拆成假用户
    会让办公出口一个 NAT 虚增几十人。
  - `display_name`（工号/姓名）从 ZTNA 必填降为复核字段，`employee_name` 进
    `DEFAULT_OPTIONAL["ztna"]`：它同样只有部分消息携带，挂必填会让这条流永久
    `degraded`。`username` 仍留在必填——它是判定主体。
  - `scripts/deploy.sh` 追加一项不依赖构建时间的断言：进 api 容器 `import` 并检查
    `lba_collector.ANON_USER`，缺了就说明本地 tag 命中了旧层，退出码 1 并给出
    `--no-cache` 的处置命令。同镜像校验只能证明三个容器一样，证明不了是本次代码。
  - 这次修复**不自动回补断掉的时段**：水位已推进到「现在」，历史缺口需要把
    `lba_collect_state.watermark` 手工回退到断点前，见 `docs/lba-design.md` §17.4。
  - 测试 +8（`tests/test_lba_identity.py`）＋改写 1（匿名落表而非空表，761 passed）。

- **「上游没有日志」其实是「4,033 条全匿名」**：真机 `fetched=4033 users=0`、
  预聚合表停在 19 小时前，而页面给的是「该时段确实没有登录行为」。
  - 根因一：`merge_records` 把没有身份字段的记录**静默跳过**，`users` 只记了 0，
    于是「全匿名」与「解析失败」在日志与页面上完全同形。新增
    `lba_collect_state.last_anonymous`（幂等补列 + `init.sql`），采集器每轮统计；
    `last_message` 一并写 `anon=N`。
  - 根因二：`verdict` 把 `fetched>0 & users=0 & 有匿名` 归进 `parse_lost`，
    指错了排查方向。新增 `anonymous_only`（红）：直接点名「查 ZTNA 的
    `username` 映射（默认取 `employee_id`）」。部分匿名（未登录访问/健康检查）
    仍是 `ok`，不误报。
  - `scripts/deploy.sh` 第 5 步新增 **api / worker / beat 三容器同镜像** 校验：
    这次真机就是「api 升了、worker 没升」——api 读 `last_fetched`（旧 worker 从不
    写，恒为 0）判成 `upstream_empty`，于是把全匿名说成没人登录，且所有命令与
    健康检查全绿。不一致时脚本退出码 1 并给出 `--force-recreate worker beat`。
  - 测试 +3：全匿名判 `anonymous_only`、部分匿名仍 `ok`、`run_collect` 落库匿名
    条数与失败轮归零（753 passed）。

- **行为分析「24h 有数据、1h 完全空白」说不清是哪种 0**：页面只有
  `取回 0 条 · 数据跨度 - ~ -`，而它同时对应「采集停摆」「上游没日志」「拉到了没入表」
  三种成因，值班员只会读成「最近没人登录」。
  - `lba_collect_state` 新增 `last_fetched` / `last_users`（幂等补列），采集器每轮写入
    结构化条数；失败/跳过轮归零，避免用上一轮的数字解释新故障。
  - `collect_status()` 产出 `verdict`：`ok` / `upstream_empty`（真没日志）/
    `parse_lost`（拉到 0 用户入表）/ `stale`（超 15 分钟没跑）/ `error` / `skipped` /
    `unconfigured`。**`stale` 优先于 `last_status`**——0 条也写 ok，照 status 读会把
    「一小时没跑」显示成健康。
  - 概览 `window_desc.collect` 带精简判据（`light=True` 不数全表），页面在窗口为空或
    判据异常时给一句中文结论，正常有数据时不打扰。
  - 顺手纠正 `STORE_FRESH_AFTER` 的过时注释（「回落实时聚合」早在 2026-12-02 删除，
    现在 100% 只读本地表，不会自愈）。
- **升级完页面还显示旧提交号（一直是 `c4b4b74`）、构建时间停在 14:07**：
  两个独立成因，都会让「已升级」看起来像「没升级」。
  - **提交号是安装时写死的**：`.env` 的 `AEGIS_GIT_COMMIT` 只在 `install.sh` 安装那一次
    写入，`git pull` 不会让它变；compose 又原样把它送进 `build.args`，于是每次重建都把
    旧号重新烤进镜像与 `index.html`。页面上的「运行中的代码 / 界面构建」就是它的回声。
  - **构建时间被 docker 缓存冻住**：写时间的那层只有 `RUN date`，docker 感知不到时间
    变化，前一层（`COPY app` / `COPY src`）没变就整层命中缓存，时间永远停在首次构建。
  - 新增 **`scripts/deploy.sh`（`make deploy`）**：pull → 刷新 `.env` 构建戳 → 跑迁移 →
    `build api frontend` → `up -d` → **三处对齐自证**（磁盘 HEAD / api 报的 commit /
    界面构建戳 + 时间），不齐则退出码 1 并指出断在哪层。支持 `--no-pull`、
    `--skip-migrate`、`--port`、`--commit`（非 git 目录手工拷代码时显式给戳）。
  - `backend/Dockerfile` 增加 `ARG BUILD_TIME`，声明在 `COPY app` **之后**：参数变只让
    「写 `.build_time`」这一层失效，pip 与代码层照旧命中缓存；`frontend/Dockerfile` 把
    `GIT_COMMIT` / `BUILD_TIME` 两个 ARG 从文件顶部移到 `npm run build` 之前——留在顶部
    会让每次升级都重装一遍 `node_modules`。构建日志里会打印本次构建戳。
  - `docker-compose.yml` 给 api 传 `BUILD_TIME`；`install.sh` 首次安装也写
    `AEGIS_BUILD_TIME`（并 export，保证紧随其后的 `up -d --build` 用得上）。
  - 系统设置「有新版」时给的升级命令，从五行 `sed` 换成一行 `bash scripts/deploy.sh`
    ——手动抄命令正是这个坑最初被踩的地方。
  - `scripts/diagnose_ui.sh` 新增第 0 节：把 `.env` 的构建戳与磁盘 `HEAD` 并排摆出来，
    不一致就直接指到 `deploy.sh`；结论清单补「时间不更新 = 缓存了时间层」。
  - 文档：`docs/install.md` 10.4 先刷新构建戳（含反面说明）、新增 10.7 一条命令升级、
    §11 构建戳来源、§12.2「为什么一直是同一个号」（界面与后端同源，黄条不会亮，只有
    磁盘 HEAD 是外部参照）。

### 新增
- **候选 IP 可点开「该 IP 历史判定」**（用户问「历史的候选 IP 如何看」）：候选取的是
  每轮独立落库，24h 近 288 轮，逐轮点历史批次既翻不动，也看不出「连续 20 轮都是
  24h 内已标记」这种模式。
  - 新接口 `GET /api/v1/patrols/ip/{ip}/history?hours=24&limit=300`：按 IP 聚合
    `timeline[]`（每轮时间/批次/判定/原因/命中数/命中规则）、`decisions[]`（判定分布）、
    `bans[]`（黑名单流水，逐次下发不合并）、`runs_in_window`、`currently_blocked`、
    `dry_run_only`。
  - 页面：候选表（含批次详情抽屉里的候选表）IP 改为可点（虚线下划线），打开抽屉
    「该 IP 历史判定」。判定标签可直接点来筛选轮次；黑名单状态在 `expire_at` 已过时
    显示「已过期」而非「已下发」。
  - 顶部一句话先给结论，顺序为「巡检没跑 > 白名单 > 当前在封 > dry-run 只读 > 真漏封」
    ——`rounds=0` 的两种成因（没跑 / 跑了没命中）必须分开，否则「系统停了」会被读成
    「平安无事」。
  - 测试：`test_patrol_ip_history.py` 7 条（窗口裁剪与 IP 隔离、判定分布与时间线排序、
    从未命中但跑过、`currently_blocked` 按到期时间、白名单标记、`limit` 截断、空 IP），
    738 passed；前端 vite build 通过。

- **执行日志可自证：扫描量的口径、原料门槛、上限截断都摊开写**（用户实测反馈
  「扫 3 条 / 1 条 / 4 条，为何这么少」——这类问题应该能自己验证，不必来问）：
  - **URL 规则扫描量拆开**：新增 `summary.scan.with_url_alert`（告警类带 URL），
    `RULE_SCOPE` 的六条 URL 规则改用该作用域。原先 `with_url` 把访问类（ZTNA 全量
    日志）一起计，实测出现「六条 URL 规则扫 1,638 命中 0」——那 1,638 条全是访问类，
    一条都没进过 URL 规则，看着却像全站路径都干净。
  - **「原料不足」第三种状态**：`rule_scan` 每行补 `floor / floor_text / short`。
    扫到了但条数低于门槛（如同源 ≥50 条、≥5 次 REJECT、≥10 次爆破），命中 0 是
    算术必然。页面在命中列标「原料不足」+「实际 / 门槛」，不再和「日志干净」混读。
  - **流水新增口径自检**：判定完成行带窗口长度与「带 URL（告警/访问）」；随后
    单独一行点名本轮原料未达门槛的规则，并写明「命中 0 属预期」。
  - **窗口 / 上限 / 截断落库**：`scan.window_seconds / per_stream_limit /
    streams_truncated`。页面芯片显示「窗口 N 分钟 · 每流上限 N 条」，打满上限的流
    其规则行标「上限截断」并标底色，流水再报一行。
  - **规则说明补「扫描对象」列**：`rule_meta` 增加 `scope`，弹层直接显示每条规则
    读的是 IPS 流 / WAF 流 / 带 URL 的告警类 / 访问类 / 24h 留痕 IP——五条 WAF 规则
    共用同一批数据这件事，不再需要口头解释。
  - 测试：`test_patrol_trace.py` 增 4 条（访问类带 URL 不计入 URL 规则、原料不足
    标记、单流上限截断、规则说明作用域），731 passed。

- **巡检执行日志：这轮到底扫了什么、每条规则扫了多少条**（页面点标题才展开）：
  - `patrol_run.steps`（JSON，幂等补列）：按顺序记每一步——开始（触发人 / 窗口 / 重叠）、
    配置（数据源数 / 模式 / 上限 / 阈值）、每条流（取回条数 / 耗时 / 截断 / 失败原因）、
    区间裁剪（多少条落在重叠段）、判定（规则数 / 送入条数 / 分流 / 跳过原因）、
    逐条命中、闸门、通知、完成。
  - `summary.rule_scan`：**每条规则**（18 条 IP + 4 条账号）本轮 `scanned / unit / hits`，
    作用域由 `RULE_SCOPE` 映射（IPS 流 / WAF 流 / 告警类 / 带 URL 的告警类 / 访问类 /
    24h 留痕 IP）。**「未扫到」= `scanned 0`**，一眼分清「没取到 url 列」和「日志干净」。
  - `summary.scan`：`records / alert / access / with_url / streams / skipped`，
    把「拉了 3000 条只判了 40 条」拆开——无源 IP / 私网代理 / 非公网 / 白名单分别计数。
  - **进度可见**：`patrol_run` 开局以 `status=running` 提前落库，每阶段追加流水再提交；
    页面点「立即巡检」后另开 0.9s 轮询 `/patrols/latest`，能看到正在取哪条流，
    POST 返回即停。`running` 是唯一非终态，正常结束回 `ok`，异常由兜底改写为 `failed`
    并在流水末行写明炸在哪（不再永久停在 running）。
  - 页面：统计卡下方「执行日志」（折叠）——上半规则扫描表（命中排前），下半终端风格
    流水（运行中自动滚到底）；手动巡检自动展开。列表接口不返回 `steps`，详情/latest 带。
  - 测试：新增 `test_patrol_trace.py`（流水顺序与阶段、规则作用域计数、URL 规则未扫到、
    跳过原因拆分、异常兜底为 failed、详情带流水而列表不带），727 passed。

- **日志巡检从「只有规则名」做到「能给人判断」**（P0–P3 一次落地）：
  - **规则说明可查**：`rules_payload` 每条规则带 `weight / desc / threshold`，
    页面标签悬停解释、卡片右上「规则说明」弹层（数据来自 `GET /patrols/rules`，
    前端不复刻字典，规则改了页面不会滞后）。
  - **证据可展开**：候选与账号行可展开，按规则列出「凭什么命中」——具体路径、
    载荷片段、XFF 原值、账号列表；`patrol_candidate` 补 `samples / evidence` 两列
    （幂等补列），历史批次详情同样能看到，不再只有 `summary.top_ips`。
  - **URL 攻击载荷规则 `web_attack_payload`**：新增 `services/url_payload.py`，
    判参数里的 SQL 注入 / XSS / 命令执行 / 穿越 / SSRF / 反序列化载荷。与扫描规则
    相反——**单条即判**（`union select` 没有正常业务解释），必须两次解码（`%253Cscript`、
    `/**/`），且必须拼 `query` 列（WAF 的 `r_url` 常只有路径，只判 `url` 会永远空转）。
    误报护栏：`select` 单独出现、单个 `../`、外链跳转、短 URL 都不判。
  - **通知（告警页 + 飞书）**：巡检结束若有待处置 IP，写一条汇总告警
    （`source_system=patrol`，`raw_payload` 带证据，详情页摊成表），并按配置推飞书
    卡片；`ioc_candidates` 刻意留空避免二次封禁。Webhook 只回尾号，失败写进
    `summary.notify` 不影响 `run.status`。默认关闭，阈值与「最多列出」可配。
  - 测试：新增 `test_url_payload.py` / `test_patrol_evidence.py` /
    `test_patrol_notify.py` / `test_patrol_api.py` / `test_patrol_url_fields.py`，
    710 passed。

### 修复
- **「规则说明」弹层打开一片空白**（页签标题在、下面什么都没有）：
  `el-tabs` 用了 Element **UI** 的 `default-active="ip"`，而 Element **Plus**
  只认 `v-model` / `default-value`。属性被当成普通 HTML attribute 丢掉，
  内部 `currentName` 从 `"0"` 起步，页签 name 是 `ip` / `account`，两边永远
  对不上 → 两个 `el-tab-pane` 都被 `v-show` 隐藏（DOM 实测：两页 `display:none`）。
  改为 `v-model="ruleTab"`（初值 `ip`），打开即显示 18 条 IP 规则。
  同时补上「加载中 / 空 / 失败」三种可见状态：页签标题带条数（`IP 维度 · 18`），
  失败时弹层里显示错误行 + 「重新加载」按钮，不再用一片空白代替报错；
  每次打开都重拉清单（门槛数字跟着巡检设置变，缓存住会显示过期的 3/4/3/8）。

### 变更
- **`ips_observed` 判定口径收紧：不再「有告警就判未阻断」**（真实数据反馈）：
  IPS 本身有误报（过期签名、策略放宽、正文里碰巧像攻击的字符），凭一条
  `action=observe` 就列进候选，第一屏全是噪音，真该封的多点攻击反而被挤下去。
  新口径要求**至少一个维度铺开**才判：≥3 个目标 IP（横向/网段扫描）、
  ≥4 个目标端口（端口扫描）、≥3 个目标域名（多站点探测）、同窗口 ≥8 条
  （高频持续）——四者取「或」，因为攻击形状本来就不同。都不达标就一条规则都不记，
  候选不产生（跨窗留痕照旧，慢速累计还能把它捞回来）。证据首行直接写达标维度
  （如「多端口：4 个 · 22, 80, 443, 3389」），值班员一眼看到「凭什么封」。
  配套：IPS 默认复核字段补 `dst_domain`，`dst_domain` 进 `OPTIONAL_PRIORITY`
  第 ② 档（行为判定），否则多域名维度永远判不出来。
- **口径收紧不是「看不见」**：巡检摘要新增 `shape_observe` 诊断
  （`records / ips / judged / near_miss`，先只覆盖 IPS，WAF 随后一并纳入），
  候选表上方多一行「IPS 未阻断 N 条 / M 个源 IP，K 个因铺开达标」，悬停列出未达标
  IP 的「条数 · 目标 · 端口 · 域名」。否则口径收紧后页面只剩一个「候选 0」，
  人分不清是没攻击还是阈值定高了。
  增补测试：`test_single_ips_alert_is_not_a_candidate` /
  `test_ips_observe_triggers_on_any_spread_dimension`（四维参数化）/
  `test_ips_observe_below_every_threshold_is_silent` / `test_ips_diag_tells_why_nothing_hit`。
- **`waf_observed` 同步收成「多点/高频」口径 + 两项阈值都做成页面配置**：
  WAF 的「放行/仅记录」与 IPS 同属误报密集区，单条 pass 也常在正常业务或误判上，
  继续单条即判等于把噪音从 IPS 挪到 WAF。现在两条规则共用同一套形状判定
  （目标 IP / 端口 / 域名 / 同窗条数，任一达标），采集在循环内、判定在循环后，
  闭环逻辑抽成 `_collect_shape` / `_settle_shape` + `SHAPE_FIELDS` 一张表（漏一个
  属性名就是静默失效，三处共用可避免）。
  - **阈值页面可配**：`patrol_setting.thresholds = {规则: {targets,ports,domains,hits}}`
    （JSON 列，幂等补列），页面「巡检设置 → 判定阈值」两行四列，默认 3/4/3/8；
    越界/0 值回默认（阈值变 0 会让规则「全判」，比配错更危险）。
    `DEFAULT_THRESHOLDS`（`patrol_settings.py`）是唯一出厂默认，判定与文案共用。
  - **规则说明跟着配置走**：`GET /patrols/rules` 与候选证据的 `threshold` 文案取生效值；
    阈值挂在候选上，告警 / 飞书 / 落库四处不再各传一份，避免出现「页面 7、告警里 3」。
  - 诊断升级为 `summary.shape_observe = {ips_observed|waf_observed: {name, records,
    ips, judged, near_miss}}`，候选表上方并列显示两条规则的「看到多少 / 达标几个」，
    悬停看未达标明细；WAF 默认复核字段补 `dst_domain`（多域名维度的唯一来源）。
  - 测试：新增「单条 WAF 放行不进候选」「阈值由配置驱动」「配置往返 + 规则说明取生效值」
    「越界/0 值回默认且不冲掉前次保存」；旧用例里依赖单条 WAF 产生候选的地方改成
    5 次 REJECT 或 8 条放行（保留各自原意）。721 passed。

### 新增（续）
- **`webshell_access`：WebShell 文件名单条即判**（第 18 条 IP 规则）：请求
  `shell.php` / `cmd.jsp` / `c99.php` / 根目录 `1.php` 这类后门文件名，一条就进候选。
  原先只在 `script` 类别里参与「多向量扫描」，单条命中等于看见了也不报。
  精度分两档：特征名任意目录都算，极短泛名（`1.php` / `x.php`）只认站点根；
  刻意排除 `conn.php` / `upload.php` / `upfile.php` / `system.php` 这些业务文件名。
  证据给「文件名 · 完整路径」，看得出是根目录被扫还是上传目录已落文件。

### 已知缺口
- **WAF 上的参数级载荷判不了**（2026-12-13 现场确认）：这台 WAF 的 `r_url` 只有
  路径、不含 `?参数`，也没有参数列可取。于是 `web_attack_payload` 在 WAF 流上只能
  看到路径级特征（`/../..`、`/shell.php` 之类），参数里的注入 / XSS 依赖设备自己的
  规则名（`r_protextion_name`）——「设备认出来并放行」的场景平台无感。用户确认
  「可以漏」，故不做从路径猜参数的近似推断（只会造误报）。补法：设备开放参数列后
  映射到 `query`，或改从带完整请求行的日志源取 `url`。
- **URL 载荷规则在真机上「要了列、读不到」**（同一条链路的第三次静默失效）：
  复核字段默认清单里有 `query`，所以 Graylog 会返回这一列；但
  `FIELD_ALIASES["query"]` 当初把裸 `query` 排除了（怕与巡检自身的检索参数同名）。
  结果是最常见的列名反而不判——实测同一份记录，`query` 带 `' or '1'='1` 时规则毫无
  反应，改叫 `uri_query` 才命中。`method` 同病（请求了但别名池不认）。
  修法：两者收进别名**末位**（设备真名优先，泛名兜底），并把「请求列名 ⊆ 可读别名」
  做成断言（`test_requested_columns_are_readable`），下次再加复核字段漏接直接红。
- **扫描归类与强特征只吃路径、不吃参数**：注释写着「路径 + query 一起归类」，代码
  传的却只有 `url_value`。于是 `/index.php?s=/index/\think\app` 这类探针两头都漏
  （路径正常、参数才是攻击）。现在三处统一用 `url_payload.join_url(url, query)`。
- **IPS / 态感不请求 URL 列**：载荷规则在这两条流上无条件空转。`url` 加进默认复核
  字段（列名不同时在字段映射里指过来），设备没这列就只是少一条线索。
- **值映射保存后消失（真根因）**：`LogSourceUpdate` 入参模型里没有 `value_mapping`，
  pydantic 默认忽略未声明字段 —— 页面填完点保存拿到 200，库里一个键都没写，
  抽屉重开一片空白、列表「映射」列永远是 0。`ip_whitelist` 同病（PUT 也不接收），
  探针白名单一直只活在前端。两个字段补进 schema。
  这类「页面能填、接口收不到、库里没有」的三段静默失效，单侧测试永远看不出来：
  新增 `tests/test_log_sources_api.py` 做 JSON 往返，并加一条
  `UPDATABLE ⊆ LogSourceUpdate.model_fields` 的对齐断言，下次漏字段直接红。
- **值映射「配了不生效」**：`value_mapping` 是 `{字段: {原始值: 标准词}}` 两层结构，
  边界采集却把整份结构直接递给 `normalize_action`，`.get("1")` 永远落空 —— 绿盟 IPS
  配了 `1→observe / 3→block`，边界页动作三分仍然全落「未知」。巡检侧自己取了
  `.get("action")` 所以是对的，两边表现不一致、极难察觉。
  修法：新增 `edge_collector.action_map_of(stream)` 显式拆层，归一链路参数改名
  `value_map → action_map`（名字就说明是一层）。测试补两条，其中一条专门断言
  「整份两层结构直传会落 unknown」作为防回退护栏。
  **修复只对新增采集生效，历史 `ip_detail` 里的动作桶不会回填**；要重算需清空
  `edge_event_hourly` 与 `edge_collect_state.watermark` 后重采。

### 新增
- **数据源列表新增「映射」列**：此前 `field_mapping` / `value_mapping` 只在编辑抽屉里
  可见，非管理员连抽屉都点不开，保存后等于「配了就看不见」。现在列表上直接显示
  字段映射条数 / 值映射条数，悬停展开明细（`action ← act`、`1→observe、3→block`）；
  存在不生效的组时整列标橙。值映射的字段下拉收窄为 `action`——采集与巡检只读
  `value_mapping["action"]`，配在 `waf_action` / `severity` 名下不会生效，抽屉里
  同步红字警告（设备列名叫 `waf_action` 时，先在字段映射里指到 `action`）。
  「+ 添加字段」默认带 `action`；保存前自查「填了原始值但字段/标准值为空」的行，
  这类行会被当非法项丢弃——静默丢一条比报错更难查。

### 变更
- **边界分析取消「严重级别分布」**：IPS / WAF / 态感三个分析页不再画该图，KPI 同步
  去掉「级别分类数」，图表区改为「动作分类（10）+ 事件趋势（14）」同排。
  依据是真机实测——`severity` 在绿盟 IPS 与 WAF 两源都是 0/20（设备用 `-` 占位），
  该字段本身也不是契约必填；画出来只会是空图或清一色 `unknown`，让人误以为
  「攻击都不严重」。级别该由设备自己表达，平台不猜。
  采集侧同步停写 `severities`（列保留，老库不动）；事件去重键仍按老字符串计算
  （级别取常量 `unknown`），升级重叠窗口不会把老记录当成新事件再计一次。

### 新增
- **集团安全日志标准 v1.1 对齐：补 14 个字段，为关联分析打底**。按《集团安全日志
  标准字段表 v1.1》逐字段核过 47 项（检测类 D1–D26 / 访问类 A1–A21），补齐我们真缺的
  那一部分——**字段名由别名吸收，契约名不动**（改 `ts → event_time` 会牵动判定、
  封禁、跨窗累计、前端与二十多个测试，收益为零）：
  - **关联必需**：`session_id`（含 `request_id`/`flow_id`/`trace_id`）、`auth_result`、
    `outcome`、`direction`、`rule_id`；
  - **行为判定**：`src_port`、`protocol`、`app_protocol`、`in_bytes`；
  - **查证**：`duration`、`device_id`、`site_id`、`client_type`、`assigned_ip`、
    `resource`、`user_id`、`user_type`、`threat_type`。
- **32 列预算改为按优先级排队**（`OPTIONAL_PRIORITY`：关联必需 → 行为判定 → 查证）。
  之前按页面勾选顺序取列，预算满时丢哪一列由点击顺序决定；现在先丢查证字段，
  `session_id` 这类关联主键不会被 `content_type` 挤掉。
- **`1.2.3.4:5678` 形式的源 IP 在归一阶段拆成 IP + `src_port`**。带端口的 IP 会让
  同一个 IP 的每条日志变成不同候选（去重失效、Top 榜被端口拆散），下发封禁时被
  `validate_ioc` 拒——整条链路静默失效。设备已单列端口时不覆盖，IPv6 不动。
- **攻击分类采信设备直给的 `attack_type`/`rule_category`**：`edge_collector` 原来只读
  `record["threat_type"]`，设备叫别的名字就一律落「其他」。
- **边界分析 Top 源 IP：从「只有次数」到「打哪、拦没拦住、什么攻击」**。
  原先只有 `IP + 事件数`，同一个 IP 打 300 次，是在扫目录、在打注入、还是已经被
  WAF 拦了 300 次上传，处置结论完全不同。现在每个 Top IP 带三项：
  - **目标 IP**（`dst_ips`，取契约 `dst_ip`，降序留 3 个）；
  - **动作**（`actions`，经 `value_mapping`/关键词折算后分四类：封禁 / 拦截 /
    通过 / 仅记录）——「仅记录」**不并进「通过」**，否则「放行」看起来比实际更多；
  - **攻击分类**（`categories`，规则名/`threat_type`/URL 归到受控词表
    `sqli/xss/webshell/c2/bruteforce/scan/exploit/other`，悬停看原始规则名）。

  三个维度在采集侧就按小时桶累加（新增 `ip_detail` 列，键名压到一个字母塞进一行，
  只给计数最高的前 200 个 IP 记明细），读数侧只合并榜单里的 IP，30 天窗口仍秒开。
  明细是**展示用粗分类**：设备给了契约 `threat_type` 就采信，否则按关键词匹配，
  ASCII 走词边界（`Threat Detected` 不许命中 `rat`），命不中落 `other`，不猜。
  没有明细时页面显示「—」，**不拿总次数冒充明细**。
  ⚠️ 新列不回填历史桶：升级后先跑一个采集周期（≤5 分钟）才有明细。

### 变更
- 各源默认复核字段按用途重组（IPS 要方向与协议、WAF 要会话与请求 ID、零信任要
  认证结果与分配地址、态感要外联方向）；新增字段在数据源页可直接勾选。
- 补齐 `docs/log-source-spec.md` §3.3/§3.4 的契约字段（`src_port`/`proto`/`rule_id`
  早有文档、代码直到本轮才认），新增 §3.4.1 关联字段优先级说明。
- 新增 `docs/log-standard-align.md`：集团标准对齐矩阵、取舍规则（Graylog 留原文与
  全量告警、平台只取判定与关联字段）、R-1…R-7 / S1–S7 现状映射与排期。
- **复核字段（`optional_fields`）：设备到底给不给这一列，先在页面上看清**。
  Graylog 指定 `fields` 后只回请求过的列，于是「设备没有」和「我们没要」在
  平台上一模一样，很容易拿不存在的字段写出永远不触发的规则。现在每个源多一组
  **只请求、不算契约**的字段：状态码、请求方法、查询串、目标 IP/端口、响应字节、
  内容类型；缺失不计入缺失率，不影响健康度，只在「试取数据」里报「N 条里有值」。
  必填 → 时间列 → 来源列 → 复核字段，30 列预算按这个顺序分配，避免加字段把
  `timestamp` 挤掉（那是时间窗静默失效的来源）。
- **「试取数据」给出映射前的真实列名**（`fields_present`）。配字段映射不再靠猜
  （设备把查询串叫 `r_args` 还是 `uri_query`），同时列出复核字段的填充条数。
- **`ua_family` 派生字段**：从 `ua_raw` 现算 `browser / curl / python / go / sdk /
  scanner / headless / other`。原先把 `ua_class` 映射到真机布尔列 `ua_is_pc`，
  只剩「是不是 PC」，分不出 `curl` 与 `sqlmap`；现算不依赖厂商映射，老配置免迁移。

### 修复
- **「日志性质」改不动**：页面下拉一直在传 `log_nature`，但 schema 与
  `log_sources.UPDATABLE` 都没接，保存成功却什么都没变。已接入，并加契约测试钉住
  「页面传的字段后端必须能接」。

### 新增
- **主密钥可在页面生成，写完立即生效**。「系统 → 运行配置」顶部黄条新增
  「生成主密钥」：后端生成 64 位十六进制随机数写入独立命名卷
  （`aegis-secrets` → `/app/secrets/master.key`），不需要登服务器改 `.env`、
  不需要重启。之所以能热生效：环境变量在进程启动时被读走，而密钥文件是
  **每次调用现读**；三个后端容器挂同一个卷，一起看到。
  - 优先级仍是「环境变量 > 文件」：`.env` 里有 `AEGIS_MASTER_KEY` 时页面不给
    按钮，只提示去改 `.env`——否则点了会写进一个永不被读取的文件，又是一次
    「操作成功但没变化」。
  - 已有加密凭据时更换主密钥必须二次确认，弹窗写明「N 条凭据将作废」；
    接口侧同样拦（`rotate` 未置位则 400），不靠前端自觉。
  - 审计只记「生成了一次 / 来源 / 影响条数」，**不记密钥本身**。
  - 主密钥仍不入库：文件在 `aegis-secrets` 卷，与 `mysql-data` 分开。
    注意 `docker compose down -v` 会连它一起删。
- 新增 `AEGIS_MASTER_KEY_FILE`（默认 `/app/secrets/master.key`）；
  `GET /system/config` 多返回 `master_key_source` / `master_key_file` /
  `encrypted_count`；新接口 `POST /system/master-key`。

## [1.1.0] - 2026-12-09

自 `v1.0.0`（2026-11-03）以来的累积发布，共 168 条变更。本版的主线只有一条：**能自证**——
部署到底生效没有、日志到底进没进来、功能到底新不新，原来靠感觉，现在都能拿两个值对上。

### 本版要点

- **部署可自证**：`/api/healthz` 与「系统 → 运行状态」给出**运行中的代码**（进程启动时
  加载的 commit）、进程启动时间/已运行时长、**界面构建戳**；三者不一致直接弹黄条，不必再
  靠「感觉没生效」去猜。
- **三流覆盖按真实投递判定**：改成按巡检每轮从 Graylog 实抓的条数判，不再拿 IOC 数冒充
  日志量；四态（未启用/未配置/报错/无日志）+ 认不出类型的流单列，不再静默丢弃。
- **「检查更新」按提交判定**：比远端分支 head 与正在跑的 commit，落后就列出多出来的提交、
  给出含「刷新 `.env` 构建戳」的升级命令；新增 `AEGIS_UPDATE_BRANCH`。比版本号的那版
  永远只会说「已是最新」。
- **AI 接口可测**：配置页「测试连接」——固定 `pong` 握手、可测未保存的端点、十类失败各有
  归因，测通再存。
- **界面不再被缓存骗**：`index.html` 改为 `no-store`（入口每次回源）+ hash 资源
  `immutable`，并新增 `scripts/diagnose_ui.sh` 五层定位「build 了还是旧界面」。
- **巡检报告带生成版本**（`1.1.0 · <commit>`）：历史报告没有这个标记时显示「旧版本生成」，
  判定口径变了不会被当成现状。

以下为完整条目（按时间倒序，`###` 小节省略日期）。

### 修复
- **「检查更新」改按提交判定，不再比版本号**。原来只打 `releases/latest` 比较
  `__version__` 与最新 Release 的 `vX.Y.Z`：本项目用 `git pull` 升级、从不发 Release，
  版本号长期停在 `1.0.0`，于是从 11-04 到 12-09 几十个提交它一次都没红过——一个永远
  绿的灯比没有灯更糟。现在打 `commits?sha=<分支>` 拿远端 head，与你**正在跑的**
  `AEGIS_GIT_COMMIT` 比对：落后就报「远端多了 N 个提交」并列出这几条提交标题，给出
  含「刷新 `.env` 构建戳」的升级命令；落后超过 30 条或历史被重写时只报「至少 N 条」，
  不编精确数字；构建没有提交号（`unknown`）时直接说「无法比对」，不再含糊报「最新」。
  新增 `AEGIS_UPDATE_BRANCH`（默认 `main`，页面「运行配置 → 版本更新」可改）。
- **前端缓存策略：`index.html` 每次回源**。原来 `index.html` 没有发任何 `Cache-Control`，
  浏览器按启发式缓存它几分钟到几天；里面引用的 hash 资源又带 `immutable` 7 天，连请求
  都不发。旧 HTML + 旧 JS 一起从缓存里完整渲染，表现就是「build 了还是旧界面」——
  反复出现、每次都要清缓存。现在入口 `Cache-Control: no-store, must-revalidate`，
  hash 资源保持 `immutable`（入口回源 + 资源永久缓存的正确组合）。升级后需强刷一次。
- **界面构建戳**：构建时把 commit 与构建时间写进 bundle 与 `index.html` 的
  `<meta name="aegis-ui-build">`，「系统 → 运行状态」新增「界面构建」一格，与后端
  「运行中的代码」并排；两者不一致直接弹黄条。前端镜像里没有 `.git`，这是唯一能证明
  「浏览器里跑的是哪一次构建」的东西——原先侧边栏显示的是后端 commit，反而误导。
- **`.env` 的 `AEGIS_GIT_COMMIT` 会过期**：它是 `install.sh` 安装时写死的，`git pull`
  之后不会自己更新，页面于是继续显示旧提交号，「看着像没升级」。升级命令与文档都补上
  了刷新这一步。
- **`scripts/diagnose_ui.sh`**：一次列出「磁盘代码 → 镜像产物 → 容器文件 → 服务端返回
  → 浏览器」五层证据，直接指出断在哪一环，不用再靠猜。

### 新增
- **部署是否生效，一眼可见**：把「我明明更新了，怎么没变」变成可核对的两个值。
  `/api/healthz` 与「系统 → 运行状态」给出**运行中的代码**（进程启动时加载的
  commit）与**进程启动时间/已运行时长**；「版本与升级」再加一格**磁盘上的最新代码**。
  两者不一致时直接弹黄条「代码已更新，但服务还在跑旧版本」，并列出两个 commit——
  多数时候「bug 没修好」只是 api 没重启。容器内无 `.git` 时两边都是 `unknown`，
  不会误报。
- **巡检报告带生成版本**：报告标题旁标 `1.0.0 · a398d0d`；旧报告没有这个标记时
  显示「旧版本生成」，提示用当前版本重跑——历史报告混着看不会把旧结论当现状。
- **三流覆盖：未归入三流的流单列出来**。以前一条流只要 `source_code` 与名字都认
  不出类型就被静默丢弃，页面只剩「某路 24 小时无记录」，日志明明在进。现在这类流
  记进 `unmapped`，结论写成「有日志在进：接入日志（4,200条日志，当前类型 未知）」，
  建议直接指向「数据源」页把类型改对；`NTA` 等本就非三流的源不进这个名单。

### 修复
- **一路源拆成多条巡检流时被误判「无记录」**：早期实现用「最后一条流的状态」覆盖
  整路，一条流禁用就能把另一条在读的盖掉。改为按流转状态聚合——**任一条读到日志
  就是通的**，全部禁用才算禁用；缺失原因也按聚合结果给出。
- **来源识别先认类型再认名字**：`source_code` 是用户在数据源页选的类型，属权威；
  名字只作兜底。关键词表与数据源页的配置建议共用一份（`SOURCE_HINTS`），避免两处
  口径漂移；同时像两路的名字（如「WAF-零信任边界」）退一步只认核心名，仍不唯一
  则判「未识别」而不是猜。
- `_core_source` 归不上时不再直接丢弃流，页面能回答「到底哪条流在跑、跑出多少条」
  （`items[].patrol_streams`，逐条流的取数量与跳过/报错原因）。

- **AI 接口「测试连接」**（系统 → 运行配置 → AI 与回调凭据）：一键验证地址通、
  密钥认、模型在。可测**页面上还没保存**的地址/密钥（通了再存，不必先落一个可能是
  错的配置）；失败不是抛一个 `HTTP 401` 了事，而是翻成「原因 + 下一步」——401/403/
  404/429/400/5xx、超时、DNS、端口拒绝、证书、协议不匹配各有对应处置，原始错误折叠
  展示。测试只发固定握手语、不带任何业务数据，因此不受外发档位限制（档位为「不外发」
  时也能测，页面提示「测通也不会被调用」）；每次测试写 `ai_call_log`
  （`purpose=connectivity_test`）与审计 `AI_CONNECTION_TEST`，只记成败/模型/耗时，
  密钥不进审计、响应只回尾号、地址回显剥掉 query。
  接口 `POST /system/config/ai/test`，实现 `ai.guard.probe()` + `client.Endpoint`。
- **运行配置页面**（系统 → 运行配置）：把原先只能改 `.env` 重启的二十来项搬到
  页面，覆盖 AI 接入凭据、Graylog 回调密钥、封禁口径、告警去重、三类保留期、
  版本更新与需重启的高级项。保存即生效（标 `restart` 的项除外）；密钥类用
  AES-256-GCM 加密落库、接口只回尾号，审计只记改了哪几个 key 不记值。
- **配置加密信封**（`services/crypto.py`）：主密钥仅从 `AEGIS_MASTER_KEY` 读，
  缺失时**拒绝保存密钥而不是退回明文**；信封带 `enc:v1:` 前缀，兼容历史明文行
  与将来的主密钥轮换。
- **运行期配置镜像**（`app/runtime.py`）：在 frozen 的 `settings` 之上叠一层
  可写视图，业务代码读 `runtime.xxx`；API 保存后立即生效，worker/Celery 靠
  每任务前的 5 秒 TTL 刷新。新配置项只需在 `SPECS` 加一行，不再写接口。
- `.env.example` 与 `install.sh` 增加 `AEGIS_MASTER_KEY`（安装脚本自动生成，
  老部署重跑脚本会补齐缺失项，不覆盖已有值）。
- 文档 `docs/configuration.md`：能改/不能改的边界、主密钥三条边界、生效时机、
  扩展姿势与排障表。
- **「AI 接入」页面**（`/ai`，菜单 AI 分析 → AI 接入）：只读展示接入状态、当前档位、
  24h 调用分布与字符量、外发字段范围、最近外发记录（含被拦截项）；配套只读接口
  `GET /ai/status`、`GET /ai/calls`，权限沿用 `inspection:read`，密钥不回传。
- **AI 外发边界层**（`services/ai/`）：接任何 OpenAI 兼容接口（豆包/方舟、OpenAI）
  统一走 `guard.send()`，三档字段白名单（A 可直接发 / B 脱敏后发 / C 永不出网），
  出网前敏感模式复检命中即拒发，每次调用落 `ai_call_log` 审计。
- `AI_EXTERNAL_LEVEL`（none/summary/feature）与 `AI_REDACT_SALT` 配置项。
- 文档 `docs/ai-data-boundary.md`：字段分级表、场景清单、合规口径、扩展姿势。

### 变更
- 巡检 AI 总结从「直连 urllib」改为走统一出口，摘要先 `scrub_text` 清洗
  （「白名单风险」项带 `192.168.0.0/16`，不清洗会永久被复检拦下）。

### 修复：三流覆盖误报「ZTNA 24 小时无记录」（2026-12-09）
- 现象：日志巡检报「2 路在投递（WAF 58 条、IPS 17 条），但 ZTNA 24 小时无记录」，
  实际零信任日志一直在进 Graylog
- 根因：覆盖判定按 `ioc_indicator.source_type` 统计。那张表记的是「生成了可处置
  指标」，而零信任是访问类日志（`log_nature=access`）、按账号研判、从不建 IOC，
  于是每天固定误报一次；IPS/WAF 的「58 条」同理是封禁流水，不是日志量
- 判定改以**巡检实际抓取量**为准（`patrol_run.summary.streams[].fetched`）：
  日志侧有证据时只看日志；某一路没有巡检证据时（未配 MCP / 巡检没跑）才退回
  指标记录，并在 `basis=ioc` 里如实标出，不让「没配巡检」冒充「日志断了」
- 缺失原因拆成四种并分别给建议：巡检流已禁用 / 未配置 stream_id·query /
  取数报错 / 巡检在跑但一条没取到。原来一律说「无记录」，四种处置完全不同
- 页面 chip 改显示日志条数（`1.3万条日志`），无日志的源压暗 + 悬停给原因；
  结论行改用日志条数，KPI「数据源覆盖」随之为 3/3
- 新增 `tests/test_source_coverage.py`（15 例）：ZTNA 有日志零 IOC 算覆盖、
  四种缺失分开说、无巡检证据时的回退、中途启停以最近一轮为准

### 修复：封前日志被误判「封禁未生效」，理由里时间差 8 小时（2026-12-07）
- 现象：明细里「封禁下发 06:25:44」而处置理由写「WAF 封禁（12-06 22:25）」；间隔显示「封后 0 分钟」，实际日志是 06:25:36，比封禁早 8 秒
- 根因一：判定只看 `hits >= 阈值`，没看日志是否在封禁**之后**。告警先到、封禁后到，窗口里必然有几条封前日志，于是每一条正常封禁都会在下一轮被判「未生效」
- 根因二：理由里的时间是 UTC 钟面（`strftime` 直接格式化），旁边的列是 UTC+Z 由前端转本地，同一行出现两个差 8 小时的时间
- 判定加必要条件 `last_seen > banned_at`：封前记录改判 `skipped_existing`（理由写明"封前记录"）；`last_seen` 缺失时保守上报
- 理由不再嵌时间，时间只走独立列；`ban_layers` 展示文本用结构化字段重建，历史记录的旧文本也不会再出现两个钟面
- 间隔改**秒级** `after_ban_seconds`：封禁与日志常只差几秒，取整到分钟会变成 0 还丢符号；前端显示「封前 8 秒 / 封后 40 秒 / 封后 3 分钟」
- 478 测试通过（新增：封前日志判已封、封后日志判未生效、秒级间隔）

### 修复：首页「封禁未生效」的裸数字引起误读（2026-12-07）
- 现象：首页显示 `1.2.3.x（3）`，用户去黑名单列表只看到 1 条记录，以为系统算错
- 原因：括号里的 3 是**日志命中条数**（该轮窗口内又产生 3 条日志），不是封禁次数；黑名单 1 条是**封禁下发 1 次**。三个维度混在一个裸数字里
- 首页预览改为带标签：`{ip}（黑名单 1 条 · 24h 命中 12 条 · 3 轮）`，分别对应黑名单列表、日志命中、巡检轮数
- `ineffective_ips[]` 新增 `ban_records` / `ban_active_records`（黑名单流水条数 / 其中生效条数），与列表页逐条对得上；巡检明细的「封禁下发」列同步显示条数
- `Candidate` 新增 `ban_records`，`apply_gates` 判定未生效时一并统计
- 476 测试通过

### 修复：封禁未生效只有数字、没有时间线（2026-12-07）
- 现象：巡检页「封禁未生效」卡片只显示 2，点不进去；本轮明细表也只有 IP、命中数、命中流，没有"什么时候封、封后什么时候又出现"，无法判断是没挡住还是封前就在打
- 卡片主数字改为**去重 IP 数**（`ineffective_ip_count`），记录数降为副标题——原来的 `ineffective_count` 是判定条数，同一 IP 连续多轮会重复计数，看起来比实际严重
- 卡片可点击，下钻近 7/30 天时间线：`ban_at`（最近一次 active 封禁入库时间）+ `first_seen` / `last_seen`（封后日志再次出现）+ `after_ban_minutes`（封后 N 分钟 / 封前已在打）+ 累计命中与轮数
- 同一 IP 多轮判定按 IP 去重，但 `rounds` / `hits_total` 累加：只报最后一轮会低估持续性
- 本轮明细表同步补「封禁下发 / 封后首现 / 最近出现 / 间隔」四列；`Candidate` 增 `banned_at` / `banned_source`，`summary.ineffective` 一并给出
- `after_ban_minutes` 为负时标「封前已在打」：首条日志早于下发时间，本轮只是复核，不应据此重下发
- 475 测试通过（`test_ban_layers.py` 新增 3 项：时间线聚合、负间隔、payload 时间字段）

### 变更：URL 扫描规则库扩充为可维护表（2026-12-06）
- 用户提供了一份扫描器字典（数据库面板 / 源码备份配置 / 框架探针 / 运维监控 / WebShell），要求当作规则库维护
- 结构重构：原来一条条正则硬编码，现在改成数据表——`PATH_RULES[类别]` 放路径与前缀（`/actuator` 自动覆盖 `/actuator/env`）、`REGEX_RULES` 放带变量的族（`.env.*`、`application-*.yml`、`adminer-4.8.1.php`、`*.bak`）、`STRONG_PATHS/PATTERNS` 放单条即判的强特征。**加特征只改一个文件的一张表，不动判定逻辑**
- 类别扩到 8 个：`db`（数据库面板）/ `admin` / `config` / `backup` / `probe`（框架调试）/ `ops`（监控运维）/ `script`（WebShell）/ `cms`
- 新增规则 `scan_db_panel`（≥2 个不同数据库面板产品）：正常只用自己的那一个，挨个试 phpMyAdmin/Adminer/phpPgAdmin 才是扫描。**按产品族算**——`/phpmyadmin` 与 `/phpmyadmin/sql.php` 是一族，不会因深链多算一个而误伤
- query 不再丢失：`/index.php?s=/index/\think\app/invokefunction` 路径完全正常、恶意全在参数里，新增 `STRONG_QUERY` 单条命中，证据串带参数；`?cmd=` 只在带 `;`/`|`/`\`/`/etc/` 时才判强特征
- 修正三处会造误报的外形：`/download/report.zip` 不再因 zip 后缀归进备份探测（只有备份目录或整站名下的压缩包才算）；`/api`、`/login`、`/health`、`/robots.txt` 一律不收（像但没判别力，收了会误伤办公出口）；`composer.json` / `composer.lock` 只归类不单判（可能被正常服务端拉取）
- 保留保守边界：`db`+`admin`+`probe` 三类但不碰配置/备份时不判多向量——没有分数闸门，宁可漏不误封
- 472 测试通过（`test_patrol_scan.py` 由 10 项增至 18 项：`.env.*` 与 `config.php.bak` 强特征、ThinkPHP RCE query、数据库面板按族、Grafana/Kibana/Zabbix 同类别不判、6 个监控面板才判目录爆破、正常 API 与 zip 下载不判）


### 新增：URL 扫描特征规则（2026-12-06）
- 需求：IPS / WAF / 态感都有 `url` 字段，按扫描器常用路径（扫后台、扫 php、扫备份）加进巡检规则
- 三条规则判**形状**，不判单条路径：管理员会访问 `/admin/login`、运维会看 `/phpinfo.php`，单条命中就判会误封自己人；而闸门只看白名单 / 已封 / 重复、**没有分数阈值**，命中即列「可封」，精度必须由规则自己守住
- `scan_sensitive_file`：命中 `.env` / `.git/config` / `.svn/entries` / `.DS_Store` / `web.config` / `www.zip` / `backup.sql` 等正常业务不会请求的路径，单条即判
- `scan_multi_vector`：命中 ≥3 个探测器类别且含配置或备份类——运维会点 `/admin` 与 `/phpinfo.php`，但不会去拉 `.env`，敏感类正是扫描器与人工排查的分界线
- `scan_dir_bruteforce`：同一类别内 ≥6 个不同路径，目录爆破；同一路径刷多次归 `high_freq` 管
- 五类特征（admin / script / backup / config / cms）独立成 `backend/app/services/url_probe.py`，加特征只改一个文件；路径先归一化（去 query / fragment / 主机名、折叠重复斜杠、转小写、去尾斜杠），防扫描器混用大小写与 query 虚构路径多样性
- **只对告警类生效**：访问类流（零信任等全量访问）提前 `continue`，那里的 URL 是真实业务请求，判扫描必然误报
- 命中路径写进 `samples`，页面上直接能看到扫了哪些文件；前端规则标签补三色
- 464 测试通过（新增 `test_patrol_scan.py` 10 项：归一化、正常后台/运维不误报、三种判据、跨 IP 不隔离、访问类不参与、大小写与 query 容错）


### 变更：同系统多机合并的能力上限就地标注（2026-12-06）
- 用户决策：暂不引入设备唯一标识，只在页面写清边界，避免把「识别终端数」当成精确资产数
- 概览设备卡底部新增说明：同一系统（如同为 Windows）的多台电脑仍会并成 1 台——UA 里没有硬件标识，需终端 Agent 才能精确区分
- 用户详情「设备列表」标题旁加提示（悬停展开完整说明），单用户下钻时同样知道该口径
- 设计文档补升级路径与取舍：候选标识按可靠性排序（aTrust `DeviceID` > AD `WorkstationName` > MAC > UA-CH），落地形态为可选 `device_uid` + 回退 `platform`，无需强制 rebuild；明确**不采用 IP 共现软推断算台数**（同一台机器公司/家里两个出口会被拆成两台，比现状更不准）
- 口径与代码逻辑未变，仅提示层；前端 vite build 通过


### 新增：终端三层子分类（终端 → 平台 → 入口，2026-12-06）
- 用户口径：物理终端只有 PC / 移动两大类，但要有子分类——PC 下分 Windows/macOS/Linux，移动下分 Android/iOS/HarmonyOS，移动端还要能看出「飞书端」
- 三层：`terminal_class`（pc/mobile/other）→ `platform`（windows/macos/linux/android/ios/harmony，**参与台数**）→ `channel`（feishu/chrome/edge/safari…，只解释入口，**不参与台数**）
- 指纹 `device_key = sha1(username|platform)`：一台 Windows + 一台 Linux = 2 台 PC（旧口径并成 1 台，正是台数偏少的成因之一）；同机换浏览器/升级版本仍 1 台。`platform` 未识别时回退终端粒度，防 UA 抖动拆机
- 台账 `lba_device_registry` 增 `platform` / `channel` 列；概览新增 `device_tree`（终端 → 平台 → 入口），入口按「该终端用过的客户端」并集统计，合计可能大于台数，页面已标注
- 修两个 UA 判定错误：iPhone 的 UA 带 `like Mac OS X`，旧顺序判成 macOS（进而算 PC）；OpenHarmony/ArkWeb 带 Linux 段，旧顺序落到 PC 下的 Linux。`_MOBILE_UA_WORDS` 重复定义导致 `openharmony` 关键词被覆盖
- 前端：设备卡改「PC端 · Windows · Chrome 131 / 飞书 8.7」，浏览器标签翻中文；总报表设备卡左侧饼图（按平台呈现，与右侧同色，窄卡内不放 echarts 图例）+ 右侧三层明细（终端分组台数、平台条、入口 chip）；详情页分布图改按平台
- **升级需 `backfill_lba_devices --rebuild`**（换指纹必须重建，否则新旧键并存台数翻倍）；新列由 `ensure_columns` 自动补
- 454 测试通过（新增 `test_lba_platform.py` 8 项：六类平台识别、iOS/鸿蒙回归、指纹拆分、台账两 PC、移动飞书端、三层树、回退路径、回填补算）


### 新增：巡检跨窗判定 + 覆盖度显式化（2026-12-06）
- 问题：阈值只在 5 分钟单窗内计算，攻击者把速率压到每窗 4 条就同时躲过高频(50)/REJECT(5)/爆破(10)，8 小时累计 384 条也不触发；更隐蔽的是低量 IP 没命中规则就被 `build_candidates` 丢掉，`patrol_candidate` 里连行都没有，跨窗累计连原料都不存在
- 留痕表 `patrol_ip_round`：在规则阈值**之前**按 `hits ≥ 3` 每轮写快照；`agg_start` = 上一轮终点、`agg_end` = 本轮终点，取数回看的 overlap 段不计入统计（否则 24h 虚增 20%，阈值被悄悄拉低）
- 跨窗规则：`slow_scan`（24h ≥200 条且 ≥24 轮 ≈ 持续 2h）、`slow_bruteforce`（1h REJECT ≥15）、`persistent_source`（≥48 轮且 ≥100 条，心跳/回连形状）；单窗未达标的 IP 由 `apply_history` **补建成候选**，同样过白名单/已封/重复闸门
- `summary.history`（ledger_ips / candidates_added / 跨窗规则命中）与每条候选的 `history` 快照（hits_1h/24h、rounds_24h、persist_ratio），页面候选表增「24h 累计 · N 轮 · P%」列与「跨窗」标记
- 覆盖度：`summary.coverage` 显式报告 6 小时回看上限截断的 `gap_seconds/gap_from/gap_to` 与单流失败的 `missed_streams`，前端黄色提示条；此前这些区间是静默跳过的，页面看起来连续实际有洞
- 保留期 `PATROL_ROUND_RETENTION_DAYS=2`（0=永久），由每天 03:17 的 cleanup 清理；老库由 bootstrap `create_all` + `ensure_columns` 自动补表补列
- 446 测试通过（新增 `test_patrol_history.py` 14 项：留痕阈值前/重叠裁剪/三条跨窗规则/补建/覆盖缺口/保留期）


### 新增：lba-collector 预聚合采集器（页面秒开 + 历史留存，2026-11-28）
- Beat 每 5 分钟跑 `aegis.run_lba_collect`：零信任流按水位增量拉取（重叠 2 分钟 + 事件键去重），按「用户×小时」合并进 `lba_user_hourly`（请求数/失败数/IP·设备·域名明细/时间线快照，事件封顶 200、去重键封顶 1000）；水位与采集状态落 `lba_collect_state`
- 三个查询接口统一「采集库优先」：采集器健康（15 分钟内跑过）读本地表秒开、不受单次 5000 条截断；未运行/刚部署自动回落实时聚合，`window_desc.source` 标明 store/live
- 时间线补 `dst_domain` 域名（零信任网关字段，如 oa.xx.com），前端详情页绿色展示；时间列解析对齐巡检别名表（此前只认 timestamp/ts，列名出入会导致三个窗口数据一样）
- overview 增 `requests_total` 与 `window_desc{window_start/end, fetched, records, data_first/last_seen}` 诊断字段；新增 GET `/lba/collect/status` 采集器状态
- 311 测试全过（新增采集器去重/水位/回退/读数 5 组）


### 修订：LBA 按需时间范围 + 设备类型修正（2026-11-28 真机反馈）
- 三接口统一新增 `range=1h/24h/7d`：页面按钮按需触发，进入页面不自动打 Graylog；缓存键按 range 隔离
- 字段随窗口语义改名：active_users / requests / fails_window，响应回显 range
- 设备信息修正：`ua_is_pc=false` 不再写 `ua_class=other`（手机/平板被压平的根因），留空交 UA 文本派生 mobile/feishu
- 概览/详情页新增范围切换按钮；用户详情默认沿用来源页范围


### 新增：巡检值映射层 + 4 条新规则（厂商动作枚举通用化，2026-11-27）
- 数据源级 `value_mapping`：厂商动作枚举（绿盟 IPS 1/3/6/8、WAF permit/drop/block）→ 平台标准词表（observe/audit/block/ban/pass/reject）；数字枚举必须显式配置，关键词启发仅作兜底；映射值不在词表时原样返回不悄悄改语义
- 流级 `ip_whitelist`：监控探针等可信地址不进巡检候选
- 新规则：WAF 拒绝高频（REJECT≥5，权重3）、登录爆破（login 页 REJECT≥10，权重3）、零信任多域名扫描（≥4 个不同 dst_domain，权重4）、零信任目录扫描（URI≥20 且路径前缀≥15，权重2）、WAF 伪造源 IP（XFF 链最后一个 ≠ 直连地址，权重2）
- 口径修正：ztna_burst 改按 `l7_app_request_type=redirect_auth` 计数（网关失败也回 200，status_code 不可靠）；IPS「未拦截」= observe/audit；WAF「放行/仅记录」= pass/observe
- 标准词表重构：classify_action 六桶关键词（ban/block/reject/pass/audit/observe），chat 日志编译器同步
- WAF 默认映射预填 url←r_url、action←waf_action；required_fields 扩展真机字段；前端抽屉新增值映射编辑器与白名单输入


### 修复：LBA 内网 IP 不再计入异常判定 + 列表增加用户名列（真机反馈）
- 风险判定（跨 IP/跨国家）只统计公网地址；内网 IP 保留在用户详情轨迹中并标注「内网」
- 异常用户列表：第一列用户ID、第二列用户名（display_name，取自 employee_name 映射）；用户详情标题同步显示
- 修复 lbaApi 引用未定义变量 MOCK 导致生产环境静默失败（不发请求页面恒空）


### 新增：LBA 登录行为分析后端（v1）——三个契约接口落地，行为分析页有真数据

此前行为分析页只有前端（生产构建请求 `/lba/*` 直接 404），本次按
`docs/lba-api.md` 契约实现后端，复用巡检 MCP 取数基建（列式解析、字段映射、
真机字段全部现成），零新配置：

- `GET /lba/login/overview`：24h 活跃用户 / 设备数 / 待处置异常 / 高危用户
- `GET /lba/login/anomaly-users`：异常用户列表（风险降序 + 活跃度排序，分页）
- `GET /lba/profile/user/{username}`：用户详情（时间线 ≤200 条倒序、设备指纹
  sha1(username|ua_class|browser|ver)、IP 轨迹含 GeoIP 归属地）
- 风险启发 v1：跨 IP≥5 / 跨国家≥2 / 401+403≥10 → high；跨 IP≥3 / 设备≥3 →
  medium。**不依赖 status_code 判认证成败**（网关对失败也回 200，真机结论）
- 事件引擎未落地：`pending_events` 恒 0、`risk_history` 恒空（契约字段保留，
  口径写入 lba-api.md §5）
- Redis 缓存：overview/列表 120s、详情 60s，避免刷新即打 Graylog
- 新权限 `lba:read` 加进 operator/auditor 内置角色（bootstrap 增量同步，
  老库重启自动补齐）；路由注册 `/api/v1/lba/*`
- UA 派生与 pipeline 同口径（feishu/edge/chrome/firefox/safari + 主版本 + OS）；
  匿名消息（username 缺失/-/anonymous）不进用户维度聚合
- 287 测试全过（新增 10 个：UA 派生、设备指纹、风险阈值、三接口契约形状、
  缓存命中、鉴权）

### 新增：零信任真机字段清单落地——默认映射预填 + ua_is_pc 布尔换算

2026-11-26 真机 Fields 面板实测零信任流字段：`request_method` / `request_uri` /
`request_user_agent` / `response_status` / `source_ip`+`src_ip`（双份同值）/
`timestamp` / `ua_is_pc`（布尔）；`employee_id`（UUID）/ `employee_name`（工号）
仅部分消息携带（匿名与资源访问类消息没有）。据此：

- 内置零信任默认映射 `ZTNA_DEFAULT_MAPPING`（`url→request_uri`、`status_code→response_status`、
  `ua_raw→request_user_agent`、`ua_class→ua_is_pc`、`username→employee_id`、
  `display_name→employee_name`）：配置里未显式写 `field_mapping` 的零信任流自动预填，
  显式清空 `{}` 不覆盖；`required_fields` 补 `username` / `display_name`（取数靠它们）
- `ua_class` 映射到布尔列时自动换词表：true→`pc`、false→`other`（布尔只声明
  「是不是 PC」，不猜 mobile；真机样本 Firefox 141 / Windows 可由 `ua_raw` 派生
  ua_browser / ua_os，设备指纹三要素齐备）
- `ztna.rules`：stage 0 新增真机字段改名规则（`request_method→method`、
  `request_uri→url`、`request_user_agent→ua_raw`、`response_status→status_code`、
  `source_ip→src_ip`）；stage 2 新增 `ua_is_pc` 布尔换算（true→`pc`，false 交
  ua_raw 文本兜底）
- spec §3.6 现场示例更新为完整真机映射，§5 厂商映射表补 7 行真机实测记录，
  §6.1 配置示例同步
- **LBA 影响面结论**：`app_id` 真机不存在 → 应用维度分析需另找字段或降级；
  设备指纹（ua_class + ua_browser + ua_browser_ver）可由 `ua_is_pc` + `ua_raw`
  完整支撑；employee_* 消息级缺失属预期，缺失率如实呈现
- 273 测试全过

### 新增：数据源级字段映射——设备字段名与平台契约解耦（真机 employee_id/employee_name）

真机确认：零信任网关给的是 `employee_id`（UUID，唯一）/ `employee_name`（工号），
平台 LBA 消费 `username` / `display_name`。映射做成**数据源级配置**而非写死代码。

- `patrol_setting.streams[].field_mapping`（方向=平台字段→Graylog 字段），数据源页
  抽屉新增可视化映射编辑器（平台字段下拉 + Graylog 字段名输入，逐条增删）
- 取数按映射名请求列；取回后反写回平台字段名，LBA/巡检永远只见契约字段
- `timestamp` 与 `source` 强制附带（漏时间列时巡检窗口、24h 时间线、「最近活跃」
  全部静默失效）；`ts` 被映射到设备自有时间列时以映射为准
- 反写时跳过 `-` / 空串占位符——直接反写会凭空多出叫 `-` 的用户、匿名判断失效；
  根治手段是 `ztna.rules` stage 0 新增的占位符清洗规则，平台侧跳过是兜底
- spec §3.4 新增可选字段 `display_name`（员工显示名），§3.6 新增字段映射规范；
  mock 合成消息带 `employee_name`/`employee_id`（匿名用 `-` 占位），端到端回归
- 269 测试全过；前端构建通过、双语 key 对齐

### 修复：数据源「无数据」——真机返回是 `schema` + `datarows` 列式，参数名是 `range_seconds`

真机试取给出了完整答案：平台只发出了 `{"streams": [...], "limit": 20}`，而 Graylog 实际返回
`schema`（列定义）+ `datarows`（行数组，20 行）——**消息是有的，只是包法不认识**，
解析层只认 `messages` 对象列表，于是 20 行被判成 0 条，健康度记成 `empty`。

- `extract_records()` 支持列式返回：按 `schema` 的列顺序把 `datarows` 每行还原成字段 dict；
  列名兼容 `field` / `name` / `"field: source"` 前缀，容器键兼容 `datarows` / `data_rows` / `rows`、
  `schema` / `columns`，嵌套包法与 `messages` 对象列表仍照旧
- 时间窗改用真机参数名 `range_seconds`（值 = 窗口秒数）：此前别名里没有它，窗口一直没发出去，
  查询范围是服务端默认值——「Graylog 有数据、平台窗口内没数据」的另一半原因
- 按数据源的 `required_fields` 主动请求列（`fields`）：真机不指定列只回 `source` / `timestamp`，
  字段契约会把其余字段全判缺失（缺失率 100% 的假告警）；`ts` 自动换成真机字段名 `timestamp`；
  带 `fields` 被服务端拒时退回不指定列重试，少几列好过整批取不到
- mock 新增 `--columns` 模式复现该形态（参数表逐字照抄真机 inputSchema），用于回归
- 修一个自己引入的命名冲突：新增的字段映射表覆盖了 `patrol.FIELD_ALIASES`（IP/严重度别名表），
  改为 `REQUEST_FIELD_ALIASES`

### 新增：数据源「试取」——一眼看清「无数据」卡在哪

数据源页选好 stream 后状态仍是「无数据」，而 Graylog 里明明有数据。原来的健康度只取
「上一轮巡检」的 `fetched`，看不到发出去的参数、也看不到服务端回了什么，只能靠猜。

- 后端 `POST /log-sources/{code}/probe`：对单个源立即取一次（默认回看 30 分钟、20 条），
  返回**实际发送的 MCP 参数**、工具 inputSchema、条数、前 3 条样本、原始返回（1200 字符）
- 同时跑一次**不带流过滤的对照组**：对照组有数、带过滤没有 → 过滤参数名或 stream_id 不对；
  两者都为 0 → 该窗口确实没消息，问题在采集侧
- 拼参逻辑抽成 `build_search_arguments()`，巡检与试取共用，保证「诊断看到的参数就是巡检发的」
- 前端数据源页每行新增「试取」按钮，弹窗展示参数/条数/原始返回，并按上面三种情形给出结论
- 不落库、不影响巡检检查点
- 真机首轮试取暴露两个拼参缺口，一并补上：①工具只声明 `range`/`interval` 时按「过去 N 秒」
  传窗口（原实现只认绝对时间戳，窗口会悄悄退回服务端默认值）；②`query` 是必填项而配置为空时
  补 `*`（少传必填参数有些实现不报错、直接回空）
- 原始返回改为**结构摘要**（顶层键 + 列表条数 + 首两条）：Graylog 的 search 返回首项是 `schema`
  字段表，原来 1200 字符全被它吃掉，真正想看的 `messages`/`total` 反而看不到
- 弹窗新增「该工具声明的参数（inputSchema）」，参数名对不对一眼可判

### 修复：`up -d --build` 后登录 502——nginx 缓存了旧容器 IP

三个有健康检查的容器（mysql / redis / api）都 healthy，但登录页提交后 502。原因是 `upstream`
块里的 `server api:8000` 只在 nginx **启动时**解析一次并永久缓存；`docker compose up -d --build`
重建 api 后容器 IP 变了，而 nginx 容器本身没被重建，仍指向旧 IP，`error.log` 里是
`connect() failed (111: Connection refused)`。

- `deploy/nginx/nginx.conf` 改为 `resolver 127.0.0.11 valid=10s ipv6=off` + 变量式
  `proxy_pass http://$aegis_api`，请求时按 10s TTL 重新解析，容器重建后自动跟随，无需重启 nginx
- 附带好处：api/frontend 未就绪时 nginx 不再启动失败（`upstream` 块解析不到主机会直接拒启）
- `docs/deploy-cloud.md` §9、`docs/install.md` 排错表补上该现象与「立刻重启 nginx」的临时处置

### 修复：流清单仍为空——加 REST 兜底 + 把「为什么空」显示到页面

上一版补了 GRN 解析与 `list_resource` 降级，真机仍为空。问题在于：**所有失败都被静默成空数组**，
页面只显示「没有流」，既看不到原因，也没有最后一条不依赖 MCP 的路径。

- **新增最后一级兜底**：MCP 的 `list_streams` / `list_resource` 都拿不到时，直接打 Graylog REST
  `GET /api/streams`（从 MCP 地址自动派生：`.../api/mcp` → `.../api/streams`），鉴权复用同一套
  Basic `<token>:token`。REST 一定存在，不受 MCP 开关/版本影响
- **诊断可见**：`/patrols/mcp/status` 新增 `streams_attempts`，逐级返回
  `{step, ok, count, detail, raw}`（原始返回截断 600 字符）；流清单弹窗在空状态显示可折叠的
  「为什么没拿到流？」，401/403 直接标注「需要 Streams:read 权限」
- **重构**：`discover_streams_detailed()` 返回 `{streams, attempts}`；`discover_streams()` 退化为薄封装，旧调用方不受影响
- mock 增加 `GET /api/streams` 与 `--empty-mcp`：本地即可验证「MCP 两级全空 → REST 兜底拿到 9 条」
- 测试新增 4 个：REST 地址派生（三种写法）、REST 兜底拿流且带对鉴权头、全链路失败时 attempts 说清原因；
  修正 `test_probe_uses_draft_without_persisting` 的打桩目标（`discover_streams_detailed`）
  ——`test_mcp_client + test_patrol + test_patrol_config` 共 **48 全过**

### 修复：流清单为空——补 GRN 解析与 list_resource / describe_resource 降级链（真机联调）

「测试连接」通过但流清单一条不出。自检发现两类缺口：

- **解析不认 GRN 包法**：真实 Graylog 的 `list_streams` 可能只回 `grn:graylog:stream:<id>`
  字符串列表（没有流对象），旧解析只认「带 id 的 dict」，GRN 直接漏成空
- **没有资源接口兜底**：官方 MCP 标准的 `list_resource(type=stream)` →
  `describe_resource(grn)`（返回匹配规则/索引集等完整定义）此前完全没接

修复后 `discover_streams` 三级尝试：`list_streams`（流对象与 GRN 列表都认）→
GRN-only 清单逐条 `describe_resource` 补全 title/description → 仍空再走
`list_resource(type=stream)` 拿 GRN 再 describe。describe 全挂时 id 从 GRN 解析、
title 用 id 占位，不会再「一无所见」；上限 50 条，单条失败不影响其余。

- **权限前提写进文档**：API Token 需要 **Streams:read**，否则两级都空——这是
  「连接通过但清单为空」的另一个常见原因（`docs/graylog-patrol.md`）
- mock 加 `--grn` 开关：本地即可复现 GRN 包法 + list_resource/describe_resource，
  端到端验证降级链路（9 条流全部补出 title 与 suggested）
- 测试 4 个新用例：GRN 列表解析（含非流 GRN 忽略）、describe 补全、两级皆不可用不抛异常、
  list_streams 空走兜底；另修复 2 个历史失败用例（显式传 cfg，不再读未建表的测试库）
  ——`pytest test_mcp_client + test_patrol + test_patrol_config` 共 **45 全过**

### 修复：MCP 鉴权改为 Graylog 官方 Token 认证（实测 401）

真机联调发现：之前发的 `Authorization: Token <token>` 不是 Graylog 认的格式。按官方 REST API Token 约定修正——Basic auth 的 **username = API Token 字符串，password = 固定字面量 `token`**（不是占位符，不要换成真实密码），即 `Authorization: Basic base64("<token>:token")`，等价 `curl -u "<token>:token"`。

- `mcp_client.py` `auth_headers()`：默认 `token` 模式改为按官方约定生成 Basic 头；`basic` 模式语义明确为「调用方已自行 base64 好的串，原样拼接」；`bearer` / `raw` / `none` 不变
- **配置无需迁移**：`mcp_auth` 的存储值和默认值仍是 `token`，升级后语义自动变为官方格式——已在真机配置的环境只需更新代码重启
- 两个易错点写进代码注释与文档：不要写 `user:<token>`；密码位不要换成真实密码
- 前端「数据源 → Graylog 接入」下拉文案更正（中英双语）：「Graylog Token 认证（Basic，密码位固定填 token）」；下拉值不变，旧配置零迁移
- `docs/graylog-patrol.md` 鉴权说明与 401 排错项同步更正；`deploy/graylog/mock/README.md` 同步
- 测试：`test_mcp_client.py` 断言改为官方格式，并新增两条反向断言（不等于 `user:<token>`、密码位不等于其他字符串）；对照官方 Python 片段逐字节验证一致；`pytest tests/test_mcp_client.py` 7 通过（另 2 个失败为改动前已存在的测试库缺表问题，与本次无关）

### 新增：Graylog MCP 模拟服务（`deploy/graylog/mock/`）

没有真 Graylog 时也要能把平台侧链路跑通。把此前只在临时目录里的验证脚本收进仓库，写成可复现的工具，而不是「上次那个脚本在哪」。

- `mock_graylog_mcp.py`：纯标准库实现 MCP 传输最小集——`initialize` / `tools/list` / `tools/call`，无第三方依赖，Windows / Linux / macOS 直接跑
- **四个工具**：`list_streams`（9 条：`raw/norm × ztna/ips/waf` + `norm-ztna-reject` + 系统事件，id 硬编码重启不变）、`list_fields`（17 个规范字段）、`search_messages` / `aggregate_messages`
- `--messages N` 生成符合 `log-source-spec` 的合成消息：固定种子可复现，约 3% 故意不合规（`_schema_ok=false`），匿名访问按规范**移除 `username`** 而非填空串——顺带验证平台有没有算错
- 命令行 `--host` / `--port`（默认只听 `127.0.0.1:18080`）；`GET /mcp` 返回一行运行状态，便于确认进程活着
- `mock/README.md` 划清边界：**能验** MCP 握手与返回包解析（`structuredContent` / text 内嵌 JSON / `{"streams":[...]}` 三种包法）、流下拉、校验流 ID、拉取量与缺失率；**不能验** pipeline 分流（必须在真 Graylog Simulator 里看）和鉴权（任何 token 都放行）
- 与 §9.3 路径 B 打通：仓库里终于有「不装 Graylog 也能验证」的现成手段，不必为了一条链路去腾 40 GB 磁盘

验证：换端口 18081 起进程，四个工具逐项调通——`initialize` 回 `mock-graylog-mcp 7.1.0`、`tools/list` 回 4 个工具、`list_streams` 回 9 条、`search_messages` 回 3 条且匿名消息确实没有 `username` 字段、`aggregate_messages` 回 5、`GET /mcp` 回状态文本；测试进程已回收。

### 文档：Graylog 测试环境选型（本地机器到底装不装得起）

要验证 `ztna.rules` 和 MCP 读流，先得有一台能跑 Graylog 的机器。这一节把「能不能装」从经验判断变成可核对的清单，避免在办公笔记本上耗一天最后卡在 OOM。

- `deploy/graylog/README.md` 新增 §9「测试环境选型」，§0 前置检查加了指路提示
- **最低配置**（单机测试）：4 vCPU、8 GB 可自由使用内存、20 GB 空闲 SSD；空载栈实测 4.6–5.4 GB（Data Node ≈ 3 GB heap + Graylog 0.7 GB + MongoDB 0.15 GB），机械盘上段合并会把 IO 打满
- **典型笔记本不达标的三条硬指标**：内存只剩余量、磁盘剩余、虚拟化（BootCamp 下 Hyper-V 不可用、WSL 常被组策略禁用，Docker Desktop 装不起来）；把 heap 压到 768/512 MB 能骗过启动，但查询超时会让验证结论失真
- **三条路径**：A 内网 Linux 虚机 + compose（推荐，验证全链路）／B 本地规则模拟不装 Graylog（零资源，先把规则回归干净）／C Windows 原生硬装（官方不支持，需清 25 GB，不建议）
- **30 秒上机自检**：`nproc` / `free -g` / `df -h` / `lsblk -d -o name,rota` / `docker compose version`，外加 `vm.max_map_count=262144`
- 未内置 compose 文件：7.x 的 Data Node 首启要走 preflight（生成 CA、一次性密码、provisioning），heap 需按主机规格现场定，等目标虚机规格确认后再生成

### 新增：数据源页 + Graylog ztna 归一化规则（规范落地）

上一版只出了规范文档，这一版把两端都接上：Graylog 侧能产出 `norm-ztna`，平台侧能看见每个源的健康度。

- **Graylog 侧**：`deploy/graylog/pipeline/ztna.rules`（4 个 stage：常量改名 → 类型转换 → `ua_*` 派生 → 校验分流）+ `deploy/graylog/README.md`（建 raw/norm/reject 三流、挂 stage、替换 stream id、模拟器验证、6 条排错对照）
  - `ts` 与 Graylog 的 `timestamp` 分开：不动保留字段，业务时间另存，入库时间存 `ingest_ts`
  - 匿名访问走「移除 `username` + `_anonymous=true`」，不补空串——否则「匿名」和「解析失败」永久混在一起
  - 不合格消息进 `norm-<source>-reject` 而不是丢弃，缺失项写进 `_schema_missing`
  - 只用 7.1 确定存在的函数（`has_field`/`to_long`/`to_int`/`contains`/`regex`/`route_to_stream` 等），不依赖 `when_has`、`first`、`trim`
- **后端**：`GET /api/v1/log-sources`（四源配置 + 最近一轮健康度，不触发 Graylog 查询）、`PUT /api/v1/log-sources/{source_code}`（改 stream_id / 必填字段 / 启停，写审计）
  - 健康度复用巡检落库统计：`_fetch_stream` 新增按 `required_fields` 的缺失计数、`_schema_ok` 与 `_ts_from_ingest` 计数
  - 六态判定集中在 `services/log_sources.py`：`ok` / `degraded`（缺失率 > 0.5% 或不合规 > 1%）/ `failed` / `unconfigured` / `disabled` / `empty` / `skipped` / `unknown`
  - 仍不新建表：日志源就是巡检配置的 `streams`，只扩字段（`source_code` / `purpose` / `schema_version` / `required_fields` / `enabled`），旧配置按 `name` 推导，无需迁移
  - 老库只有三条流时，NTA 以占位行出现；首次编辑会按默认值补一条再落库
- **前端**：菜单「数据源」——4 张汇总卡 + 源列表（流 ID、契约版本、用途、必填字段、拉取量、缺失率、不合规率、状态、最近拉取），抽屉里改 stream_id / 必填字段 / 启停，附「校验流 ID」走 `list_streams` 反查；i18n 双语

验证：`vite build` 通过（LogSources chunk 11.8 kB）；语言包 20 文件 **868 key 双语对齐、无空值、占位符无错配**；接口实测四源返回、NTA 可启用、PUT 落库与审计正常；测试写入的假 stream_id 已清理（库备份 `aegis_dev.db.bak-20261122-logsource`）。

### 新增：日志源、规则与字段规范（`docs/log-source-spec.md`）

平台只与 Graylog 对接、不与设备厂商对接，所以「解耦点」必须落在字段名上——此前这件事一直由平台代码在补：`patrol.py` 的 `FIELD_ALIASES` 有 7 组 40+ 别名（源 IP 试 10 种写法）、`alert_parser.py` 有 14 个来源候选字段和含厂商中文名的正则。接一家新设备就要加别名，等于没解耦。

- **三层职责**：设备产出 → Graylog 归一化（厂商差异只在这层消化）→ 平台只读消费（不解析原始日志、不猜字段名）
- **四类日志源**：`ztna`（LBA 唯一数据源 + 巡检爆破检测）、`ips`、`waf`、`nta`，逐源声明用途与消费方
- **字段规范**：R1–R8 八条硬规则（`src_ip` 唯一写法、`ts` 为 UTC 毫秒、缺失用 `null`、禁逗号拼接多值等）+ 信封/攻击/访问三组字段表 + 四张受控词表
- **Graylog 侧**：`raw-*` 保真流 + `norm-*` 平台读取流 + `norm-*-reject` 缺字段流三层设计；pipeline 三阶段（rename → cast → validate）打标 `_schema_ok` / `_schema_missing`
- **平台侧**：不新建第二套配置，扩展现有 `patrol_setting.streams`（已注明"避免两处维护"），加 `source_code` / `purpose` / `schema_version` / `required_fields`，旧配置按 `name` 推导向后兼容
- **质量**：7 项准入验收 + 6 个运行指标（缺失率、schema 漂移、对账缺口、入库延迟、reject 占比）
- **去别名路径**：别名打点计数 → 直读优先 → 连续 7 天零命中即删 → 严格契约模式，不一刀切
- **变更管理**：`schema_version` 语义化，改名/改类型走双写 7 天灰度；禁止平台代码出现厂商名分支

同步更新 `lba-design.md`：数据源改为只读 `norm-ztna`，标准化事件字段对齐本规范（`timestamp` → `ts`、`user_agent` → `ua_raw` + `ua_class`/`ua_browser`/`ua_browser_ver`）。

### 新增：前台界面中英文切换（P1 骨架 + P2 全页面迁移）

动因：设备插件（启明 IPS、Palo Alto、阿里云 WAF）与 Graylog 生态的同行多数读英文，演示与开源分发时中文界面会卡住第一眼；但运营同学的日常读写仍是中文。所以做的是**界面文案双语**，不是把系统改成英文。

- **技术选型**：`vue-i18n@9`（Composition API，`legacy: false`）。`frontend/src/i18n/index.js` 用 `import.meta.glob('./locales/*/*.js', { eager: true })` 按目录收集语言包，**文件名即命名空间**（`patrol.js` → `t('patrol.xxx')`），新增页面只要丢一个文件，不用改注册表
- **语言包**：`zh-CN` / `en-US` 各 18 个文件、**728 个 key 完全对齐**，按页面切分（`common` 共享词汇 + `menu` / `layout` / `login` + 15 个业务页 + `enums` 枚举）
- **默认语言固定中文**，不跟随浏览器 `Accept-Language`（避免运维在英文系统上打开看到英文）；选择存 `localStorage.gl_lang`，值只认 `en-US`，其余一律回落 `zh-CN`
- **切换入口**：侧边栏底部版本号旁（`中文 / EN`，与 `v1.0.0 · <commit>` 同一行，最省地方）；登录页拿不到侧边栏，右上角单独放一个
- **Element Plus 内置文案**同步切换：`App.vue` 包 `<el-config-provider :locale>`（`zh-cn` / `en`），分页「条/页」、日期选择、`el-empty` 等一并跟随
- **响应式**：`store.locale` 变更 → `watch` 同步 `i18n.global.locale.value` 与 `<html lang>`，无需刷新；`fallbackLocale: 'zh-CN'` 保证漏译的 key 回退中文而不是显示裸 key 或白屏
- **枚举值不翻译存储**：库里仍是 `active` / `BLOCK` / `online` 等英文 code，只在显示层过 `pick(ns, value)` 翻译；**筛选条件不受语言影响**，切语言不会把已选中的下拉项冲掉
- **未知值不吞**：`pick()` 里先 `te()` 判断，语言包没有的枚举**原样显示**，不会变成 `blacklist.status.xxx` 这种裸 key
- **业务数据不翻译**：IP、域名、设备名、备注、国家名（ip2region 写入的中文原值）保持原样，只对 `country.中国` 这类做显示映射，`geo_country === '中国'` 的判断逻辑一行没动
- **验证**：`vite build` 通过；脚本比对 18 个语言文件 key 集合全部一致（728/728）、无空值、无占位符 `{n}` 不匹配；扫描全部 `.vue` 残留中文，仅剩代码注释与上述国家值常量
- **本轮不做**（已明确排除）：P3 后端 51 处 `BizError` 文案错误码化、P4 巡检结论与人机对话事实句的服务端双语、P5 CI 校验语言包一致性。原因是这三块都要动后端契约，收益远低于 P1+P2，等真有人用英文界面提 issue 再说

### 新增：系统设置显示版本号 + 只读「检查更新」（一期 / 二期）

- **版本单一来源**：仍以 `backend/app/__init__.py` 的 `__version__` 为准，`/system/status` 新增 `commit`、`build_time`；前端侧边栏原本写死的 `v1.0.0` 改为读接口
- **提交号**：镜像里没有 `.git`，改由 `AEGIS_GIT_COMMIT` 构建参数注入——`install.sh` 写入 `.env`，compose 传 `build.args`；源码直跑时 `version_info` 自己读 `.git`，容器里没有 git 也不会报错
- **构建时间**：Dockerfile 构建时写 `/app/.build_time`，不用 ARG（那会让每次构建都变参数、层缓存全失效）
- **界面**：侧边栏底部 `v1.0.0 · <commit>`（悬停看构建时间）；系统设置标题旁加版本标签，新增「版本与升级」卡片（版本 / 提交 / 构建时间 / 检查更新）
- **`GET /system/update/check`**：只读查询 GitHub Releases，5 秒超时、10 分钟缓存、403/404/断网一律降级为提示文案；`AEGIS_GITHUB_API_BASE` 可指向镜像（如 ghfast），仅 `system:*` 可调用
- **有新版时**只展示更新说明 + 可复制的手工升级命令，**不下载、不重建容器、不写数据库**
- **刻意不做一键升级**：执行升级需要把 `docker.sock` 交给 web 进程，等于宿主机 root；要做得另立 `updater` 容器并专项评审，本轮不引入
- **测试**：`tests/test_update_check.py` 21 项（semver 解析、缓存命中与强制刷新、断网/403/404、开关关闭、长说明截断、运营账号 403）；全量 251 passed

### 变更：镜像源与镜像名改为构建参数（不再需要改 Dockerfile / compose）

以前境内构建要在服务器上直接改 `backend/Dockerfile`、`frontend/Dockerfile` 和 `docker-compose.yml`，
于是每次 `git pull` 都报 `local changes would be overwritten`，升级必须 `git stash` 手工合并。

- **`backend/Dockerfile`**：新增 `ARG PIP_INDEX_URL` / `ARG PIP_TRUSTED_HOST`，默认空 = 官方 PyPI，非空时才追加 `--index-url`；构建日志打印 `pip index: …`
- **`frontend/Dockerfile`**：新增 `ARG NPM_REGISTRY`，默认空 = 官方 registry，非空时 `npm ci --registry=…`（npm 10 会把 lockfile 里 npmjs 的 resolved 地址替换过去）；日志打印 `npm registry: …`
- **`docker-compose.yml`**：`x-backend-common` 加 `image: aegis-soc-backend:local`（api/worker/beat 共用，只构建一次）与 `build.args` 透传；`frontend` 固定为 `aegis-soc-frontend:local`
- **`.env.example`**：新增 `AEGIS_*` 段（`AEGIS_PIP_INDEX` / `AEGIS_NPM_REGISTRY` / `AEGIS_PIP_TRUSTED_HOST` / 两个 image 名），注释形式给出国内源示例
- **`scripts/install.sh`**：新增 `--cn-mirror`（清华 PyPI + npmmirror 一次配好）、`--pip-index URL`、`--npm-registry URL`，写入 `.env` 后由 compose 透传
- **文档**：`docs/install.md` 新增 2.4 节「构建走国内源」，2.3 预构建镜像改为给固定 tag 打标（`aegis-soc-backend:local`）后 `up -d --no-build`，第 8 节补 pip/npm 超时与镜像名排查，10.2 说明本版本起服务器本地改动可整体丢弃

### 文档：已有部署如何升级

- `docs/install.md` 新增第 10 节：备份（`.env` + `mysqldump`）→ 取新代码（含 `git stash` 处理服务器本地改动、GitHub 不通时用 ghfast 发行包覆盖）→ 按日期跑 `sql/migrate_*.sql` → `build api frontend` + `up -d` → 验证 → 回滚
- 强调两件事：`docker compose restart` 不是升级（镜像里才是代码）；升级**不要加 `-v`**，否则会清 `mysql-data`
- 中英 README 快速部署段各加一条升级入口

### 新增：告警接口来源 IP 白名单（页面可配，默认关闭）

- **动机**：`/api/v1/alerts/graylog` 是「收到就封 IP」的入口，URL 外泄等于把封禁开关交出去；只在 `.env` 里加开关的话改一次就要重建容器，运维不会真去改
- **`system_setting` 表**（key/value，`sql/migrate_20261111_system_setting.sql` 供老库升级）：配置落库，页面保存即生效
- **`GET/PUT /system/settings`**：仅 `system:*`（管理员）；保存写 `SYSTEM_SETTING_UPDATE` 审计，记录开关与放行条目
- **开关语义**：空名单或关闭 = 不限制（升级后行为不变）；「开启 + 名单为空」在保存阶段直接被拒（400），避免把真告警全挡在门外
- **来源 IP 判定**：新增 `common.source_ip`——对端是 Docker 网段/回环时才采信 `X-Real-IP`（nginx 用 `$remote_addr` 覆盖写入），直连公网对端一律用自身地址，客户端伪造 `X-Forwarded-For` 无效
- **校验顺序**：先判来源 IP 再判 secret——被挡的请求不会把日志刷满「secret 无效」
- **前端**：「系统设置 → API 调用来源限制」开关 + 多行 IP/CIDR 输入（逗号、换行、制表符都能识别，去重规范化）

### 变更：左侧菜单按运营动线归组（14 项 → 7 个一级）

- **AI 运营**：AI 巡检、日志巡检、人机对话
- **黑白名单**：IP 黑名单、域名黑名单、IP 白名单
- **策略配置**：策略列表、设备管理、插件管理
- **日志审计**：任务日志（原「任务中心」）、操作审计
- **首页大盘 / 告警中心 / 系统设置**：保持单页一级菜单
- 只展开当前页面所在分组，切换分组自动收起其余；面包屑显示「分组 / 页面」；巡检建议、指标提示里的「任务中心」同步改称「任务日志」

### 修复：中文备注显示为乱码（UTF-8 被按 latin1 读入，双重编码）

- **症状**：白名单 IP 的备注在页面上显示成 `RFC5737 ç¤ºä¾‹ç½‘æ®µ…`，库里存的也是这串乱码，接口与前端都只是如实展示
- **原因**：`docker-entrypoint-initdb.d` 里的 `sql/init.sql` / `sql/seed.sql` 由 MySQL 客户端按连接字符集读取，容器默认 `character-set-client-handshake` 生效、客户端握手拿到的是 latin1，于是文件里的 UTF-8 字节被当成 latin1 再转一次 UTF-8，中文就成了双重编码
- **修复**：① 两个 SQL 脚本首行加 `SET NAMES utf8mb4;`，不依赖客户端默认值；② `docker-compose.yml` 的 mysql 启动参数加 `--character-set-client-handshake=OFF`，让服务端强制 utf8mb4，第三方客户端（命令行 `mysql`、备份恢复）也不会再按 latin1 读
- **生效方式**：初始化脚本只在 MySQL 数据目录为空时执行。已部署的实例需要 `docker compose down -v && docker compose up -d` 重建（会清库，`admin` 口令回到 `.env` 里的值），或对新库重新导入种子数据
- **文档**：`docs/install.md` 第 8 节常见问题补一条（现象 → 原因 → 重建命令）

### 修复：安装脚本因 Docker 日志轮转中断

- **症状**：2G 机型上一键安装执行到「开启 Docker 日志轮转」后报 `Job for docker.service failed because the control process exited with error code` 并整体退出，服务没起来
- **原因**：脚本为了 `max-size` 轮转写入 `/etc/docker/daemon.json`（含 `log-driver: json-file`），而部分主机默认日志驱动是 `journald`，journald 不支持 `max-size`，dockerd 校验失败无法启动；且 `set -Eeuo pipefail` 下 `systemctl restart` 失败直接终止脚本
- **修复**：① 写配置前先 `docker info --format '{{.LoggingDriver}}'` 探测，非 `json-file` / `local` 直接跳过并说明原因；② 配置只写 `log-opts`，不再强制 `log-driver`，避免覆盖主机既有设置；③ 重启失败自动删除刚写的 `daemon.json` 并 `systemctl start docker`，确认守护进程恢复后**降级继续安装**（日志轮转是可选优化，不该阻塞部署）；④ 恢复失败才终止，并打印 `journalctl -u docker` 等排查命令
- **同时加固 swap 步骤**：`mkswap` / `swapon` / `fallocate` 失败均只提示不中断（之前 `mkswap` 失败同样会让脚本退出）

### 一键安装（Linux / Docker）

- **新增 `scripts/install.sh`**：一条命令完成「检查 Docker → 生成随机密钥的 `.env` → 构建并启动 → 轮询 `/api/healthz` → 打印访问地址、初始口令、Graylog 回调地址」；支持 `--port` / `--admin-password` / `--install-docker` / `--no-build`，可重复执行（已存在的 `.env` 不覆盖）
- **修复 CRLF 部署坑**：`.env.example`、`docker-compose.yml`、`Makefile`、`deploy/nginx/nginx.conf`、`sql/*.sql` 原先以 CRLF 入库，Linux 上克隆后 `.env` 的值会带 `\r`，导致 `DATABASE_URL` 解析失败、api 反复重启；新增 `.gitattributes` 强制这些运行期文件使用 LF，脚本额外做一次去 CR 兜底
- **修复反代超时**：nginx `/api/` 的 `proxy_read_timeout` 由 60s 放宽到 180s——人机对话与日志巡检会同步等 MCP，单流 30s × 三流会超过 60s 被 504
- **文档**：`docs/install.md` 第 2 节拆为 2.1 一键安装 / 2.2 手动分步 / 2.3 预构建镜像；中英 README 快速部署各补一条命令说明

### 2 GB 机型裁剪档

- **新增 `docker-compose.2g.yml`**：MySQL 缓冲池 256M→128M、关 `performance_schema`、连接数 300→100；api 单 worker；celery 并发 4→1 且每 100 任务回收子进程；Redis 限 96M 去 AOF；7 个容器全部加 `mem_limit`
- **`install.sh` 自动适配**：检测到内存 ≤2.5 GB 时自动加 2 GB swap、开启 Docker 日志轮转、把裁剪档复制成 `docker-compose.override.yml`、巡检节奏 300s→900s、单次批量 2000→800；`--low-mem` 强制启用，`--normal` 强制默认
- **失败可降级**：swap 文件创建失败 / `swapon` 失败都只提示不中断；`docker-compose.override.yml` 已加入 `.gitignore`
- **文档**：`docs/deploy-cloud.md` 第 7 节改为「用内置裁剪档」并给出各容器内存上限与 `OOMKilled` 判断方法；`docs/install.md` 补充 `--low-mem` / `--normal` 说明
### 人机对话（自然语言查询）

- **新增「人机对话」主菜单**：中文提问自动路由——查平台数据（黑名单 / 告警 / 下发 / 设备）走 MySQL，查攻击日志走 Graylog MCP 三流；返回结论 + 明细表 + 柱图 + 编译后的查询
- **不做 text2SQL**：路由层只产出受控 DSL（`app/services/chat/dsl.py`），由 `compiler_db` / `compiler_log` 翻译成 SQLAlchemy 查询或 MCP 检索；模型/规则拿不到任何表对象，也拼不出字符串 SQL
- **纯规则、无模型依赖**：六类词表（数据源 / 指标 / 维度 / 时间 / 动作 / 数字）+ 最长优先匹配 + 缺省补全 + 置信度；12 条例句进回归用例，`帮我看看` 这类直接转澄清并给推荐问法
- **语义目录** `app/services/chat/catalog.py`：数据源 / 维度 / 指标 / 词表 / 排除表集中一处，新增问法大多只加词条；`system_user`、`patrol_setting` 等敏感表被显式排除
- **护栏**：只生成 `SELECT`（测试断言无 DML 关键字）、过滤值全走绑定参数、`LIMIT ≤ 200`、子查询 ≤ 3、日志时间窗 ≤ 7 天、MySQL 尝试 `MAX_EXECUTION_TIME=10s`、单用户 20 次/分钟、审计 `CHAT_ASK`
- **结论用模板拼**：事实句 + 阈值判断句（集中度 ≥50%、环比 ±10%），当天未走完的数据不计入环比；日志路径把「已在黑名单」「内网地址」「疑似漏封」分开说，不把内网扫描算成漏封
- **会话落库** `chat_session` / `chat_message`（`blocks` 存渲染块、`dsl` 存当次解析、`trace` 存编译后的查询）；接口 `POST /chat/ask`、`GET/DELETE /chat/sessions[/{id}]`、`GET /chat/catalog`；权限新增 `chat:ask`（operator / auditor 补齐）
- **页面**：左侧会话列表、气泡对话、KPI / 表格 / 柱图 / 口径说明四种块、推荐问法 chips、`查看查询详情` 折叠显示路由与 SQL；MySQL 老库执行 `sql/migrate_20261110_chat.sql`
- **文档** `docs/chat-nlq.md`：DSL 示例、语义目录、护栏、已覆盖问法、扩展步骤与排错顺序

### 日志巡检 P0（读 Graylog 日志补漏）

- **新增「日志巡检」主菜单**：通过 MCP 只读查询 Graylog 三流日志（IPS / WAF / 零信任），每 5 分钟一轮，用确定性规则找出 Graylog 告警规则漏掉的攻击源；本轮只出报告，不创建黑名单、不下发封禁（`blocked` 恒为 0）
- **MCP 客户端**（`app/services/mcp_client.py`）：Streamable HTTP + JSON-RPC，握手/会话维持/tools.list/tools.call，兼容 JSON 与 SSE 两种响应，纯标准库无额外依赖
- **适配 Graylog 原生 MCP**：鉴权用 `Authorization: Token <API_TOKEN>`（`PATROL_MCP_AUTH` 可改 bearer/basic/raw）；POST 被 404/405 拒绝时自动降级为旧版 HTTP+SSE；参数按工具 `inputSchema` 自动映射（只传服务端声明过的字段）；新增 `list_streams` 流发现，页面上可直接看流 id 并核对配置是否指向已不存在的流
- **L1 规则**：IPS 未阻断、WAF 放行、零信任认证爆破、高频访问、跨流命中、情报命中；字段名按常见候选名自动匹配，换设备只改映射表
- **窗口游标与重叠**：起点取上一轮终点减重叠秒数，最多回看 6 小时；非公网地址只计数不落候选，单轮候选上限 200
- **处置预判**：白名单 / 已封 / 24h 重复分别标记为 `skipped_*`，其余为 `would_block`，为 P1 接自动封禁做准备
- **新表** `patrol_run` / `patrol_candidate`（SQLite 启动自动建表；MySQL 执行 `sql/migrate_20261108_patrol.sql`），接口 `POST /patrols/run`、`GET /patrols[/latest|/{id}]`、`GET /patrols/mcp/status`，权限沿用 `inspection:read|run`
- **页面**：KPI 条、日志流状态与规则命中、候选明细（原因标签 + 处置预判）、历史批次抽屉；「MCP 连通性」按钮可直接看到服务端信息与工具清单
- **文档** `docs/graylog-patrol.md`：规则表、配置项、字段映射与接真实 MCP 的排查顺序

### 日志巡检配置界面（页面维护，无需改 .env）

- **新增「MCP 配置」抽屉**：地址、API Token、鉴权方式、三流映射、巡检间隔/重叠/重复标记/单轮上限、高级工具名与参数模板一次配齐；保存后下一轮即生效，不重启后端与 Beat
- **配置落库** `patrol_setting`（单行；SQLite 自动建表，MySQL 执行 `sql/migrate_20261109_patrol_setting.sql`），优先级 **数据库 > 环境变量**，首次无库行时页面提示「当前值来自环境变量」
- **token 只写不读**：接口仅回 `token_set` 与尾号（如 `abcd***7890`）；保存时留空=保持原值，需勾选「清除」才清空；每次保存写审计 `PATROL_CONFIG_UPDATE`（不记明文）
- **保存前试连** `POST /patrols/mcp/test`：用表单草稿真实握手，回传服务端/传输方式/工具清单，并把流清单灌进下拉框，不落库
- **流清单直接选**：配置页可「从 Graylog 拉取流清单」，三流下拉选择 stream id，选中的 id 不在清单里会提示
- **Beat 改为每分钟唤醒**，实际间隔由任务按「距上轮时间」判断，所以页面改间隔立即生效
- **权限**：查看 `inspection:read`；保存与试连限管理员 `system:*`；默认角色补齐 operator `inspection:read/run`、auditor `inspection:read`

### 安全效果巡检（v2，两层 12 项）

- **AI 巡检（新主菜单）**：从「平台体检」深化为「安全效果 + 平台运行」两层 12 项检查——新增三流覆盖（IPS/WAF/ZTNA）、封禁缺口归因（该封未封及原因分布）、处置率（24h/7d 含趋势）、持续攻击源（跨 ≥3 天重复出现，给出建议封禁时长）4 个安全效果项
- **加权评分**：封禁缺口与处置率权重 2.0、设备连通与到期解封 1.5、白名单与攻击态势 0.5——设备全在线但该封的没封，健康分不再是满分
- **KPI 快照落库**：`inspection_report` 新增 `metrics` JSON 列（处置率、缺口 IP、豁免数、持续攻击、核心三流覆盖、封禁节奏峰值、较上次分数变化），报告可横向对比
- **巡检报告落库可回看**：历史报告分页与详情弹窗，历史表带处置率与分数环比；MySQL 建表见 `sql/init.sql`，老库执行 `sql/migrate_20261107_inspection.sql`（含角色权限与 `metrics` 列补充）
- **AI 总结（增强而非依赖）**：配置 OpenAI 兼容接口（`AI_LLM_BASE_URL` / `AI_LLM_API_KEY` / `AI_LLM_MODEL`）后总结由大模型生成（提示词带缺口语境），失败或未配置自动回退内置规则总结
- **说明文档** `docs/ai-inspection.md`：12 项检查表、缺口归因口径（白名单/内网豁免不计入分母）、权重表与 metrics 示例

### 黑名单导入导出

- **IP / 域名黑名单批量导入**：粘贴文本或上传 txt/csv（UTF-8/GBK 兼容，单次 ≤5000 行），支持 `值,备注` / `值 # 备注` / `#注释` 三种写法；新增、已存在跳过、白名单豁免分别计数，内网与非法格式逐行给出原因；整批共用一个 request_id 生成封禁任务，一次提交一次下发
- **按当前筛选条件导出 CSV**：状态/来源/国家/关键词筛选原样生效，UTF-8 BOM 编码 Excel 直接打开不乱码，IP 导出含归属地四列

### Added

- **归属地异步回填，不阻塞入库**：告警处置与手工新增不再同步查 geo——记录先落库并返回，`geoip.schedule_fill()` 把 ID 交给后台线程补齐（同批去重、异常只记日志），`scripts/backfill_geo.py` 可随时兜底
- **取消独立归属地接口**：移除 `GET /ioc/geo/countries`，国家筛选复用 `GET /ioc/ips?country=`；前端国家下拉改为内置常用列表（可输入任意国家名过滤）
- **README 界面预览**：新增「界面预览」章节，展示首页大盘、IP 黑名单（流水/来源/归属地）、设备可视化配置表单、插件管理四张截图（`docs/screenshots/`）
- **IP 归属地（国家 / 省·市）**：黑名单新增「国家」「地区」两列，数据来自 ip2region 离线库（`backend/data/ip2region_v4.xdb`，约 11 MB），国内城市级中文、境外 ISO 码映射中文国名；内网地址直接标「内网」，RFC5737 保留段标「保留地址」
- **归属地快照落库**：`ioc_indicator` 新增 `geo_country` / `geo_province` / `geo_city` / `geo_isp`，写入时查一次并固化，库更新不改写历史记录；老记录由 `scripts/backfill_geo.py` 幂等回填
- **归属地运维工具**：`scripts/fetch_geoip.py` 多镜像下载 xdb（jsdelivr / ghfast / GitHub，直连与代理都试，校验文件头与体积后才替换）；服务按 mtime 热加载，换库不重启
- **按国家筛选**：`GET /ioc/ips?country=中国`，关键字搜索覆盖国家/省/市（同版本内取消了独立国家接口，筛选复用列表参数）
- **文档** `docs/geoip.md`：为什么放弃 ipip.net、数据格式、更新节奏、精度局限与排障；`GET /api/healthz` 增加 `geoip` 就绪状态

- **黑名单改为流水表（同值不合并）**：去掉 `ioc_indicator` 上的 `uk_ioc(ioc_type, normalized_value)` 唯一键，同一 IP 每次命中都新增一条记录，各自保留添加时间、过期时间、来源告警；解决「设备不支持按 IP 解封、只能等到期失效」场景下无法判断哪次下发还在生效的问题
- **来源字段** `source_type` / `source_detail` / `alert_id`：从 Graylog 告警的 `device_type` / `device_name` / `product` / `vendor` / `stream` 等字段识别来源，统一归类为 `IPS` / `WAF` / `ZTNA` / `TI` / `NTA` / `AV` / `FW` / `GRAYLOG`，界面「来源」列展示分类，悬浮显示设备名与告警 ID
- **被拦截 IOC 留痕**：内网/保留地址、白名单命中的 IOC 以 `status=rejected` / `whitelisted` 写入黑名单表并记录 `reject_reason`，不下发任务；列表与看板（新增 `ioc_rejected` 统计）可直接回答「为什么这个攻击 IP 没被封」
- **迁移脚本** `sql/migrate_20261105_ioc_history.sql`：MySQL 可重复执行，补字段 → 删唯一键改 `idx_ioc_value` → 回填历史来源；SQLite 由 `app/migrations.py` 在启动时自动升级，分步可重入，中途失败下次启动自动补齐
- **说明文档** `docs/blacklist-history.md`：为什么不再合并、状态机、解封去重规则、升级步骤与常见问题

- **阿里云 WAF 3.0 插件** `aliyun_waf_v3`：`DefenseScene=ip_blacklist`，`DescribeDefenseRules` 取全量 → 合并 → `ModifyDefenseRule` 整表回写；单规则 200 条上限（官方限制）自动分片为 `aegis-block-N`；已存在 IP 幂等跳过；写入后回读确认，避免并发覆盖导致漏封；空规则自动停用；RAM 最小权限，AK 只走 `credential_ref`，签名用 RPC HMAC-SHA1 不引入 SDK
- **插件不建模板，只推 IP**：模板由人工在 WAF 控制台预建，插件只往 `template_id` 下的 `ip_blacklist` 规则写 IP；连通性测试新增 `DescribeDefenseTemplate` 校验模板存在且场景为 `ip_blacklist`，模板 ID 填错会明确失败；新增 `auto_create_rule`（默认 `true`），设为 `false` 后连分片规则也不自动建，全部由人工建好再推
- **接入指南** `docs/plugins-aliyun-waf.md`：容量与分片规则、RAM 权限策略、模板 ID 获取、配置示例与五步验证
- **启明星辰 天清IPS 插件** `qiming_ips`：REST API v3，`POST /api/v3/login` 口令 SHA256 摘要登录取 JWT，`POST /api/v3/block_policy` 按 `type`（IP=4 / 域名=2 / URL=3 / 五元组=1 / XFF=5）封堵，`end_time` 以分钟计（0=永久）；token 按设备+账号缓存并支持 401 自动重登；只声明 BLOCK 能力，解封依赖设备端 `end_time` 到期，不伪造解封成功
- **接入指南** `docs/plugins-qiming-ips.md`：接口对应表、SHA256 与明文口令说明、设备侧准备、配置项、报文示例、五步验证与排错表
- **Palo Alto 插件** `paloalto_fw`：PAN-OS 9.1+ XML API，user-id 把 IP 注册到 DAG Tag，即时生效无需 commit；严格解析 `<response status>`，避免 200 假成功；连通性测试使用只读 `show system info`
- **启明星辰插件** `qiming_fw`：天清汉马 USG Web API，登录支持 Token / Cookie 双模式，登录路径、黑名单路径与请求体、保存生效接口全部参数化，换型号只改配置；配置保存失败整单判失败
- **接入指南** `docs/plugins-paloalto-qiming.md`：PA 侧 Tag / DAG / 策略 / API Key 四步配置与验证方法，启明 curl 三步打通法与成功判定规则
- **一键冒烟验收脚本** `scripts/smoke_test.py`：仅用 Python 标准库，覆盖界面静态资源、健康检查、登录、白名单豁免、告警接入、幂等去重、IOC 落库、插件下发、任务日志、熔断、审计与大盘共 18 项检查，退出码可直接用于发布流水线
- **验证与验收指南** `docs/verify.md`：三层验证模型（CI / 冒烟脚本 / 界面人工验收）、GitHub 上可见范围说明、三种「看到界面」的落地方式（本地 Docker / 云服务器 / Codespaces）、常见失败对照表
- **CI 工作流** `.github/workflows/ci.yml`：后端 `compileall` + `pytest`、前端 `npm ci` + `npm run build`、两份 Compose 配置校验
- **发布工作流** `.github/workflows/release.yml`：推送 `v*` tag 自动构建 `linux/amd64` / `linux/arm64` 双架构镜像并推送 `ghcr.io`，同时自动生成 GitHub Release
- **依赖自动升级** `.github/dependabot.yml`：pip / npm / GitHub Actions / Docker 基础镜像分组周更
- **云上部署与运维指南** `docs/deploy-cloud.md`：资源基线（2C4G 起）、主机初始化与安全加固、安全组与端口、HTTPS 启用、定时备份与恢复演练、Docker 日志轮转、审计表归档清理、上线自检清单、故障速查
- HTTPS 参考配置 `deploy/nginx/nginx-https.conf`（可选启用，默认仍用 HTTP 配置；证书目录不入库）
- `docs/install.md` 新增「使用预构建镜像」章节，云主机可跳过前端本地构建

### Changed

- **配置项** 新增 `GEOIP_ENABLED`（默认 true）与 `GEOIP_DB_PATH`；库缺失或依赖未安装时归属地留空，**不影响告警入库与封禁**
- **依赖** 增加 `py-ip2region>=3.0.6`（纯 Python，约 10 KB）；`docker` / 部署环境需执行一次 `python scripts/fetch_geoip.py`
- **黑名单界面**：新增「添加时间」「来源」列，状态增加 `rejected` / `whitelisted` 筛选项，拦截原因以状态悬浮提示展示；`GET /ioc/ips`、`GET /ioc/domains` 支持 `source_type` 过滤，`keyword` 扩展到来源明细与告警 ID；看板活跃黑名单卡片补充「被拦截」数量
- **解封链路按 IP 去重**：同 IP 多条流水记录时，到期扫描与白名单批量解封只对该 IP 下发一次 `UNBLOCK`；若同 IP 仍有更晚到期的记录在生效，则只标记过期、不解封；手动解封一条记录会同步把该 IP 其它 `active` 记录置为 `disabled`
- **设备配置改成可视化表单**：选择插件后，界面按插件的 `config_schema` 自动生成表单——地址类字段置顶为「① 设备连接」，业务参数归「② 业务参数」，`int` 渲染数字框、`bool` 渲染开关、`a | b` 渲染下拉、`object` 渲染 JSON 输入；说明里的「必填」「默认 xxx」自动转成校验与预填值；保留「高级模式」可切回原始 JSON 双向同步；设备列表新增「设备地址」列与「编辑」按钮；弹窗内新增「测试连接」，保存前即可验证地址与凭据
- **后端新增结构化字段描述** `build_config_fields()`（`plugins/base.py`）：由 `config_schema` + `required_config` 推导 `key / label / group / type / required / options / default / description`，`/api/v1/plugins` 直接返回，新增插件无需改前端；凭据类字段（`credential_ref`/`password`/`api_key`/`access_key_secret`）从表单中剔除
- **凭据解析抽出 `apply_credential()`**：`/plugins/test` 支持在设备保存前按 `credential_ref` 读取环境变量，未设置时返回「凭据环境变量 XXX 未设置」而不是 500
- `DeviceUpdateIn` 支持修改 `vendor` / `model`
- **插件执行接口升级为「设备 + 请求」**（v1.1 P1）：新增 `DeviceTarget`（一台具体设备：`code`/`address`/三层配置/`limits`）与 `ActionRequest`（IOC 与动作），插件方法统一为 `block(target, req)` / `unblock(target, req)` / `query_status(target, req)`；`registry.execute(target, req)` 为推荐入口，旧签名 `execute(code, op, ioc, ioc_type, config)` 仍兼容
- **设备配置分三层**：`connection`（地址/端口/TLS/超时）、`params`（业务参数）、`secrets`（凭据），支持 `{"connection":{...},"params":{...}}` 分层写法与历史扁平写法混用；合并优先级 `params < connection < secrets`，凭据永远最后覆盖
- 8 个内置插件全部迁移到新签名；worker 执行时按设备构造 `DeviceTarget`，日志输出 `task / device / plugin / op / ioc / 结果`，排查可直接定位到设备
- `docs/plugin-dev.md` 更新插件模板与设备配置章节，说明「插件是类型、设备是实例」与分层配置规则
- **插件层不再"假成功"**：`BasePlugin.query_status()` 默认由返回成功改为返回失败（未实现即失败）；SSH 插件改为校验设备回显，命中 `% Invalid input` / `Unrecognized command` / `Permission denied` 等特征或提示符超时时判失败；深信服插件校验 `applyconfig` 生效结果，接口成功但配置未生效时判失败
- **插件配置统一校验**：新增 `required_config` 与 `BasePlugin.validate_config()`，`execute()` 与连通性测试前统一校验必填项与 `credential_ref` 注入结果，缺项返回「插件配置错误」而非设备侧报错
- **连通性测试不再 500**：新增 `BasePlugin.safe_test_connection()`，`POST /plugins/test` 与设备连通性测试遇到的任何异常都收敛为结构化失败结果
- 插件注册时校验能力声明：`capabilities` 出现未知动作直接拒绝启动，避免 manifest 与实现不一致
- 布尔/整数配置统一走 `as_bool()` / `as_int()`，修复字符串 `"false"` 被当成 True（自签证书设备 SSL 校验失效）的问题
- `docs/plugin-dev.md` 补充 `required_config` 用法与"不得假成功"硬性规范；新增 `backend/tests/test_plugins.py` 12 项回归测试
- 前端镜像构建改为 `npm ci`（严格按 `package-lock.json`），镜像构建可复现
- 项目正式命名为「宙斯盾 AegisSoc」，定位升级为**通用安全运营自动化 AI+SOC 平台**
- 仓库名、Compose 项目名、数据库名 / 用户名、Celery 队列与任务名、Redis 键前缀、logger 名、npm 包名中的旧项目标识统一迁移为 `aegis*`
- 外部日志平台 `Graylog` 的 Webhook 接口、`GRAYLOG_*` 变量与文档表述保持原名，未受影响

## [1.0.0] - 2026-11-03

首发版本，对应《通用安全运营自动化平台需求说明书与架构方案 V1.0》的 MVP 闭环。

### Added

- **平台底座**：FastAPI + SQLAlchemy 2.0 + Pydantic v2，统一响应格式与全局异常处理，JWT + RBAC（`admin` / `operator` / `auditor`）
- **数据层**：20 张业务表（附录 A 全量 DDL），首次启动自举角色、管理员、默认策略、示例设备与白名单
- **告警接入**：`POST /api/v1/alerts/graylog`（Secret + 时间戳防重放 + `uk_alert_id` 去重）与 `POST /api/v1/alerts/generic`，快速返回 `accepted`
- **IOC 管理**：IP / 域名黑名单 CRUD、来源标记、标签备注、过期时间；IP 白名单 CRUD、CIDR 批量导入与包含检查
- **硬性安全边界**：白名单优先豁免、内网/环回/保留地址禁止封禁、CIDR 最小网段约束、IOC 类型与设备能力矩阵匹配
- **策略引擎**：阈值、置信度、风险等级、时间窗、审批开关、封禁时长、全局熔断
- **异步执行**：Celery Worker + Beat，幂等任务、指数退避重试、状态回执与请求/响应报文留痕、到期自动解封
- **插件网关**：Manifest 能力声明 + 注册式插件框架，内置 `mock` / `http_generic` / `ssh_firewall` / `sangfor_ips`
- **管理界面**：Vue3 + Element Plus，登录、大盘、告警、黑名单、白名单、设备、插件、策略、任务、审计、系统设置（熔断开关）
- **可观测与审计**：全链路 `operation_audit`、`device_task_log`、健康检查 `/api/healthz`、Swagger `/api/docs`
- **交付**：Apache 2.0、两套 Dockerfile、7 容器 Docker Compose、`docs/` 六篇文档、单元测试与端到端 mock 链路测试

### 暂未包含（规划 v1.1）

AI 安全巡检插件实现、可视化 DAG 工作流编排、审批流增强、DMZ 中转 Agent、Demo 模式全套 Graylog 编排、插件独立进程/签名校验。详见 README Roadmap。
