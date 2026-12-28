# API 参考

交互式文档：`http://<host>:8080/api/docs`（FastAPI 自动生成 OpenAPI 3）。
所有业务接口前缀：`/api/v1`。

## 1. 统一返回格式

```json
{ "code": 0, "msg": "success", "data": { } }
```

| code | HTTP | 含义 |
|---|---|---|
| 0 | 200 | 成功 |
| 400 | 400 | 参数非法 / 业务校验失败（如内网 IP 禁止封禁、IP 格式错误） |
| 401 | 401 | 未登录、凭证过期、用户名或口令错误 |
| 403 | 403 | 权限不足、Webhook Secret 无效、**命中白名单禁止封禁** |
| 404 | 404 | 资源不存在 |
| 500 | 500 | 服务内部异常（详情见服务端日志） |

列表接口统一返回：

```json
{ "code": 0, "data": { "items": [], "total": 0, "page": 1, "page_size": 20 } }
```

分页参数：`page`（默认 1）、`page_size`（默认 20，最大 200）。

## 2. 鉴权

| 方式 | 适用 |
|---|---|
| `Authorization: Bearer <JWT>` | 除登录、Graylog Webhook、健康检查外的所有接口 |
| `?secret=<GRAYLOG_WEBHOOK_SECRET>` 或 `X-Graylog-Secret` | `POST /alerts/graylog` |
| 无鉴权 | `POST /auth/login`、`GET /api/healthz`、`GET /system/status`、`GET /api/docs` |

JWT 有效期由 `JWT_EXPIRE_MINUTES` 控制（默认 480 分钟）。

RBAC 角色：

| 角色 | 权限 |
|---|---|
| `admin` | 全部（含用户管理、熔断开关、改密） |
| `operator` | 告警、IOC、白名单、设备、插件、策略、任务的读写；审计只读 |
| `auditor` | 全部只读 |

## 3. 接口清单

### 认证

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/auth/login` | 登录，返回 `access_token` / `must_change_password` |
| POST | `/auth/password/change` | 修改口令（首次登录强制） |
| GET | `/auth/me` | 当前用户信息 |

### 告警

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/alerts/graylog` | Graylog Webhook（Secret 校验、去重、快速 `accepted`） |
| POST | `/alerts/generic` | 通用告警入口（需 JWT） |
| GET | `/alerts` | 告警列表（`status` / `source_system` / `keyword`）；不返回 `raw_payload`（SQL 层 defer），分页计数走 `count(alert_event.id)` |
| GET | `/alerts/{id}` | 告警详情（含 `raw_payload`） |

`POST /alerts/graylog` 响应示例：

```json
{
  "code": 0,
  "data": {
    "status": "accepted",
    "alert_id": "demo-001",
    "duplicated": false,
    "ioc_count": 1,
    "task_count": 1,
    "message": "命中策略 default-auto-block，生成 1 个任务"
  }
}
```

### IOC 黑名单

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/ioc/ips` | IP 黑名单列表 |
| GET | `/ioc/stats/ban-layers` | 封禁分层账本：第一层 Graylog 告警封禁 vs 第二层 AI 巡检补封（`days` 默认 7，范围 1–90；`refresh=true` 跳过 30s 缓存重新统计） |
| POST | `/ioc/ips` | 新增 IP 黑名单（白名单命中返回 403；`dispatch` 控制是否立即下发） |
| GET | `/ioc/ips/{id}` | 详情 |
| PUT | `/ioc/ips/{id}` | 更新置信度/风险/过期/标签/备注/状态 |
| DELETE | `/ioc/ips/{id}` | 删除并自动生成 `UNBLOCK` 任务 |
| GET | `/ioc/domains` | 域名黑名单列表 |
| POST | `/ioc/domains` | 新增域名黑名单 |
| GET | `/ioc/domains/{id}` | 详情 |
| DELETE | `/ioc/domains/{id}` | 删除并生成解封任务 |

`POST /ioc/ips` 请求示例：

```json
{
  "ioc_value": "8.8.8.8",
  "confidence": 85,
  "risk_level": "high",
  "duration_seconds": 7200,
  "tags": ["bruteforce"],
  "remark": "Graylog 告警联动",
  "dispatch": true
}
```

`GET /ioc/ips` 支持 `status`（`active` / `rejected` / `whitelisted` / `expired` / `disabled`）、
`source_type`（`IPS` / `WAF` / `ZTNA` / `TI` / `GRAYLOG` / `MANUAL` / `API` …）、
`country`（归属国家精确匹配，如 `中国`）、
`keyword`（匹配 IP、备注、来源明细、告警 ID、国家/省/市）四个过滤条件。

列表项在原有字段外新增：

| 字段 | 说明 |
|---|---|
| `created_at` | 添加时间（每次入库固定，界面「添加时间」列） |
| `source_type` | 来源分类，如 `WAF`、`IPS`、`ZTNA`、`TI` |
| `source_detail` | 来源原始标识：设备名 / stream / vendor |
| `alert_id` | 触发该记录的告警 ID |
| `reject_reason` | 被拦截/豁免的原因，或到期未解封的说明 |
| `geo_country` | 归属国家（中文，如 `中国` / `美国`；内网地址为 `内网`） |
| `geo_province` / `geo_city` | 归属省 / 市，境外为英文原文 |
| `geo_isp` | 运营商（如 `电信`、`Google LLC`），库中无则为 `null` |
| `geo_region` | `geo_province` 与 `geo_city` 合成的展示字段（直辖市去重） |

> 归属地来自 ip2region 离线库，**入库后由后台线程异步回填**（通常亚秒级完成），
> 记录创建接口会立即返回，不等 geo 查询；库未安装时该组字段保持 `null`，
> 不影响入库与封禁。**没有独立的归属地查询接口**——列表接口的 
> `country` 参数与 `keyword`（覆盖国家/省/市）即可满足筛选。详见 `docs/geoip.md`。

> 黑名单是**流水表，同值不合并**：同一 IP 多次命中会生成多条记录，
> 各自带添加时间与过期时间。规则细节见 `docs/blacklist-history.md`。

### 白名单

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/whitelist/ips` | 白名单列表 |
| POST | `/whitelist/ips` | 新增（单 IP / CIDR），`unblock_existing=true` 时自动解封网段内已下发黑名单 |
| POST | `/whitelist/ips/import` | 批量导入（`text`，每行一条，支持 `#` 注释） |
| GET | `/whitelist/ips/check?ip=` | 检查 IP 是否命中白名单 |
| DELETE | `/whitelist/ips/{id}` | 删除白名单 |

### 设备与插件

| 方法 | 路径 | 说明 |
|---|---|---|
| GET / POST | `/devices` | 设备列表 / 新增 |
| PUT / DELETE | `/devices/{id}` | 更新 / 删除 |
| POST | `/devices/{id}/test` | 连通性测试并同步状态 |
| GET | `/plugins` | 插件清单（含 Manifest） |
| POST | `/plugins/test` | 插件连通性测试 |

### 策略

| 方法 | 路径 | 说明 |
|---|---|---|
| GET / POST | `/policies` | 策略列表 / 新增 |
| GET / PUT / DELETE | `/policies/{id}` | 详情 / 更新 / 删除 |
| POST | `/policies/{id}/toggle` | 启停 |

关键字段：`priority`、`min_confidence`、`threshold_count` + `window_minutes`、`risk_levels`、`target_plugins`、`block_duration`、`require_approval`、`auto_dispatch`。

### 任务

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/tasks` | 任务列表（`task_status` / `operation` / `keyword`） |
| GET | `/tasks/{id}` | 任务详情 + `device_task_log` 请求/响应留痕 |
| POST | `/tasks/{id}/retry` | 人工重试 |
| POST | `/tasks/{id}/cancel` | 取消 |
| POST | `/tasks/{id}/approve?approve=true|false&reason=` | 审批通过 / 拒绝 |
| GET | `/tasks/metrics/summary` | 状态汇总（MySQL `GROUP BY task_status` 计数，不拉全表） |

任务状态：`PENDING` / `RUNNING` / `SUCCESS` / `FAILED` / `RETRY` / `CANCELED` / `APPROVING` / `REJECTED`。

### 审计、大盘、系统

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/audit` | 审计日志（`op_type` / `operator`） |
| GET | `/dashboard` | 首页统计（`ineffective_block`：近 24h 封禁未生效提示；`patrol_overview`：近 24h 日志巡检态势——轮次/可疑命中/可封禁候选/异常账号/规则 Top5/24 小时趋势/最近一轮）。整页结果 Redis 缓存 30s；`kill_switch` 每次实时读取不随缓存延迟；`recent_alerts` 不再在页面展示（接口保留，不含 `raw_payload`） |
| POST | `/dashboard/ai-summary` | 首页「AI 大盘总结」：把脱敏聚合指标交 AI 生成风险等级/总结/关键发现/建议（`dashboard:read`）；同一指标指纹缓存 10 分钟，`?force=1` 强制重算；统一经 `ai.guard.send`（审计 `purpose=dashboard_summary`） |
| GET | `/system/status` | 版本、环境、缓存、熔断、插件数 |
| GET / POST | `/system/kill-switch` | 读取 / 设置全局自动封禁熔断 |
| GET | `/system/users` | 用户列表（仅 admin） |
| GET | `/system/settings` | 告警接口来源 IP 限制 |
| PUT | `/system/settings` | 保存来源 IP 限制 |
| GET / PUT | `/system/ip-verdict` | IP 真伪研判（可信代理 / 取链策略） |
| **GET** | **`/system/config`** | **运行配置：分组、类型、范围、当前值；secret 只回掩码与尾号，另回 `master_key` 表示能否加密保存** |
| **PUT** | **`/system/config`** | **保存 `{values: {...}}`：只提交改动项；secret 留空/`********` = 不修改，`__clear__` = 清空。保存即生效（标 `restart` 的除外）** |
| **POST** | **`/system/config/ai/test`** | **测试 AI 接口连通性：`{base_url?, api_key?, model?}` 可传页面上未保存的值，空则用已保存配置。只发一句固定握手语、不带业务数据；返回 `status`（ok/invalid/failed）、`reason`/`advice`、`endpoint`（去 query）、`key_tail`、`reply_preview`、`hints`。失败也写 `ai_call_log` 与审计 `AI_CONNECTION_TEST`，不记 Key** |
| GET | `/api/healthz` | 健康检查（非 `/api/v1` 前缀） |

### AI 接入（状态与外发记录）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/ai/status` | `inspection:read` | 是否已接、当前档位、模型/提供方、24h 调用分布、最近一次调用与诊断提示；**不返回密钥** |
| GET | `/ai/calls?limit=` | `inspection:read` | 最近外发记录（`limit` 1–200，默认 20），含 `blocked` / `failed`，字段清单只记逻辑名 |

口径见 `ai-data-boundary.md`；配置本身在 `/system/config`（页面管理、加密落库）。
「AI 接入」页的「接入配置」表单复用 `/system/config` 与 `/system/config/ai/test`，
写入需要 `system:*`，读取状态仍只需 `inspection:read`。

### 数据源（日志源）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/log-sources` | `inspection:read` | 数据源清单 + 最近一轮健康度；同一 `source_code` 可有多条流（按流名 `name` 区分） |
| GET | `/log-sources/field-catalog` | `inspection:read` | 契约字段目录与按源预设（必填/复核下拉的数据来源） |
| POST | `/log-sources` | `system:*` | 新增数据源流：`{name, source_code, ...}`；`name` 大写唯一（≤16 字符），`source_code` ∈ ips/waf/ztna/nta；同名返回 409；写审计 `LOG_SOURCE_CREATE` |
| PUT | `/log-sources/{key}` | `system:*` | 局部更新一条流；`key` 为流名（如 `ZTNA-AUTH`，同源多流精确命中）或 `source_code`（兼容旧路径，定位该源第一条流）；写审计 `LOG_SOURCE_UPDATE` |
| POST | `/log-sources/{key}/probe` | `system:*` | 立即试取一条流，返回实际发送的 MCP 参数与原始返回；`key` 同上 |

同源多流示例（`ZTNA-AUTH` 认证前流，告警类）见 `log-source-spec.md §6.1`。

### 恶意域名清单（只备查，不封禁）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/threat-domains` | `inspection:read` | 域名台账（`page`/`page_size`/`keyword`/`threat`），按最近命中倒序 |
| GET | `/threat-domains/overview` | `inspection:read` | 总数、24h 新增、威胁分类分布、最近一次采集结果 |
| GET | `/threat-domains/export` | `inspection:read` | 按筛选导出 CSV（UTF-8 BOM） |
| GET | `/threat-domains/config` | `inspection:read` | 采集设置 + 生效 `stream_id` + 可选数据源 |
| PUT | `/threat-domains/config` | `system:*` | 保存采集设置；切换数据源/stream/查询会清空增量水位 |
| POST | `/threat-domains/collect?backfill_days=` | `inspection:run` | 立即采集；带 `backfill_days` 强制回填（重复回填会重复累计命中次数） |

口径、表结构与排错见 `threat-domain-ledger.md`。**不建 IOC、不生成任务、不写黑名单。**

### 日志巡检（候选单 IP 封禁）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/patrols/candidates/ban` | `ioc:*` | 按单个 IP 封禁巡检候选：`would_block` / `skipped_repeat` 可封（后者只是 24h 自动去重，IP 并未进黑名单，人工确认可覆盖）；服务端复核白名单（403）/内网/网段/已封；复用黑名单手动新增链路写 `PATROL` 来源 IOC、生成并下发 `BLOCK` 任务；写审计 `PATROL_MANUAL_BAN`；不改写巡检历史行 |

`POST /patrols/candidates/ban` 请求示例：

```json
{
  "ip": "45.83.220.10",
  "run_id": 123,
  "duration_seconds": 86400,
  "remark": "日志巡检候选封禁（批次 #123）"
}
```

`duration_seconds` 默认 `86400`（24 小时），`0` 或 `null` 表示永久；`run_id` 可选，
指定时要求该批次存在该 IP 且判定为 `would_block` / `skipped_repeat`。响应 `data` 含 `id` / `ip` /
`candidate_id` / `run_id` / `duration_seconds` / `expire_at` / `task_count` / `remark`。
口径见 `graylog-patrol.md`。

### 日志巡检（规则级 IP 白名单）

历史候选 IP 表「加白」：针对命中的规则（如 `auth_redirect_scan`）把 IP 加白，后续巡检该规则不再把它列为候选；
同一 IP 命中的其它规则仍照常判定。只影响巡检候选，不写系统白名单、不下发设备；可随时取消加白。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/patrols/rule-whitelist` | `inspection:read` | 当前规则白名单映射 `{items: {规则key: [ip...]}}` |
| GET | `/patrols/rule-whitelist/items?ip=&rule_key=` | `inspection:read` | 全局白名单明细（巡检页「规则白名单」弹窗）：返回 `{items: [{id, ip_value, rule_key, rule_name, weight, remark, created_by, created_at}], total}`；`ip` 模糊匹配、`rule_key` 精确筛选（未知规则 400） |
| POST | `/patrols/rule-whitelist` | `inspection:run` | 加白：`{ip, rule_keys: [...], remark?}`；仅公网单 IP（不支持 CIDR）、规则 key 必须是 IP 规则；幂等，返回 `{ip, added, items}`；写审计 `PATROL_RULE_WHITELIST_ADD` |
| DELETE | `/patrols/rule-whitelist?ip=&rule_key=` | `inspection:run` | 取消该 IP 在该规则下的加白，返回 `{ip, rule_key, removed, items}`；写审计 `PATROL_RULE_WHITELIST_REMOVE` |

落库表 `patrol_rule_whitelist`（唯一键 `rule_key + ip_value`）；每轮巡检在跨窗补建之后、闸门判定之前
按白名单剔除对应规则命中，剔除后无规则剩余的候选不再落库。口径见 `graylog-patrol.md`。

### 日志巡检（日报 / 周报 / 月报）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/patrols/reports?type=daily\|weekly\|monthly` | `inspection:read` | 报告列表（按周期倒序，每类最多返回保留期 +1 条：日报 31 / 周报 5 / 月报 3；实际只保留 日报 30 天 / 周报 4 期 / 月报 2 期）。列表直接带 `stats` 聚合统计与 `ai_analysis` 总结，另回 `retention` 口径；非法 `type` 返回 400 |
| POST | `/patrols/reports/generate` | `inspection:run` | 生成 / 重新生成报告：`{report_type, period_key?, force?}`；`period_key` 缺省取最近一个已结束周期（昨日 / 上周 / 上月），格式 `YYYY-MM-DD` / `YYYY-Www` / `YYYY-MM`；**只允许已结束周期**（未结束 / 未来周期返回 400）；成功返回 `{report}` 并写审计 `PATROL_REPORT_GENERATE` |

周期按北京时间切分、库内 UTC 存储；每日 00:10（Beat `aegis.patrol_report`）自动生成昨日日报，
昨日为周日 / 月末顺带生成周报 / 月报，随后清理过期报告。AI 总结统一经 `ai.guard.send`
（`purpose=patrol_report_daily|weekly|monthly`），只发聚合计数与规则名；`stats.top_candidates`
只在内部页面展示、不进入 AI payload。口径见 `graylog-patrol.md`、`ai-data-boundary.md`。

### 全局搜索（只读溯源）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/trace/config` | `inspection:read` | 当前搜索模式（`local`/`full`）、可选模式、可用日志流、实时上限与范围键 |
| PUT | `/trace/config` | `system:*` | 保存搜索模式 `{mode}`（落 `system_setting.trace_search_mode`），写审计 `TRACE_SEARCH_CONFIG_UPDATE` |
| GET | `/trace/search?q=&range=&start=&end=&mode=` | `inspection:read` | 输入 IP/域名/URL（自动取 host）；本地 5 层同步返回；`mode=full`（或配置为 full）额外返回实时任务 `job` |
| GET | `/trace/jobs/{job_id}` | `inspection:read` | 轮询 Graylog 实时任务进度与结果（缓存 TTL 1 小时）；不存在返回 404 |
| POST | `/trace/jobs/{job_id}/cancel` | `inspection:read` | 请求取消实时任务（分片边界生效，保留已取部分）；不存在返回 404 |

`range` 取 `1h/24h/7d/30d/all`（默认 `7d`）或配合 `start/end`（ISO，最多 30 天）。
本地 5 层、缺口标注、实时切片/上限/聚合与时间线/关系口径见 `trace-search.md`。
**只读本地库，不写业务表；实时结果只放缓存不落长期表；不触发封禁。**

## 4. 关键业务规则（调用方需知）

1. **白名单优先**：命中白名单的地址一律豁免，手动加入黑名单返回 `403`；
2. **内网/保留地址禁止封禁**：`10./172.16-31./192.168./127./169.254./224./RFC5737 文档地址` 等一律拒绝，CIDR 最大 `/16`（IPv6 `/64`）；被拒绝的 IOC 仍会以 `status=rejected` 留在黑名单表（`reject_reason` 记录原因），只是不下发任务；
3. **IOC 类型隔离**：任务只下发给在能力矩阵中声明了对应 `ioc_type` 的设备；
4. **幂等**：同一 `request_id` + IOC + 设备 + 操作只生成一个任务；重复告警返回 `duplicated: true`；
5. **熔断**：开启后新告警只留痕，`task_count = 0`；
6. **异步**：告警接口不等设备返回，任务结果查 `/tasks/{id}`。
