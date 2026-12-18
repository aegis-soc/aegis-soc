# 恶意域名清单（只备查，不封禁）

> 菜单：**AI 分析 → 恶意域名清单**（`/threat-domains`）
> 用途：把微步 IPS 出向 DNS 威胁日志里的恶意域名定时拉取下来、按域名去重归档，
> 供事后检索与取证。**不建 IOC、不生成设备任务、不写黑名单，也不改 Graylog。**

## 1. 边界：与「域名黑名单」的区别

| | 恶意域名清单（本模块） | 域名黑名单（`BlacklistDomain`） |
|---|---|---|
| 写入来源 | 定时从 Graylog MCP 拉取（按域名去重累计） | 手工新增 / 导入 / 告警自动创建 |
| 是否下发 | 否 | `active` 会匹配设备并生成 BLOCK 任务 |
| 过期 | 不过期 | 按策略/时长过期并生成解封任务 |
| 用途 | 发现记录、事后备查 | 封禁口径 |

清单里发现要封的域名，目前仍到「黑名单 → 域名」手工新增或导入。

## 2. 数据来源与配置

不改 Graylog（不做 Pipeline 字段归一）、不新建数据源：复用日志巡检已配的 Graylog
MCP 连接（`PATROL_MCP_URL` / Token / 查询工具），**只借用 `ips` 数据源的
`stream_id`**，查询与列名由本模块自己发参（与巡检取数互不影响）：

| 配置项 | 默认 | 说明 |
|---|---|---|
| 数据源 | `ips` | 下拉选自「数据源」页已有源，自动带出它的 `stream_id` |
| stream_id 覆盖 | 空 | 留空用所选源的；同一 Graylog 流、或独立流都可直接填 |
| Graylog 查询 | `onesig_app_name:dns` | 只取 DNS 类威胁；可加 `AND onesig_threat_name:黑产团伙` 等 |
| 域名字段 | `onesig_object` | 原始列名 |
| 威胁分类字段 | `onesig_threat_name` | 如「黑产团伙」 |
| 威胁类型字段 | `onesig_app_name` | 如 `dns` |
| 来源 IP 字段 | 空 | 留空自动尝试 `src_ip` / `source_ip` / `client_ip` / `srcip` / `sip` |
| 来源展示名 | 空 | 留空用数据源名称；可填如「微步 IPS · 出向」 |
| 采集间隔 | 300 秒 | Beat 每分钟唤醒，按此判断是否到点（改配置无需重启） |
| 默认回填天数 | 7 天 | 首次采集按天切片回填；0 = 只看近 1 小时 |
| 记录最近来源 IP | 开 | 存 `threat_domain.last_src_ip` |

页面右上「采集设置」可改上述项（需 `system:*`）；「立即采集」执行增量（首轮自动按默认天数回填）；
弹窗内「回填最近 N 天」强制重扫该天数的窗口——**重复回填会重复累加命中次数**，正常补数跑一次即可。

## 3. 采集机制

1. 窗口：首轮 / 显式回填按 24 小时切片（每片 ≤ `SLICE_LIMIT = 2000` 条），增量从水位
   `cursor_end` 到当前时刻一段；切片避免一次打满上限漏数据。
2. 取回后按配置的列名取原始值：域名小写、去尾点、丢弃 IP/带空格/通配符等非法值；
   时间解析为 naive UTC；来源 IP 去端口并校验为合法地址（内网地址也保留，便于定位谁访问）。
3. 同批记录先按域名聚合（命中次数、首末时间、分类集合、最近来源 IP、最近样本），
   再按域名 upsert 到 `threat_domain`：命中数累加、`first_seen` 取更早、`last_seen` 取更晚、
   分类合并去重、`sample` 保留最近一条原始字段摘录。
4. MCP 失败 / 超时：本轮 `last_status=error`、**不推进水位**，下一轮从同一位置重试；
   未找到 `stream_id` 记 `skipped`，同样不推进水位。
5. 水位切换数据源 / `stream_id` / 查询条件时自动清空，避免拿旧位置去跳新流日志。

## 4. 表与接口

表 `threat_domain`（`sql/init.sql`、`Base.metadata.create_all` 自动建）：

| 列 | 说明 |
|---|---|
| `domain` | 域名，唯一键 |
| `threat_names` | 威胁分类，多个用英文逗号拼接（页面按标签展示） |
| `app_name` | 威胁类型（如 dns） |
| `hit_count` | 累计命中次数 |
| `first_seen` / `last_seen` | 首次 / 最近命中时间（UTC，页面转本地） |
| `last_src_ip` | 最近一条的来源 IP |
| `source_label` | 来源展示名 |
| `sample` | 最近一条命中的原始字段摘录（JSON，页面展开可看） |

表 `threat_domain_setting`（单行 id=1）：采集配置 + 状态（`cursor_end` / `last_run_at` /
`last_status` / `last_message` / `last_fetched` / `last_new` / `last_changed`）。

接口（前缀 `/api/v1`）：

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/threat-domains?page=&page_size=&keyword=&threat=` | `inspection:read` | 域名台账（按最近命中倒序） |
| GET | `/threat-domains/overview` | `inspection:read` | 总数、24h 新增、分类分布、最近采集结果 |
| GET | `/threat-domains/export?keyword=&threat=` | `inspection:read` | 导出 CSV（UTF-8 BOM，最多 5 万行） |
| GET | `/threat-domains/config` | `inspection:read` | 采集设置 + 生效的 `stream_id` + 可选数据源 |
| PUT | `/threat-domains/config` | `system:*` | 保存设置；切换取数目标时清空水位；写审计 |
| POST | `/threat-domains/collect?backfill_days=` | `inspection:run` | 立即采集；带 `backfill_days` 强制回填 |
| — | Celery Beat `aegis.run_threat_domain_collect`（每 60s 唤醒） | — | 按 `enabled` + 间隔决定是否真跑 |

## 5. 验证与排错

1. 页面顶部提示「还没有可用的 stream_id」→ 先到「数据源」给 IPS 源绑定 `stream_id`，
   或在「采集设置 → stream_id 覆盖」直接填；
2. 点「立即采集」→ 提示「回填：拉取 N 条，域名 M 个（新增 x / 已有 y）」；
3. 列表出现域名，展开行能看到 `onesig_object` / `onesig_threat_name` / `timestamp` 样本；
4. 若拉取 0 条：用「探测」核对同一 `stream_id` 近 10 分钟是否有日志；确认时间窗与
   设备时钟一致；核对查询 `onesig_app_name:dns` 的字段确实存在；
5. 若任务里报 `last_status=error`：看 `last_message`，多为 MCP 不可达 / Token 失效 /
   服务端拒收 `fields`（已自动退回不指定列重试一次）。
