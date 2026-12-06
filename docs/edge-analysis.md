# 边界安全产品分析设计（IPS / WAF / NTA）

> 2026-12-03 落地。回答两个问题：日志标准化设计确认、边界分析报表与菜单扩展。

## 1. 日志标准化设计确认

**确认：现状就是「平台契约字段 + 每设备 field_mapping 映射」的标准化设计。**

| 层 | 实现 |
|---|---|
| 平台契约字段 | `patrol_settings.ROLE_LABELS`：`ts` 时间、`src_ip` 源 IP、`action` 动作、`severity` 级别、`url`、`status_code`、`ua_raw`、`ua_class`、`username`、`dst_domain` 等 |
| 每设备映射 | 每个数据源流的 `field_mapping`：`平台字段 → Graylog 实际字段`。WAF：`url→r_url`、`action→waf_action`；零信任：`url→request_uri`、`status_code→response_status`、`username→employee_id` 等 |
| 解析优先级 | `resolve_field()`：显式映射 > 内置别名（`ts→timestamp`、`src→source`）> 同名直传 |
| 取回归一化 | `_fetch_stream()` 内 `_apply_field_mapping()` 把厂商字段名反写回契约字段，之后所有分析只读契约字段 |
| 必填校验 | `required_fields` + `validate_required_fields()`：`ts`/`src_ip` 为阻断项，其余按源给建议 |

因此边界分析报表只读 `src_ip`/`action`/`severity` 三个契约字段，不关心厂商原始列名。

## 2. 为什么会新建预聚合表

真机多次出现 24h/7d 打开行为分析页 timeout——根因是实时打 Graylog 拉全窗口日志。边界分析采取同样的架构结论：

- 不实时查 Graylog；复刻 LBA 采集器，新建 `edge_event_hourly`（源 × 小时桶）预聚合；
- Beat 每 5 分钟唤醒 `aegis.run_edge_collect`，按水位增量逐源拉日志、按小时桶合并；
- 页面 1h/24h/7d/30d 四个窗口只读本地表，秒开；表空时 `source=store_empty` 提示「数据生成中」。

## 3. 数据表

### 3.1 `edge_event_hourly`

| 列 | 说明 |
|---|---|
| `source_code` / `bucket` | 源（ips/waf/nta）+ 小时起点（UTC），唯一键 |
| `requests` | 事件数，按事件键去重（跨轮重叠不虚增） |
| `src_ips` | JSON `{攻击IP: count}`——攻击 IP 数与 Top IP |
| `actions` | JSON `{action 原值: count}`——动作分类汇总（取契约字段原值，不强制归一） |
| `severities` | JSON `{severity 原值: count}`——级别分布 |
| `event_keys` | 事件去重键（封顶 1000） |
| `last_active` | 桶内最新事件时间 |

明细列有封顶（IP 500、键 1000、JSON 60KB），超限按计数/时间保留 Top N，避免 64KB TEXT 列截断成非法 JSON。

### 3.2 `edge_collect_state`

按源一行：水位 `watermark`（已合并最大 seen_at）、最近一轮状态/时间/条数。水位语义同 LBA：`[watermark-2min, now]`，重叠 + 事件键去重。

两表均由 `bootstrap._create_missing_tables()` 幂等补建，老库升级无需手工 SQL。

## 4. 采集器 `edge_collector.py`

- `edge_streams(cfg)`：只采 `purpose` 含 `edge`、在 `EDGE_SOURCES=(ips,waf,nta)` 内、已启用的源；零信任由 LBA 采集器负责，不重复拉。
- `_norm_records()`：`_fetch_stream` 已按 field_mapping 归一化，这里只读契约字段，坏行（无 IP）跳过。
- `_merge_group()`：按 (源, 小时桶) 增量合并，事件键 `时间+IP+action+severity+rule` 去重。
- `run_collect()`：逐源采集，单源失败不影响其他源；被截断时回溯补拉（最多 10 轮）。

## 5. 报表口径 `edge_analysis.py`

`overview(source, range, refresh)` 四个窗口只读本地，产出：

| 指标 | 来源 |
|---|---|
| `requests_total` | 窗口内桶 `requests` 之和 |
| `src_ip_count` | 跨桶 `src_ips` 键去重数 |
| `action_breakdown` | 跨桶 `actions` 按值累加，降序 |
| `severity_breakdown` | 跨桶 `severities` 按值累加，降序 |
| `top_ips` | `src_ips` 计数降序 Top 10，可一键加黑（只含真实攻击源） |
| `proxy_ips` | `proxy_ips` 计数降序 Top 10——未配可信代理网段时无法还原的私网代理源，单列展示、不进攻击榜 |
| `proxy_ip_count` | 待还原代理源去重数；与 `src_ip_count` 口径不同，页面 KPI 会单独提示 |
| `trend` | 按小时桶计数，超 60 点下采样 |

边界小时桶整体纳入（存桶级计数，无法按事件时间精确裁剪；宁可多算一小时不漏攻击）。缓存键 `edge:overview:{source}:{range}`，TTL 120s，`refresh=true` 跳过缓存——对齐行为分析页「更新」语义。

## 6. 菜单扩展：按用途标记

- 数据源 `purpose` 增加 `edge` 值（数据源页勾选「边界分析」）。老配置/env 默认流无 purpose 时，`DEFAULT_PURPOSE` 给 IPS/WAF/NTA 默认补 `edge`（开箱即用）；用户在数据源页取消勾选即停用。
- `normalize_streams()` 的 purpose 白名单已加入 `edge`，避免规范化时丢失。
- 前端 `MainLayout` 的边界分析子菜单由 `/edge/sources` 动态生成：只显示 `configured && enabled` 的源；接口失败时保留静态三源兜底。
- 新接一个设备：在数据源页填 stream_id、勾「边界分析」→ 菜单自动多一个入口、采集器自动开始采集，无需改代码。

## 7. API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/edge/overview?source=&range=&refresh=` | `lba:read` | 单源报表，只读本地 |
| GET | `/api/v1/edge/sources` | `lba:read` | 可分析数据源清单（驱动菜单） |
| GET | `/api/v1/edge/collect-status` | `lba:read` | 采集器状态（诊断） |

`source ∈ {ips, waf, nta}`，`range ∈ {1h, 24h, 7d, 30d}`；非法值 400。

## 8. 定时任务与部署

- Beat：`edge-collect-every-5-minutes`（`aegis.run_edge_collect`，每 300s）。
- **VM 升级必须 api/worker/frontend 一起 build**：新采集器跑在 worker 里，只重启 api 会导致报表永远是 `store_empty`。

```bash
git pull && docker compose build api worker frontend && docker compose up -d api worker frontend
```

首次部署或新增数据源后，采集器首轮回填 30 天（受单次 5000 条上限约束，后续轮补齐）。
