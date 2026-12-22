# 全局搜索（本地优先 + Graylog 实时溯源）

> 菜单：**全局搜索**（`/trace`）
> 用途：输入任意 IP 或域名（粘贴 URL 自动取 host），一次看全该对象在平台各处的
> 日志流线索、时间线与关联关系，可作为溯源入口。**全程只读：不改任何表结构、
> 不写业务表、不触发封禁**；实时任务状态与结果只放缓存（Redis，TTL 1 小时）。

## 1. 搜索模式（配置项）

配置键 `trace_search_mode`，落 `system_setting` 表（默认 `local`）；页面右上可切换：

| 模式 | 行为 |
|---|---|
| `local`（本地搜索，默认） | 只查本地 5 层（见 §2），同步返回、秒开 |
| `full`（全量搜索） | 本地 5 层同步返回后，再异步向每条已启用的日志流查 Graylog 实时日志（见 §4） |

- 读取配置：`GET /api/v1/trace/config`（`inspection:read`）；修改：`PUT /api/v1/trace/config`
  （`system:*`，写审计 `TRACE_SEARCH_CONFIG_UPDATE`，content `{"mode": "..."}`）；
  页面仅 `admin` 可切换。
- 单次请求可用 `mode=local|full` 覆盖（诊断/接口联调用），非法值 400。

## 2. 本地 5 层（只读本地库）

| 层 | 数据表 | 匹配规则 | 域名查询 |
|---|---|---|---|
| 黑名单 | `ioc_indicator` + `ioc_ip_detail` / `ioc_domain_detail` + `ip_whitelist` + `device_task` | IP：`normalized_value` 精确 + `ip_bin/prefix_len/address_family` CIDR 包含（与 `validate_ioc` 写入格式一致）；域名：`root_domain` 取行后双向后缀匹配（父域/子域都算，`*.` 通配同口径）+ `normalized_value` 精确；白名单复用 `check_whitelist`；任务按 `ioc_value` / 命中 `ioc_id` | 支持 |
| 巡检历史 | `patrol_candidate` + `patrol_run` + `patrol_ip_round` | IP：候选逐轮判定（decision / hits / rules（含 `threshold` / `desc` / `evidence`）/ `samples` / streams / 原因）+ 48h 逐轮留痕 + 窗口内巡检轮次数；`stream_labels` 给出命中流的可读标签（未配置独立标签的流如 `ZTNA-AUTH` 由页面原样展示流名）；`total` / `truncated` 标明是否超过 200 条上限 | 不支持（仅 IP） |
| IPS/WAF/NTA 聚合 | `edge_event_hourly`（`ips/waf/nta`） | IP：来源命中（`src_ips` / `proxy_ips`）、按攻击源明细（`ip_detail[ip]`，含目标 IP / 目标域名 `h` / 动作 / 类别 / 规则）、按目的 IP 反查（遍历 `ip_detail` 其他源节点的 `d`）；小时桶内动作与目标汇总（`dst_ips` / `dst_domains`） | 不支持（按域名反查不适用；目标域名随 IP 查询展示） |
| 告警记录 | `alert_event` | 对象值对 `title` / `raw_payload` / `alert_id` / `src_ips` / `ioc_candidates` 做 LIKE 召回，再用 `_contains_value` 逐字段复核并给出 `matched_fields` | 支持 |
| 恶意域名台账 | `threat_domain` | 域名：`domain` 精确 + 子域 `LIKE %.查询值` + 查询值的各级后缀 `IN`（查子域能命中父域台账）；IP 不适用 | 支持（仅域名） |

汇总返回：

```json
{
  "query": { "raw": "...", "value": "45.83.220.10", "kind": "ip" },
  "mode": "local",
  "window": { "key": "7d", "start": "...", "end": "...", "live_start": "...",
              "live_end": "...", "live_capped": false, "live_span_seconds": 604800 },
  "local": {
    "counts": { "blacklist": 3, "patrol": 1, "edge": 2, "alerts": 1,
                "threat_domain": 0, "total": 7 },
    "layers": { "blacklist": {}, "patrol": {}, "edge": {}, "alerts": {},
                "threat_domain": {} },
    "timeline": [], "timeline_truncated": false,
    "relations": { "center": "ip:...", "nodes": [], "edges": [], "truncated": false },
    "duration_ms": 12
  },
  "job": null,
  "duration_ms": 13,
  "server_time": "2026-12-19T02:00:00"
}
```

- 单层异常被隔离：失败层返回 `{supported: true, count: 0, error: "..."}` 并 `rollback`，
  其余层照常返回。
- 本地层上限（防止大对象拖垮页面）：黑名单 200 条、巡检候选 200 条、聚合 500 桶、
  告警 120 条、域名台账 50 条、时间线 800 条；各层带 `truncated` 标记。
- 时间窗：`1h / 24h / 7d / 30d`（默认 `7d`）、`all`（本地黑名单/域名台账始终全量；
  其余层对 `all` 截到近 30 天）或自定义 `start/end`（ISO 时间，最多 30 天）。
- **本地缺口如实标注**（返回 `supported: false` + `reason`，页面展示原因而非空表）：
  - 巡检历史只有 IP 维度（`patrol_ip_only`）；`patrol_ip_round` 仅保留 48 小时；
  - 巡检层只记录**命中巡检规则**的候选（命中流含零信任流，如 `ZTNA-AUTH`），未命中规则的
    零信任日志不在本地；零信任主访问流与 `ZTNA-AUTH` 也都不进入 IPS/WAF/NTA 聚合层，
    页面在巡检标签页与关联关系空图处显式提示，完整原始日志需切全量模式查 Graylog；
  - IPS/WAF/NTA 聚合层按 IP 查询（目标域名 `dst_domain` 随攻击源明细以 `dst_domains` 展示），
    不支持按域名反查；且 `ip_detail` 只覆盖每桶 Top 攻击源，按目的 IP 反查只在这些 Top 源里找；
  - 恶意域名台账按 IP 查询不适用（`domain_only`）；
  - 原始日志明细不在本地库，需要时切到全量模式查 Graylog。

## 3. 时间线与关联关系

- **时间线**：把本地各层事件（黑名单记录/封禁任务、巡检判定、聚合小时桶、告警、域名台账）
  与实时聚合（按 时间桶 × 日志流 × 动作 分组，含规则 Top4 与样例）按时间倒序合并；
  每条带 `kind`、`level`（danger/warning/success/info）、`title`、`detail`、`data`。
- **关联关系** `RelationStore`：以搜索对象为中心的星形图，输出 ECharts 可直接用的
  `{center, nodes, edges, truncated}`：
  - `ip` 节点：聚合里同源目标 IP（`connect`）、目的反查到的其他攻击源（`connect`）、
    告警 `src_ips` / 候选 IOC（`alert`）、域名台账 `last_src_ip`（`threat`）；
  - `domain` 节点：聚合 `ip_detail[ip].h` 的目标域名（`domain`，仅攻击源角色；设备没给
    `dst_domain` 就不入图）、告警候选/URL 域名（`domain` / `alert`）、域名台账命中的
    父域/子域（`threat`）；
  - `user` 节点：实时日志里的 `username`（`user`）。
  节点自身不重复入图；本地与实时结果按节点/边合并累计次数。页面点击 IP/域名节点可继续
  以它为中心搜索。注意黑名单层与巡检层不产生边（同一对象的逐轮判定没有第二实体），
  仅这两层命中时页面在空图下给出说明。

## 4. Graylog 实时查询（仅 `full` 模式）

- 范围为实时层窗口：`all` 与自定义超 30 天时只查近 30 天，并在 `window.live_capped`
  与任务 `capped` 标记。仅查已启用且 `stream_id` 非空的日志流（停用/空 stream_id 跳过；
  一条可用流都没有时任务直接 `failed` 并给出原因）。同一 Graylog `stream_id` 下的多条流**
  都会保留并各自显示统计**（不能因主流是通配就跳过子流，否则 `ZTNA-AUTH` 整条流会在页面上
  消失）；重复的完全相同 `(stream_id, query)` 配置只查一次。为避免同源多流把同一批日志按两个
  标签重复计入，存在带附加 `query` 的子流时，无附加 query 的通配流查询追加
  `AND NOT (子流 query)`，二者查询互斥、各自独立统计。（两个子流 query 彼此重叠时仍可能重复，
  配置子流条件应尽量互斥，如 `redirect_auth` 与 `anonymous_access`。）
- 查询拼装：按流 `field_mapping` 映射后的真实列名优先，再补平台别名；
  IP 用 `列:"值"` 多项 OR + 全文 `"值"`；域名转小写、转义引号，字段等值 + 含 url/domain/
  host 的列通配 `列:*值*` + `message:*值*`。流配置自带的 `query`（如 ZTNA-AUTH 的
  `l7_app_request_type:redirect_auth`）以 `(base) AND (...)` 与检索条件组合，不能丢掉；
  通配流再追加该 stream_id 下子流 query 的 `AND NOT (...)` 排除。
- 请求列：在 `patrol._request_fields` 基础上按 32 列预算补 `src_ip/dst_ip/url/dst_domain/
  action/username/rule` 的映射列；带 `fields` 被 MCP 拒绝时自动退回不指定列重试一次。
- 取数按 MCP 工具 `inputSchema` 的时间参数形态分两种：
  - **声明了 `from`/`to`（绝对时间）**：`collect_stream_records` 切片取数——初始切片
    （≤4h 1 片；≤24h 每 4h；≤7d 按天；更长每 3 天），从新到旧；单片打满 5000 条就二分
    该片并把**较新一半排在前面**，直到最小分片 60 秒；单流累计 20000 条 / 单任务调用
    80 次 / 达 60 秒粒度仍打满 → 标记 `truncated`；单次调用异常保留已取记录并带出错误；
    每片边界检查取消标记。
  - **只声明 `range_seconds`（Graylog 7.1 原生形态，无 from/to）**：每次调用只能表达
    「最近 N 秒」，无法定位历史时间片——若仍按切片循环，7d 的 7 片都会变成「最近 24h」，
    同一批近期命中被重复 7 次且更早日志永远取不到。因此改为**整窗单次查询**
    （`range_seconds=整窗秒数`，受 schema `maximum` 约束；`limit` 默认取
    `LIVE_SLICE_LIMIT=5000` 与 schema `maximum` 的较小值，不再用 20000——部分实现
    上限 1000/Range 24h，越界返回的是工具级 `isError` 而非 JSON-RPC error）；
    返回数达到 limit 即标记 `truncated`。若服务端以 `isError` 拒绝参数，按阶梯降级重试：
    `limit` 降到 1000 → 窗口依次缩到 24h / 6h / 1h；成功缩短窗口后 `truncated` 置真，
    各流结果带 `window_seconds` 标明实际覆盖秒数；全失败则该流 `status=error` 并带错误文本。
    **工具级 `isError` 不再当空结果**：`_mcp_search` 识别 `isError` 文本并抛错（`fields`
    被拒时同样先退回不指定列重试一次），避免所有流静默显示「取回 0」。
  - 两种模式都会按 Graylog 全局消息 ID（`_id` / `gl2_message_id` / `graylog_msg_id`）
    去重；无 ID 的记录原样保留，不按内容误删真重复日志。
- 并发与生命周期：`threading.Thread` + `ThreadPoolExecutor(max_workers=min(4, 流数))`，
  每流独立错误隔离；进度与结果存缓存 `trace:job:{id}`（TTL 3600 秒），取消标记
  `trace:cancel:{id}`；任务 `/trace/jobs/{id}` 轮询，`POST /trace/jobs/{id}/cancel`
  置位并在下一个分片边界生效（已取到的部分仍返回）。**结果不落长期表**。
- 任务终态：`done`（结果 `status=ok` / `partial` 表示部分流失败）、`failed`（全部流失败或
  无可用流）、`cancelled`。单流状态：`ok / empty（0 命中有记录）/ error / skipped`。
- 聚合：命中判定按记录里任一字段包含搜索值（排除时间列与 `_` 前缀），样例压缩为
  `ts/stream/action/action_norm/src_ip:port/dst_ip:port/domain/url/username/rule/
  matched_fields`；时间线按 `_bucket_dt`（≤6h 分钟桶；≤48h 15 分钟桶；更长小时桶）分组，
  最多 600 组；Top 列表（来源/目的/域名/URL/用户）跨流合并取前 15；样例每流最新 250、
  合并最多 1000。

## 5. 接口

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/trace/config` | `inspection:read` | 当前模式、可选模式、可用日志流、实时上限、可选时间范围 |
| PUT | `/api/v1/trace/config` | `system:*` | 保存搜索模式 `{mode: "local"|"full"}`，写审计 `TRACE_SEARCH_CONFIG_UPDATE` |
| GET | `/api/v1/trace/search?q=&range=&start=&end=&mode=` | `inspection:read` | 本地 5 层同步返回；`mode=full`（或配置为 full）额外创建实时任务并返回 `job` |
| GET | `/api/v1/trace/jobs/{job_id}` | `inspection:read` | 轮询任务进度与结果；不存在/过期返回 404 |
| POST | `/api/v1/trace/jobs/{job_id}/cancel` | `inspection:read` | 请求取消实时任务；不存在返回 404 |

输入校验：`q` 必填（≤512 字符、不得含控制字符）；支持 IP、`IP:端口`、`[IPv6]:端口`、
域名、URL（自动取 host）、`域名/路径`；识别不了返回 400。

## 6. 诊断与验证

- 服务器上实测各流的 Lucene 拼法（字段等值 / 多字段 OR / 全文 / 域名通配）可运行：

  ```bash
  docker compose exec -T api python scripts/diag_trace_search.py \
    --ip 45.83.220.10 --domain codex.com.ai --hours 24
  ```

  按返回条数调整字段映射（不同厂商列名不同）；脚本只读查询，不改配置。
- 后端单测：`backend/tests/test_trace_search.py`（输入归一、时间窗、模式配置与权限/审计、
  本地各层与层失败隔离、关系/时间线、字段映射与 Lucene 拼装、分片二分与截断/取消/异常、
  实时任务轮询/单流失败隔离/`all` 截断）。
- 前端页面：`frontend/src/views/Trace.vue`（搜索框 + 时间范围/自定义、模式切换、任务进度与
  取消、统计卡、时间线、ECharts 力导向关系图、五层明细标签页、实时结果样例）。
