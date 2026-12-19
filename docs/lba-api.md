# LBA 前后端接口契约（v0.1，前端 mock 与后端实现的共同依据）

> 本文件是**契约**：字段名、结构、枚举值以此为准。前端 mock（`VITE_LBA_MOCK`）按此造数，后端按此实现，切换时前端零改动。
> 通用约定：响应包一层 `{code:0, msg:"success", data:...}`（与 AegisSoc 现有口径一致，下文只写 `data` 部分）；分页结构 `{items, total, page, page_size}`；枚举值一律英文 code（`low/medium/high`、`pc/mobile/feishu/unknown`、`managed/unknown`），显示层由前端 i18n 翻译。
> 路由前缀：`/api/v1/lba/*`。

## 1. 登录行为分析中心

### GET /lba/login/overview?range=1h|24h|7d

`range` 可空（默认 `24h`），非法值返回 400。响应字段按所选窗口统计：

```json
{
  "range": "24h",
  "active_users": 87,
  "devices_total": 89,
  "device_scope": "registry",
  "pending_anomaly_users": 0,
  "high_risk_users": 0,
  "requests_total": 12653,
  "client_breakdown": {"pc": 62, "mobile": 27},
  "device_tree": [
    {"terminal": "pc", "count": 62, "platforms": [
      {"platform": "windows", "count": 48, "channels": {"chrome": 40, "feishu": 12}},
      {"platform": "macos", "count": 10, "channels": {"safari": 9, "chrome": 4}},
      {"platform": "linux", "count": 4, "channels": {"firefox": 4}}
    ]},
    {"terminal": "mobile", "count": 27, "platforms": [
      {"platform": "ios", "count": 16, "channels": {"feishu": 14, "safari": 5}},
      {"platform": "android", "count": 11, "channels": {"feishu": 9, "chrome": 4}}
    ]}
  ],
  "country_breakdown": {"中国": 70, "内网": 15, "美国": 2},
  "window_desc": {
    "window": "24h",
    "window_start": "2026-11-27 18:30:00",
    "window_end": "2026-11-28 18:30:00",
    "fetched": 12653,
    "records": 12653,
    "data_first_seen": "2026-11-27 18:42:11",
    "data_last_seen": "2026-11-28 18:29:57",
    "source": "store"
  }
}
```

口径：`active_users` = 窗口内 distinct username；`devices_total` = 窗口内**物理终端**台数（读 `lba_device_registry` 台账，`last_seen >= 窗口起点`，全量准确）；`device_scope` = `registry` / `candidates`（台账未回填时回退候选集口径，页面 KPI 会标注，绝不当真值）；`pending_anomaly_users` = 窗口内中/高风险用户数；`requests_total` = 窗口内总请求量；`client_breakdown` = **终端大类**分布（`pc / mobile / other / unknown`，兼容字段）；`device_tree` = 三层构成（终端 `terminal` → 平台 `platform`（windows/macos/linux/android/ios/harmony）→ 入口 `channels`），台数逐层可加，但 **`channels` 是「该终端用过的客户端」并集**，一台机器同时装飞书与浏览器会两边都计数，所以入口合计可能大于台数（页面已标注）；`country_breakdown` = 国家/地区分布（按 AI 预判常住地统计用户数，总报表环形图用）。`window_desc` 是取数诊断：`fetched/records` 为实际从 Graylog 取回并参与聚合的条数，`data_first_seen/data_last_seen` 为数据自身时间跨度——三个窗口结果接近时先看它：跨度 < 窗口说明日志本身就只有这么久（流刚接入），跨度异常则查时间字段映射。

### GET /lba/login/anomaly-users?risk_level=&page=&page_size=

`risk_level` 可空（全部）/ `low|medium|high`。默认按风险降序、最近活跃降序。

```json
{
  "items": [
    {
      "username": "lisi",
      "risk": "high",
      "device_count": 2,
      "device_types": ["pc", "feishu"],
      "ip_count_7d": 4,
      "country_count_7d": 2,
      "home_region": "中国",
      "home_region_mixed": true,
      "pending_events": 3,
      "last_active": "2026-11-21 22:31:05"
    }
  ],
  "total": 16, "page": 1, "page_size": 20
}
```

## 2. 用户详情

### GET /lba/profile/user/{username}

```json
{
  "username": "lisi",
  "risk": "high",
  "requests_24h": 128,
  "ip_count_7d": 4,
  "country_count_7d": 2,
  "device_count": 2,

  "timeline": [
    { "ts": 1763720465000, "app_id": "app-finance", "url": "/api/report/list",
      "domain": "oa.xx.com",
      "method": "GET", "status_code": 200, "src_ip": "1.2.3.4" }
  ],

  "devices": [
    {
      "device_key": "a1b2c3...",
      "ua_class": "pc",
      "browser": "chrome",
      "browser_ver": "120",
      "managed": "unknown",
      "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0",
      "last_active": "2026-11-21 22:31:05",
      "ips": [
        { "ip": "1.2.3.4", "country": "中国", "city": "广东省·深圳市",
          "isp": "电信", "first_seen": "2026-11-15 08:12:33", "last_seen": "2026-11-21 22:31:05" }
      ]
    }
  ],

  "risk_history": [
    { "ts": 1763720000000, "from": "low", "to": "high",
      "policy": "同一账号 1 分钟内连续 5 次 401",
      "reason": "1min 内 401×7（app-finance）" }
  ]
}
```

约定：`timeline` 按时间倒序、窗口内最多 200 条（含 `domain`）；`devices.ips` 按 `last_seen` 倒序；`risk_history` 按时间倒序、`reason` 是条件命中值快照文本。

## 2.1 数据来源（lba-collector 预聚合）

Beat 每 5 分钟跑 `aegis.run_lba_collect`，把零信任流增量预聚合到 `lba_user_hourly`（用户×小时：请求数/失败数/IP·设备·域名明细/时间线快照，事件键去重）。取数策略（2026-12-02 修订）：**所有窗口（1h/24h/7d/30d）100% 只读本地预聚合表，永不回落 Graylog**——任何窗口实时拉 Graylog 都可能超前端 axios 15s；表空（首次部署/回填中）返回空集 + `source=store_empty`（前端提示"数据生成中"），读异常为 `source=store_error`。前端「更新」按钮传 `refresh=true` 跳过 Redis 缓存重读本地（不打 Graylog）；首次进入/切标签走缓存秒开。`overview.window_desc.source` 标明来源：`store` / `store_empty` / `store_error`（`live` 已废弃保留兼容）。首轮无水位回填 **30 天**（`FIRST_BACKFILL`）。

### 2.1.1 容量与查询约束（2026-12-19）

行为分析的数据量随采集累积（用户×小时桶，含 `events` / `event_keys` / `ips` / `devices` / `domains` 多个 JSON）。读数路径必须保持以下约束，否则首屏会重新变回分钟级/超时：

| 路径 | 约束 | 原因 |
|---|---|---|
| `_users_from_store(..., with_timeline=False)`（概览/列表） | SQL 只取 `id/username/display_name/bucket/requests/fails/ips/devices/last_active` 窄列，不读 `events` / `event_keys` / `domains`；窗口起点落在小时中间的边界桶，单独按主键批量补取 `events` 并裁剪 `ts >= start_ms`（每 400 个 id 一批） | 之前整行 ORM 查询把大 JSON 全读出来再丢弃；1 万用户 × 24 桶时是首屏超时主因 |
| `_candidate_usernames` | 一次 `GROUP BY username` 取 `SUM(fails)` / `MAX(last_active)`，内存里双轨（风险 150 + 活跃 150）各截一半后并集 | 原实现为风险轨/活跃轨各跑一次全窗口 GROUP BY |
| 覆盖索引 | `lba_user_hourly(bucket, username, requests, fails, last_active)`（`idx_lba_user_hour_scan`，`sql/init.sql` + `sql/migrate_20261219_p0_perf.sql`） | 让候选聚合与全局统计 index-only，不读大 JSON |
| 缓存 | 概览/列表 120s、详情 60s；「更新」传 `refresh=true` 跳过缓存 | 与之前一致 |

回归测试见 `backend/tests/test_perf_p0.py`。

### GET /lba/collect/status

```json
{
  "configured": true, "source": "ztna", "rows": 1421,
  "watermark": "2026-11-28 18:45:00",
  "last_run_at": "2026-11-28 18:46:12",
  "last_status": "ok",
  "last_message": "fetched=231 users=41 window=11-28 18:39~18:46",
  "fetched_total": 91234
}
```

## 3. 后续接口（本契约下一版补全响应结构）

风险事件（`/lba/event/*`）、策略（`/lba/policy/*`）、大盘（`/lba/dashboard/*`）、画像（`/lba/profile/*`）、溯源（`/lba/trace/search`）、采集状态（`/lba/collect/status`）——结构在各自页面开发前补入本文件，避免边写边改。

## 4. Mock 开关

`src/api/lba.js`：`import.meta.env.DEV && VITE_LBA_MOCK !== 'false'` 时走本地 mock（生产构建永远走真实接口，`VITE_LBA_MOCK=false` 可在 dev 强制关掉）。组件内不出现任何 mock 判断。

## 4.1 时间范围参数（2026-11-28 修订）

三个接口统一新增 ``range=1h|24h|7d`` 查询参数（默认 ``24h``）：页面按钮
进入页面默认展示近 24 小时本地数据——「近 1 小时 / 近 24 小时 / 近 7 天 / 近 30 天」全部只读本地预聚合，点「更新」跳过缓存重读最新本地数据
才从 Graylog 拉该窗口的日志分析。缓存键按 range 隔离。

字段随窗口语义改名：``active_users_24h → active_users``、
``requests_24h → requests``、``fail_24h → fails_window``（窗口内计数）；
响应新增 ``range`` 回显。用户详情页同样提供范围切换（默认 7d）。

设备/用户信息修正（2026-11-28）：``ua_is_pc=false`` 不再写 ``ua_class=other``
（会把手机/平板全部压平），留空交给 UA 文本派生 mobile/feishu/tablet。

## 5. v1 实现口径（2026-11-26 后端落地说明）

后台 Beat 每 5 分钟从零信任流增量聚合落库（复用巡检 MCP 基建，单轮回看最多 30 天 / 5000 条，
Redis 缓存：overview/列表 120s、详情 60s）。lba-collector 落地前的降级口径：

| 字段 | v1 行为 |
|---|---|
| `pending_events` | 恒 `0`（风险事件引擎未实现，契约字段保留） |
| `risk_history` | 恒 `[]`（同上） |
| `devices_total` | 窗口内**物理终端**台数（读 `lba_device_registry` 台账，全量准确） |
| `home_region` | AI 预判常住地：按用户历史 IP 归属频次取最高频（内网/中国/具体国家/未知）。`home_region_mixed=true` 表示存在多个归属地（异地登录/出差信号），前端标黄提示辅助研判 |
| `risk` | 启发式（2026-12-06 口径）：有公网足迹的**客户端指纹**（终端类型 × 浏览器）≥5 或跨国家 ≥2 或 24h 401/403 ≥10 → `high`；指纹 ≥3 → `medium`；否则 `low`。**同一台设备的多个公网 IP 视为漫游不计风险**（WiFi↔4G 切换）；内网 IP 全程不计。网关对认证失败也回 200，status_code 不可靠，风险判定不依赖它 |
| 匿名消息 | `username` 缺失/`-`/`anonymous` 的记录不进用户维度聚合 |
| UA 派生 | `ua_class` 缺失时从 `ua_raw` 弱派生（feishu/mobile 关键字，否则 pc）；browser/主版本/OS 同 pipeline ztna.rules 口径 |
| 设备指纹 | 报表台数用 `sha1(username|platform)`（物理终端：Windows 与 Linux 是两台，同机换浏览器仍一台）；风险信号用「终端大类 × 浏览器」指纹数——两套口径并存的原因见 lba-design §11.1 |

## 6. 加白规则接口（2026-12-02）

读数接口（overview / anomaly-users / profile）的响应新增：`anomaly.items[]` 与 `profile` 返回 `whitelisted`（bool）、`white_rules`（命中规则名数组）；`profile` 另返 `white_device_keys`、`white_ips`。`device_count` / `ip_count_7d` 等事实字段不变。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/lba/whitelist` | `lba:read` | 规则列表（含内置预设） |
| POST | `/lba/whitelist` | `lba:write` | 新建规则；body 见下 |
| PUT | `/lba/whitelist/{id}` | `lba:write` | 修改；内置预设仅允许启停与改备注 |
| DELETE | `/lba/whitelist/{id}` | `lba:write` | 删除；内置预设返回 400 |
| POST | `/lba/whitelist/check` | `lba:read` | 试匹配，body 为字段字典，返回 `{hit, rules}` |
| POST | `/lba/whitelist/preset/feishu` | `lba:write` | 一键启用内置飞书预设（默认关闭） |

新建/修改 body：`{name, field, operator, value, scope, enabled, remark?}`。`field ∈ {ua_class, ua_raw, browser, browser_ver, username, managed, src_ip, country, city, isp, dst_domain, app_id, url}`，`operator ∈ {eq, in, contains, prefix, regex, cidr}`，`scope ∈ {device, ip, event}`；非法值返回 400。

规则变更立即清 `lba:*` 缓存，前端保存后调用「更新」强制重读本地数据即可看到新口径；历史数据自愈，无需重跑采集或 TRUNCATE。

风险口径补充（2026-12-02）：启用加白后 `_classify_risk` 优先读 `risk_fails` / `risk_ip_count` / `risk_country_count` / `risk_public_devices`（已剔除白名单），未命中任何规则时这些字段等于原统计值，行为与 §5 完全一致。白设备不从客户端分布图隐藏。

## 7. 风险判定依据字段（2026-12-02）

`GET /lba/login/anomaly-users` 的 `data.items[]` 与 `GET /lba/profile/user/{username}` 的 `data` 新增两个字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `fails` | int | 加白后的 401/403 失败次数；无规则时等于 `fails_window` |
| `risk_reasons` | string[] | 命中的判定依据，多条同时命中时全部列出；`low` 时为 `[]` |

典型 `risk_reasons`：

```json
["401/403 失败 14 次（阈值 10）"]
["公网设备 6 台（阈值 5）", "跨 3 个国家/地区（阈值 2）", "401/403 失败 14 次（阈值 10）"]
["协同客户端豁免策略下仍有 401/403 失败 12 次（阈值 10）"]
```

判定阈值为公网设备 5/3、跨国家 2、失败次数 10；详见 `docs/lba-design.md` §14。风险等级与依据由同一函数 `_risk_assessment` 产出，不会不一致。

## 8. 首屏收窄后的口径（2026-12-03）

`GET /lba/login/overview`：

- `active_users`、`requests_total` 仍为全量准确值（SQL `COUNT DISTINCT` / `SUM`）；
- `devices_total`、`client_breakdown`、`device_tree` 自 2026-12-06 起读设备台账，**全量准确**，不再受候选集影响；
- `country_breakdown`、`high_risk_users`、`pending_anomaly_users` 仍基于候选集（默认最多 300 用户：失败倾向 150 + 最近活跃 150）；
- `window_desc.candidates` 新增：本轮候选用户数，便于诊断；
- `device_scope`：`registry`（台账口径，正常）/ `candidates`（台账为空，回退候选集，需跑一次回填）。

`GET /lba/login/anomaly-users`：

- `total` 为候选集内符合筛选条件的数量（不是全量用户数）；
- 不传 `risk_level` 时：高危/中危全部返回，低风险只补最新 20 条；
- 传 `risk_level=low` 时不截断。

`GET /lba/profile/user/{username}` 不受影响：精确查该用户全量小时桶，时间线完整。

## 9. 用户搜索接口（2026-12-03）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/lba/search?q=&limit=20` | `lba:read` | 按用户名/展示名模糊，或按源 IP 精确 |

- 输入是合法 IP（`ipaddress` 校验）时按 `lba_user_hourly.ips` JSON 的 **key 边界**匹配（`%"ip":%`），`1.2.3.4` 不会误命中 `11.2.3.4`；否则按 username/display_name `LIKE %q%`。
- 同一用户跨小时桶命中聚合为一条，按最近活跃倒序，`limit` 封顶 50。
- 返回：`[{username, display_name, last_active, match_type: "ip"|"text"}]`；只读本地预聚合，不打 Graylog。

用户详情接口 `GET /lba/profile/user/{username}` 响应不变；前端新增的两张图均由现有 `devices` / `timeline`（ts + 清洗后 domain）字段驱动，无需新字段。
