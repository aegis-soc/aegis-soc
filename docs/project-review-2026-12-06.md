# AegisSoc 项目体检报告

- 日期：2026-12-06
- 范围：后端 64 个 Python 模块、前端 72 个文件、29 个测试文件、Docker/CI/文档
- 基线：`7a6e3e6`（origin/main），全量测试 **379 passed**，前端 `vite build` 通过
- 说明：本报告只做检查与建议，不改代码；实施前按许可制逐项确认

---

## 〇、整改状态（2026-12-06 已全部落地）

| 项目 | 状态 | 落地要点 |
|---|---|---|
| P0-1 bootstrap 并发 | ✅ | `ensure_columns` 容忍 duplicate column；MySQL `GET_LOCK('aegis_bootstrap')` 串行化补表+播种 |
| P0-2 占位密钥 | ✅ | `production` 且密钥以 `change-me` 开头时拒绝启动；`AEGIS_ALLOW_WEAK_SECRETS` 可豁免；升级文档加检查步骤 |
| P1-1 worker/beat 补列 | ✅ | `worker_ready` / `beat_init` 信号调用 `ensure_schema()`，失败只告警 |
| P1-2 巡检页文案 | ✅ | 改展示 `proxy_unresolved.count`「经代理/待还原 N 条」，非法 IP 单独小字 |
| P1-3 配置可见性 | ✅ | `.env.example`、中英 README、安装文档补 `IP_VERDICT_*` 与保留策略 |
| P1-4 L3 兜底 | ✅ | `source_ip or src_ip`；补「只有 src_ip」测试 |
| P1-5 死配置 | ✅ | 实现 `mark_suspicious` → 追加 `unresolved_suspicious` |
| P1-6 保留策略 | ✅ | 新增 `retention.py` + 每日 03:17 `aegis.cleanup_hourly`，默认 45 天，`0`=永久 |
| P1-7 网段缓存 | ✅ | `_networks` 加 `lru_cache(maxsize=32)` |
| P2-1 CORS | ✅ | `FRONTEND_ORIGIN` 可收窄，保持 `allow_credentials=False` |
| P2-2 `/system/status` | ✅ | 加 `dashboard:read` 鉴权；`/api/healthz` 保持公开 |
| P2-3 取链策略 | ✅ | `rightmost` / `leftmost` 同样跳过伪造段 |
| P2-4 边界文档 | ✅ | 补 `proxy_ips` / `proxy_ip_count` 口径 |
| P2-5 XFF 别名 | ✅ | 以 `patrol.FIELD_ALIASES["xff"]` 为主 + 契约/设备补充名，去重保序 |
| P2-6 KPI 口径 | ✅ | 攻击源 IP 卡注明「另有 N 个待还原代理源，未计入」 |
| P2-7 模型注释 | ✅ | `EdgeEventHourly` docstring 补 `proxy_ips` |
| P3-1 伪造口径 | ✅ | 优先采信 `ip_verdict.xff_conflict`，旧记录才走链尾启发式 |
| P3-2 i18n 校验 / P3-3 导出 | ⏭️ | 无报告导出接口（不适用）；i18n 键校验脚本暂缓，避免为一次性检查引入脆弱的 JS 解析 |

验证：后端 **392 passed**、`py_compile` 通过、前端 `vite build` 通过。

---

## 一、总体结论

整体健康度**良好**，几个关键工程习惯已经到位：

- 分层的字段契约（`src_ip` 主判定 / `source_ip` 事实层 / `XFF` 取信层）清晰且文档同步；
- 采集全部走「5 分钟预聚合 + 只读本地」，避免实时打 Graylog 的 timeout 问题；
- 鉴权覆盖完整（16 个路由文件 87 个端点，仅日志接入按 token 校验、`/system/status` 例外）；
- CI 三 job（后端测试/编译、前端构建、compose 校验）齐全，测试集中在核心链路。

**建议优先处理 2 项 P0 + 7 项 P1**。其中 P0-1（bootstrap 并发）是这次新增 `ALTER TABLE` 后放大的真实启动风险，P0-2 是手动部署路径的安全缺口。

---

## 二、最近改动专项复查（IP 真伪判定 C 方案）

### 正确的部分（已核实）

| 检查点 | 结论 |
|---|---|
| 聚合口径 | 配白名单用 `verdict_client_ip`；未配走 `proxy_ips` 单列；公网直连原值——三条分支与拍板一致 |
| 不改封禁主键 | `judge_ip` 只写研判字段，`src_ip`/`source_ip`/`xff_ip`/`xff_raw` 全程未改写 |
| API 透出 | `edge.py` 无 `response_model` 过滤，`proxy_ips`/`proxy_ip_count` 能到达前端 |
| 前端空态 | `overview.proxy_ips && overview.proxy_ips.length`，旧数据缺字段不报错 |
| MySQL 老库 | `bootstrap._create_missing_tables` 已显式补 `proxy_ips`（`7a6e3e6`） |
| 伪造标记 | 可信代理自身追加的私网跳不标 `xff_private`，有专门测试覆盖 |

### 仍需改进的边界（详见第三节 P1-4、P1-5、P2-3）

1. `judge_ip` 只用 `source_ip` 作为 L3（`ip_verdict.py:212`）。只有 `src_ip`、没有 `source_ip` 的记录会被判 `unresolved`，研判字段失真（聚合层靠 `display_ip` 兜底所以页面正常，但筛选/统计研判结果时不准）。
2. `rightmost` / `leftmost` 取链策略不过滤伪造段（`ip_verdict.py:171`），极端配置下可能把私网代理当成客户端。
3. `IP_VERDICT_ON_UNRESOLVED` 读了但没有任何行为（死配置），与文档承诺不符。

---

## 三、分级问题清单

### P0 — 建议立即修

| # | 问题 | 位置 | 影响 | 建议 |
|---|---|---|---|---|
| P0-1 | uvicorn `--workers 2`，两个进程并发执行 `run_bootstrap()`；新增的 `ALTER TABLE ADD COLUMN` 在列缺失时存在「都查到不存在 → 都执行」的竞态，第二个进程抛 `Duplicate column`，bootstrap 异常会让 api worker 启动失败（master 重试后自愈，但启动抖动/错误日志） | `docker-compose.yml:76`、`bootstrap.py:279`、`migrations.py:136` | 升级部署时 api 可能起不来或反复重启 | ① `ensure_columns` 的 ALTER 捕获并忽略 duplicate column；② 或 bootstrap 外层用 MySQL `GET_LOCK('aegis_bootstrap', 10)` 串行化（SQLite 单进程不需要） |
| P0-2 | 手动 `cp .env.example .env` 后若忘改，`JWT_SECRET` 是公开默认值，知道默认值即可伪造管理员 token；代码无启动校验 | `config.py:115`、`README.zh-CN.md:221` | 手动部署路径可被伪造登录 | `APP_ENV=production` 且 `JWT_SECRET`/`GRAYLOG_WEBHOOK_SECRET` 以 `change-me` 开头时拒绝启动（或 ERROR + healthz 不健康）。`scripts/install.sh` 已随机生成，官方安装路径不受影响 |

### P1 — 影响正确性/可运维性，建议本迭代修

| # | 问题 | 位置 | 建议 |
|---|---|---|---|
| P1-1 | 补列只在 api 的 lifespan 执行；单独重启 worker（或 api 未先起来）时，worker 可能读写缺列的 `edge_event_hourly` | `bootstrap.py:279`、`workers/celery_app.py` | worker/beat 启动钩子（`worker_ready` / `beat_init`）也调用 `ensure_columns`；或统一 entrypoint：先跑一次迁移再启动进程 |
| P1-2 | Patrol 页展示「忽略非公网地址 N 条」，但 `ignored_non_public` 现在只统计**非法格式 IP**，私网已改走 `proxy_unresolved`，页面长期显示 0，误导为「没有内网噪声」 | `Patrol.vue:42`、`patrol.py:1448` | 改为展示 `summary.proxy_unresolved.count`，文案改「经代理/待还原 N 条」；非法 IP 另用一行小字 |
| P1-3 | `.env.example` 和两份 README 都没有 `IP_VERDICT_*`；用户部署时不知道该配可信代理网段，C 方案退化为单列模式 | `.env.example`、`README.md`、`README.zh-CN.md` | 补 5 个变量与注释：留空=不采信 XFF、代理源单列；`TRUSTED_PROXIES` 示例用 RFC 文档段并标注「替换为本公司实际网段」 |
| P1-4 | `judge_ip` 的 L3 只认 `source_ip`，只有 `src_ip` 的流全判 `unresolved` | `ip_verdict.py:212` | `l3_raw = source_ip or src_ip`（`src_ip` 是设备可见源，无 `source_ip` 时等价 L3）；补一条「只有 src_ip 的公网记录判 real_client」测试 |
| P1-5 | `IP_VERDICT_ON_UNRESOLVED` 是死配置，文档承诺「不可判定时的处置倾向」但无实现 | `ip_verdict.py:68,104,110` | 二选一：实现（`mark_suspicious` 时向 `spoof_reason` 追加 `unresolved_suspicious`）或删除该配置与文档行 |
| P1-6 | `edge_event_hourly` / `lba_user_hourly` 无保留策略，长期运行无限增长 | `edge_collector.py`、`lba_collector.py`、`workers/tasks.py` | Beat 增加每日清理任务（保留 N 天，可配置），或至少在运维文档给出清理 SQL。1 万用户 30 天量级需要提前规划 |
| P1-7 | `_networks()` 每次调用都重新 `ipaddress.ip_network` 解析；判定时每条记录 × 每个 XFF hop 都触发 | `ip_verdict.py:114` | 给 `_networks` 加 `functools.lru_cache(maxsize=32)`（入参是 tuple，可哈希），5000 条/轮可省下可观的解析开销 |

### P2 — 质量、安全加固与文档

| # | 问题 | 位置 | 建议 |
|---|---|---|---|
| P2-1 | CORS `allow_origins=["*"]` | `main.py:46` | 生产支持 `FRONTEND_ORIGIN` 收窄；当前 `allow_credentials=False`，风险有限，不紧急 |
| P2-2 | `GET /system/status` 无鉴权，泄露版本/commit/构建时间/数据库类型/插件数 | `system.py:29` | 加 `require_perms("dashboard:read")`；容器健康检查用 `/api/healthz`，不受影响 |
| P2-3 | `client_from_xff` 的 `rightmost`/`leftmost` 不过滤伪造段 | `ip_verdict.py:171` | 所有策略先跳过 `spoofed_ranges`，仅 `skip_trusted` 额外跳过 `trusted_proxy_cidrs` |
| P2-4 | `docs/edge-analysis.md` 未补新增字段 | `docs/edge-analysis.md:63-66` | 补 `proxy_ips`（Top 代理源，单列）、`proxy_ip_count` |
| P2-5 | `_XFF_ALIASES` 与 `patrol.FIELD_ALIASES["xff"]` 手工同步，后续加设备头名容易漂移 | `ip_verdict.py:152`、`patrol.py:49` | 单一来源：在 `ip_verdict` 引用 `patrol` 的元组（用惰性导入避免循环） |
| P2-6 | 前端 KPI「攻击源 IP 数」只算 `src_ips`，而「事件总量」含代理源，二者口径不同 | `EdgeAnalysis.vue:127` | 加 tooltip 或并列展示「待还原代理 N 个」，避免运营误读 |
| P2-7 | `EdgeEventHourly` 模型 docstring 未提 `proxy_ips` | `models.py:622` | 补一行列说明 |

### P3 — 可选优化

- 巡检 `candidate.spoofed`（比较 XFF 链尾与 L3）与 `ip_verdict.xff_conflict` 是两套判定，建议统一到后者，减少口径分叉；
- CI 增加 i18n 键完整性脚本（比对中英 locale 键集合），防止漏翻；
- 若巡检报告有 HTML/JSON 导出，确认 `proxy_unresolved` 已展示（当前 summary 已带，前端未展示）。

---

## 四、关键修复参考实现

### P0-1：补列幂等 + 启动串行化

```python
# migrations.ensure_columns：并发下第二进程会撞 Duplicate column，忽略即可
with engine.begin() as conn:
    for name, ddl in missing.items():
        try:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
        except Exception as exc:               # MySQL 1060 / SQLite duplicate column
            if "duplicate" not in str(exc).lower():
                raise
```

```python
# bootstrap：MySQL 用 advisory lock 串行化（SQLite 单进程可跳过）
if not settings.is_sqlite:
    with engine.begin() as conn:
        conn.execute(text("SELECT GET_LOCK('aegis_bootstrap', 10)"))
    try:
        _create_missing_tables()
        ...seeding...
    finally:
        with engine.begin() as conn:
            conn.execute(text("SELECT RELEASE_LOCK('aegis_bootstrap')"))
```

### P1-4：L3 兜底

```python
l3_raw = str(record.get("source_ip") or record.get("src_ip") or "")
```

### P1-7：网段解析缓存

```python
from functools import lru_cache

@lru_cache(maxsize=32)
def _networks(cidrs: tuple[str, ...]) -> tuple[ipaddress._BaseNetwork, ...]:
    ...
```

---

## 五、验证与回归建议

修复后至少覆盖：

1. `pytest tests/test_ip_verdict.py tests/test_patrol.py tests/test_edge.py tests/test_migrations.py`；
2. 新增：只有 `src_ip` 的公网记录 → `real_client`；`on_unresolved=mark_suspicious` → 标记出现；
3. 新增：`ensure_columns` 重复列不抛异常（模拟两次并发）；
4. 前端 `npm run build`；
5. 部署演练：`docker compose up -d --wait api` 后确认 `proxy_ips` 列存在（`SHOW COLUMNS FROM edge_event_hourly`）。

---

## 六、不建议动的部分（避免过度设计）

- **不要把 XFF 纳入封禁主键**：当前「`src_ip` 主判定 + 判定层给出 `verdict_client_ip`」的隔离是正确的，保持。
- **不要为 `proxy_ips` 再做一张表**：JSON 列 + 500 条封顶已够用，拆表会带来额外 join 和迁移成本。
- **不要给 `edge_event_hourly` 加事件级明细**：与「预聚合只读、不打 Graylog」的设计冲突，会重新引入容量与性能问题。
- **CORS 保持 `allow_credentials=False`**：前端用 Bearer header，不需要 cookie 凭据；若改 credentials 再配 `*` 才是真正危险组合。
