# 宙斯盾 AegisSoc

[English](README.md) | 简体中文

> **通用安全运营自动化 AI+SOC 平台**（Universal AI-driven Security Operations & Automation）—— 对接 Graylog 等日志平台，接收告警、统一管理 IOC 黑名单/白名单、插件化向 WAF / 防火墙 / IPS 下发封禁与解封。

[![CI](https://github.com/aegis-soc/aegis-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/aegis-soc/aegis-soc/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/release-v1.1.0-blue)](https://github.com/aegis-soc/aegis-soc/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
[![Backend](https://img.shields.io/badge/backend-FastAPI%20%2F%20Python%203.12-orange)]()
[![Frontend](https://img.shields.io/badge/frontend-Vue3%20%2F%20Element%20Plus-brightgreen)]()
[![Queue](https://img.shields.io/badge/queue-Celery%20%2B%20Redis-red)]()

**一句话定位：不改造日志平台，接收 Graylog 等多源告警，统一管理 IOC，插件化向各类安全设备执行封禁/解封，自带异步任务调度、全链路审计、AI 巡检、MCP 日志巡检、登录行为分析、边界安全产品分析与人机对话（自然语言查询）能力。**

> 区别于重型商业 SOAR：通用化、开箱即用、Docker Compose 一键部署，AI 研判能力以插件方式渐进接入。
> 职责边界清晰：**Graylog 负责日志采集、分析、告警判定；宙斯盾 AegisSoc 负责 IOC 管理、策略编排、设备 API 联动、任务与审计**。

---

## ✨ 核心亮点

- ✅ **无侵入对接 Graylog**：仅使用原生 Alert Webhook，不改 Graylog 源码，任意已有集群均可接入
- ✅ **通用告警接入**：除 Graylog 外提供 `generic` 告警入口，可接 ElastAlert、Suricata 等
- ✅ **插件化设备网关**：统一接口 + Manifest 能力声明，新增设备只写插件，平台主体不改
- ✅ **IOC 生命周期**：IP / 域名黑名单、IP 白名单（单 IP / CIDR / 批量导入）、过期自动解封、来源标记、标签备注
- ✅ **黑名单流水**：同一 IP 每次命中独立成条（同值不合并），各自保留添加时间 / 过期时间 / 来源告警；来自 IPS / WAF / 零信任 / 威胁情报 自动分类；被拦截的地址以 `rejected` 留痕，可回答「为什么没封」
- ✅ **AI 巡检**：两层体检——先看防护是否生效（三流覆盖、**封禁缺口归因**、处置率 7 日趋势、跨日持续攻击），再看平台是否健康（设备、黑名单、任务、到期解封、白名单、策略、系统）；输出加权健康分、KPI 快照与可执行建议，每天 08:30 自动巡检，报告可回看；可选接入大模型生成总结
- ✅ **Graylog MCP 配置界面**：页面直接维护 MCP 地址、API Token、鉴权方式与 IPS/WAF/ZTNA 三流映射，不用改 `.env`、不用重启；Token 只写不读（接口只回尾号），保存写审计，支持「测试连接」用草稿先验证
- ✅ **日志巡检（P0，只读）**：每 5 分钟通过 **MCP** 读取 Graylog 三流日志（IPS / WAF / 零信任），用 17 条确定性 IP 规则（IPS 未阻断、WAF 放行/拒绝高频、登录爆破、伪造源 IP、高频/跨流、情报命中、敏感文件/多向量/目录爆破/面板扫描、**URL 攻击载荷**（参数里的注入/XSS/命令执行，单条即判）、慢速扫描/爆破/长驻、同源多账号）找出 Graylog 规则漏掉的攻击源；每条规则带权重/门槛/说明，候选可展开看**证据**（命中路径、载荷片段、XFF 原值）；可写告警页并推飞书卡片；当前 dry-run，只出报告不封禁
- ✅ **登录行为分析（LBA）**：每 5 分钟把零信任日志预聚合进 `lba_user_hourly`（首轮回填 30 天、水位增量、事件键去重），1h/24h/7d/30d **全部只读本地表、秒开**；低/中/高三级风险 + 可读判定依据（失败次数、公网设备数、国家数）；支持用户名/IP 搜索、用户详情页设备分布图与访问路径图（目标域名 × 时间）；加白规则读时豁免（飞书预设默认关、白设备不从分布图隐藏）；1 万用户量下 SQL 候选集收敛到 300 人、整桶跳过 events 解析
- ✅ **边界安全产品分析（IPS / WAF / NTA）**：同样 5 分钟预聚合到 `edge_event_hourly`（源 × 小时桶），报表含事件量、趋势、动作分类、Top 攻击 IP（带目标 IP / 动作结果 / 攻击分类）；**菜单按数据源「用途」动态生成**——勾了「边界分析」且配了 stream_id 就自动多一个分析入口，后续扩展新产品不改代码；支持数据源级「附加查询」做目标 IP / URL 过滤（如排除访问控制放行类日志）
- ✅ **人机对话（自然语言查询）**：直接问中文——「分析黑名单来源 top10 和 top 国家」「最近 3 天各设备有未拦截的 IP 日志」——自动判断查 MySQL 统计还是查 Graylog MCP 三流日志。不做 text2SQL：路由只产出受控 DSL，由代码编译成参数化 `SELECT` 或 MCP 检索；只读、限流、全程审计，且不依赖大模型
- ✅ **告警接口来源白名单**：系统设置页维护「哪些 IP 可以调用告警接入接口」，默认关闭，保存即生效——不用改 `.env`、不用重启容器。来源 IP 取 nginx 的 `$remote_addr`，客户端自带的 `X-Forwarded-For` 不参与判断
- ✅ **版本与更新检查（只读）**：侧边栏与系统设置页显示 `vX.Y.Z` 与构建提交号；「检查更新」按**提交**判定——拿远端 `main` 的 head 与你正在跑的 `AEGIS_GIT_COMMIT` 比，落后就列出多出来的那几条提交并给出升级命令（缓存 10 分钟，可用 `AEGIS_GITHUB_API_BASE` 走镜像）。不下载、不重启任何容器，升级仍是人工确认的一步
- ✅ **界面中英文切换**：侧边栏底部一键切换（默认中文，选择存本地），菜单 / 表格 / 表单 / 提示 / 分页等全量跟随；枚举值仍以英文 code 存储，只在显示层翻译——**切语言不会改变筛选条件**。业务数据（IP、域名、备注、归属地）保持原样不翻译
- ✅ **IP 归属地**：黑名单直接显示国家 / 省·市（如「中国 · 广东省·深圳市」），来自 ip2region 离线库（11 MB，无需联网、无需 ipip 授权），写入时快照落库、支持按国家筛选
- ✅ **首页大盘态势**：原有告警 / IOC / 设备 / 任务运营卡之外，新增「用户行为态势」（活跃用户、识别设备、高危用户、待核查异常）与「边界防护态势」（按已配置源动态生成事件量 / 攻击 IP 数）两块数字卡，统一近 24h 口径、只读本地预聚合表，表空时显示「尚未生成」占位而不影响运营卡片
- ✅ **硬性安全边界**：白名单优先、内网/环回/保留地址禁止封禁、IOC 类型与设备能力匹配、全局熔断开关
- ✅ **可靠异步任务**：Celery + Beat，幂等约束、指数退避重试、超时控制、到期自动解封
- ✅ **全链路审计**：人工操作、自动封禁、设备请求/响应报文全留痕，满足等保追溯
- ✅ **RBAC 权限**：`admin` / `operator` / `auditor` 三角色，接口级鉴权
- ✅ **AI+SOC 就绪**：预留 AI 巡检/研判插件接口与 Manifest 能力位，v1.1 起接入 LLM 辅助研判与多 Stream 日志巡检
- ✅ **开源友好**：Apache 2.0，可商用、可二开，欢迎社区贡献设备插件

## 🖼 界面预览

> 以下截图来自本地运行实例（演示数据），均在「自动封禁运行中」状态截取。

### 首页大盘

告警 / IOC / 设备与任务的实时状态总览，含风险分布与最近告警；下方两块新增态势卡：
「用户行为态势」（活跃用户 / 设备 / 高危 / 待核查）与「边界防护态势」（按已配置数据源动态生成）：

![首页大盘](docs/screenshots/dashboard.png)

### 登录行为分析

左侧菜单「AI 运营 → 用户行为分析」下。总报表（设备类型 / 国家分布）+ 异常用户清单（风险色标、失败次数、判定依据）+ 用户详情（设备分布、访问路径图），支持用户名 / IP 搜索与加白规则。数据由后台每 5 分钟预聚合写入 MySQL、页面只读秒开：

![登录行为分析](docs/screenshots/lba-login.png)

用户详情页——设备类型分布环图、访问路径图（目标域名 × 时间），以及带风险标记的时间线：

![用户详情](docs/screenshots/lba-user-detail.png)

详见 [docs/lba-design.md](docs/lba-design.md)、[docs/lba-api.md](docs/lba-api.md)。

### 边界安全产品分析

IPS / WAF / 态感三个产品分析页，事件量、趋势、动作分类、Top 攻击 IP；菜单随数据源「边界分析」用途动态生成。详见 [docs/edge-analysis.md](docs/edge-analysis.md)。

### IP 黑名单（流水记录 · 来源 · 归属地）

同一 IP 多次命中独立成条、不合并；来源自动识别（WAF / IPS / 零信任 / 威胁情报…）；
内网 / 保留地址被拦截时同样留痕（状态「被拦截」，备注栏直接给出原因）：

![IP 黑名单](docs/screenshots/blacklist-ip.png)

### 设备管理（可视化配置表单）

选择插件后自动出现该设备的可视化配置界面——设备地址、业务参数、凭据环境变量分组展示，
无需手写 JSON（高级模式仍保留 JSON 编辑）：

![设备管理](docs/screenshots/device-form.png)

### 插件管理

8 个内置插件统一声明支持的 IOC 类型与能力（BLOCK / UNBLOCK / QUERY）：

![插件管理](docs/screenshots/plugins.png)

---

## 🧱 系统架构

```
各类日志源：WAF / IPS / 防火墙 / NDR / EDR / Nginx / 应用日志
                          │
                          ▼
        Graylog：Pipeline 标准化 · Event Definition · Alert
                          │ Webhook（Secret + 时间戳防重放）
                          ▼
┌─────────────────────────────────────────────────────────┐
│                 宙斯盾 AegisSoc · AI+SOC               │
│  ┌───────────┐  ┌────────────┐  ┌───────────────────┐  │
│  │  FastAPI  │  │  Vue3 UI   │  │ Celery Worker/Beat│  │
│  │  API 服务 │  │  管理后台   │  │  异步任务/定时解封 │  │
│  └─────┬─────┘  └────────────┘  └─────────┬─────────┘  │
│        │          策略引擎 · IOC · 白名单 · 审计          │
│        └──────────────┬───────────────────┘              │
│                 插件网关（Manifest 能力匹配）              │
│                                                          │
│  ┌──────────── 分析链路（只读预聚合，秒开）─────────────┐  │
│  │ Beat 每5min → LBA/边界采集器 → MySQL 小时桶预聚合表   │  │
│  │   lba_user_hourly  ·  edge_event_hourly             │  │
│  │   → 登录行为分析 / 边界产品分析 / 首页大盘态势卡       │  │
│  └──────────────────────────────────────────────────────┘  │
└───────────────────────┬─────────────────────────────────┘
                        ▼
     mock / 通用 HTTP / SSH 防火墙 / 深信服 IPS / WAF / PA
                        │
                        ▼
              MySQL 8（业务）+ Redis 7（去重/限流/队列/熔断）
```

> 🔒 告警判定逻辑留在 Graylog；平台提供阈值、抑制、审批与熔断，避免误封泛滥。
> 完整架构对照见 [docs/architecture-baseline.md](docs/architecture-baseline.md)。

## 🗣 人机对话（自然语言查询）

直接用中文提问——平台自己判断该查平台数据还是查 Graylog 日志，然后给出结论、明细表、柱图，以及它实际执行的那条查询。

| 你的问法 | 走哪条路 | 实际执行 |
|---|---|---|
| `分析黑名单中来源top10或者top国家，top时间` | MySQL | 一次跑三个聚合：按来源、按国家、按天分布 |
| `最近3天各个安全设备有未拦截的ip日志告警` | Graylog MCP | 读 IPS / WAF / 零信任三流日志，按源 IP 归并，并标注「已封」「疑似漏封」「内网地址」 |

**不做 text2SQL。** 路由层只产出受控 DSL（`source` / `metric` / `group_by` / `filters` / `time` / `limit`），由代码编译成参数化 `SELECT` 或 MCP 检索。语言层拿不到任何表对象，也拼不出字符串 SQL——认不出的字段直接拒绝，不猜。

护栏：只读（只生成 `SELECT`，测试里断言不含 DML）、过滤值全部绑定参数、`LIMIT ≤ 200`、日志时间窗 ≤ 7 天、单用户 20 次/分钟、`system_user` / `patrol_setting` 等敏感表显式排除、每次提问写 `CHAT_ASK` 审计。映射不到时明确回「没听懂」并给推荐问法，绝不编数据。**完全不依赖大模型**，纯规则即可用。

DSL 示例、语义目录与新增问法的扩展步骤：[docs/chat-nlq.md](docs/chat-nlq.md)。

---

## 📦 快速部署（Docker Compose）

**前置条件**：Docker 24+ / Docker Compose v2

```bash
git clone https://github.com/aegis-soc/aegis-soc.git
cd aegis-soc
cp .env.example .env
# 务必修改：JWT_SECRET / GRAYLOG_WEBHOOK_SECRET / 数据库口令 / BOOTSTRAP_ADMIN_PASSWORD
docker compose up -d
```

> 🚀 **一条命令也行**（Linux）：`sudo bash scripts/install.sh`——自动生成随机密钥的 `.env`、构建、等待健康检查通过，最后打印访问地址与初始口令。支持 `--port`、`--admin-password`、`--install-docker`、`--no-build`；内存 ≤2.5 GB 时自动切 2G 裁剪档（加 swap、限容器内存、巡检降频到 15 分钟）。

| 项 | 值 |
|---|---|
| 访问地址 | `http://127.0.0.1:8080` |
| 后端 API 文档 | `http://127.0.0.1:8080/api/docs` |
| 健康检查 | `http://127.0.0.1:8080/api/healthz` |
| 默认账号 | `admin / Admin@123456`（**首次登录强制改密**） |

启动 7 个容器：`mysql` · `redis` · `api` · `worker` · `beat` · `frontend` · `nginx`。

**Graylog 告警 Webhook 配置地址**：

```
http://<平台地址>/api/v1/alerts/graylog?secret=你的GRAYLOG_WEBHOOK_SECRET
```

👉 详见 [docs/graylog-config-guide.md](docs/graylog-config-guide.md)

> 📐 **日志源与字段规范**：平台只与 Graylog 对接，四类源（ips / waf / ztna / nta）各一条归一化流，字段契约见 [docs/log-source-spec.md](docs/log-source-spec.md)；跨产品适配的字段需求清单（P0/P1/P2、名字可不同但语义不可缺）见 [docs/log-standard.md](docs/log-standard.md)；集团标准 v1.1 的对齐结论（取哪些、哪些留在 Graylog、关联怎么落）见 [docs/log-standard-align.md](docs/log-standard-align.md)；ztna 的 Graylog pipeline 规则与建流步骤见 [deploy/graylog](deploy/graylog/README.md)，可在「系统设置 → 数据源」页查看健康度。
>
> ⏱️ **分析页首轮冷启动**：登录行为分析与边界分析读的是本地预聚合表，首次部署或刚配置数据源时显示「数据生成中 / 尚未生成」属正常——Beat 每 5 分钟采集一次、首轮回填 30 天，稍等即有数据。边界分析需先在「数据接入 → 数据源」编辑对应源、**勾选「边界分析」用途并填好 Graylog stream_id**，否则采集器筛不到源（状态全 `-`）。完整排查路径见 [docs/edge-analysis.md](docs/edge-analysis.md)。

> 无 Graylog 也能完整体验：内置 `mock` 插件 + `docs/graylog-config-guide.md` 里的 `curl` 样例即可跑通「告警 → 策略 → 任务 → 下发 → 到期解封」闭环。
> Demo 模式（一键拉起 Graylog + ES + MongoDB）规划于 v1.1，见 `docker-compose-demo.yml`。
> 🗂️ 黑名单为什么按「流水」存、被拦截的地址在哪看：见 [docs/blacklist-history.md](docs/blacklist-history.md)。
> ☁️ 部署到云服务器？另见 [docs/deploy-cloud.md](docs/deploy-cloud.md)：资源基线、安全组与端口、HTTPS 启用、定时备份、磁盘与日志治理、上线自检清单。
> ⬆️ 已有部署要升级？见 [docs/install.md 第 10 节](docs/install.md)：备份 → 取新代码 → 跑迁移 → 重建镜像。数据卷与 `.env` 不动，升级时**不要加 `-v`**。
> 🐌 境内构建慢（pip / npm 超时）？执行 `bash scripts/install.sh --cn-mirror`，或在 `.env` 里设 `AEGIS_PIP_INDEX` / `AEGIS_NPM_REGISTRY`，见 [docs/install.md 2.4 节](docs/install.md)。**不用再改 Dockerfile**，`git pull` 可以干净快进。
> ✅ **部署完怎么验？** 一条命令跑完 18 项闭环检查：`python scripts/smoke_test.py --secret <SECRET> --password <口令>`，详见 [docs/verify.md](docs/verify.md)。

---

## 📁 目录结构

```
aegis-soc/
├── sql/                  # init.sql（32 张表）、seed.sql（角色/策略/示例设备）
├── backend/
│   ├── app/              # FastAPI：config / models / schemas / api / engines / services
│   ├── plugins/          # 插件抽象 + Manifest + 4 个内置插件
│   ├── workers/          # Celery Worker / Beat
│   └── tests/            # 单元测试 + 端到端 mock 链路
├── frontend/             # Vue3 + Element Plus + Vite
├── deploy/               # nginx.conf / my.cnf
├── scripts/              # install.sh（一键部署）/ smoke_test.py（部署后冒烟验收，仅标准库）
├── docs/                 # install / deploy-cloud / verify / graylog / plugin-dev / api / security / architecture / blacklist-history / geoip / ai-inspection / graylog-patrol / chat-nlq / i18n / lba-design / lba-api / log-source-spec / log-standard / log-standard-align / edge-analysis / user-manual
├── .github/workflows/    # ci.yml（编译+测试+构建+编排校验）、release.yml（tag 触发多架构镜像发布）
├── docker-compose.yml
├── .env.example
└── LICENSE               # Apache 2.0
```

---

## ⚙️ 关键配置（`.env.example`）

| 变量 | 说明 | 默认值 |
|---|---|---|
| `DATABASE_URL` | MySQL 连接串 | `mysql+pymysql://aegis:...@mysql:3306/aegis_soc?charset=utf8mb4` |
| `REDIS_URL` | 去重 / 熔断 / 幂等锁 | `redis://redis:6379/0` |
| `CELERY_BROKER_URL` | 任务队列 | `redis://redis:6379/1` |
| `JWT_SECRET` | JWT 签名密钥，**必须修改** | `change-me-...` |
| `GRAYLOG_WEBHOOK_SECRET` | Webhook 校验密钥 | `change-me-...` |
| `BOOTSTRAP_ADMIN_PASSWORD` | 初始管理员口令 | `Admin@123456` |
| `GLOBAL_KILL_SWITCH` | 全局自动封禁熔断 | `false` |
| `TASK_EAGER` | 同步执行任务（本地调试/测试用） | `false` |
| `ALERT_DEDUPE_TTL` | 告警去重窗口（秒） | `3600` |
| `IP_VERDICT_TRUSTED_PROXIES` | 可信代理（LB/WAF/前置）网段；**已改为页面配置**，此项仅首次升级自动导入 | `[]` |
| `IP_VERDICT_XFF_CHAIN_POLICY` | XFF 取链策略；**已改为页面配置**，同上 | `skip_trusted` |
| `EDGE_RETENTION_DAYS` / `LBA_RETENTION_DAYS` | 边界 / 行为分析小时桶保留天数，0=永久 | `45` |
| `FRONTEND_ORIGIN` | CORS 允许来源（逗号分隔），留空=全放行 | 空 |

> 🔐 `APP_ENV=production` 时，`JWT_SECRET` / `GRAYLOG_WEBHOOK_SECRET` 还是 `change-me...` 占位值会**拒绝启动**，避免默认密钥被用来伪造管理员 token。`scripts/install.sh` 会自动生成随机密钥；本地调试可设 `AEGIS_ALLOW_WEAK_SECRETS=true` 豁免。

> 🌐 IP 真伪判定：在**系统设置 →「IP 真伪研判」**页面配置可信代理网段，保存即生效，不用重启容器（旧版本写在 `.env` 里，升级时自动导入一次）。**可信代理网段不是放行名单**——来自这些地址的攻击报文照常判定、照常封禁，只是攻击源 IP 改用 XFF 里的真实客户端；没配时私网代理源单列到「经代理 / 待还原」，不会霸占攻击 Top 榜。详见 [docs/log-source-spec.md §3.3](docs/log-source-spec.md)。

完整清单见 [`.env.example`](.env.example) 与 [docs/install.md](docs/install.md)。

---

## 🔌 内置插件（v1.0）

| code | 说明 | 真实下发 |
|---|---|---|
| `mock` | 只记录任务与日志，不调用设备 | 否（默认，用于闭环演示） |
| `http_generic` | 低代码通用 REST 插件，URL/方法/请求体模板可配 | 是 |
| `ssh_firewall` | SSH CLI 下发 H3C / 华为防火墙黑名单（由现有生产脚本抽象，全参数化） | 是 |
| `sangfor_ips` | 深信服 IPS 全局黑名单 API（登录 → 签名 → 插入 → 配置生效） | 是 |
| `paloalto_fw` | Palo Alto PAN-OS：user-id 注册 IP 到 DAG Tag，即时生效免 commit（9.1+） | 是 |
| `qiming_fw` | 启明星辰天清汉马 USG Web API：登录鉴权 → 黑名单 → 可选保存生效 | 是 |
| `qiming_ips` | 启明星辰天清IPS REST v3：SHA256 口令登录 → JWT → `block_policy` 封堵，到期由设备自行失效 | 是 |
| `aliyun_waf_v3` | 阿里云 WAF 3.0 IP 黑名单：取全量 → 合并 → 整表回写，单规则 200 条自动分片（模板需预建，插件只推 IP） | 是 |

> ⚠️ 所有设备地址、账号、口令、API Key **均通过插件配置或环境变量注入，代码中无任何真实凭据**。
> 开发新插件见 [docs/plugin-dev.md](docs/plugin-dev.md)；PA / 启明防火墙见 [docs/plugins-paloalto-qiming.md](docs/plugins-paloalto-qiming.md)，
> 启明 IPS 见 [docs/plugins-qiming-ips.md](docs/plugins-qiming-ips.md)，阿里云 WAF 3.0 见 [docs/plugins-aliyun-waf.md](docs/plugins-aliyun-waf.md)。

---

## 🛠 本地开发

```bash
# 后端
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python ../scripts/fetch_geoip.py                   # 可选：下载 IP 归属地库（约 11 MB），不装则国家/地区留空
export DATABASE_URL="sqlite:///./aegis_dev.db"    # 可先用 SQLite 快速起
export TASK_EAGER=true
uvicorn app.main:app --reload --port 8000

# 前端
cd frontend
npm install
npm run dev

# 测试
cd backend && pytest -q
```

> 生产请使用 MySQL 8；SQLite 仅用于本地快速体验（部分 MySQL 特性会降级）。

---

## 🔄 CI / CD

| 工作流 | 触发 | 内容 |
|---|---|---|
| `ci.yml` | push 到 main/master、PR、手动 | 后端 `compileall` + `pytest`；前端 `npm ci` + `npm run build`；两份 Compose 配置校验 |
| `release.yml` | 推送 `v*` tag、手动 | 构建 `linux/amd64` + `linux/arm64` 双架构镜像，推送 ghcr 并自动生成 GitHub Release |

镜像地址（tag 形如 `v1.0.0`）：

```
ghcr.io/aegis-soc/aegis-soc-backend:1.0.0
ghcr.io/aegis-soc/aegis-soc-frontend:1.0.0
```

```bash
git tag v1.1.0 && git push origin v1.1.0   # 打 tag 即触发发布
```

---

## 📌 Roadmap

| 版本 | 内容 |
|---|---|
| ✅ v1.0.0 | RBAC/JWT、IP/域名黑名单、IP 白名单+导入、Graylog/通用告警接入、策略引擎、插件网关、异步任务与到期解封、审计、熔断、Swagger、Docker Compose |
| ✅ v1.1.0 | AI 安全巡检、Graylog MCP 配置界面、人机对话（自然语言查询）、中英文切换、IP 归属地、日志流水与来源分类；**新增**：登录行为分析（LBA，含加白规则/搜索/可视化）、边界安全产品分析（IPS/WAF/NTA）、首页大盘态势卡、5 分钟本地预聚合采集链路 |
| 📅 v1.2.0 | 跨源协同关联规则（IP×用户×边界、慢速爆破、攻击升级链）、人机对话增强（追问上下文、可选大模型兜底）、域名/URL/Hash 真实下发、告警抑制与 IP 分组、审批流增强、可视化 DAG 编排、DMZ 中转 Agent、Demo 模式全套编排 |
| 📅 v2.0 | 报表导出、威胁情报联动、插件独立进程与签名校验、插件市场、更多厂商官方插件 |
| 📅 v2.0 | 报表导出、威胁情报联动、更多厂商官方插件 |

---

## 🤝 贡献

欢迎贡献设备插件、Bug 修复、文档完善。请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [docs/plugin-dev.md](docs/plugin-dev.md)，提交 PR 前确保 `pytest` 与 `npm run build` 通过。

---

## ⚠️ 风险与免责声明

1. 自动封禁属于高风险操作，请在测试环境充分验证规则，合理配置 Graylog 告警条件，避免误封业务 IP；
2. 本平台仅提供自动化编排能力，**不保证无漏报、无误报**，不替代人工安全运营；
3. 因使用本平台造成业务中断、封禁误判等损失，开发者不承担相关责任；
4. 禁止用于未经授权的网络攻击、恶意封禁等违法场景；
5. 开源前请按 [docs/security.md](docs/security.md) 完成凭据脱敏自查。

---

## 👤 作者与联系

- **维护者**：宙斯盾 AegisSoc 团队
- **邮箱**：[30002811@qq.com](mailto:30002811@qq.com)
- **问题反馈**：[GitHub Issues](https://github.com/aegis-soc/aegis-soc/issues)
- 欢迎通过邮件联系设备插件合作与二次开发事宜。

---

## 📄 License

[Apache License 2.0](LICENSE) · Copyright 2026 AegisSoc contributors
