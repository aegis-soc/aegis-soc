# 安装与部署指南

## 1. 前置条件

| 项 | 要求 |
|---|---|
| Docker | 24.0+ |
| Docker Compose | v2（`docker compose version`） |
| 可用端口 | `8080`（前端入口，可通过 `FRONTEND_PORT` 修改） |
| 内存 | 建议 ≥ 4 GB（MySQL 8 + Redis + 3 个 Python 进程） |
| 磁盘 | 建议 ≥ 20 GB（Graylog 日志仍在外部，平台自身数据很小） |

> 生产模式**不拉起 Graylog**：平台通过 Webhook 对接你已有的 Graylog 集群。
> Demo 模式（一键全套 Graylog）规划于 v1.1，见 `docker-compose-demo.yml`。

## 2. 快速部署

### 2.1 一键安装（推荐）

```bash
git clone https://github.com/aegis-soc/aegis-soc.git
cd aegis-soc
sudo bash scripts/install.sh          # 默认对外 8080
```

脚本按顺序做五件事：检查 Docker / Compose → 用随机值生成 `.env`（JWT 密钥、数据库口令、Webhook 密钥、管理员口令，文件权限 600）→ `docker compose up -d --build` → 轮询 `/api/healthz` 直到就绪 → 打印访问地址、初始口令和 Graylog 回调地址。

| 参数 | 作用 |
|---|---|
| `--port 80` | 改对外端口（同时写入 `FRONTEND_PORT`） |
| `--admin-password 'Xx@123456'` | 指定初始管理员口令，不使用随机值 |
| `--install-docker` | 主机没装 Docker 时用官方脚本自动安装 |
| `--no-build` | 用已有镜像启动，不重新构建 |
| `--low-mem` | 强制启用 2G 裁剪档（内存 ≤2.5 GB 时会自动启用，无需手工指定） |
| `--normal` | 强制用默认 4G 档，不用裁剪 |

> **2 GB 机型**：脚本检测到内存 ≤ 2.5 GB 会自动做四件事——加 2 GB swap、开启 Docker 日志轮转、挂上 `docker-compose.2g.yml`（MySQL 缓冲池 128M / api 单 worker / celery 并发 1 / Redis 限 96M）、把巡检节奏放到 900 秒、单次批量降到 800 条。仍建议尽快升配到 4 GB，细节见 [deploy-cloud.md](deploy-cloud.md) 第 7 节。

> 可重复执行：已存在的 `.env` 不会被覆盖，脚本只会把其中的 CRLF 转成 LF（`.env` 里的值带 `\r` 会导致 `DATABASE_URL` 解析失败、api 起不来）。
> 忘记初始口令时：`grep BOOTSTRAP_ADMIN_PASSWORD .env`。

### 2.2 手动安装（分步）

```bash
git clone https://github.com/aegis-soc/aegis-soc.git
cd aegis-soc
cp .env.example .env
```

**编辑 `.env`，至少修改以下 4 项**（全部为占位值，切勿原样上生产）：

| 变量 | 说明 |
|---|---|
| `JWT_SECRET` | JWT 签名密钥，≥ 32 位随机串 |
| `GRAYLOG_WEBHOOK_SECRET` | Graylog Webhook 校验密钥 |
| `MYSQL_ROOT_PASSWORD` / `MYSQL_PASSWORD` | 数据库口令，两者都要改 |
| `BOOTSTRAP_ADMIN_PASSWORD` | 初始管理员口令 |

> 用 `scripts/install.sh` 安装时以上全部随机生成，并额外生成 `AEGIS_MASTER_KEY`
> （运行配置页加密 AI Key / Token 用）。手动安装可以自己补一行
> `AEGIS_MASTER_KEY=$(openssl rand -hex 32)`，也可以留着不填——
> 启动后到「系统 → 运行配置」点一次「生成主密钥」：它写进独立的密钥卷，
> **立即生效，不用重启**（`.env` 里有值时以 `.env` 为准，页面不再提供该按钮）。
> 主密钥一旦丢失，已加密的值需要重填，请与数据库备份分开保管。
> 其余业务参数（封禁时长、保留期、AI 接入等）都不必改 `.env`——
> 启动后到「系统 → 运行配置」里改，见 [configuration.md](configuration.md)。

```bash
docker compose up -d
docker compose ps          # 7 个容器应全部 running / healthy
docker compose logs -f api # 首次启动会执行 bootstrap 并打印完成日志
```

| 访问项 | 地址 |
|---|---|
| 管理界面 | `http://127.0.0.1:8080` |
| API 文档（Swagger） | `http://127.0.0.1:8080/api/docs` |
| 健康检查 | `http://127.0.0.1:8080/api/healthz` |
| Graylog Webhook | `http://127.0.0.1:8080/api/v1/alerts/graylog?secret=<你的SECRET>` |

默认账号 `admin / <BOOTSTRAP_ADMIN_PASSWORD>`（默认 `Admin@123456`），**首次登录会强制要求改密**。

> ✅ **部署完成先别急着用**：执行 `python scripts/smoke_test.py --secret <你的SECRET> --password <你的口令>`
> 一条命令跑完 18 项闭环检查（界面 / 告警 / 策略 / 下发 / 审计 / 熔断），
> 详见 [verify.md](verify.md)。

### 2.3 可选：使用预构建镜像（不本地构建）

仓库打了 `v*` tag 后，GitHub Actions 会自动构建多架构镜像（`linux/amd64` + `linux/arm64`）并推送到 ghcr.io，
适合**不想在云主机上跑 Vite 构建**的场景：

```bash
docker pull ghcr.io/aegis-soc/aegis-soc-backend:1.0.0
docker pull ghcr.io/aegis-soc/aegis-soc-frontend:1.0.0

# compose 里三个后端服务的镜像名固定为 aegis-soc-backend:local，前端为 aegis-soc-frontend:local
docker tag ghcr.io/aegis-soc/aegis-soc-backend:1.0.0  aegis-soc-backend:local
docker tag ghcr.io/aegis-soc/aegis-soc-frontend:1.0.0 aegis-soc-frontend:local
docker compose up -d --no-build
```

> 拉取私有包前需先 `echo $GITHUB_TOKEN | docker login ghcr.io -u <用户名> --password-stdin`；
> 若把包设为 Public，则可直接匿名拉取。国内拉取慢时可参考 `docs/deploy-cloud.md` 配置镜像加速或同步到阿里云 ACR。

### 2.4 可选：构建走国内源

pip / npm 默认走官方源。境内主机常见两类失败：`pip` 拉大索引页超时（报 `Could not find a version that satisfies…`
或 `from versions: none`）、npm 卡在 `registry.npmjs.org`。**不用改 Dockerfile**，两种方式任选：

```bash
# 方式一：重跑安装脚本时加参数（会写进 .env，之后每次 build 都生效）
sudo bash scripts/install.sh --cn-mirror

# 方式二：手工在 .env 里加两行，再重建
echo 'AEGIS_PIP_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple' >> .env
echo 'AEGIS_NPM_REGISTRY=https://registry.npmmirror.com'          >> .env
docker compose build api frontend
```

只换其中一个源就用 `--pip-index <URL>` / `--npm-registry <URL>`。内网 HTTP 私服还要加一行
`AEGIS_PIP_TRUSTED_HOST=<主机名>`（HTTPS 源不需要）。构建日志会打印实际使用的源：
`pip index: …` / `npm registry: …`。留空 = 官方源，境外或直连正常的机器不受影响。

> 为什么不再手改 Dockerfile：以前只能在服务器上直接改 `backend/Dockerfile`，导致 `git pull` 报
> `local changes would be overwritten`，每次升级都得 `git stash`。改成构建参数后，这些配置都在 `.env` 里，
> 与代码彻底分离，升级可以干净快进。

## 3. 启动顺序与健康检查

Compose 通过 `depends_on + healthcheck` 保证顺序：

```
mysql(healthy) + redis(healthy)
        ↓
api(healthy) → bootstrap 幂等补齐角色/插件/设备/策略/管理员
        ↓
worker / beat / frontend / nginx
```

- `api` 首次启动会等待数据库就绪（最多约 60 秒），无需手动执行 SQL。
- `sql/init.sql`、`sql/seed.sql` 只在**数据卷首次创建**时执行；已有数据卷不会重复初始化。
- 若 `redis` 短暂不可用，平台自动降级为进程内缓存并在日志中告警；生产环境请保证 Redis 常驻。

## 4. 无 Graylog 也能跑通闭环

内置 `mock` 插件（默认示例设备）不调用任何真实设备。用下面的请求即可验证「告警 → 策略 → 任务 → 下发 → 审计」：

```bash
curl -X POST "http://127.0.0.1:8080/api/v1/alerts/graylog?secret=你的SECRET" \
  -H "Content-Type: application/json" \
  -d '{
    "event_definition_title": "WAF 暴力破解告警",
    "event_definition_id": "ed-demo",
    "event": {
      "id": "demo-001",
      "priority": 3,
      "message": "攻击源 8.8.8.8 触发规则",
      "fields": {"src_ip": "8.8.8.8", "confidence": 90}
    }
  }'
```

在「任务日志」可看到 `BLOCK` 任务及设备回执；「IP 黑名单」中可看到 `8.8.8.8`。
到期解封由 Celery Beat 每分钟扫描 `expire_at` 自动触发。

### 4.1 限制告警来源 IP（可选，默认关闭）

告警接入接口 `/api/v1/alerts/graylog` 被调用就会封 IP，URL 一旦外泄等于把封禁开关交出去。
确定 Graylog 的出口地址后，建议在「系统设置 → API 调用来源限制」里只放行它：

1. 打开开关，按行填 Graylog 服务器出口 IP 或网段（如 `10.32.239.10`、`10.46.0.0/16`），保存；
2. 保存即生效，不需要重启容器；名单外的来源直接 `403 来源 IP x.x.x.x 不在 API 调用白名单内`；
3. 判断依据是 nginx 写入的 `X-Real-IP`（`$remote_addr`），客户端自带的 `X-Forwarded-For` **不参与**判断，伪造该头绕不过去。

留空或关闭开关 = 不限制。老库升级需先建表：

```bash
docker compose exec -T mysql mysql -uroot -p"$MYSQL_ROOT_PASSWORD" aegis_soc < sql/migrate_20261111_system_setting.sql
```

误配把自己挡在外面时，用管理员在页面上关掉开关即可（该接口本身不走白名单）。

## 5. 对接真实设备

1. 进入「设备管理」→ 新增设备，选择插件（`http_generic` / `ssh_firewall` / `sangfor_ips` / `paloalto_fw` / `qiming_fw`）；
2. 在「插件配置(JSON)」中填写**非敏感**连接参数；
3. 凭据（口令、API Key）放入宿主机环境变量，例如：

```bash
# .env（不要提交到仓库）
FW_HQ_PASSWORD='{"password":"你的设备口令"}'
```

在设备的「凭据环境变量」填 `FW_HQ_PASSWORD`，平台启动时读取，不落库、不写日志；
4. 点击「连通性测试」确认 `online`；
5. 在「策略配置」确认目标设备与能力匹配，之后告警即会自动下发。

## 6. 常用运维命令

```bash
make up / down / build / logs / ps     # 封装了 docker compose
docker compose exec api sh             # 进入 API 容器
docker compose exec mysql mysql -uroot -p aegis_soc
docker compose logs -f worker beat     # 查看任务执行与定时解封日志
```

数据备份：

```bash
docker compose exec mysql sh -c 'mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" aegis_soc' > backup.sql
```

> ☁️ 云上部署的定时备份脚本、恢复演练、Docker 日志轮转与审计表归档清理，见 [deploy-cloud.md](deploy-cloud.md)。

升级：拉取新版本后 `docker compose up -d --build`，表结构变更通过版本化迁移脚本执行（v1.0 起随 CHANGELOG 说明）。

## 7. 本地开发（无 Docker）

```bash
# 后端
cd backend
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export DATABASE_URL="sqlite:///./aegis_dev.db"
export TASK_EAGER=true
uvicorn app.main:app --reload --port 8000

# 前端（另开终端）
cd frontend
npm install
npm run dev            # http://127.0.0.1:5173，已配置 /api 代理到 8000

# 测试
cd backend && pytest -q
```

> SQLite 仅用于本地快速体验；生产请使用 MySQL 8（部分 `VARBINARY(16)` 网段检索与 JSON 函数在 SQLite 下行为不同）。

## 8. 常见问题

| 现象 | 排查 |
|---|---|
| `api` 反复重启，日志出现「等待数据库就绪」 | 检查 `mysql` 是否 healthy、`DATABASE_URL` 中的口令与 `MYSQL_PASSWORD` 是否一致；若日志是 `1045 Access denied` 且 `.env` 未改，执行 `python3 scripts/reset_mysql_password.py --yes`，脚本会按 `.env` 重置 MySQL 的 `root` / `aegis` 口令并重建容器（只改账号口令，不动业务数据；`.env` 异常时会先备份修正） |
| 健康检查 500 | `docker compose logs api` 查看 bootstrap 异常；确认 `sql/init.sql` 已挂载 |
| 告警返回 403 | `secret` 与 `GRAYLOG_WEBHOOK_SECRET` 不一致，或配置了 `GRAYLOG_BEARER_TOKEN` 但请求未带 |
| 告警 accepted 但没有任务 | 依次检查：熔断开关、白名单命中、IP 是否为内网/保留地址、策略置信度与阈值、设备能力矩阵 |
| 任务一直 PENDING | 检查 `worker` 是否运行、Redis 是否连通；Beat 每 2 分钟会补偿投递 |
| 前端 502 | `nginx` 依赖 `frontend` 与 `api`，确认两者已启动 |
| 登录 502（页面能打开，点登录就 502） | 先看 `docker compose logs --tail=20 nginx`：若是 `connect() failed (111: Connection refused)`，说明 nginx 缓存了 api 的旧 IP（`up -d --build` 重建后 IP 会变）。执行 `docker compose restart nginx` 即可；新版本已用 `resolver 127.0.0.11 valid=10s` 自动跟随 |
| 构建时 pip 报 `Could not find a version that satisfies…` / `from versions: none` | 拉 PyPI 索引页超时（不是包不存在）。按 2.4 节给 `.env` 设 `AEGIS_PIP_INDEX`（或重跑 `install.sh --cn-mirror`），再 `docker compose build api` |
| 构建卡在 `npm ci`、日志里是 `registry.npmjs.org` | 同上，设 `AEGIS_NPM_REGISTRY=https://registry.npmmirror.com` 后 `docker compose build frontend` |
| 想确认实际使用的镜像名 | `docker compose config --images`，应为 `aegis-soc-backend:local` 与 `aegis-soc-frontend:local` |
| 中文备注显示成 `RFC5737 ç¤ºä¾‹…` 这类乱码 | 初始化 SQL 被 MySQL 客户端按 latin1 读入（双重编码）。仓库已修（`SET NAMES utf8mb4` + `--character-set-client-handshake=OFF`），但初始化脚本只在数据目录为空时执行：`docker compose down -v && docker compose up -d` 重建即可，注意会清空已有数据 |

## 9. 生产加固建议

- 用反向代理（或 Ingress）为 `8080` 增加 HTTPS，并限制管理界面来源 IP；
- 修改所有默认口令与密钥，禁止使用 `.env.example` 中的占位值；
- 数据库与 Redis 不暴露到公网，仅容器内网可达；
- 定期备份 MySQL 数据卷并演练恢复；
- 上线前按 [security.md](security.md) 完成脱敏自查。

## 10. 版本升级（已有部署）

原则：**代码可以覆盖，`.env` 与 `mysql-data` 卷永远不动**。一次升级只有四步——备份、取新代码、跑迁移、重建镜像。
`docker compose restart` 不算升级：镜像里才是代码，`restart` 只是重启旧镜像。

> **只想升级、不想逐步走**：`bash scripts/deploy.sh`（或 `make deploy`）一条命令做完
> 10.2 → 10.5——pull、刷新构建戳、跑迁移、重建 api/frontend、起容器，最后把
> 「磁盘 HEAD / api 的 commit / 界面构建戳」三项摆出来比对，不齐就退 1。
>
> 分步做也可以，但**必须在构建前刷新 `.env` 的构建戳**（见 10.4 的警告）：
> `AEGIS_GIT_COMMIT` 是安装时写进去的，`git pull` 不会让它变。不刷新，页面上的
> 「运行中的代码」永远显示安装时那个提交号——看着就像没升级成功。

### 10.1 升级前备份（别省这一步）

```bash
cd ~/aegis-soc
STAMP=$(date +%F-%H%M)
cp -a .env .env.bak.$STAMP
docker compose exec -T mysql \
  sh -c 'mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" --single-transaction aegis_soc' > backup-$STAMP.sql
ls -lh backup-$STAMP.sql
```

`backup-*.sql` 是全部告警 / IOC / 任务 / 审计数据；`.env` 里是数据库口令与 `GRAYLOG_WEBHOOK_SECRET`。两个都留着。

### 10.2 取新代码

```bash
git pull --ff-only
```

**如果报 `Your local changes would be overwritten`**：说明服务器上直接改过被 Git 跟踪的文件（多为通网时给 `backend/Dockerfile` 加镜像源、给 `docker-compose.yml` 加 `image:`）。先存档再拉：

```bash
git stash push -m "server-local-$STAMP"
git pull --ff-only
git stash pop          # 自动合并成功就不用管；冲突时手工取舍
git stash list         # 确认没有残留的 stash
```

> 从本版本起，镜像源与镜像名都改成了构建参数（`.env` 里的 `AEGIS_PIP_INDEX` / `AEGIS_NPM_REGISTRY`）+ compose 里的固定 tag，
> **服务器上不再需要改 Dockerfile 和 compose**。所以这次 `stash pop` 冲突可以整段丢弃（`git checkout -- .` 后重拉），
> 只需把原来的镜像源值按 2.4 节写进 `.env`：
>
> ```bash
> echo 'AEGIS_PIP_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple' >> .env
> echo 'AEGIS_NPM_REGISTRY=https://registry.npmmirror.com'          >> .env
> ```
>
> 以后再升级就不会再有本地改动，`git pull --ff-only` 直接快进即可。

**如果 GitHub 连不上**（首次安装用过 `ghfast.top` 的情况很常见），改成下载发行包覆盖，只覆盖代码、不动数据：

```bash
curl -fL "https://ghfast.top/https://github.com/aegis-soc/aegis-soc/archive/refs/heads/main.tar.gz" -o /tmp/aegis.tgz
tar -xzf /tmp/aegis.tgz -C ~/aegis-soc --strip-components=1 --exclude='.env'
git -C ~/aegis-soc diff --stat        # 覆盖后应只剩代码变动
```

### 10.2.1 升级前检查 `.env`（本版本起强制）

从本版本起，`APP_ENV=production` 且 `JWT_SECRET` / `GRAYLOG_WEBHOOK_SECRET` 仍以 `change-me` 开头时，**api 会拒绝启动**（防止默认密钥被用来伪造管理员 token）。用 `install.sh` 安装的部署不受影响；手动复制 `.env.example` 的部署请先检查：

```bash
grep -E '^(JWT_SECRET|GRAYLOG_WEBHOOK_SECRET)=' .env
# 若仍是 change-me...，替换为随机值（各 32 字节）：
sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 32)|" .env
sed -i "s|^GRAYLOG_WEBHOOK_SECRET=.*|GRAYLOG_WEBHOOK_SECRET=$(openssl rand -hex 32)|" .env
```

> 改 `JWT_SECRET` 会让所有已登录会话失效（需重新登录），这是预期行为。
> 本地临时调试可加 `AEGIS_ALLOW_WEAK_SECRETS=true` 豁免，但生产不要这么做。

本版本新增的配置都有安全默认值，不改也能跑。其中 **IP 真伪研判已改为页面配置**，不再写 `.env`：

- 升级后启动时，bootstrap 会把 `.env` 里已有的 `IP_VERDICT_*` **自动导入数据库一次**（日志里会有一行「已从 .env 导入 N 项」）；
- 之后统一在 **系统设置 →「IP 真伪研判」** 维护可信代理网段，保存即生效，不用重建容器；
- 可信代理网段**不是放行名单**：来自该网段的攻击报文照常判定与封禁，只是攻击源 IP 改用 XFF 里的真实客户端。

保留策略仍走 `.env`（改动需重建容器）：

```bash
# 小时表保留天数（默认 45，覆盖 30 天查询窗口；0=永久保留）
echo 'EDGE_RETENTION_DAYS=45' >> .env
echo 'LBA_RETENTION_DAYS=45' >> .env
# 巡检跨窗留痕保留天数（默认 2，覆盖 24h 判定；0=永久保留）
echo 'PATROL_ROUND_RETENTION_DAYS=2' >> .env
```

### 10.3 跑数据库迁移

新版本可能在 `sql/` 下新增 `migrate_YYYYMMDD_*.sql`，**按日期顺序各执行一次**。脚本都是幂等的，重复执行不会重复建表：
```bash
for f in sql/migrate_*.sql; do
  echo "== $f"
  docker compose exec -T mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" aegis_soc' < "$f"
done
```

只跑本版本新增的也可以——例如「告警来源 IP 白名单」只需 `sql/migrate_20261111_system_setting.sql`。
迁移不会改老数据：本次只新增 `system_setting` 表。

**新表 `lba_device_registry`（LBA 设备台账，2026-12-06）**：全新部署由 `sql/init.sql` 建好；
已有部署两种方式任选其一——执行 `sql/init.sql` 里该表的 `CREATE TABLE IF NOT EXISTS`
（幂等），或直接跳过：后端启动自举 `Base.metadata.create_all` 会自动补建缺失表。

建表后**跑一次设备回填**，否则登录行为页的「识别终端数量」会显示「候选集，待回填」：

```bash
docker compose exec api python -m app.cli.backfill_lba_devices            # 增量补齐
docker compose exec api python -m app.cli.backfill_lba_devices --dry-run  # 先看规模
docker compose exec api python -m app.cli.backfill_lba_devices --rebuild  # 清空重建
```

回填只读 `lba_user_hourly`，按 `(用户, 物理终端)` 归并后写入台账；幂等，重复执行结果一致。
规模参考：1 万用户 / 10 万小时行，通常 10–60 秒完成。之后由采集轮增量维护，不用再跑。

**终端子分类与指纹升级（2026-12-06 二次修订）**：设备指纹从 `sha1(用户|终端大类)`
改为 `sha1(用户|平台)`——同一用户的 Windows 笔记本与 Linux 服务器会拆成两台
（PC 下分 Windows/macOS/Linux，移动下分 Android/iOS/HarmonyOS；飞书端属于入口
`channel`，不参与台数）。升级后**必须重建台账**，否则新旧指纹并存、台数翻倍：

```bash
docker compose exec api python -m app.cli.backfill_lba_devices --dry-run   # 先看规模
docker compose exec api python -m app.cli.backfill_lba_devices --rebuild
```

新列 `platform` / `channel` 由启动自举 `ensure_columns` 自动补，无需手工 ALTER。
重建后「识别终端数量」会比以前高，这是口径变准（此前 Windows + Linux 只算一台），
不是回填错误。两台同系统电脑仍会并成一台——UA 里没有硬件标识。

**新表 `patrol_ip_round` 与新列 `patrol_candidate.history`（跨窗判定，2026-12-06）**：
同样由启动自举补建/补列（`create_all` + `ensure_columns`），无需手工迁移。跨窗
判定需要历史留痕才有数据，**上线后前 2 小时只能看到单窗结论**，24 小时后
`slow_scan` / `persistent_source` 才具备完整窗口；这是预期行为，不是故障。
`patrol_candidate` 的历史行没有 `history` 字段，页面显示「—」属正常。

### 10.4 重建镜像并重启

**先刷新构建戳**——这是「升级完还显示旧版本号」的唯一成因：

```bash
SHA=$(git rev-parse --short HEAD)
BUILT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sed -i "s|^AEGIS_GIT_COMMIT=.*|AEGIS_GIT_COMMIT=$SHA|" .env
grep -q '^AEGIS_BUILD_TIME=' .env \
  && sed -i "s|^AEGIS_BUILD_TIME=.*|AEGIS_BUILD_TIME=$BUILT|" .env \
  || echo "AEGIS_BUILD_TIME=$BUILT" >> .env
```

```bash
docker compose build api frontend      # 2 GB 机型约 3–8 分钟
docker compose up -d                   # 只重建有变化的容器
docker compose restart nginx           # 仅当本次改过 deploy/nginx/*.conf
```

> 少了刷新这一行会怎样：`.env` 里的 `AEGIS_GIT_COMMIT` 进 compose 的 `build.args`，
> 再被 `ENV` 固化进镜像、被 vite 烤进 `index.html`。**页面显示的号码就是它的回声**。
> 它不会自己变，所以「一直是 c4b4b74」通常不是 docker 缓存作妖，而是这个值过期了。
> 构建时间同理：不注入新的 `AEGIS_BUILD_TIME`，写时间的那一层会被 docker 缓存，
> 页面上的构建时间会永远停在首次构建那一刻（实测停在 14:07）。

- `api` / `worker` / `beat` 三个服务共用同一后端镜像（`image: aegis-soc-backend:local`），`build api` 一次即可，`up -d` 会把三者一起换成新镜像；
- `frontend` 用 `aegis-soc-frontend:local`，改过前端（`.vue` / 菜单 / 文案）必须 `build frontend`，仅 `restart` 看不到变化；
- 构建慢看进度：`docker compose build --progress=plain api`。
- **第一次升到本版本会重建全部容器**：镜像名从 compose 自动生成的 `aegis-soc-api` 等改成固定 tag，
  `up -d` 会按新名重建（数据在卷里，不受影响）。旧镜像可用 `docker image prune` 清理。

### 10.5 验证

```bash
docker compose ps                       # api 为 healthy，其余 Up，且 CREATED 是刚才
curl -s localhost:8080/api/healthz      # {"data":{"status":"healthy",...}}
docker compose logs --tail=50 api       # 无 traceback、无「等待数据库就绪」
```

页面确认三处（本次 a5dbef2 的可见变化）：

1. 左侧是 **7 个一级菜单**（首页大盘 / AI 运营 / 告警中心 / 黑白名单 / 策略配置 / 日志审计 / 系统设置）；
2. 「系统设置」出现 **API 调用来源限制**，默认关闭；
3. 「日志审计 → 任务日志」历史任务与回执仍在。

### 10.6 回滚

```bash
git log --oneline -5                    # 找到升级前的提交
# 镜像打标，方便秒回滚（可选但强烈建议）
docker tag aegis-soc-backend:local  aegis-soc-backend:backup-$STAMP 2>/dev/null || true
docker tag aegis-soc-frontend:local aegis-soc-frontend:backup-$STAMP 2>/dev/null || true
git checkout <升级前的提交> -- .
docker compose build api frontend && docker compose up -d
```

只有迁移改了表结构且必须回退时才动数据（会在备份点之后丢新数据）：

```bash
docker compose exec -T mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" aegis_soc' < backup-$STAMP.sql
```

> 升级不会碰 `mysql-data` 卷，也不会覆盖 `.env`；**只有 `docker compose down -v` 才清数据**，升级时不要加 `-v`。

### 10.7 一条命令升级：`scripts/deploy.sh`

```bash
cd ~/aegis-soc
bash scripts/deploy.sh              # 或 make deploy
```

它按顺序做五件事，任何一步失败都停下来说清楚原因：

| 步骤 | 做什么 | 失败时 |
|---|---|---|
| 0 | 检查是否在部署目录、是否 git 仓库、`git status` 是否干净 | 不是 git 仓库直接拒跑——手工拷代码的目录永远不会「pull 到新代码」 |
| 1 | `git pull --ff-only` | 本地有改动/分支分叉时提示 `stash → pull → pop` |
| 2 | 把 `HEAD` 与当前 UTC 时间写回 `.env`，并 `export` 覆盖 | — |
| 3 | 跑 `sql/migrate_*.sql`（幂等） | 老库重复执行报错只警告，`bootstrap` 会补列 |
| 4 | `docker compose build api frontend` + `up -d` | 构建/启动失败即退出 |
| 5 | 等 `/api/healthz` 就绪，比对磁盘/api/界面构建戳，并校验 **api / worker / beat 三个容器同镜像** | 不齐则**退出码 1**，并指出是哪一层 |

第 5 步的输出就是「部署到位了没有」的答案，不必再猜：

```
== 5. 三处对齐自证 ==
   磁盘 HEAD                  e31b516
   api 报的 commit            e31b516
   api 进程启动于             2026-12-12T15:31:07+00:00
   界面构建戳                 e31b516 2026-12-12T15:30:41Z
   镜像 api/worker/beat       a1b2c3d4e5f6 / a1b2c3d4e5f6 / a1b2c3d4e5f6
   ✓ api = 磁盘 HEAD
   ✓ 界面 = 磁盘 HEAD
   ✓ api / worker / beat 同镜像
```

三种典型不一致，指向三个不同的层：

| 输出 | 断在哪 | 处置 |
|---|---|---|
| `api 跑的还是 c4b4b74` | 后端镜像没重建，或 `.env` 没刷新 | 看第 4 步日志；确认 `.env` 的 `AEGIS_GIT_COMMIT` 已变 |
| `界面是 c4b4b74` | 前端镜像没重建 | `docker compose build frontend` 再跑一次脚本 |
| `worker/beat 与 api 不是同一个镜像` | **只升了一半**：api 换了、采集与定时任务还在旧代码 | `docker compose up -d --force-recreate worker beat` |

第三项是 2026-12-13 真机踩出来的：api 已经带上了新的采集判据，worker 还是旧代码，
只写了 `last_message`、没写新列，于是页面把「4,033 条全匿名」读成「上游没有日志」——
命令全绿、健康检查也过，**没有任何一处报错**。所以这一项必须当场比镜像 ID。
| `界面构建时间是 xx，本次注入 yy` | 写时间那层命中了 docker 缓存 | 用脚本（每次注入新 `BUILD_TIME`），别手敲 `build` |

参数：`--no-pull`（只按当前磁盘代码重建）、`--skip-migrate`、`--port 8080`（默认读 `.env` 的 `FRONTEND_PORT`）。

> 浏览器里那个标签页还挂着旧脚本，升级后第一次仍需 `Ctrl+Shift+R`。
> 想复盘链路：`bash scripts/diagnose_ui.sh`，第 0 节直接把 `.env` 的构建戳与磁盘 `HEAD` 并排摆出来。

## 11. 版本显示与「检查更新」（只读）

页面有两处能看到版本，数据都来自 `GET /api/v1/system/status`，前端不写死：

| 位置 | 显示内容 |
|---|---|
| 左侧栏底部 | `v1.1.0 · 87222d6`（悬停看构建时间） |
| 系统设置 → 标题旁 / 版本与升级卡片 | 版本、代码提交、构建时间 |

**提交号从哪来**：镜像里没有 `.git`，所以由构建参数注入。`scripts/install.sh` 安装时读一次
`git rev-parse --short HEAD` 写进 `.env` 的 `AEGIS_GIT_COMMIT`，**`scripts/deploy.sh` 每次升级刷新它**，
再由 compose 传给 `build.args`。手工构建时想带上提交号：

```bash
AEGIS_GIT_COMMIT=$(git rev-parse --short HEAD) \
AEGIS_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  docker compose build api frontend
```

`AEGIS_BUILD_TIME` 不能省：后端写 `/app/.build_time`、前端烤进 `index.html` 的那一层，只有在这个
参数**变化**时才会失效重建；不传就沿用缓存，页面的「构建时间」会一直停在首次构建那一刻。

源码直跑（`uvicorn app.main:app`）时不需要任何配置，`version_info` 会自己读 `.git`；
构建时间则取镜像里 `/app/.build_time`（Dockerfile 构建时写入）或源文件修改时间。

**检查更新**在「系统设置 → 版本与升级」，行为边界：

- 只调用一次 `https://api.github.com/repos/<repo>/commits?sha=<分支>&per_page=30`，
  分支默认 `main`（「运行配置 → 版本更新」可改），超时 5 秒、结果缓存 10 分钟（同样可改）；
- **比的是提交，不是版本号**。本项目不走 Release 发版，升级方式是 `git pull`，
  `__version__` 长期停在 `1.0.0`——按版本号比永远得出「已是最新」，从 11-04 到 12-09
  几十个提交它一次都没红过。现在的判定是「远端分支 head 与你**正在跑的**这次构建差几个
  提交」，落后就把多出来的那几条提交标题列出来；
- 落后超过 30 条、或历史被重写（在你自己的列表里找不到你的提交）时，只报「至少 N 条」，
  不编一个精确数字；列表最多显示 8 条；
- 构建没有提交号（`.env` 缺 `AEGIS_GIT_COMMIT`，值为 `unknown`）时**直接提示无法比对**，
  而不是含糊地报「已是最新」——这本身就是个要修的问题；
- 失败（断网、403 限流、404 仓库或分支不存在、409 空仓库、422 分支名不对）只显示提示文案，
  不影响页面其它功能；
- 国内直连不通时，在「运行配置 → 版本更新」把「GitHub API 地址」改成镜像前缀
  （如 `https://ghfast.top/https://api.github.com`），保存后几秒生效，不必改 `.env` 重启；
- 有新版时给出**手工升级命令**——现在只有一行 `bash scripts/deploy.sh`：它把「刷新
  `.env` 构建戳 → 重建 → 自证」打包了。旧版这里给的是一串 `sed`，正是因为 `.env` 里的
  `AEGIS_GIT_COMMIT` 不刷新，页面会继续显示旧提交号，看着像没升级；
- 按钮不会下载、不会重建容器、不写数据库；仅系统管理员（`system:*`）可触发。

## 12. 怎么确认「现在跑的是最新版本」

最常见的坑不是升级失败，而是**升级了但服务没重启**：`git pull` 拉下了新代码，
uvicorn / gunicorn 进程里还是旧模块，于是页面上的判定、文案、接口全是旧的，看着像「bug 没修好」。

平台把这件事做成可见的两个值，不用再靠猜：

| 值 | 含义 | 在哪看 |
|---|---|---|
| **运行中的代码** | 进程启动那一刻读到的 commit，也就是**真正在跑**的东西 | 系统设置 → 运行状态「运行中的代码」；`curl /api/healthz` 的 `commit` |
| **磁盘上的最新代码** | 仓库目录此刻的 commit | 系统设置 → 版本与升级「磁盘上的最新代码」 |
| **进程启动于 / 已运行** | 进程启动时间与运行时长。重启过，这个时间就会变 | 系统设置 → 运行状态 |

两者不一致时，「版本与升级」卡片会直接弹出黄色提示「代码已更新，但服务还在跑旧版本」，
把两个 commit 并排列出来——看到它，重启 api 即可：

```bash
docker compose restart api     # 改了代码/环境变量后的最小动作
# 或者整栈重启
docker compose up -d
```

命令行确认（不登录、不需要前端）：

```bash
curl -s http://127.0.0.1:8000/api/healthz | python3 -m json.tool
# {"status": "healthy", "version": "1.0.0", "commit": "a398d0d",
#  "started_at": "2026-12-09T21:43:09+08:00", ...}

git -C /opt/aegis-soc rev-parse --short HEAD   # 磁盘上的
ps -o lstart= -p $(pgrep -f 'uvicorn app.main:app')   # 进程启动时间
```

三件事对齐了才算「部署到位」：`commit` = 磁盘 HEAD、`started_at` 晚于最近一次 `git pull`／`docker compose build`、
日志里有对应时刻的「宙斯盾 AegisSoc v1.1.0 启动」。

> 容器里没有 `.git` 时两个 commit 都显示 `unknown`（不误报「需要重启」）。想让容器也能报版本，
> 按上一节用 `AEGIS_GIT_COMMIT` 注入构建号。

### 12.1 前端「build 了还是旧界面」怎么定位

前端和后端是两条独立的更新链路，出问题的地方不一样。**页面上的「运行中的代码」证明的是
api 是新版，证明不了界面**——所以另有一个「界面构建」值（构建时的提交短哈希 + 构建时间），
写在 `index.html` 的 `<meta name="aegis-ui-build">` 里，也显示在「系统设置 → 运行状态」。
两者不一致时页面会直接弹黄条「界面与后端不是同一次构建」。

链路有四层，任意一层断掉都表现为「看到的还是旧界面」：

```bash
bash scripts/diagnose_ui.sh      # 在部署目录执行，一次把四层摆出来
```

| 层 | 怎么看 | 断了说明 |
|---|---|---|
| ① 磁盘代码 | `git rev-parse --short HEAD`、`git status` | `git pull` 没成功（有本地改动 / 分支不对 / 提示需指定合并策略） |
| ② 镜像产物 | `docker compose exec frontend grep -l '运行中的代码' /usr/share/nginx/html/assets/*.js` | 镜像没重建：`docker compose build frontend` |
| ③ 容器 | `docker ps --filter name=frontend` | 跑了不止一套 stack，或旧容器还在（`docker compose down` 后重来） |
| ④ 服务端返回 | `curl -s http://127.0.0.1:8080/ \| grep aegis-ui-build` | 你访问的不是这套 stack（端口、另装的 nginx） |
| ⑤ 浏览器 | 无痕窗口打开同一地址 | 浏览器缓存 —— 强刷 `Ctrl+Shift+R` |

**为什么浏览器会一直拿到旧的**（这是历史版本的真 bug，已修）：`index.html` 文件名不变，
原来没有发任何 `Cache-Control`，浏览器会按「启发式」把它缓存几分钟到几天；里面引用的
hash 资源又带着 `immutable` 7 天，浏览器连请求都不发。于是旧 HTML + 旧 JS 一起从缓存里
完整渲染出来，看起来和「部署没生效」一模一样。现在 `index.html` 明确 `no-store`，
hash 资源保持 `immutable`——正确的组合是「入口每次回源，资源永久缓存」。

> 升级到这个版本后**需要强刷一次**（旧的 `index.html` 还在浏览器缓存里）；之后每次
> `build frontend` 刷新即可看到新界面，不需要再清缓存。

`docker compose restart frontend` 是不够的：前端镜像是 `nginx + 编译好的 dist`，
`restart` 只是把同一个旧镜像里的 nginx 拉起来，`dist` 还是旧的。

### 12.2 构建戳为什么会「一直是同一个号」

「运行中的代码」和「界面构建」看起来是两个独立的值，其实**同源**：都来自 `.env` 的
`AEGIS_GIT_COMMIT`（compose → `build.args` → 后端 `ENV` / vite `define`）。所以：

- 它错，两个一起错，页面上的黄条「界面与后端不是同一次构建」**不会**亮——黄条只比这两个值，
  同源就永远一致；
- 真正的外部参照只有一个：**磁盘上的 `git HEAD`**。这也就是 `deploy.sh` 第 5 步要拿它做基准。

因此「一直是 c4b4b74」的排查顺序是：

```bash
git rev-parse --short HEAD                  # ① 磁盘代码到底在哪
grep '^AEGIS_GIT_COMMIT=' .env              # ② 戳还停在安装那一刻吗
bash scripts/diagnose_ui.sh                 # ③ 把四层一次摆出来（第 0 节就是①②对比）
```

| ①与② | 含义 | 处置 |
|---|---|---|
| 相同 | 戳是诚实的，代码确实没更新 | 查 `git pull` 为什么没生效（非 git 目录 / 有本地改动 / 分支不对） |
| 不同 | 戳过期，页面在说谎 | `bash scripts/deploy.sh`（刷新 + 重建） |

构建时间「一直停在 14:07」同理但它更隐蔽：那一层只写了 `date`，docker 感知不到时间变化，
前一层（`COPY app` / `COPY src`）没变就整层命中缓存，时间就冻住了。现在两层都改成
「注入的 `AEGIS_BUILD_TIME` 变了才重写」，而 `deploy.sh` 每次注入当前时间。

**巡检报告也带版本**：报告标题旁标 `1.0.0 · a398d0d`，说明这份结论是哪一版代码算出来的；
历史报告若没有这个标记（旧版生成），会显示「旧版本生成」——判定口径可能已经变了，
点「立即巡检」用当前版本重跑一次，比对着旧结论排查更省事。

国内直连不通时，不用改 `.env`：系统设置 → 运行配置 → 版本更新 → 「GitHub API 地址」
填镜像前缀（如 `https://ghfast.top/https://api.github.com`），保存后几秒生效。

相关开关：`AEGIS_UPDATE_CHECK`（默认 true，设 false 彻底关闭）、`AEGIS_GITHUB_REPO`、
`AEGIS_UPDATE_BRANCH`（默认 main）、`AEGIS_UPDATE_CHECK_TIMEOUT`、`AEGIS_UPDATE_CACHE_TTL`。

> **为什么没有「一键升级」按钮**：要由 web 进程执行 `docker compose build && up -d`，
> 就得把 `/var/run/docker.sock` 挂进容器——那是宿主机 root 等价权限，一旦接口被绕过，
> 影响面远超「升级失败」。目前的做法是「页面告诉你有没有新版 + 给出命令」，
> 执行的最后一公里由人在服务器上完成。若后续要做，需独立 `updater` 容器 + 专项评审。
