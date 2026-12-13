#!/usr/bin/env bash
# 一键升级：pull → 刷新构建戳 → 重建 api/frontend → 起来 → 当场自证。
#
# 为什么必须有这个脚本，而不是让人手敲 docker compose build：
#   1) .env 里的 AEGIS_GIT_COMMIT 是**安装那一刻**写进去的（install.sh 干的），
#      之后 git pull 不会让它自己变。页面「运行中的代码」就会永远显示安装时的
#      提交号——看着像没升级。手敲 build 也会原样把这个旧值再烤进镜像。
#   2) 构建时间必须每次不同：写入 .build_time / index.html 的那一层，只要参数不变
#      就会被 docker 缓存住，时间于是冻在首次构建那一刻（实测「一直是 14:07」）。
#   3) 建完要能当场比对「磁盘 HEAD / 镜像里的界面戳 / api 报的 commit」。三者
#      不齐就退出 1，不让人带着疑问离开——这条比任何文档都管用。
#
# 用法（在部署目录，也就是有 docker-compose.yml 的那一层）：
#   bash scripts/deploy.sh                 # pull + 刷新戳 + 重建 + 自证
#   bash scripts/deploy.sh --no-pull       # 不 pull，只按当前磁盘代码重建
#   bash scripts/deploy.sh --port 8080     # 覆盖端口探测
#   bash scripts/deploy.sh --skip-migrate  # 不跑 sql/migrate_*.sql
#   bash scripts/deploy.sh --no-pull --commit abc1234   # 非 git 目录（手工拷代码）时显式给戳
#
# 退出码：0 = 三处对齐（这是唯一的「部署到位」定义）；1 = 有地方没对齐，会指出是哪层。
# 走完仍要 Ctrl+Shift+R 一次：浏览器标签页里还挂着旧脚本，那不是部署没生效。
set -uo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)" || { echo "无法进入仓库根目录" >&2; exit 1; }

PULL=1
MIGRATE=1
PORT=""
COMMIT_ARG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --no-pull) PULL=0; shift ;;
    --skip-migrate|--no-migrate) MIGRATE=0; shift ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --commit) COMMIT_ARG="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数：$1（--help 看用法）" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok() { printf '   \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '   \033[33m!\033[0m %s\n' "$*"; }
die() { printf '\n   \033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
kv() { printf '   %s  %s\n' "$1" "$2"; }

# ------------------------------------------------------------------ 0. 前置检查
step "0. 部署目录检查"
kv "目录" "$(pwd)"
[ -f docker-compose.yml ] || die "当前目录没有 docker-compose.yml，请在部署目录执行"
[ -f .env ] || die ".env 不存在：首次部署请跑 bash scripts/install.sh，或 cp .env.example .env 后改占位值"

IS_GIT=1
if ! git rev-parse --git-dir >/dev/null 2>&1; then
  IS_GIT=0
  if [ -z "$COMMIT_ARG" ]; then
    die "这里不是 git 仓库 —— 页面上的提交号只能从 git 算出来（install.sh / deploy.sh 都靠 git rev-parse）。
         手工拷文件升级时，构建戳无从计算，页面会一直显示 unknown 或安装时的旧号。
         两条路：① 把部署目录换成 git clone 的副本（数据都在卷里，换目录不影响）；
                 ② 如果你知道这次拷的版本，显式给：bash scripts/deploy.sh --no-pull --commit <短哈希>"
  fi
  warn "不是 git 仓库，改用 --commit $COMMIT_ARG 作构建戳"
fi
kv "分支" "$([ "$IS_GIT" -eq 1 ] && git rev-parse --abbrev-ref HEAD || echo '（非 git）')"
kv "升级前 HEAD" "$([ "$IS_GIT" -eq 1 ] && echo "$(git rev-parse --short HEAD) $(git log -1 --format='%ci')" || echo "$COMMIT_ARG")"

if [ "$IS_GIT" -eq 1 ]; then
  dirty="$(git status --porcelain | wc -l | tr -d ' ')"
  [ "$dirty" != "0" ] && warn "有 $dirty 个未提交改动（pull 可能被拒；确认是本地改的话先 stash）"
fi

# ------------------------------------------------------------------ 1. 拉代码
if [ "$PULL" -eq 1 ] && [ "$IS_GIT" -eq 1 ]; then
  step "1. 拉取最新代码"
  # --ff-only：宁可失败也不要在生产目录上产生一个合并提交
  if ! git pull --ff-only; then
    die "git pull --ff-only 失败。常见原因：本地有未提交改动 / 分支分叉。
         处理：git stash → git pull --ff-only → git stash pop，或先看 git status。"
  fi
  ok "now $(git rev-parse --short HEAD) $(git log -1 --format='%s')"
else
  step "1. 跳过 pull（--no-pull）"
fi

# ------------------------------------------------------------------ 2. 刷新构建戳
step "2. 刷新构建戳（.env + 环境变量）"
if [ -n "$COMMIT_ARG" ]; then
  SHA="$COMMIT_ARG"
elif [ "$IS_GIT" -eq 1 ]; then
  SHA="$(git rev-parse --short HEAD)"
else
  die "既不是 git 仓库又没有 --commit，无法确定构建戳"
fi
BUILT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TAG="$([ "$IS_GIT" -eq 1 ] && git describe --tags --abbrev=0 2>/dev/null || true)"

# 与 install.sh 同款：有则替换、无则追加，顺手保住 600 权限
set_env() {
  local key="$1" val="$2" tmp
  tmp="$(mktemp)"
  grep -v "^${key}=" .env >"$tmp" 2>/dev/null || true
  printf '%s=%s\n' "$key" "$val" >>"$tmp"
  cat "$tmp" >.env
  rm -f "$tmp"
  chmod 600 .env 2>/dev/null || true
}
set_env AEGIS_GIT_COMMIT "$SHA"
set_env AEGIS_BUILD_TIME "$BUILT"
[ -n "$TAG" ] && set_env AEGIS_GIT_TAG "$TAG"
# 同时 export：compose 的变量插值优先取 shell 环境，比 .env 更硬，
# 万一上面写 .env 失败也不会拿旧值去构建。
export AEGIS_GIT_COMMIT="$SHA" AEGIS_BUILD_TIME="$BUILT" AEGIS_GIT_TAG="$TAG"

kv "AEGIS_GIT_COMMIT" "$SHA"
kv "AEGIS_BUILD_TIME" "$BUILT"
kv "AEGIS_GIT_TAG" "${TAG:-（无 tag）}"

# ------------------------------------------------------------------ 3. 迁移
if [ "$MIGRATE" -eq 1 ]; then
  step "3. 补建表结构（sql/migrate_*.sql，幂等）"
  if docker compose ps --status running mysql 2>/dev/null | grep -q mysql; then
    shopt -s nullglob
    files=(sql/migrate_*.sql)
    if [ ${#files[@]} -eq 0 ]; then
      warn "没有 migrate_*.sql，跳过"
    else
      for f in "${files[@]}"; do
        if docker compose exec -T mysql sh -c \
          'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" aegis_soc' <"$f" 2>/dev/null; then
          ok "$(basename "$f")"
        else
          # 老库可能已经手工加过列，重复执行报错不代表部署失败；后面 bootstrap 还会补
          warn "$(basename "$f") 执行有报错（老库常见，bootstrap 会兜底补列）"
        fi
      done
    fi
    shopt -u nullglob
  else
    warn "mysql 容器没在跑，跳过迁移（首次部署由 sql/init.sql 建表）"
  fi
else
  step "3. 跳过迁移（--skip-migrate）"
fi

# ------------------------------------------------------------------ 4. 构建 + 起
step "4. 重建 api / frontend 并重启"
# 只重建这两个：worker/beat 与 api 共用同一个镜像 tag，make build 会白白多建一遍
docker compose build api frontend || die "构建失败，看上面的报错（网络/源问题见 docs/install.md §2.4）"
ok "镜像已重建"
# 必须 --force-recreate：`up -d` 只在「容器配置变化」时重建，而镜像 tag 始终是
# :local，内容变了 tag 没变，compose 判定无事可做 → worker/beat 继续跑旧容器。
# 2026-12-13 连续三次踩到这里：api 换了新判据、worker 还在旧代码，页面把
# 「几千条全匿名」读成「上游没有日志」，而版本戳、健康检查、日志全绿。
docker compose up -d --force-recreate api worker beat frontend || die "启动失败"
ok "容器已更新（api / worker / beat / frontend 全部重建）"

# ------------------------------------------------------------------ 5. 自证
step "5. 三处对齐自证"
PORT="$( { grep -E '^FRONTEND_PORT=' .env 2>/dev/null | tail -1 | cut -d= -f2; } || true)"
PORT="${PORT%\"}"; PORT="${PORT#\"}"; PORT="${PORT%\'}"; PORT="${PORT#\'}"
PORT="${PORT:-8080}"

code=""
for _ in $(seq 1 60); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/api/healthz" 2>/dev/null || true)"
  [ "$code" = "200" ] && break
  sleep 2
done
[ "$code" = "200" ] || die "api 两分钟内没就绪（HTTP ${code:-无响应}）：docker compose logs --tail=80 api"

health="$(curl -s "http://127.0.0.1:${PORT}/api/healthz" 2>/dev/null || true)"
api_commit="$(printf '%s' "$health" | grep -o '"commit":"[^"]*"' | head -1 | cut -d'"' -f4)"
started="$(printf '%s' "$health" | grep -o '"started_at":"[^"]*"' | head -1 | cut -d'"' -f4)"
html="$(curl -s "http://127.0.0.1:${PORT}/" 2>/dev/null || true)"
ui_stamp="$(printf '%s' "$html" | grep -o 'aegis-ui-build" content="[^"]*"' | head -1 | sed 's/.*content="//;s/"$//')"
ui_commit="${ui_stamp%% *}"
ui_time="${ui_stamp#* }"
[ "$ui_time" = "$ui_stamp" ] && ui_time=""

kv "磁盘 HEAD" "$SHA"
kv "api 报的 commit" "${api_commit:-（空）}"
kv "api 进程启动于" "${started:-（空）}"
kv "界面构建戳" "${ui_stamp:-（没有 aegis-ui-build，产物太旧）}"

bad=0
cmp_short() {  # 两边都可能是 7 位或更长，前缀互相包含即视为同一个
  local a b
  a="$(printf '%s' "$1" | cut -c1-7)"
  b="$(printf '%s' "$2" | cut -c1-7)"
  [ -n "$a" ] && [ "$a" = "$b" ]
}

if [ -z "${api_commit:-}" ]; then
  warn "api 没报 commit（build arg 没传进去）"; bad=1
elif ! cmp_short "$api_commit" "$SHA"; then
  warn "api 跑的还是 ${api_commit}，磁盘已是 ${SHA} —— 镜像没重建成功"; bad=1
else
  ok "api = 磁盘 HEAD"
fi

if [ -z "${ui_commit:-}" ]; then
  warn "界面没有构建戳（前端镜像早于该功能或没重建）"; bad=1
elif ! cmp_short "$ui_commit" "$SHA"; then
  warn "界面是 ${ui_commit}，磁盘已是 ${SHA} —— 前端镜像没重建成功"; bad=1
else
  ok "界面 = 磁盘 HEAD"
fi

if [ -n "${ui_time:-}" ] && [ "$ui_time" != "$BUILT" ]; then
  warn "界面构建时间是 ${ui_time}，本次注入 ${BUILT} —— 前端那层被 docker 缓存了"
  bad=1
fi

# api / worker / beat 共用同一个后端镜像，但 compose 只按「配置变化」重建容器。
# 只升了一半（api 换了、worker 还在旧镜像）不会报错也不会掉健康检查，症状是
# 「页面有新增提示，但采集/定时任务写不出新字段」——2026-12-13 真机就是这个：
# api 有 last_fetched 判据，worker 还是旧代码只写 last_message，于是页面把
# 「4,033 条全匿名」读成「上游没有日志」。所以这一项必须当场比镜像 ID。
img_of() {
  local cid
  cid="$(docker compose ps -q "$1" 2>/dev/null | head -1)"
  [ -n "$cid" ] || return 0
  docker inspect --format '{{.Image}}' "$cid" 2>/dev/null | cut -c1-12
}
api_img="$(img_of api)"
worker_img="$(img_of worker)"
beat_img="$(img_of beat)"
kv "镜像 api/worker/beat" "${api_img:-空} / ${worker_img:-空} / ${beat_img:-空}"
if [ -z "$api_img" ]; then
  warn "取不到 api 容器镜像 ID（容器没起？）"; bad=1
elif [ -z "$worker_img" ] || [ -z "$beat_img" ]; then
  warn "worker / beat 没在跑：采集与定时任务不会执行"; bad=1
elif [ "$worker_img" != "$api_img" ] || [ "$beat_img" != "$api_img" ]; then
  warn "worker/beat 与 api 不是同一个镜像 —— 只有 api 升级了，采集还在跑旧代码"
  warn "处置：docker compose up -d --force-recreate worker beat"
  bad=1
else
  ok "api / worker / beat 同镜像"
fi

# 同镜像只证明「三个容器一样」，不证明「是本次的代码」——本地 tag 复用
# （image: …:local）时，docker 可能因为构建被缓存而保留上一版产物。
# 所以再进容器断言一个本次新增的符号：有它才是本次代码，没有就是又跑了旧的。
# 2026-12-13 的教训：改了 last_fetched 判据，worker 仍是旧镜像，页面把
# 「4,033 条全匿名」读成「上游没有日志」，排查两轮才回到采集器本身。
if docker compose exec -T api python -c \
    "import app.services.lba_collector as m; assert m.ANON_USER" >/dev/null 2>&1; then
  ok "镜像内含匿名落表逻辑（ANON_USER）"
else
  warn "api 镜像里没有 ANON_USER —— 跑的不是本次构建（缓存命中了旧层）"
  warn "处置：docker compose build --no-cache api frontend && bash scripts/deploy.sh --no-pull"
  bad=1
fi

cat <<TIP

   浏览器里那个标签页还挂着旧脚本：按一次 Ctrl+Shift+R（只有升级后第一次需要）。
   想复盘这次的链路：bash scripts/diagnose_ui.sh
TIP

if [ "$bad" -ne 0 ]; then
  printf '\n\033[31m✗ 自证没通过，先别走\033[0m\n' >&2
  exit 1
fi
printf '\n\033[32m✓ 部署到位：磁盘、api/worker/beat、界面同一份构建\033[0m\n'
