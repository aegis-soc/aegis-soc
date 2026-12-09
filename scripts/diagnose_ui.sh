#!/usr/bin/env bash
# 排查「build 了却还是旧界面」：把版本链路上的四层摆在一起，定位断在哪一环。
#
#   磁盘代码 → 镜像里的产物 → 容器里的文件 → 服务端返回给浏览器的 HTML
#
# 任意两层对不上，问题就在那一层，不用再靠猜。在部署目录下执行：
#   bash scripts/diagnose_ui.sh
set -u

cd "$(cd "$(dirname "$0")/.." && pwd)" || exit 1
PORT="${FRONTEND_PORT:-8080}"
say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
mark() { printf '   %-34s %s\n' "$1" "$2"; }

say "1. 部署目录与磁盘代码"
mark "目录" "$(pwd)"
if git rev-parse --git-dir >/dev/null 2>&1; then
  mark "HEAD" "$(git rev-parse --short HEAD) $(git log -1 --format='%ci' )"
  dirty="$(git status --porcelain | wc -l | tr -d ' ')"
  [ "$dirty" != "0" ] && mark "未提交改动" "$dirty 个文件（pull 可能因此失败或被跳过）"
  mark "分支" "$(git rev-parse --abbrev-ref HEAD)"
else
  mark "git" "不是 git 目录（代码怎么来的？手工覆盖的话不会再更新）"
fi
if grep -q 'uiBuild' frontend/src/i18n/locales/zh-CN/system.js 2>/dev/null; then
  mark "源码 system.js 含 uiBuild" "是 → 磁盘代码是新的"
else
  mark "源码 system.js 含 uiBuild" "否 → 磁盘代码就是旧的，先解决 git pull"
fi

say "2. 容器与镜像"
docker compose ps 2>/dev/null || echo "   docker compose ps 失败"
FE_IMG="$(docker compose config --images 2>/dev/null | grep -i frontend | head -1)"
mark "前端镜像 tag" "${FE_IMG:-未识别}"
if [ -n "${FE_IMG:-}" ]; then
  mark "镜像创建时间" "$(docker image inspect -f '{{.Created}}' "$FE_IMG" 2>/dev/null || echo 不存在)"
fi
running_fe="$(docker ps --filter 'name=frontend' --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null)"
if [ "$(printf '%s' "$running_fe" | grep -c .)" -gt 1 ]; then
  mark "前端容器数量" "多于一个（旧 stack 还在跑？）"
  printf '   %s\n' "$running_fe"
else
  printf '   %s\n' "${running_fe:-未发现 frontend 容器}"
fi

say "3. 容器内实际提供的文件"
docker compose exec -T frontend sh -c \
  "grep -l '运行中的代码' /usr/share/nginx/html/assets/*.js 2>/dev/null | head -3; \
   echo '--- index.html 构建戳 ---'; \
   grep -o 'aegis-ui-build\" content=\"[^\"]*\"' /usr/share/nginx/html/index.html 2>/dev/null || echo '（无 aegis-ui-build：产物早于构建戳）'" \
  2>/dev/null || echo "   进不去 frontend 容器"

say "4. 服务端返回给浏览器的东西（绕开浏览器缓存）"
mark "index.html 缓存头" "$(curl -sI --max-time 5 "http://127.0.0.1:${PORT}/" | grep -i 'cache-control' | tr -d '\r' || echo '无')"
mark "index.html 构建戳" "$(curl -s --max-time 5 "http://127.0.0.1:${PORT}/" | grep -o 'aegis-ui-build" content="[^"]*"' | head -1 || echo '（没有）')"
mark "入口引用的 JS" "$(curl -s --max-time 5 "http://127.0.0.1:${PORT}/" | grep -o 'assets/index-[A-Za-z0-9_-]*\.js' | head -1)"

say "5. 结论怎么看"
cat <<'TIP'
   ① 源码不含 uiBuild        → git pull 没成功（看 1. 的未提交改动 / 分支）
   ② 源码有、容器 grep 不到  → 镜像没重建：docker compose build frontend && docker compose up -d
   ③ 容器有、curl 没有       → 你访问的不是这套 stack（端口 / 另装的 nginx / 旧容器）
   ④ curl 有、浏览器没有     → 浏览器缓存：Ctrl+Shift+R 强刷，或用无痕窗口复验
TIP
