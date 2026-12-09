#!/usr/bin/env bash
# 推送并**回收凭据**：远端分支 sha 与本地 HEAD 一致，才算成功。
#
# 为什么要有这个脚本：`git commit` 只落在本地，`git push` 没跑通也不会报错到
# 你看得见的地方（沙箱出口、代理、HTTP/2 reset 都会让 push 半路死掉）。过去就
# 出现过「说已提交、远端其实停在几天前」——所以成功与否不能靠 push 这句话，
# 只能靠远端自己报出来的 sha 比对。
#
#   bash scripts/push_verified.sh [分支]        # 默认当前分支
#   AEGIS_PUSH_REMOTE=upstream bash scripts/push_verified.sh
#
# 退出码：0 成功｜1 push 失败｜2 远端 sha 与本地不一致｜3 无法确认远端状态
set -u

BRANCH="${1:-$(git rev-parse --abbrev-ref HEAD)}"
REMOTE="${AEGIS_PUSH_REMOTE:-origin}"
HEAD_SHA="$(git rev-parse HEAD 2>/dev/null)"
SHORT="$(git rev-parse --short HEAD 2>/dev/null)"
RED=$'\033[1;31m'; GRN=$'\033[1;32m'; DIM=$'\033[2m'; OFF=$'\033[0m'

die() { printf '\n%s✗ 推送失败：%s%s\n' "$RED" "$1" "$OFF"; [ $# -gt 1 ] && printf '%s\n' "$2"; exit "$3"; }

[ -n "$HEAD_SHA" ] || die "读不到本地 HEAD（当前目录是 git 仓库吗？）" "" 1

printf '本地 %s  %s → %s/%s\n' "$SHORT" "$(git log -1 --format=%s)" "$REMOTE" "$BRANCH"

# 1. push（HTTP/1.1 能躲开中途 Connection reset，这是实测踩过的坑）
OUT="$(git -c http.version=HTTP/1.1 push "$REMOTE" "$BRANCH" 2>&1)"; RC=$?
printf '%s\n' "$OUT" | sed 's/^/  /'
[ $RC -eq 0 ] || die "git push 返回 $RC" "$(printf '%s\n' "$OUT" | tail -5)" 1

# 2. 远端自己的说法才算数：先问 git，问不到再问 GitHub API
remote_sha=""
for i in 1 2 3; do
  remote_sha="$(git -c http.version=HTTP/1.1 ls-remote --heads "$REMOTE" "refs/heads/$BRANCH" 2>/dev/null | awk '{print $1}' | head -1)"
  [ -n "$remote_sha" ] && break
  sleep 1
done

if [ -z "$remote_sha" ]; then
  slug="$(git remote get-url "$REMOTE" 2>/dev/null | sed -e 's#.*github\.com[:/]##' -e 's#\.git$##')"
  api="${AEGIS_GITHUB_API:-https://api.github.com}"
  if [ -n "$slug" ]; then
    remote_sha="$(curl -s --max-time 15 "$api/repos/$slug/git/ref/heads/$BRANCH" \
      | grep -o '"sha"[[:space:]]*:[[:space:]]*"[0-9a-f]\{40\}"' | head -1 | grep -o '[0-9a-f]\{40\}')"
    [ -n "$remote_sha" ] && printf '%s(ls-remote 不可用，改用 GitHub API 核对：%s)%s\n' "$DIM" "$slug" "$OFF"
  fi
fi

[ -n "$remote_sha" ] || die "push 报成功，但拿不到远端 $BRANCH 的 sha，无法确认" "检查网络/代理后重跑：git ls-remote --heads $REMOTE" 3

# 3. 比对
if [ "$remote_sha" = "$HEAD_SHA" ]; then
  printf '%s✓ 已确认：%s/%s = %s%s  （%s）\n' "$GRN" "$REMOTE" "$BRANCH" "$(git rev-parse --short "$remote_sha")" "$OFF" "$(date '+%F %T')"
  exit 0
fi

die "远端与本地不一致" "  本地 HEAD : $HEAD_SHA
  远端 $BRANCH: $remote_sha
  push 看似成功，但远端没动。常见原因：分支保护 / 推到了别的 remote / 被 hook 拦下。" 2
