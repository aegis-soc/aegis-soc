"""检查更新（只读）：远端分支上有没有比「我这次构建」更新的提交。

为什么不比版本号：本项目不走 Release 发版，升级方式就是 ``git pull`` +
重新 build，``__version__`` 长期停在 1.0.0。按版本号比必然永远得出「已是最新」
——从 11-04 到 12-09 一个多月的几十个提交，这个按钮一次都没红过。一个永远绿的
灯比没有灯更糟：它让人以为自己在最新状态。

真正有信息量的信号只有一个：远端 ``<branch>`` 的 head，与**我正在跑的那次构建**
（``AEGIS_GIT_COMMIT`` 注入，容器内没有 .git）差几个提交、差的是哪几个。所以判定
全部建立在提交上，版本号只作为展示字段。

网络侧三条硬约束不变：
1. 超时 5 秒（可配），失败降级成 ``error`` 字段，绝不把异常抛给页面；
2. 结果缓存 10 分钟（可配）——GitHub 未认证接口只有 60 次/小时；
3. API 地址可换镜像（``AEGIS_GITHUB_API_BASE``），国内直连不通时指 ghfast 之类。

刻意不做的事：不下载、不执行命令、不碰容器、不写数据库。真要「一键升级」得另起
一个持有 docker.sock 的 updater 角色，风险面完全不同。
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from app import __version__
from app.runtime import runtime
from app.services.version_info import get_version_info

logger = logging.getLogger("aegis")

# 一次取多少条提交用于定位分叉点。30 条够覆盖绝大多数「落后几个版本」的场景，
# 也远小于单页 100 的上限；再多对「要不要升级」这个判断没有增量信息。
FETCH_LIMIT = 30
# 页面上最多列出几条，避免卡片被提交列表撑爆
SHOWN_LIMIT = 8
# 单条提交标题最多保留多少字符
MESSAGE_LIMIT = 100

_cache_lock = threading.Lock()
_cache: dict[str, object] = {"at": 0.0, "data": None}

_REPO_OR_BRANCH_404 = "仓库或分支不存在（{repo}@{branch}）——检查「仓库」「分支」两项配置"


def _fetch_commits(timeout: float, branch: str) -> list[dict]:
    """拉远端分支最近若干条提交。任何网络/解析异常由调用方兜底。"""
    query = urllib.parse.urlencode({"sha": branch, "per_page": FETCH_LIMIT})
    url = f"{runtime.github_api_base}/repos/{runtime.github_repo}/commits?{query}"
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"aegis-soc/{__version__}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8", "replace"))
    if not isinstance(data, list):
        raise ValueError("commits 接口返回的不是数组")
    return data


def _short(sha: str) -> str:
    return (sha or "").strip().lower()[:7]


def _same(remote_sha: str, local: str) -> bool:
    """两边都可能是 7 位短哈希，也可能一边是 40 位：前缀互相包含即视为同一个。"""
    remote_sha = (remote_sha or "").strip().lower()
    local = (local or "").strip().lower()
    if not remote_sha or not local:
        return False
    if len(remote_sha) >= 7 and remote_sha.startswith(local):
        return True
    return len(local) >= 7 and local.startswith(remote_sha)


def _locate(commits: list[dict], current: str) -> int:
    """在远端提交列表里找「我正在跑的那一个」，返回下标；找不到返回 -1。

    列表按新→旧排列，head 是 [0]，所以下标正好等于落后几条。
    """
    for index, item in enumerate(commits):
        if _same(str(item.get("sha") or ""), current):
            return index
    return -1


def _brief(item: dict) -> dict:
    """把 GitHub 的提交对象裁成页面够用的几个字段。"""
    commit = item.get("commit") or {}
    lines = str(commit.get("message") or "").splitlines()
    title = (lines[0] if lines else "").strip()
    if len(title) > MESSAGE_LIMIT:
        title = title[: MESSAGE_LIMIT - 1] + "…"
    author = commit.get("author") or {}
    return {
        "short": _short(str(item.get("sha") or "")),
        "message": title,
        "date": str(author.get("date") or ""),
        "url": str(item.get("html_url") or ""),
    }


def _empty_payload() -> dict:
    info = get_version_info()
    return {
        "current_version": info["version"],
        "current_commit": info["commit"],
        "build_time": info["build_time"],
        "enabled": runtime.update_check_enabled,
        "branch": str(getattr(runtime, "update_branch", "") or "main"),
        "remote_commit": "",
        "remote_commit_at": "",
        "behind": 0,
        "behind_unknown": False,
        "commits": [],
        "has_update": False,
        "cached": False,
        "checked_at": "",
        "error": "",
    }


def _store(payload: dict) -> dict:
    with _cache_lock:
        _cache["at"] = time.time()
        _cache["data"] = dict(payload)
    return payload


def check(force: bool = False) -> dict:
    """返回检查结果。force=True 跳缓存（页面上的「检查更新」按钮）。"""
    payload = _empty_payload()
    if not runtime.update_check_enabled:
        payload["error"] = "更新检查已关闭（AEGIS_UPDATE_CHECK=false）"
        return payload

    branch = payload["branch"]
    current = str(payload["current_commit"] or "").strip()
    if not current or current == "unknown":
        # 没有提交号就没法比对。这本身就是要修的问题（.env 缺 AEGIS_GIT_COMMIT），
        # 直接说出来，比含糊地报「已是最新」有用得多。
        payload["error"] = "当前构建没有提交号（AEGIS_GIT_COMMIT 未注入），无法与远端比对"
        return payload

    now = time.time()
    with _cache_lock:
        cached = _cache["data"]
        cached_at = float(_cache["at"])
    if not force and isinstance(cached, dict) and now - cached_at < runtime.update_cache_ttl:
        hit = dict(cached)
        hit["cached"] = True
        return hit

    try:
        commits = _fetch_commits(runtime.update_check_timeout, branch)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            payload["error"] = _REPO_OR_BRANCH_404.format(repo=runtime.github_repo, branch=branch)
        elif exc.code == 403:
            payload["error"] = "GitHub 接口调用次数已达上限（未认证 60 次/小时），请稍后再试"
        elif exc.code == 409:
            payload["error"] = "远端仓库是空的，取不到提交"
        elif exc.code == 422:
            payload["error"] = f"分支名可能不对：{branch}"
        else:
            payload["error"] = f"GitHub 返回 HTTP {exc.code}"
        logger.warning("检查更新失败：%s", payload["error"])
        return payload
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        payload["error"] = f"无法连接 GitHub（{exc.__class__.__name__}），可稍后重试或配置镜像"
        logger.warning("检查更新失败：%s", payload["error"])
        return payload
    except (ValueError, json.JSONDecodeError):
        payload["error"] = "GitHub 返回内容不是预期的提交列表"
        return payload

    if not commits:
        payload["error"] = f"分支 {branch} 没有提交"
        return payload

    head = str(commits[0].get("sha") or "")
    index = _locate(commits, current)
    unknown = index < 0

    if unknown:
        # 30 条里找不到自己的提交：要么落后超过 30，要么历史被重写过。两种都该升级，
        # 但别谎报具体数字。
        behind = len(commits)
        shown = commits[:SHOWN_LIMIT]
    elif index == 0:
        behind = 0
        shown = []
    else:
        behind = index
        shown = commits[: min(index, SHOWN_LIMIT)]

    payload.update(
        {
            "remote_commit": _short(head),
            "remote_commit_at": str((commits[0].get("commit") or {}).get("author", {}).get("date") or ""),
            "behind": behind,
            "behind_unknown": unknown,
            "commits": [_brief(item) for item in shown],
            "has_update": bool(unknown or index > 0),
            "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "error": "",
        }
    )
    return _store(payload)


def reset_cache() -> None:
    """测试用：清缓存。"""
    with _cache_lock:
        _cache["at"] = 0.0
        _cache["data"] = None
