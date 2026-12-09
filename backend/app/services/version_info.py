"""版本信息：版本号只有一个来源，其余信息按「构建注入 → 本地 git → 文件时间」回退。

为什么不在前端或 compose 里再写一份版本号：两处写死必然有一天不一致，
排查问题时报出来的版本就是错的。前端一律从 ``/system/status`` 读。
"""
from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from app import __version__

# backend/app/services/version_info.py -> backend/（本地开发）或 /app（容器内）
APP_DIR = Path(__file__).resolve().parents[2]
# 仓库根：本地开发时才有 .git，容器里没有，git 探测会直接失败回退
REPO_DIR = Path(__file__).resolve().parents[3]


def _git(*args: str) -> str:
    """读取 git 信息；没有 git 命令、不是仓库、超时都返回空串，绝不抛异常。"""
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO_DIR), *args],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _build_time_file() -> str:
    """Dockerfile 在构建时写入 .build_time，容器里据此显示真实构建时间。"""
    path = APP_DIR / ".build_time"
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _fallback_build_time() -> str:
    """没有注入也没有构建标记时，退回本文件的修改时间（本地开发够用）。"""
    try:
        ts = Path(__file__).stat().st_mtime
    except OSError:
        return ""
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


# 进程启动那一刻的 commit —— 当前**真正在跑**的代码版本。
# 在模块导入时算一次：之后再 pull，这个值不会变，这正是我们要的语义。
_BOOT_COMMIT = os.getenv("AEGIS_GIT_COMMIT", "").strip() or (
    _git("rev-parse", "--short", "HEAD") or "unknown")


# 进程启动时刻。放在这里而不是 main.py：main 会导入 api 路由，路由再回头
# 拿这个值，写在 main 里就成了循环导入。version_info 是两者共同的底座。
STARTED_AT = datetime.now(timezone.utc)


def started_at_local() -> str:
    """给页面看的启动时间：按服务端本地时区显示，和日志时间对得上。"""
    return STARTED_AT.astimezone().isoformat(timespec="seconds")


def uptime_hours() -> float:
    """已运行小时数：配合启动版本判断「是不是刚重启过」。"""
    return round((datetime.now(timezone.utc) - STARTED_AT).total_seconds() / 3600, 1)


def boot_commit() -> str:
    """当前在跑的代码版本（进程启动时读到的）。"""
    return _BOOT_COMMIT


def live_commit() -> str:
    """**磁盘上现在**的 commit：每次调用都问一次 git，不缓存。

    与 :func:`boot_commit` 对比即可回答「更新的代码生效了没有」：拉完代码没
    重启服务时，进程里跑的还是旧模块，磁盘上的 HEAD 已经变了——这个差值
    就是「需要重启」的证据，比凭印象可靠。
    """
    return os.getenv("AEGIS_GIT_COMMIT", "").strip() or (
        _git("rev-parse", "--short", "HEAD") or "unknown")


@lru_cache(maxsize=1)
def get_version_info() -> dict[str, str]:
    """返回 version / commit / tag / build_time / source，进程内只计算一次。"""
    env_commit = os.getenv("AEGIS_GIT_COMMIT", "").strip()
    env_tag = os.getenv("AEGIS_GIT_TAG", "").strip()

    commit = _BOOT_COMMIT
    source = "build" if env_commit else ("git" if commit != "unknown" else "unknown")
    tag = env_tag or (_git("describe", "--tags", "--abbrev=0") if commit != "unknown" else "")

    build_time = _build_time_file() or _fallback_build_time()

    return {
        "version": __version__,
        "commit": commit or "unknown",
        "tag": tag or "",
        "build_time": build_time,
        "source": source,
    }
