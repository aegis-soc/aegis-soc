"""版本信息与「检查更新」。

判定维度是提交不是版本号：本项目用 ``git pull`` 升级，``__version__`` 长期不变，
比版本号永远得出「已是最新」（这正是它曾经每次都绿的原因）。所以这里重点验：

- 远端的 head 与我正在跑的 commit 一致 → 0 落后；
- 落后就如实数出几条、列出哪几条，找不到自己的提交时不谎报具体数字；
- 没有提交号（.env 缺 AEGIS_GIT_COMMIT）要说出来，而不是含糊报「最新」；
- 只读：网络异常不炸页面，失败不缓存成「已是最新」，缓存能挡住重复请求。
"""
from __future__ import annotations

import urllib.error

import pytest

from app import __version__
from app.config import settings
from app.services import update_check

LOCAL = "aaaaaaa"          # 我「正在跑」的提交
REMOTE_NEW = "bbbbbbb"     # 远端 head


def _commit(sha: str, message: str = "提交标题", date: str = "2026-12-09T12:00:00Z") -> dict:
    return {
        "sha": sha + "0" * (40 - len(sha)),
        "html_url": f"https://github.com/aegis-soc/aegis-soc/commit/{sha}",
        "commit": {
            "message": message,
            "author": {"date": date, "name": "tester"},
        },
    }


@pytest.fixture(autouse=True)
def _clear_cache():
    update_check.reset_cache()
    yield
    update_check.reset_cache()


@pytest.fixture
def online(monkeypatch):
    """开启检查 + 假 API 地址 + 固定的「运行中提交」，不读真实 .env 也不打网络。"""
    monkeypatch.setattr(
        update_check.runtime,
        "_values",
        {
            **update_check.runtime.snapshot(),
            "update_check_enabled": True,
            "github_api_base": "https://api.example.test",
            "github_repo": settings.github_repo,
            "update_branch": "main",
            "update_cache_ttl": 600,
            "update_check_timeout": 3.0,
        },
    )
    monkeypatch.setattr(
        update_check,
        "get_version_info",
        lambda: {"version": __version__, "commit": LOCAL, "build_time": "2026-12-09T10:00:00+08:00"},
    )
    return monkeypatch


# --------------------------------------------------------------- 基础比对逻辑


@pytest.mark.parametrize(
    "remote,local,expected",
    [
        ("aaaaaaa" + "0" * 33, "aaaaaaa", True),      # 照片段比
        ("aaaaaaa" + "0" * 33, "aaaaaaa" + "0" * 33, True),  # 两边都全
        ("aaaaaaa", "aaaaaaa" + "0" * 33, True),      # 远端短、本地全
        ("bbbbbbb" + "0" * 33, "aaaaaaa", False),
        ("", "aaaaaaa", False),
        ("aaaaaaa", "", False),
    ],
)
def test_same_commit_matching(remote, local, expected):
    assert update_check._same(remote, local) is expected


def test_locate_returns_index_of_running_commit():
    commits = [_commit(REMOTE_NEW), _commit("ccccccc"), _commit(LOCAL)]
    assert update_check._locate(commits, LOCAL) == 2
    assert update_check._locate(commits, "fffffff") == -1


# --------------------------------------------------------------- 判定结果


def test_up_to_date_when_head_is_my_commit(online):
    online.setattr(update_check, "_fetch_commits", lambda timeout, branch: [_commit(LOCAL)])

    data = update_check.check(force=True)

    assert data["has_update"] is False
    assert data["behind"] == 0
    assert data["commits"] == []
    assert data["remote_commit"] == LOCAL
    assert data["error"] == ""
    assert data["branch"] == "main"
    assert data["current_commit"] == LOCAL


def test_behind_counts_and_lists_the_extra_commits(online):
    online.setattr(
        update_check,
        "_fetch_commits",
        lambda timeout, branch: [
            _commit(REMOTE_NEW, "fix(web): index.html 每次回源"),
            _commit("ccccccc", "feat(ops): 推送后回收远端 sha"),
            _commit(LOCAL, "旧的这次构建"),
        ],
    )

    data = update_check.check(force=True)

    assert data["has_update"] is True
    assert data["behind"] == 2
    assert [c["short"] for c in data["commits"]] == [REMOTE_NEW, "ccccccc"]
    assert data["commits"][0]["message"] == "fix(web): index.html 每次回源"
    assert data["remote_commit"] == REMOTE_NEW
    assert data["remote_commit_at"] == "2026-12-09T12:00:00Z"
    assert data["behind_unknown"] is False


def test_unknown_anchor_does_not_fake_an_exact_count(online):
    """30 条里找不到自己的提交（历史被改写 / 落后太多）：给下限，别编具体数字。"""
    commits = [_commit(f"{i:07d}x"[:7]) for i in range(update_check.FETCH_LIMIT)]
    online.setattr(update_check, "_fetch_commits", lambda timeout, branch: commits)

    data = update_check.check(force=True)

    assert data["has_update"] is True
    assert data["behind_unknown"] is True
    assert data["behind"] == update_check.FETCH_LIMIT
    assert len(data["commits"]) == update_check.SHOWN_LIMIT


def test_commit_list_is_capped(online):
    commits = [_commit(f"{i:07d}") for i in range(20)] + [_commit(LOCAL)]
    online.setattr(update_check, "_fetch_commits", lambda timeout, branch: commits)

    data = update_check.check(force=True)

    assert data["behind"] == 20
    assert len(data["commits"]) == update_check.SHOWN_LIMIT


def test_long_message_is_truncated(online):
    online.setattr(
        update_check,
        "_fetch_commits",
        lambda timeout, branch: [_commit(REMOTE_NEW, "x" * 400), _commit(LOCAL)],
    )

    data = update_check.check(force=True)

    title = data["commits"][0]["message"]
    assert len(title) <= update_check.MESSAGE_LIMIT
    assert title.endswith("…")


def test_missing_commit_number_is_reported_not_silenced(online):
    """没有提交号就无法比对——说出来（并指出该补什么），别报「已是最新」。"""
    online.setattr(
        update_check,
        "get_version_info",
        lambda: {"version": __version__, "commit": "unknown", "build_time": ""},
    )
    online.setattr(
        update_check,
        "_fetch_commits",
        lambda timeout, branch: (_ for _ in ()).throw(AssertionError("不该发请求")),
    )

    data = update_check.check(force=True)

    assert data["has_update"] is False
    assert "AEGIS_GIT_COMMIT" in data["error"]


# --------------------------------------------------------------- 缓存与失败


def test_cache_avoids_repeated_github_calls(online):
    calls = []

    def fake(timeout, branch):
        calls.append(branch)
        return [_commit(REMOTE_NEW), _commit(LOCAL)]

    online.setattr(update_check, "_fetch_commits", fake)

    first = update_check.check()
    second = update_check.check()
    forced = update_check.check(force=True)

    assert len(calls) == 2            # 第二次命中缓存，force 才重打
    assert first["cached"] is False
    assert second["cached"] is True
    assert forced["cached"] is False


def test_network_error_degrades_and_is_not_cached(online):
    calls = []

    def boom(timeout, branch):
        calls.append(1)
        raise urllib.error.URLError("connection refused")

    online.setattr(update_check, "_fetch_commits", boom)

    first = update_check.check()
    second = update_check.check()

    assert first["has_update"] is False
    assert "无法连接 GitHub" in first["error"]
    assert first["commits"] == []
    assert len(calls) == 2            # 失败不缓存，下次还能重试


def test_http_404_names_the_repo_and_branch(online):
    def not_found(timeout, branch):
        raise urllib.error.HTTPError("https://api.example.test", 404, "Not Found", {}, None)

    online.setattr(update_check, "_fetch_commits", not_found)
    data = update_check.check()
    assert "仓库或分支不存在" in data["error"]
    assert "main" in data["error"]


def test_http_403_explains_rate_limit(online):
    def forbidden(timeout, branch):
        raise urllib.error.HTTPError("https://api.example.test", 403, "Forbidden", {}, None)

    online.setattr(update_check, "_fetch_commits", forbidden)
    assert "上限" in update_check.check()["error"]


def test_non_list_payload_is_reported(online):
    def weird(timeout, branch):
        raise ValueError("commits 接口返回的不是数组")

    online.setattr(update_check, "_fetch_commits", weird)
    assert "不是预期的提交列表" in update_check.check()["error"]


def test_disabled_check_does_not_touch_network(online):
    online.setattr(
        update_check.runtime,
        "_values",
        {**update_check.runtime.snapshot(), "update_check_enabled": False},
    )
    online.setattr(
        update_check,
        "_fetch_commits",
        lambda timeout, branch: (_ for _ in ()).throw(AssertionError("关闭后不应发请求")),
    )

    data = update_check.check(force=True)
    assert "已关闭" in data["error"]
    assert data["has_update"] is False


# --------------------------------------------------------------- 接口层


def test_status_exposes_version_meta(client, auth_headers):
    data = client.get("/api/v1/system/status", headers=auth_headers).json()["data"]
    assert data["version"] == __version__
    assert data["commit"]
    assert data["build_time"]


def test_status_requires_auth(client):
    """版本/commit/数据库类型属于指纹信息，不允许匿名读取；healthz 保持公开。"""
    assert client.get("/api/v1/system/status").status_code in (401, 403)
    assert client.get("/api/healthz").status_code == 200


def test_update_endpoint_returns_commit_payload(client, auth_headers, online):
    online.setattr(
        update_check,
        "_fetch_commits",
        lambda timeout, branch: [_commit(REMOTE_NEW, "新提交"), _commit(LOCAL)],
    )

    response = client.get("/api/v1/system/update/check?force=1", headers=auth_headers)

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["has_update"] is True
    assert data["behind"] == 1
    assert data["branch"] == "main"
    assert data["remote_commit"] == REMOTE_NEW
    assert data["commits"][0]["message"] == "新提交"
    assert data["current_commit"] == LOCAL
    # 版本号只作展示，不再参与判定
    assert data["current_version"] == __version__
