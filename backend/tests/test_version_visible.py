"""「我部署的是最新版本吗？」这个问题必须能自己回答。

真有过的误会：后端更新了代码但没重启，页面上仍是旧判定旧文案，看的人
以为是 bug 没修好。凭 commit / 启动时间说话，比凭印象靠谱：

- ``/api/healthz`` 不带鉴权也给出运行中的 commit 与启动时间（容器健康检查也能看）；
- ``/system/status`` 同时给出「进程加载的 commit」与「磁盘上的最新 commit」，
  两者不一致就是「需要重启」；
- 巡检报告里带上生成它的版本，历史报告混着看时不会拿旧结论当现状。
"""
from __future__ import annotations

from app.services import version_info


def test_healthz_reports_running_commit_and_start_time(client):
    """健康检查是最短的路径：一个 curl 就能确认这次部署生效了没有。"""
    body = client.get("/api/healthz").json()["data"]
    assert body["commit"] == version_info.boot_commit()
    assert body["commit"] and body["commit"] != ""
    assert body["started_at"]
    assert body["version"]


def test_status_exposes_both_sides_and_no_false_alarm(client, auth_headers):
    data = client.get("/api/v1/system/status", headers=auth_headers).json()["data"]
    assert data["commit"] == version_info.boot_commit()
    assert data["head_commit"]
    assert data["started_at"]
    assert data["uptime_hours"] >= 0
    # 正常情况（跑的就是磁盘上的代码）不该报需要重启
    assert data["needs_restart"] is False


def test_diverged_commit_flags_restart(client, auth_headers, monkeypatch):
    """拉完代码没重启：进程里跑旧模块，磁盘上已是新 commit —— 必须点出来。"""
    monkeypatch.setattr("app.api.v1.system.live_commit", lambda: "deadbee")

    data = client.get("/api/v1/system/status", headers=auth_headers).json()["data"]
    assert data["head_commit"] == "deadbee"
    assert data["needs_restart"] is True


def test_unknown_commit_does_not_cry_wolf(client, auth_headers, monkeypatch):
    """容器里没有 git 时两边都是 unknown：不能因此永远挂着「需要重启」。"""
    monkeypatch.setattr("app.api.v1.system.live_commit", lambda: "unknown")

    data = client.get("/api/v1/system/status", headers=auth_headers).json()["data"]
    assert data["needs_restart"] is False


def test_report_metrics_carry_the_build_that_made_it(db_session=None):
    """报告里的 version/commit：历史报告靠它区分「旧版结论」。"""
    from app.database import SessionLocal
    from app.services import inspector

    with SessionLocal() as db:
        metrics = inspector._collect_metrics(db, {})
    assert metrics["version"]
    assert metrics["commit"] == version_info.boot_commit()
