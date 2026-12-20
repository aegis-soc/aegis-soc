"""首页「日志巡检态势」：近 24h 巡检轮次/可疑命中/可封禁候选/规则 Top5/趋势。

口径见 ``docs/graylog-patrol.md`` 与 ``dashboard._patrol_overview``：
- 只读 patrol_run / patrol_candidate，不新增表；
- 所有指标限定在 24 个整点桶（当前整点往前 23h）；
- 可疑命中 = 各轮 candidate_count 累计，去重 IP 来自候选表；
- 可封禁候选 = decision='would_block' 去重 IP + 累计判定次数；
- 异常账号提示 = summary.account_total 轮次累计；
- 规则 Top5 = summary.rules[].count 按规则求和取前 5。
"""
from __future__ import annotations

from datetime import timedelta

from app.database import SessionLocal, utcnow
from app.models import PatrolCandidate, PatrolRun

URL = "/api/v1/dashboard"


def _run(db, *, minutes_ago: int, status: str = "ok", fetched: int = 10,
         candidate_count: int = 0, would_block: int = 0, duration_ms: int = 120,
         account_total: int = 0, rules: list[dict] | None = None,
         trigger: str = "cron", mode: str = "dry-run") -> PatrolRun:
    created = utcnow() - timedelta(minutes=minutes_ago)
    run = PatrolRun(
        trigger=trigger, mode=mode, status=status,
        window_start=created - timedelta(minutes=5), window_end=created,
        fetched=fetched, candidate_count=candidate_count,
        would_block=would_block, blocked=0, duration_ms=duration_ms,
        summary={"account_total": account_total, "rules": rules or []},
        created_at=created,
    )
    db.add(run)
    db.flush()
    return run


def _cand(db, run: PatrolRun, ip: str, decision: str = "would_block") -> None:
    db.add(PatrolCandidate(
        run_id=run.id, ip_value=ip, hits=3, severity=3,
        rules=[{"key": "waf_reject", "name": "WAF 拒绝高频", "count": 3}],
        decision=decision, created_at=run.created_at,
    ))


def _overview(client, auth_headers) -> dict:
    resp = client.get(URL, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert "patrol_overview" in data
    return data["patrol_overview"]


def test_empty_store_returns_empty_shape(client, auth_headers):
    ov = _overview(client, auth_headers)
    assert ov["source"] == "store_empty"
    assert ov["window_hours"] == 24
    assert ov["runs"] == {"total": 0, "ok": 0, "degraded": 0, "failed": 0,
                          "skipped": 0}
    assert ov["candidate_hits"] == 0
    assert ov["unique_ips"] == 0
    assert ov["would_block_ips"] == 0
    assert ov["would_block_hits"] == 0
    assert ov["account_findings"] == 0
    assert ov["rules_top"] == []
    assert ov["latest"] is None
    # 24 个整点桶固定返回，前端图表不跳格
    assert len(ov["hourly"]) == 24
    assert all(h["runs"] == 0 and h["candidates"] == 0 and h["would_block"] == 0
               for h in ov["hourly"])


def test_aggregates_window_runs_candidates_and_accounts(client, auth_headers):
    with SessionLocal() as db:
        # 最近 5 分钟：ok，1 个 would_block 候选 + 1 个 skipped 候选
        r1 = _run(db, minutes_ago=5, fetched=30, candidate_count=2,
                  would_block=1, account_total=2, rules=[
                      {"key": "waf_reject", "name": "WAF 拒绝高频", "count": 5},
                      {"key": "auth_redirect_scan", "name": "认证重定向扫描", "count": 2},
                  ])
        _cand(db, r1, "45.33.70.10", "would_block")
        _cand(db, r1, "45.33.70.11", "skipped_repeat")
        # 1 小时前：degraded，同一 IP 再次 would_block
        r2 = _run(db, minutes_ago=65, status="degraded", fetched=12,
                  candidate_count=1, would_block=1, account_total=1, rules=[
                      {"key": "waf_reject", "name": "WAF 拒绝高频", "count": 3},
                  ])
        _cand(db, r2, "45.33.70.10", "would_block")
        # 10 分钟前：skipped 轮次（不计候选，但计入轮次）
        _run(db, minutes_ago=10, status="skipped", fetched=0, candidate_count=0)
        # 26 小时前：窗口外，任何指标都不能算进来
        r_old = _run(db, minutes_ago=26 * 60, status="failed", fetched=99,
                     candidate_count=9, would_block=9, account_total=9, rules=[
                         {"key": "webshell_access", "name": "WebShell 访问", "count": 99},
                     ])
        _cand(db, r_old, "45.33.70.99", "would_block")
        db.commit()

    ov = _overview(client, auth_headers)
    assert ov["source"] == "store"
    assert ov["runs"] == {"total": 3, "ok": 1, "degraded": 1, "failed": 0,
                          "skipped": 1}
    # 可疑命中 = 各轮 candidate_count 累计（2 + 1 + 0），窗口外 9 不算
    assert ov["candidate_hits"] == 3
    # 去重 IP：45.33.70.10 / 45.33.70.11（窗口外 .99 不算）
    assert ov["unique_ips"] == 2
    # 可封禁候选：去重后只有 .10，累计判定 2 次
    assert ov["would_block_ips"] == 1
    assert ov["would_block_hits"] == 2
    assert ov["account_findings"] == 3
    # 规则 Top：waf_reject 5+3=8 在前，auth_redirect_scan=2 在后，带规则说明
    assert [r["key"] for r in ov["rules_top"]] == ["waf_reject", "auth_redirect_scan"]
    assert ov["rules_top"][0]["count"] == 8
    assert ov["rules_top"][0]["name"] == "WAF 拒绝高频"
    assert ov["rules_top"][0]["desc"]
    # 趋势：24 桶，候选合计与卡片一致
    assert len(ov["hourly"]) == 24
    assert sum(h["candidates"] for h in ov["hourly"]) == 3
    assert sum(h["would_block"] for h in ov["hourly"]) == 2
    assert len(ov["hourly"][-1]["hour"]) == 20
    assert ov["hourly"][-1]["hour"].endswith("Z")

    # 最近一轮 = 5 分钟前那条
    latest = ov["latest"]
    assert latest["id"] == r1.id
    assert latest["status"] == "ok"
    assert latest["fetched"] == 30
    assert latest["candidate_count"] == 2
    assert latest["would_block"] == 1
    assert latest["duration_ms"] == 120
    assert latest["mode"] == "dry-run"
    assert latest["trigger"] == "cron"
    assert latest["created_at"] and latest["created_at"].endswith("Z")


def test_rules_top_limited_to_five_sorted(client, auth_headers):
    with SessionLocal() as db:
        _run(db, minutes_ago=3, candidate_count=0, rules=[
            {"key": "auth_redirect_scan", "name": "认证重定向扫描", "count": 2},
            {"key": "waf_reject", "name": "WAF 拒绝高频", "count": 9},
            {"key": "high_freq", "name": "高频访问", "count": 5},
            {"key": "scan_dir_bruteforce", "name": "目录爆破", "count": 7},
            {"key": "webshell_access", "name": "WebShell 访问", "count": 1},
            {"key": "scan_sensitive_file", "name": "敏感文件探测", "count": 4},
        ])
        db.commit()

    ov = _overview(client, auth_headers)
    top = ov["rules_top"]
    assert len(top) == 5
    assert [r["key"] for r in top] == [
        "waf_reject", "scan_dir_bruteforce", "high_freq",
        "scan_sensitive_file", "auth_redirect_scan",
    ]
    assert [r["count"] for r in top] == [9, 7, 5, 4, 2]
    # 最低的 webshell_access(1) 被截掉
    assert all(r["key"] != "webshell_access" for r in top)


def test_empty_candidates_but_runs_still_count(client, auth_headers):
    """跑了但没命中：不是空态（runs.total>0），各计数为 0。"""
    with SessionLocal() as db:
        _run(db, minutes_ago=2, status="ok", fetched=8, candidate_count=0,
             would_block=0, account_total=0, rules=[])
        db.commit()

    ov = _overview(client, auth_headers)
    assert ov["source"] == "store"
    assert ov["runs"]["total"] == 1
    assert ov["candidate_hits"] == 0
    assert ov["unique_ips"] == 0
    assert ov["would_block_ips"] == 0
    assert ov["rules_top"] == []
    # 空候选仍要给出最近一轮状态，页面才能显示「本轮无命中」
    assert ov["latest"]["id"] and ov["latest"]["fetched"] == 8


def test_patrol_overview_failure_does_not_break_dashboard(client, auth_headers,
                                                           monkeypatch):
    """巡检态势统计异常时整页仍 200，patrol_overview 落为空态。"""
    from app.api.v1 import dashboard as dashboard_api

    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(dashboard_api, "_patrol_overview", boom)
    resp = client.get(URL, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    ov = resp.json()["data"]["patrol_overview"]
    assert ov["source"] == "store_empty"
    assert ov["runs"]["total"] == 0
    assert len(ov["hourly"]) == 24
