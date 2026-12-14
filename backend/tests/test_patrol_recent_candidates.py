"""近 N 小时候选 IP（按 IP 聚合）：取代「逐轮翻历史批次」。

背景（2026-12-14 用户诉求）：历史批次一轮一行，而绝大多数轮次候选为 0，
想回答「这两天到底有没有 IP 命中过、被判成什么」必须翻好几页才碰上一个非零行。

这里守四条：
1. 同一 IP 跨多轮的候选要**合并成一条**：轮数、累计命中、严重度取最大；
2. 处置预判取**最近一轮**——它随时间会变（先 skipped_repeat，24h 后再打就
   变成 would_block），取最早或随便取都会给出过时结论；
3. 窗口外、以及「留痕但没进候选」的 IP 不能混进来；
4. 0 候选必须能分清「跑了但没命中」和「一轮没跑」，两者处置完全不同。
"""
from __future__ import annotations

from datetime import timedelta

from app.database import SessionLocal, utcnow
from app.models import PatrolCandidate, PatrolIpRound, PatrolRun

IP = "45.33.70.10"
OTHER = "45.33.70.99"
URL = "/api/v1/patrols/candidates/recent"


def _run(db, *, minutes_ago: int, ip: str | None = IP, decision: str = "would_block",
         hits: int = 3, severity: int = 3, streams: str = "WAF",
         mode: str = "dry-run") -> PatrolRun:
    created = utcnow() - timedelta(minutes=minutes_ago)
    run = PatrolRun(
        trigger="cron", mode=mode, status="ok",
        window_start=created - timedelta(minutes=5), window_end=created,
        fetched=10, candidate_count=1 if ip else 0,
        would_block=1 if ip and decision == "would_block" else 0, blocked=0,
        summary={}, created_at=created,
    )
    db.add(run)
    db.flush()
    if ip:
        db.add(PatrolCandidate(
            run_id=run.id, ip_value=ip, streams=streams, hits=hits, severity=severity,
            rules=[{"key": "waf_reject", "name": "WAF 拒绝高频", "count": hits}],
            decision=decision, decision_reason="测试原因",
            first_seen=created, last_seen=created, created_at=created,
        ))
    return run


def test_merges_rounds_and_takes_latest_decision(client, auth_headers):
    with SessionLocal() as db:
        _run(db, minutes_ago=60, decision="skipped_repeat", hits=2, severity=2)
        _run(db, minutes_ago=30, decision="skipped_repeat", hits=3, severity=4,
             streams="WAF,IPS")
        _run(db, minutes_ago=5, decision="would_block", hits=7, severity=3)
        db.commit()

    resp = client.get(URL, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]

    assert data["total"] == 1
    item = data["items"][0]
    assert item["ip_value"] == IP
    assert item["rounds"] == 3
    assert item["hits_total"] == 12          # 2 + 3 + 7
    assert item["hits"] == 7                 # 最近一轮
    assert item["severity"] == 4             # 取最大
    assert item["decision"] == "would_block"  # 最近一轮，不是最早的 skipped_repeat
    assert item["streams"] == ["WAF", "IPS"]  # 并集且不重复
    assert data["runs_in_window"] >= 3


def test_excludes_other_ip_outside_window_and_ledger_only(client, auth_headers):
    with SessionLocal() as db:
        _run(db, minutes_ago=30, ip=IP)
        _run(db, minutes_ago=30, ip=OTHER)          # 别的 IP 各自一条
        _run(db, minutes_ago=60 * 30, ip=OTHER)     # 窗口外（30 小时前）
        # 只留痕、没进候选（没命中规则）：绝不能被当成候选 IP 列出来
        ledger_run = _run(db, minutes_ago=20, ip=None)
        db.add(PatrolIpRound(
            run_id=ledger_run.id, ip_value="45.33.70.50", hits=4,
            agg_start=utcnow() - timedelta(minutes=5), agg_end=utcnow(),
            streams="ZTNA", created_at=utcnow(),
        ))
        db.commit()

    resp = client.get(URL, params={"hours": 24}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    items = resp.json()["data"]["items"]
    ips = [i["ip_value"] for i in items]
    assert IP in ips and OTHER in ips
    assert "45.33.70.50" not in ips
    # 窗口外的轮次不能算进轮数
    other = next(i for i in items if i["ip_value"] == OTHER)
    assert other["rounds"] == 1


def test_zero_candidates_still_reports_runs(client, auth_headers):
    """0 候选时也要告诉前端「跑了多少轮」——否则「没命中」和「没跑」长得一样。"""
    with SessionLocal() as db:
        _run(db, minutes_ago=10, ip=None)
        _run(db, minutes_ago=5, ip=None)
        db.commit()

    resp = client.get(URL, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["items"] == []
    assert data["total"] == 0
    assert data["runs_in_window"] >= 2
