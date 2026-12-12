"""该 IP 历史：按 IP 反查窗口内每一轮判定。

背景（2026-12-12 用户诉求）：候选是**每轮独立落库**的，24h 近 288 轮，想在
页面上回答「这个 IP 上轮为什么没封」只能一轮一轮点开历史批次翻——翻不动，而且
看不出「连续 20 轮都是 skipped_repeat」这种模式。

这里守四条：
1. 只返回该 IP、且落在回看窗口内的轮次（别的 IP / 更早的轮次不能混进来）；
2. 判定分布直接给出——「为什么没封」多数时候就是一句「24h 内已标记」；
3. ``currently_blocked`` 必须按 **到期时间** 判，不能只看 status=active：
   天级扫描改状态之前，已过期的行一直挂着 active，照 status 判会把「早就不封了」
   说成「还在封」；
4. 窗口内跑了多少轮（``runs_in_window``）与命中多少轮（``rounds``）分开——
   「288 轮全没命中」和「一轮没跑」处置完全不同。
"""
from __future__ import annotations

import ipaddress
from datetime import timedelta

from app.database import SessionLocal, utcnow
from app.models import IocIndicator, IpWhitelist, PatrolCandidate, PatrolRun

IP = "45.33.70.10"
OTHER = "45.33.70.99"
URL = "/api/v1/patrols/ip/{}/history"


def _run(db, *, minutes_ago: int, ip: str = IP, decision: str = "would_block",
         hits: int = 3, mode: str = "dry-run", status: str = "ok") -> PatrolRun:
    created = utcnow() - timedelta(minutes=minutes_ago)
    run = PatrolRun(
        trigger="cron", mode=mode, status=status,
        window_start=created - timedelta(minutes=5), window_end=created,
        fetched=10, candidate_count=1, would_block=1, blocked=0,
        summary={}, created_at=created,
    )
    db.add(run)
    db.flush()
    db.add(PatrolCandidate(
        run_id=run.id, ip_value=ip, streams="WAF", hits=hits, severity=3,
        rules=[{"key": "waf_reject", "name": "WAF 拒绝高频", "count": hits}],
        decision=decision, decision_reason="测试原因", created_at=created,
    ))
    return run


def test_history_aggregates_rounds_and_decisions(client, auth_headers):
    with SessionLocal() as db:
        _run(db, minutes_ago=10, decision="skipped_repeat")
        _run(db, minutes_ago=5, decision="would_block", hits=9)
        _run(db, minutes_ago=1, decision="skipped_repeat")
        db.commit()

    resp = client.get(URL.format(IP), headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]

    assert data["ip"] == IP and data["hours"] == 24
    assert data["rounds"] == 3 and data["rounds_returned"] == 3
    assert data["hits_total"] == 15
    assert data["ever_blockable"] is True
    assert data["dry_run_only"] is True
    # 分布按数量倒序：第一眼看到「多数轮次是什么结论」
    assert data["decisions"][0] == {"decision": "skipped_repeat", "count": 2}
    # 时间线新的在前：排查「上轮为什么没封」先看最近一轮
    timeline = data["timeline"]
    assert [r["decision"] for r in timeline] == [
        "skipped_repeat", "would_block", "skipped_repeat",
    ]
    assert timeline[1]["rules"] == [{"key": "waf_reject", "name": "WAF 拒绝高频", "count": 9}]
    assert timeline[0]["decision_reason"] == "测试原因"


def test_history_ignores_other_ip_and_old_rounds(client, auth_headers):
    with SessionLocal() as db:
        _run(db, minutes_ago=5)
        _run(db, minutes_ago=5, ip=OTHER)
        _run(db, minutes_ago=60 * 30)      # 30 小时前，默认 24h 窗口外
        db.commit()

    data = client.get(URL.format(IP), headers=auth_headers).json()["data"]
    assert data["rounds"] == 1
    assert all(r["run_id"] for r in data["timeline"])
    # hours 放大后旧轮次应该回来：窗口是参数，不是硬编码
    data = client.get(URL.format(IP), headers=auth_headers,
                      params={"hours": 48}).json()["data"]
    assert data["rounds"] == 2


def test_history_when_ip_never_matched_but_patrol_ran(client, auth_headers):
    """跑了很多轮但该 IP 从未进候选：必须能让「跑过但没命中」与「没跑」分开。"""
    with SessionLocal() as db:
        _run(db, minutes_ago=5, ip=OTHER)
        db.commit()

    data = client.get(URL.format("8.8.8.8"), headers=auth_headers).json()["data"]
    assert data["rounds"] == 0 and data["timeline"] == []
    assert data["runs_in_window"] == 1
    assert data["dry_run_only"] is False
    assert data["ever_blockable"] is False


def test_blocked_flag_uses_expire_at_not_status(client, auth_headers):
    now = utcnow()
    with SessionLocal() as db:
        _run(db, minutes_ago=5, decision="skipped_existing")
        # 状态还是 active，但到期时间已经过去：不应算「当前封禁中」。
        # 天级扫描改状态之前这种行会一直挂着 active。
        db.add(IocIndicator(
            ioc_type="IP", ioc_value=IP, normalized_value=IP, status="active",
            source_type="WAF", expire_at=now - timedelta(minutes=1),
            created_at=now - timedelta(hours=2),
        ))
        db.commit()

    data = client.get(URL.format(IP), headers=auth_headers).json()["data"]
    assert data["currently_blocked"] is False
    assert data["bans"][0]["status"] == "active"      # 原始状态照实给
    assert data["bans"][0]["expire_at"] is not None   # 前端据此判「已过期」

    with SessionLocal() as db:
        db.query(IocIndicator).update({"expire_at": now + timedelta(hours=1)})
        db.commit()
    data = client.get(URL.format(IP), headers=auth_headers).json()["data"]
    assert data["currently_blocked"] is True


def test_whitelisted_ip_is_reported_as_such(client, auth_headers):
    with SessionLocal() as db:
        _run(db, minutes_ago=5, decision="skipped_whitelist")
        db.add(IpWhitelist(
            ip_value=IP, cidr=f"{IP}/32",
            ip_bin=ipaddress.ip_address(IP).packed,
            prefix_len=32, cidr_flag=0, status=1, remark="测试",
        ))
        db.commit()

    data = client.get(URL.format(IP), headers=auth_headers).json()["data"]
    assert data["whitelisted"] is True
    assert data["whitelist_match"] == f"{IP}/32"


def test_history_limit_flags_truncation(client, auth_headers):
    with SessionLocal() as db:
        for i in range(6):
            _run(db, minutes_ago=i + 1)
        db.commit()

    data = client.get(URL.format(IP), headers=auth_headers,
                      params={"limit": 3}).json()["data"]
    assert data["rounds"] == 6 and data["rounds_returned"] == 3
    assert data["truncated"] is True


def test_history_rejects_blank_ip(client, auth_headers):
    """空 IP 不能返回全库候选：这是按 IP 反查，不是列表接口。"""
    resp = client.get("/api/v1/patrols/ip/%20/history", headers=auth_headers)
    assert resp.status_code in {400, 404, 422}
