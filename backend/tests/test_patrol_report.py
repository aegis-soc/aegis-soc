"""巡检日报 / 周报 / 月报：周期口径、聚合统计、AI 边界、生成幂等与保留策略。"""
from __future__ import annotations

import json
from datetime import datetime, timedelta

from app.database import SessionLocal
from app.models import PatrolCandidate, PatrolIpRound, PatrolReport, PatrolRun, SystemUser
from app.security import hash_password
from app.services import patrol_report
from app.services.ai.guard import AiReply


def _add_run(db, created_at: datetime, *, status: str = "ok", fetched: int = 100,
             candidates: int = 2, would_block: int = 1, summary: dict | None = None,
             window_minutes: int = 5) -> PatrolRun:
    run = PatrolRun(
        trigger="cron", mode="dry-run", status=status,
        window_start=created_at - timedelta(minutes=window_minutes),
        window_end=created_at,
        fetched=fetched, candidate_count=candidates, would_block=would_block,
        summary=summary if summary is not None else {}, created_at=created_at,
    )
    db.add(run)
    db.flush()
    return run


def test_period_bounds_use_beijing_time():
    daily = patrol_report.resolve_period("daily", "2026-12-26")
    # 北京时间 12-26 00:00 ~ 12-27 00:00 == UTC 12-25 16:00 ~ 12-26 16:00
    assert daily["start"] == datetime(2026, 12, 25, 16, 0)
    assert daily["end"] == datetime(2026, 12, 26, 16, 0)
    assert daily["key"] == "2026-12-26"

    weekly = patrol_report.resolve_period("weekly", "2026-W52")
    # ISO 周：2026-12-21（周一）~ 2026-12-28（下周一）北京时间
    assert weekly["start"] == datetime(2026, 12, 20, 16, 0)
    assert weekly["end"] == datetime(2026, 12, 27, 16, 0)

    monthly = patrol_report.resolve_period("monthly", "2026-12")
    assert monthly["start"] == datetime(2026, 11, 30, 16, 0)
    assert monthly["end"] == datetime(2026, 12, 31, 16, 0)

    # 北京时间 12-27 10:00（UTC 02:00）取上一完整周期
    now = datetime(2026, 12, 27, 2, 0)
    assert patrol_report.previous_period("daily", now)["key"] == "2026-12-26"
    assert patrol_report.previous_period("weekly", now)["key"] == "2026-W51"
    assert patrol_report.previous_period("monthly", now)["key"] == "2026-11"

    for bad in (("daily", "2026-13-40"), ("weekly", "2026-W99"),
                ("monthly", "2026-13"), ("daily", "20261226"),
                ("yearly", "2026")):
        try:
            patrol_report.resolve_period(*bad)
        except ValueError:
            pass
        else:  # pragma: no cover - 断言失败分支
            raise AssertionError(f"应拒绝非法周期：{bad}")


def test_build_stats_aggregates_runs_and_candidates(client):
    period = patrol_report.resolve_period("daily", "2026-12-26")
    start, end = period["start"], period["end"]
    db = SessionLocal()
    try:
        run_a = _add_run(
            db, start + timedelta(hours=1), fetched=300, candidates=2, would_block=1,
            summary={
                "rules": [
                    {"key": "scan_sensitive_file", "name": "敏感文件探测", "count": 3},
                    {"key": "auth_redirect_scan", "name": "认证重定向扫描", "count": 1},
                ],
                "account_rules": [{"key": "acct_multi_ip", "name": "账号多地登录", "count": 2}],
                "account_total": 2,
                "coverage": {"status": "partial"},
            },
        )
        run_b = _add_run(
            db, start + timedelta(hours=2), status="degraded", fetched=120,
            candidates=1, would_block=0,
            summary={
                "rules": [{"key": "scan_sensitive_file", "name": "敏感文件探测", "count": 2}],
                "coverage": {"status": "full"},
            },
        )
        # 周期外的轮次不应计入
        _add_run(db, end + timedelta(hours=1), fetched=999, candidates=9, would_block=9)

        db.add_all([
            PatrolCandidate(run_id=run_a.id, ip_value="45.33.21.61", hits=10,
                            severity=4, decision="would_block"),
            PatrolCandidate(run_id=run_a.id, ip_value="45.33.21.61", hits=4,
                            severity=3, decision="ban_ineffective"),
            PatrolCandidate(run_id=run_b.id, ip_value="198.51.100.9", hits=2,
                            severity=2, decision="would_block"),
        ])
        db.commit()

        stats = patrol_report.build_stats(db, start, end)
    finally:
        db.close()

    assert stats["runs"] == {"total": 2, "ok": 1, "degraded": 1, "failed": 0,
                             "skipped": 0, "running": 0, "other": 0}
    assert stats["fetched"] == 420
    assert stats["candidates"] == 3 and stats["would_block"] == 1
    assert stats["account_findings"] == 2 and stats["gap_runs"] == 1
    assert stats["unique_ips"] == 2
    assert stats["ineffective_ips"] == 1
    assert stats["decisions"] == {"would_block": 2, "ban_ineffective": 1}
    assert stats["rules"][0] == {"key": "scan_sensitive_file", "name": "敏感文件探测",
                                 "count": 5}
    assert stats["account_rules"][0]["key"] == "acct_multi_ip"
    top = {row["ip"]: row for row in stats["top_candidates"]}
    # 同一 IP 多轮合并：命中累加、严重度取最大、轮次计数
    assert top["45.33.21.61"] == {"ip": "45.33.21.61", "hits": 14, "severity": 4,
                                  "rounds": 2}
    assert top["198.51.100.9"]["rounds"] == 1


def _add_ledger(db, run: PatrolRun, ip: str, hits: int, *, severity: int = 4) -> None:
    db.add(PatrolIpRound(
        run_id=run.id, ip_value=ip, agg_start=run.window_start, agg_end=run.window_end,
        hits=hits, waf_rejects=0, brute_logins=0, severity=severity,
    ))


def test_top_candidates_not_inflated_by_history_rebuild(client):
    """跨窗补建候选的 hits 是近 1h 滚动累计，跨轮 SUM 会重复计数（391→4692）。

    修复后命中数取留痕表「新增区间」计数；留痕缺席时退回只累加单窗候选。
    """
    period = patrol_report.resolve_period("daily", "2026-12-26")
    start = period["start"]
    db = SessionLocal()
    try:
        # 单窗真实命中一轮：391 条，留痕同步记 391
        run_real = _add_run(db, start + timedelta(hours=1))
        db.add(PatrolCandidate(run_id=run_real.id, ip_value="92.23.3.84", hits=391,
                               severity=4, decision="would_block"))
        _add_ledger(db, run_real, "92.23.3.84", 391)
        # 之后 11 轮都是跨窗补建：hits 仍是滚动累计 391，但本轮并无新增告警（无留痕）
        for i in range(11):
            run = _add_run(db, start + timedelta(hours=1, minutes=5 * (i + 1)))
            db.add(PatrolCandidate(
                run_id=run.id, ip_value="92.23.3.84", hits=391, severity=4,
                decision="skipped_repeat",
                history={"from_history": True, "hits_1h": 391, "hits_24h": 391,
                         "rounds_24h": 1},
            ))
        db.commit()
        stats = patrol_report.build_stats(db, start, period["end"])
    finally:
        db.close()

    top = {row["ip"]: row for row in stats["top_candidates"]}
    # 真实命中是 391，而不是 391×12=4692；轮次仍如实计 12
    assert top["92.23.3.84"]["hits"] == 391
    assert top["92.23.3.84"]["rounds"] == 12


def test_top_candidates_fallback_without_ledger(client):
    """留痕未覆盖（如周报/月报超出保留期）：只累加单窗候选，绝不重复计补建累计。"""
    period = patrol_report.resolve_period("daily", "2026-12-26")
    start = period["start"]
    db = SessionLocal()
    try:
        run_real = _add_run(db, start + timedelta(hours=1))
        db.add(PatrolCandidate(run_id=run_real.id, ip_value="92.23.3.84", hits=391,
                               severity=4, decision="would_block"))
        for i in range(5):
            run = _add_run(db, start + timedelta(hours=1, minutes=5 * (i + 1)))
            db.add(PatrolCandidate(
                run_id=run.id, ip_value="92.23.3.84", hits=391, severity=4,
                decision="skipped_repeat", history={"from_history": True, "hits_1h": 391},
            ))
        # 不写任何留痕 → 走单窗兜底口径
        db.commit()
        stats = patrol_report.build_stats(db, start, period["end"])
    finally:
        db.close()
    top = {row["ip"]: row for row in stats["top_candidates"]}
    assert top["92.23.3.84"]["hits"] == 391  # 而非 391×6


def test_top_candidates_slow_ip_uses_ledger_total(client):
    """慢速 IP 从不进单窗候选、只被补建：命中数应取留痕真实累计，而不是 0 或重复值。"""
    period = patrol_report.resolve_period("daily", "2026-12-26")
    start = period["start"]
    db = SessionLocal()
    try:
        # 每轮新增 4 条（低于单窗阈值），留痕逐轮记录；补建候选 hits=近1h累计12
        for i in range(3):
            run = _add_run(db, start + timedelta(hours=1, minutes=5 * i))
            _add_ledger(db, run, "203.0.113.7", 4, severity=3)
            db.add(PatrolCandidate(
                run_id=run.id, ip_value="203.0.113.7", hits=12, severity=3,
                decision="skipped_repeat", history={"from_history": True, "hits_1h": 12},
            ))
        db.commit()
        stats = patrol_report.build_stats(db, start, period["end"])
    finally:
        db.close()
    top = {row["ip"]: row for row in stats["top_candidates"]}
    # 留痕真实累计 4×3=12，而不是补建累计 12×3=36，也不是 0
    assert top["203.0.113.7"]["hits"] == 12


def test_build_payload_has_no_ips_or_details():
    stats = {
        "runs": {"total": 4, "ok": 3, "degraded": 1},
        "fetched": 900, "candidates": 5, "would_block": 2, "blocked": 1,
        "unique_ips": 3, "account_findings": 1, "ineffective_ips": 1, "gap_runs": 1,
        "decisions": {"would_block": 2, "skipped_whitelist": 1, "weird": "x"},
        "rules": [{"key": "scan_sensitive_file", "name": "敏感文件探测", "count": 6}],
        "account_rules": [{"key": "acct_multi_ip", "name": "账号多地登录", "count": 2}],
        "top_candidates": [{"ip": "45.33.21.61", "hits": 12, "severity": 5, "rounds": 3}],
    }
    payload = patrol_report.build_payload("daily", "2026-12-26", stats)
    blob = json.dumps(payload, ensure_ascii=False)
    assert "45.33.21.61" not in blob
    assert "top_candidates" not in payload
    assert payload["period"] == "2026-12-26" and payload["report_type"] == "daily"
    assert payload["runs"]["total"] == 4 and payload["runs"]["failed"] == 0
    assert payload["decisions"] == {"skipped_whitelist": 1, "would_block": 2}
    assert payload["rules_top"] == [{"rule": "scan_sensitive_file",
                                     "name": "敏感文件探测", "count": 6}]
    assert payload["account_rules_top"][0]["rule"] == "acct_multi_ip"


def test_generate_persists_ai_result_and_is_idempotent(client, monkeypatch):
    period = patrol_report.resolve_period("daily", "2026-12-26")
    db = SessionLocal()
    calls: list[dict] = []
    try:
        run = _add_run(db, period["start"] + timedelta(hours=1), fetched=50, candidates=1,
                       would_block=1, summary={"rules": [], "account_total": 0})
        db.add(PatrolCandidate(run_id=run.id, ip_value="45.33.21.61", hits=8,
                               severity=4, decision="would_block"))
        db.commit()

        def fake_send(**kwargs):
            calls.append(kwargs)
            return AiReply(json.dumps({
                "risk_level": "high",
                "summary": "当日存在可封禁候选，需要核查",
                "highlights": [{"label": "可封禁", "detail": "1 个 IP 过闸门"}],
                "advice": ["核对候选日志后再封禁"],
            }, ensure_ascii=False), "ok", "")

        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_report.ai_client, "model_name", lambda *a, **k: "test-model")
        monkeypatch.setattr(patrol_report.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(patrol_report.ai_guard, "send", fake_send)

        row = patrol_report.generate(db, "daily", "2026-12-26", force=True,
                                     operator="tester")
        db.commit()
        first_id = row.id
        assert row.status == "ok" and row.generated_by == "tester"
        assert row.ai_analysis["status"] == "ok"
        assert row.ai_analysis["risk_level"] == "high"
        assert row.ai_analysis["summary"] == "当日存在可封禁候选，需要核查"
        assert row.stats["period"]["key"] == "2026-12-26"
        assert row.stats["runs"]["total"] == 1

        # 外发边界：只有聚合数据与规则名，不含 IP / 候选明细
        assert len(calls) == 1
        sent = calls[0]
        assert sent["purpose"] == "patrol_report_daily"
        assert sent["instruction"] == patrol_report.instruction_for("daily")
        assert sent["fields"] == patrol_report.AUDIT_FIELDS
        blob = json.dumps(sent["payload"], ensure_ascii=False)
        assert "45.33.21.61" not in blob and "top_candidates" not in blob
        assert sent["payload"]["candidates"] == 1

        # 定时幂等：已有 AI 结果时不重复调用模型
        again = patrol_report.generate(db, "daily", "2026-12-26", force=False,
                                       operator="celery")
        assert again.id == first_id and len(calls) == 1

        # 手动强制刷新：覆盖同一行并重新调用
        refreshed = patrol_report.generate(db, "daily", "2026-12-26", force=True,
                                           operator="tester")
        assert refreshed.id == first_id and len(calls) == 2
        assert db.query(PatrolReport).count() == 1
    finally:
        db.close()


def test_analyze_degrades_when_ai_skipped_or_reply_not_json(client, monkeypatch):
    db = SessionLocal()
    try:
        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: False)
        skipped = patrol_report.analyze(db, "daily", "2026-12-26", {})
        assert skipped["status"] == "skipped" and "AI 接入" in skipped["error"]

        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_report.ai_client, "model_name", lambda *a, **k: "m")
        monkeypatch.setattr(patrol_report.ai_guard, "current_level", lambda: "none")
        none = patrol_report.analyze(db, "daily", "2026-12-26", {})
        assert none["status"] == "skipped" and "不外发" in none["error"]

        monkeypatch.setattr(patrol_report.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(patrol_report.ai_guard, "send",
                            lambda **kw: AiReply("模型直接给了文字结论", "ok", ""))
        raw = patrol_report.analyze(db, "weekly", "2026-W52", {})
        assert raw["status"] == "ok" and raw["parsed"] is False
        assert raw["text"] == "模型直接给了文字结论"
        assert raw["purpose"] == "patrol_report_weekly"
        assert "不是约定的 JSON" in raw["error"]

        monkeypatch.setattr(patrol_report.ai_guard, "send",
                            lambda **kw: AiReply(None, "blocked", "出口复检命中：ip"))
        blocked = patrol_report.analyze(db, "monthly", "2026-12", {})
        assert blocked["status"] == "blocked" and "出口复检" in blocked["error"]
    finally:
        db.close()


def test_empty_period_skips_ai_but_still_persists(client, monkeypatch):
    db = SessionLocal()
    calls: list[dict] = []
    try:
        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_report.ai_client, "model_name", lambda *a, **k: "m")
        monkeypatch.setattr(patrol_report.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(patrol_report.ai_guard, "send",
                            lambda **kw: calls.append(kw) or AiReply("{}", "ok", ""))

        row = patrol_report.generate(db, "daily", "2026-12-26", force=True)
        db.commit()
        assert row.status == "empty" and row.stats["runs"]["total"] == 0
        assert row.ai_analysis["status"] == "skipped"
        assert "没有巡检数据" in row.ai_analysis["error"]
        assert calls == []
    finally:
        db.close()


def test_cleanup_reports_keeps_one_month_history(client):
    now = datetime(2026, 12, 26, 12, 0)
    db = SessionLocal()
    try:
        def add(report_type: str, key: str, start: datetime, end: datetime) -> None:
            db.add(PatrolReport(
                report_type=report_type, period_key=key, period_start=start,
                period_end=end, status="ok", stats={}, ai_analysis={},
            ))

        # 日报：31 天前过期，29 天前保留
        add("daily", "2026-11-25", now - timedelta(days=32), now - timedelta(days=31))
        add("daily", "2026-11-27", now - timedelta(days=30), now - timedelta(days=29))
        # 周报：5 份 → 保留最新 4 份
        base = now - timedelta(days=7 * 5)
        for i in range(5):
            start = base + timedelta(days=7 * i)
            add("weekly", f"2026-W{40 + i:02d}", start, start + timedelta(days=7))
        # 月报：3 份 → 保留最新 2 份
        for month in (9, 10, 11):
            start = datetime(2026, month, 1)
            end = datetime(2026, month + 1, 1) if month < 12 else datetime(2027, 1, 1)
            add("monthly", f"2026-{month:02d}", start, end)
        db.commit()

        deleted = patrol_report.cleanup_reports(db, now=now)

        assert deleted == {"daily": 1, "weekly": 1, "monthly": 1}
        assert db.query(PatrolReport).filter_by(report_type="daily").count() == 1
        weeks = [r.period_key for r in db.query(PatrolReport)
                 .filter_by(report_type="weekly").order_by(PatrolReport.period_start).all()]
        assert weeks == ["2026-W41", "2026-W42", "2026-W43", "2026-W44"]
        months = [r.period_key for r in db.query(PatrolReport)
                  .filter_by(report_type="monthly").order_by(PatrolReport.period_start).all()]
        assert months == ["2026-10", "2026-11"]
    finally:
        db.close()


def test_decisions_with_same_normalized_key_are_summed(client):
    period = patrol_report.resolve_period("daily", "2026-12-26")
    db = SessionLocal()
    try:
        run = _add_run(db, period["start"] + timedelta(hours=1))
        db.add_all([
            PatrolCandidate(run_id=run.id, ip_value="45.33.21.61", hits=2,
                            severity=3, decision="WOULD_BLOCK"),
            PatrolCandidate(run_id=run.id, ip_value="45.33.21.62", hits=1,
                            severity=2, decision="would_block"),
        ])
        db.commit()
        stats = patrol_report.build_stats(db, period["start"], period["end"])
        # 大小写/脏值归一到同一 key 时应累加，而不是后一条覆盖前一条
        assert stats["decisions"] == {"would_block": 2}
    finally:
        db.close()


def test_rejects_unfinished_period(client):
    db = SessionLocal()
    try:
        # 北京时间 2026-12-27 10:00（UTC 02:00）：当天 / 当周 / 当月都还没结束
        now = datetime(2026, 12, 27, 2, 0)
        for report_type, key in (("daily", "2026-12-27"), ("weekly", "2026-W52"),
                                 ("monthly", "2026-12"), ("daily", "2027-01-01")):
            try:
                patrol_report.generate(db, report_type, key, now=now)
            except ValueError:
                pass
            else:  # pragma: no cover - 断言失败分支
                raise AssertionError(f"应拒绝未结束周期：{report_type} {key}")
        assert db.query(PatrolReport).count() == 0
    finally:
        db.close()


def test_generate_due_isolates_failures(client, monkeypatch):
    db = SessionLocal()
    try:
        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: False)
        real_generate = patrol_report.generate
        calls: list[str] = []

        def flaky_generate(db_, report_type, *args, **kwargs):
            calls.append(report_type)
            if report_type == "weekly":
                raise RuntimeError("boom")
            return real_generate(db_, report_type, *args, **kwargs)

        monkeypatch.setattr(patrol_report, "generate", flaky_generate)

        # 北京时间 2026-12-28 00:10（周一）：日报 + 周报；周报失败不回滚日报
        monday = datetime(2026, 12, 27, 16, 10)
        result = patrol_report.generate_due(db, now=monday)
        assert calls == ["daily", "weekly"]
        assert [g["report_type"] for g in result["generated"]] == ["daily"]
        assert result["failed"][0]["report_type"] == "weekly"
        assert db.query(PatrolReport).filter_by(report_type="daily",
                                                period_key="2026-12-27").count() == 1
    finally:
        db.close()


def test_generate_due_daily_weekly_monthly(client, monkeypatch):
    db = SessionLocal()
    try:
        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: False)

        # 北京时间 2026-12-28 00:10（周一）：昨天 12-27 是周日 → 日报 + 上周周报
        monday = datetime(2026, 12, 27, 16, 10)
        result = patrol_report.generate_due(db, now=monday)
        keys = {(g["report_type"], g["period_key"]) for g in result["generated"]}
        assert keys == {("daily", "2026-12-27"), ("weekly", "2026-W52")}

        # 北京时间 2027-01-01 00:10：昨天 12-31 是月末 → 日报 + 上月月报
        new_year = datetime(2026, 12, 31, 16, 10)
        result = patrol_report.generate_due(db, now=new_year)
        keys = {(g["report_type"], g["period_key"]) for g in result["generated"]}
        assert keys == {("daily", "2026-12-31"), ("monthly", "2026-12")}

        assert db.query(PatrolReport).filter_by(report_type="daily").count() == 2
    finally:
        db.close()


def test_reports_api_lists_and_generates(client, auth_headers, monkeypatch):
    monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: False)
    db = SessionLocal()
    try:
        period = patrol_report.resolve_period("daily", "2026-12-26")
        run = _add_run(db, period["start"] + timedelta(hours=1), fetched=42,
                       candidates=1, would_block=1)
        db.add(PatrolCandidate(run_id=run.id, ip_value="45.33.21.61", hits=6,
                               severity=4, decision="would_block"))
        db.commit()
    finally:
        db.close()

    empty = client.get("/api/v1/patrols/reports?type=daily", headers=auth_headers)
    assert empty.status_code == 200 and empty.json()["data"]["items"] == []

    bad = client.get("/api/v1/patrols/reports?type=yearly", headers=auth_headers)
    assert bad.status_code == 400

    resp = client.post(
        "/api/v1/patrols/reports/generate",
        json={"report_type": "daily", "period_key": "2026-12-26", "force": True},
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    report = resp.json()["data"]["report"]
    assert report["report_type"] == "daily" and report["period_key"] == "2026-12-26"
    assert report["status"] == "ok"
    assert report["stats"]["candidates"] == 1
    assert report["stats"]["top_candidates"][0]["ip"] == "45.33.21.61"
    assert report["ai_analysis"]["status"] == "skipped"

    listed = client.get("/api/v1/patrols/reports?type=daily", headers=auth_headers)
    data = listed.json()["data"]
    assert data["type"] == "daily" and len(data["items"]) == 1
    assert data["items"][0]["period_key"] == "2026-12-26"
    assert data["retention"] == {"daily": "30d", "weekly": "4", "monthly": "2"}


def test_payload_keeps_other_runs_and_buckets_unknown_decisions():
    """AI 报文的分项要能与总数自洽，判定只发已知枚举。"""
    stats = {
        "runs": {"total": 5, "ok": 3, "degraded": 1, "other": 1},
        "decisions": {"would_block": 2, "WOULD_BLOCK": 1, "skipped_repeat": 1,
                      "45.33.21.61 已封": 3, "": 9, "skipped_existing": 0},
        "rules": [], "account_rules": [],
    }
    payload = patrol_report.build_payload("daily", "2026-12-26", stats)
    # other 也要发：否则模型看到 total=5 却只有 4 个分项，会推断出错误的失败率
    assert payload["runs"]["other"] == 1
    assert sum(v for k, v in payload["runs"].items() if k != "total") == payload["runs"]["total"]
    # 大小写归一后累加；未知键（可能夹带 IP）归入 other，不出现在报文里
    assert payload["decisions"] == {"would_block": 3, "skipped_repeat": 1, "other": 3}
    assert "45.33.21.61" not in json.dumps(payload, ensure_ascii=False)


def test_scheduled_run_retries_when_ai_was_skipped(client, monkeypatch):
    """AI 当时没配好 → 报告只有统计；配好后的下一次定时应补上研判，而不是被幂等挡住。"""
    db = SessionLocal()
    calls: list[dict] = []
    try:
        period = patrol_report.resolve_period("daily", "2026-12-26")
        run = _add_run(db, period["start"] + timedelta(hours=1), fetched=10, candidates=1)
        db.add(PatrolCandidate(run_id=run.id, ip_value="45.33.21.61", hits=3,
                               severity=3, decision="would_block"))
        db.commit()

        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: False)
        first = patrol_report.generate(db, "daily", "2026-12-26", force=False,
                                       operator="celery")
        db.commit()
        assert first.ai_analysis["status"] == "skipped"

        # 再跑一次仍未配置：不重复调模型，也不报错
        again = patrol_report.generate(db, "daily", "2026-12-26", force=False,
                                       operator="celery")
        db.commit()
        assert again.id == first.id and calls == []

        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_report.ai_client, "model_name", lambda *a, **k: "m")
        monkeypatch.setattr(patrol_report.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(
            patrol_report.ai_guard, "send",
            lambda **kw: calls.append(kw) or AiReply(
                json.dumps({"risk_level": "normal", "summary": "当日巡检正常"}), "ok", ""),
        )
        fixed = patrol_report.generate(db, "daily", "2026-12-26", force=False,
                                       operator="celery")
        db.commit()
        assert fixed.id == first.id and len(calls) == 1
        assert fixed.ai_analysis["status"] == "ok"

        # 这次真出了结论 → 幂等生效，不再调模型
        patrol_report.generate(db, "daily", "2026-12-26", force=False, operator="celery")
        assert len(calls) == 1
    finally:
        db.close()


def test_generate_recovers_from_concurrent_insert(client, monkeypatch):
    """页面连点 / 与定时任务撞车：唯一键冲突后改为更新对方那一行，而不是 500。"""
    db = SessionLocal()
    rival = SessionLocal()
    try:
        monkeypatch.setattr(patrol_report.ai_client, "configured", lambda: False)
        real_build_stats = patrol_report.build_stats

        def racing_build_stats(db_, start, end):
            stats = real_build_stats(db_, start, end)
            # 本次生成期间，另一路请求把同一周期的报告先插了进去
            rival.add(PatrolReport(
                report_type="daily", period_key="2026-12-26",
                period_start=start, period_end=end, status="empty",
                stats={}, ai_analysis={"status": "skipped"}, generated_by="celery",
            ))
            rival.commit()
            return stats

        monkeypatch.setattr(patrol_report, "build_stats", racing_build_stats)
        row = patrol_report.generate(db, "daily", "2026-12-26", force=True,
                                     operator="tester")
        db.commit()
        assert row.generated_by == "tester"
        assert db.query(PatrolReport).filter_by(
            report_type="daily", period_key="2026-12-26").count() == 1
    finally:
        rival.close()
        db.close()


def test_reports_api_read_only_role_cannot_generate(client, auth_headers):
    """只读审计员能看报告，不能触发 AI 生成（inspection:run）。"""
    with SessionLocal() as db:
        if db.query(SystemUser).filter(SystemUser.username == "audit1").first() is None:
            db.add(SystemUser(
                username="audit1", password_hash=hash_password("Audit@123456"),
                role_code="auditor", status=1,
            ))
        db.commit()

    login = client.post("/api/v1/auth/login",
                        json={"username": "audit1", "password": "Audit@123456"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['data']['access_token']}"}

    assert client.get("/api/v1/patrols/reports?type=daily", headers=headers).status_code == 200
    denied = client.post("/api/v1/patrols/reports/generate", headers=headers,
                         json={"report_type": "daily", "period_key": "2026-12-26"})
    assert denied.status_code == 403
    # 未登录同样进不来
    assert client.get("/api/v1/patrols/reports?type=daily").status_code in (401, 403)
