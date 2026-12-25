"""首页大盘 AI 总结：外发边界、解析降级、接口缓存与强制刷新。

重点守三件事：
1. 发给模型的只有大盘聚合指标，不含 IP / 告警标题 / 设备标签等明细；
2. 未配置 / 不外发 / 非 JSON / 调用失败都收敛成状态，不影响大盘；
3. 同一份指标命中缓存不重复调模型；手动 force=1 才重新生成。
"""
from __future__ import annotations

import json

from app.cache import cache
from app.services import dashboard_ai
from app.services.ai.guard import AiReply


def _fake_dashboard() -> dict:
    return {
        "alerts_today": 12, "alerts_total": 340,
        "ioc_active": 8, "ioc_expired": 2, "ioc_rejected": 1,
        "whitelist_count": 5, "device_online": 2, "device_total": 2,
        "task_pending": 1, "task_success": 20, "task_failed": 2, "task_total": 23,
        "kill_switch": False,
        "risk_distribution": {"critical": 1, "high": 4, "medium": 6, "low": 1,
                              "weird-extra": 9},
        "recent_alerts": [{
            "title": "secret-alert-title 45.33.21.61",
            "source_system": "WAF", "raw_payload": "cookie=secret-cookie",
        }],
        "lba_active_users": 7, "lba_devices": 9, "lba_high_risk_users": 1,
        "lba_pending_anomaly": 2, "lba_source": "store",
        "edge_protection": [{
            "source_code": "waf", "label": "secret-edge-label",
            "requests": 120, "src_ips": 9, "source": "store",
        }],
        "ineffective_block": {
            "ips": 2, "records": 3,
            "items": [{"ip": "45.33.21.61", "ban_records": 2, "hits": 5}],
        },
        "patrol_overview": {
            "window_hours": 24, "source": "store",
            "runs": {"total": 10, "ok": 9, "degraded": 1, "failed": 0, "skipped": 0},
            "candidate_hits": 14, "unique_ips": 6, "would_block_ips": 4,
            "would_block_hits": 9, "account_findings": 2,
            "rules_top": [
                {"key": "waf_reject", "name": "WAF 拒绝高频", "count": 6},
                {"key": "high_freq", "name": "高频访问", "count": 3},
            ],
            "latest": {
                "id": 99, "status": "ok", "fetched": 500, "candidate_count": 3,
                "would_block": 2, "duration_ms": 1300,
                "created_at": "2026-12-25T12:00:00Z",
                "streams": [{"name": "WAF", "stream_id": "waf-1"}],
            },
        },
    }


def test_build_payload_only_aggregates():
    payload = dashboard_ai.build_payload(_fake_dashboard())
    blob = json.dumps(payload, ensure_ascii=False)
    for secret in ("45.33.21.61", "secret-alert-title", "secret-cookie",
                   "secret-edge-label", "waf-1", "raw_payload", "recent_alerts"):
        assert secret not in blob

    assert payload["alerts"]["risk_distribution"] == {
        "critical": 1, "high": 4, "medium": 6, "low": 1}
    assert payload["blocklist"] == {"active": 8, "expired": 2, "rejected": 1,
                                    "whitelist_count": 5}
    assert payload["devices"] == {"online": 2, "total": 2}
    assert payload["tasks"]["failed"] == 2
    assert payload["user_behavior"] == {"available": True, "active_users": 7,
                                        "devices": 9, "high_risk_users": 1,
                                        "pending_anomaly": 2}
    assert payload["edge_protection"] == [
        {"source": "waf", "available": True, "requests": 120, "attack_ips": 9}]
    assert payload["ineffective_block"] == {"ips": 2, "records": 3}
    assert payload["patrol"]["rules_top"][0] == {
        "rule": "waf_reject", "name": "WAF 拒绝高频", "count": 6}
    assert payload["patrol"]["latest"] == {
        "status": "ok", "fetched": 500, "candidate_count": 3,
        "would_block": 2, "duration_ms": 1300,
        "created_at": "2026-12-25T12:00:00Z",
    }
    assert payload["kill_switch"] is False


def test_fingerprint_stable_for_same_metrics_and_changes_with_metrics():
    data = _fake_dashboard()
    first = dashboard_ai.fingerprint(data)
    assert first == dashboard_ai.fingerprint(_fake_dashboard())
    changed = _fake_dashboard()
    changed["alerts_today"] = 13
    assert dashboard_ai.fingerprint(changed) != first


def test_analyze_parses_reply_and_writes_guard_arguments(client, monkeypatch):
    captured = {}

    def fake_send(**kwargs):
        captured.update(kwargs)
        return AiReply(json.dumps({
            "risk_level": "suspicious",
            "summary": "通知链路有失败任务，AI 巡检发现可封禁候选。",
            "highlights": [{"label": "任务失败", "detail": "2 个任务失败，需核查设备"}],
            "advice": ["核查失败任务与封禁设备连通性"],
        }, ensure_ascii=False), "ok", "")

    monkeypatch.setattr(dashboard_ai.ai_client, "configured", lambda: True)
    monkeypatch.setattr(dashboard_ai.ai_client, "model_name", lambda *a, **k: "test-model")
    monkeypatch.setattr(dashboard_ai.ai_guard, "current_level", lambda: "summary")
    monkeypatch.setattr(dashboard_ai.ai_guard, "send", fake_send)

    from app.database import SessionLocal
    db = SessionLocal()
    try:
        result = dashboard_ai.analyze(db, _fake_dashboard())
    finally:
        db.close()

    assert result["status"] == "ok" and result["parsed"] is True
    assert result["risk_level"] == "suspicious"
    assert result["summary"].startswith("通知链路")
    assert result["highlights"] == [{"label": "任务失败",
                                     "detail": "2 个任务失败，需核查设备"}]
    assert result["advice"] == ["核查失败任务与封禁设备连通性"]
    assert result["model"] == "test-model"
    assert captured["purpose"] == "dashboard_summary"
    assert captured["fields"] == dashboard_ai.AUDIT_FIELDS
    sent = json.dumps(captured["payload"], ensure_ascii=False)
    assert "45.33.21.61" not in sent and "secret-alert-title" not in sent
    assert "secret-edge-label" not in sent


def test_analyze_skips_and_degrades_on_bad_reply(client, monkeypatch):
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        monkeypatch.setattr(dashboard_ai.ai_client, "configured", lambda: False)
        result = dashboard_ai.analyze(db, _fake_dashboard())
        assert result["status"] == "skipped" and "AI 接入" in result["error"]

        monkeypatch.setattr(dashboard_ai.ai_client, "configured", lambda: True)
        monkeypatch.setattr(dashboard_ai.ai_guard, "current_level", lambda: "none")
        result = dashboard_ai.analyze(db, _fake_dashboard())
        assert result["status"] == "skipped" and "不外发" in result["error"]

        monkeypatch.setattr(dashboard_ai.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(dashboard_ai.ai_client, "model_name", lambda *a, **k: "test-model")
        monkeypatch.setattr(dashboard_ai.ai_guard, "send",
                            lambda **kw: AiReply("模型直接给了文字结论", "ok", ""))
        result = dashboard_ai.analyze(db, _fake_dashboard())
        assert result["status"] == "ok" and result["parsed"] is False
        assert result["text"] == "模型直接给了文字结论"
        assert "不是约定的 JSON" in result["error"]

        monkeypatch.setattr(dashboard_ai.ai_guard, "send",
                            lambda **kw: AiReply(None, "blocked", "出口复检命中：ip"))
        result = dashboard_ai.analyze(db, _fake_dashboard())
        assert result["status"] == "blocked" and "出口复检" in result["error"]
    finally:
        db.close()


def test_ai_summary_endpoint_caches_and_force_refreshes(client, auth_headers, monkeypatch):
    from app.api.v1 import dashboard as dashboard_api

    cache.delete(dashboard_api.AI_SUMMARY_CACHE_KEY)
    fake = _fake_dashboard()
    monkeypatch.setattr(dashboard_api, "_overview", lambda db: dict(fake))
    calls = {"n": 0}

    def fake_analyze(db, data):
        calls["n"] += 1
        return {
            "status": "ok", "parsed": True, "risk_level": "suspicious",
            "summary": f"总结{calls['n']}", "highlights": [], "advice": [],
            "model": "test-model", "level": "summary",
            "created_at": "2026-12-25T12:30:00Z",
        }

    monkeypatch.setattr(dashboard_api.dashboard_ai, "analyze", fake_analyze)
    try:
        first = client.post("/api/v1/dashboard/ai-summary", headers=auth_headers)
        assert first.status_code == 200, first.text
        first_ai = first.json()["data"]["ai_summary"]
        assert first_ai["summary"] == "总结1" and first_ai["cached"] is False
        assert calls["n"] == 1

        second = client.post("/api/v1/dashboard/ai-summary", headers=auth_headers)
        assert second.status_code == 200, second.text
        second_ai = second.json()["data"]["ai_summary"]
        assert second_ai["summary"] == "总结1" and second_ai["cached"] is True
        assert calls["n"] == 1

        forced = client.post("/api/v1/dashboard/ai-summary?force=1", headers=auth_headers)
        assert forced.status_code == 200, forced.text
        forced_ai = forced.json()["data"]["ai_summary"]
        assert forced_ai["summary"] == "总结2" and forced_ai["cached"] is False
        assert calls["n"] == 2
    finally:
        cache.delete(dashboard_api.AI_SUMMARY_CACHE_KEY)


def test_ai_summary_endpoint_requires_auth(client):
    resp = client.post("/api/v1/dashboard/ai-summary")
    assert resp.status_code in (401, 403)
