"""巡检通知：告警落库 + 飞书卡片，且失败不能影响判定结果。

关注三件事：
1. 只通知「真的要处置」的候选（白名单/重复命中不占告警页）；
2. 卡片与告警里带规则与证据，人不用回 Graylog 就能判；
3. 飞书挂了，告警照样写、run 照样成功。
"""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest

from app.database import SessionLocal, utcnow
from app.models import AlertEvent, PatrolRun
from app.services import patrol, patrol_notify


class _Resp:
    def __init__(self, status_code: int = 200, text: str = '{"code":0}'):
        self.status_code = status_code
        self.text = text


def _candidate(ip: str = "203.0.113.7", *, decision: str = "would_block",
               severity: int = 4, hits: int = 30) -> "patrol.Candidate":
    candidate = patrol.Candidate(ip=ip, hits=hits, severity=severity)
    candidate.streams.add("WAF")
    candidate.add_rule("waf_reject")
    candidate.rule_counts["waf_reject"] = 9
    candidate.note("waf_reject", "9 次 REJECT · /admin/login")
    candidate.decision = decision
    candidate.decision_reason = "通过全部闸门，dry-run 未下发"
    return candidate


def _cfg(**notify):
    base = {"enabled": True, "feishu_url": "", "min_would_block": 1, "max_items": 10}
    base.update(notify)
    return replace(patrol.load_config(None), notify=base)


def test_candidates_payload_skips_non_actionable():
    kept = _candidate("203.0.113.1")
    skipped = _candidate("203.0.113.2", decision="skipped_whitelist")
    items = patrol_notify.candidates_payload([skipped, kept])
    assert [i["ip"] for i in items] == ["203.0.113.1"]
    assert items[0]["rules"][0]["threshold"]
    assert items[0]["rules"][0]["evidence"] == ["9 次 REJECT · /admin/login"]


def test_candidates_payload_caps_items_and_evidence():
    candidates = [_candidate(f"203.0.113.{i}") for i in range(1, 6)]
    items = patrol_notify.candidates_payload(candidates, max_items=2)
    assert len(items) == 2
    for item in items:
        for rule in item["rules"]:
            assert len(rule["evidence"]) <= patrol_notify.MAX_EVIDENCE_PER_RULE


def test_card_has_ip_rule_and_evidence():
    items = patrol_notify.candidates_payload([_candidate()])
    now = utcnow()
    card = patrol_notify.build_card(items, 1, 42, now - timedelta(minutes=5), now)
    body = json.dumps(card, ensure_ascii=False)
    assert "203.0.113.7" in body
    assert "WAF 拒绝高频" in body
    assert "/admin/login" in body
    assert "#42" in body


def test_send_feishu_recognises_both_response_shapes(monkeypatch):
    monkeypatch.setattr(patrol_notify.requests, "post",
                        lambda *a, **k: _Resp(200, '{"StatusCode":0,"StatusMessage":"success"}'))
    assert patrol_notify.send_feishu("https://example.test/hook", {})[0] is True
    monkeypatch.setattr(patrol_notify.requests, "post",
                        lambda *a, **k: _Resp(200, '{"code":19021,"msg":"sign match fail"}'))
    ok, detail = patrol_notify.send_feishu("https://example.test/hook", {})
    assert ok is False and "19021" in detail


def test_send_feishu_never_raises(monkeypatch):
    def boom(*args, **kwargs):
        raise patrol_notify.requests.RequestException("timeout")
    monkeypatch.setattr(patrol_notify.requests, "post", boom)
    ok, detail = patrol_notify.send_feishu("https://example.test/hook", {})
    assert ok is False and "timeout" in detail


def test_notify_writes_alert_with_evidence(client):
    db = SessionLocal()
    try:
        run = PatrolRun(id=777, trigger="manual", mode="dry-run", status="ok",
                        window_start=utcnow() - timedelta(minutes=5), window_end=utcnow())
        info = patrol._notify_run(db, run, [_candidate()], _cfg(),
                                  run.window_start, run.window_end)
        db.commit()
        assert info["written"] is True
        row = db.query(AlertEvent).filter(AlertEvent.alert_id == "patrol-777").one()
        assert row.source_system == "patrol"
        assert row.ioc_candidates == []
        payload = json.loads(row.raw_payload)
        assert payload["items"][0]["ip"] == "203.0.113.7"
        assert payload["items"][0]["rules"][0]["evidence"]
    finally:
        db.close()


def test_notify_respects_threshold(client):
    db = SessionLocal()
    try:
        run = PatrolRun(id=778, trigger="manual", mode="dry-run", status="ok",
                        window_start=utcnow(), window_end=utcnow())
        info = patrol._notify_run(db, run, [_candidate()],
                                  _cfg(min_would_block=5),
                                  run.window_start, run.window_end)
        db.commit()
        assert info["written"] is False
        assert "阈值" in info["skipped"]
        assert db.query(AlertEvent).count() == 0
    finally:
        db.close()


def test_feishu_failure_keeps_alert(client, monkeypatch):
    def boom(*args, **kwargs):
        raise patrol_notify.requests.RequestException("connection refused")
    monkeypatch.setattr(patrol_notify.requests, "post", boom)
    db = SessionLocal()
    try:
        run = PatrolRun(id=779, trigger="manual", mode="dry-run", status="ok",
                        window_start=utcnow(), window_end=utcnow())
        info = patrol._notify_run(db, run, [_candidate()],
                                  _cfg(feishu_url="https://example.test/hook"),
                                  run.window_start, run.window_end)
        db.commit()
        assert info["written"] is True, "飞书失败不影响告警落库"
        assert info["sent"] is False
        assert "connection refused" in info["error"]
    finally:
        db.close()


def test_notify_disabled_by_default():
    assert patrol.load_config(None).notify["enabled"] is False


@pytest.mark.parametrize("severity,risk", [(5, "critical"), (4, "high"),
                                           (3, "medium"), (2, "low"), (0, "low")])
def test_risk_mapping(severity, risk):
    assert patrol_notify.risk_level(severity) == risk


class _Client:
    """只回一条 WAF 日志的假 MCP：用真实链路跑 run_patrol，验证通知接线。"""

    def __init__(self, messages):
        self.messages = messages

    def call_tool(self, name, arguments=None):
        return {"messages": self.messages}


def _payload_message(ip: str) -> dict:
    return {"message": {
        "_id": "m-1", "timestamp": utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "source": ip, "message": "waf reject",
        "fields": {"src_ip": ip, "waf_action": "REJECT", "severity": 4,
                   "rule_name": "SQL Injection", "r_url": "/item",
                   "uri_query": "id=1 union select 1,2"},
    }}


def test_run_patrol_wires_notify_end_to_end(client, monkeypatch):
    """一轮真实 run_patrol：候选 → 告警落库 → summary.notify 可见。"""
    db = SessionLocal()
    try:
        streams = [{
            "name": "WAF", "label": "WAF", "stream_id": "waf-1", "query": "",
            "source_code": "waf", "enabled": True, "log_nature": "alert",
            "field_mapping": {"action": "waf_action", "url": "r_url"},
        }]
        cfg = replace(patrol.load_config(db), url="http://mcp.test/mcp", token="t",
                      streams=streams, notify={"enabled": True, "feishu_url": "",
                                               "min_would_block": 1, "max_items": 5})
        run = patrol.run_patrol(db, client=_Client([_payload_message("42.58.32.75")]),
                                cfg=cfg, trigger="manual")
        db.commit()
        assert run.status in {"ok", "degraded"}
        assert run.would_block >= 1
        info = (run.summary or {}).get("notify") or {}
        assert info.get("written") is True
        row = db.query(AlertEvent).filter(AlertEvent.alert_id == f"patrol-{run.id}").one()
        payload = json.loads(row.raw_payload)
        keys = {r["key"] for r in payload["items"][0]["rules"]}
        assert "web_attack_payload" in keys
        assert payload["items"][0]["rules"]
    finally:
        db.close()
