"""message 兜底解析：凭据只留在原始报文里时 credential_replay 也能命中。

现场（2027-01-01）：设备没有 authorization / cookie / headers / token 独立列，
请求头原文只落在 message 里。四列全空 → 规则恒不命中。现在四列全空且报文
能解析出凭据时，只读 message 兜底（不写回记录，脱敏样本仍从同一份 message
取），普通描述文本不触发。
"""
from __future__ import annotations

import base64
import json

from app.database import SessionLocal, utcnow
from app.models import PatrolCandidate
from app.services import patrol
from tests.test_patrol import (FakeClient, THREE_STREAMS, graylog_message,
                               patch_settings)


def _basic() -> str:
    return base64.b64encode(b"svc:pass").decode()


def _packet() -> str:
    return ("POST /api/login HTTP/1.1\r\n"
            "Host: oa.example.com\r\n"
            f"Authorization: Basic {_basic()}\r\n"
            "Cookie: sessionid=abcdef123456; theme=dark\r\n")


def test_message_fallback_detects_and_keeps_sample(client, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    payloads = {"waf-1": [
        graylog_message(f"fb{i}", "45.33.92.1", action="reject", severity=2,
                        extra={"url": "/api/login", "message": _packet()})
        for i in range(3)
    ]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        assert run.status == "ok"
        row = (db.query(PatrolCandidate)
               .filter(PatrolCandidate.run_id == run.id).one())
    assert row.severity == 5
    rule = next(r for r in row.rules if r["key"] == "credential_replay")
    assert rule["count"] == 3
    scan = run.summary["scan"]
    assert scan["blocked_alert"] == 3 and scan["with_credential"] == 3
    dumped = json.dumps({"rules": row.rules, "samples": row.samples,
                         "cred": row.credential_samples}, ensure_ascii=False)
    assert _basic() not in dumped, "报文里的凭据原文不得落库"
    assert row.credential_samples, "兜底不能消费 message，样本必须照常落库"
    assert any("Authorization" in (s.get("text") or "")
               for s in row.credential_samples)


def test_plain_message_is_not_treated_as_credentials():
    scan = patrol.empty_scan_stat()
    records = [{"_stream": "WAF", "src_ip": "45.33.92.2", "action": "reject",
                "severity": 3, "rule_name": "generic", "url": "/api/order",
                "uri_query": "", "message": "sql-injection from 45.33.92.2"}]
    patrol.build_candidates(records, utcnow(), scan=scan)
    assert scan["blocked_alert"] == 1
    assert scan["with_credential"] == 0
