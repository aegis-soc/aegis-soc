"""AI 外发边界：字段分级、脱敏、出网复检、审计。

这组测试守的是「数据不外泄」这条线，所以断言偏向"什么都没发出去"：
C 档字段一出现就抛错、复检命中就拒发、拒发时网络层一次都不能被调用。
"""
from __future__ import annotations

import pytest

from app.database import SessionLocal
from app.models import AiCallLog
from app.services import ai
from app.services.ai import client as ai_client
from app.services.ai import guard, redact


# ---------------------------------------------------------------- 字段分级

def test_unknown_field_is_dropped():
    """default-deny：没登记进白名单的键一律不发，哪怕看起来无害。"""
    clean, _ = redact.redact_record(
        {"stream": "WAF", "attack_type_extra": "x", "internal_note": "y"})
    assert clean == {"stream": "WAF"}


def test_forbidden_field_raises_instead_of_sending():
    """C 档字段出现在待发结构里属于上游 bug，直接失败而不是悄悄发出去。"""
    with pytest.raises(ValueError):
        redact.redact_record({"stream": "WAF", "payload": "GET / HTTP/1.1"})
    with pytest.raises(ValueError):
        redact.redact_record({"stream": "WAF", "cookie": "JSESSIONID=abc"})


def test_summary_level_keeps_a_tier_only():
    record = {"stream": "WAF", "action": "reject", "severity": 3,
              "rule": "SQLi", "url": "/admin/login.php?u=admin",
              "username": "zhangsan", "domain": "oa.corp.local",
              "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/131"}
    clean, masked = redact.redact_record(record, level="summary")
    assert set(clean) == {"stream", "action", "severity", "rule"}
    assert masked == 0


def test_feature_level_masks_b_tier():
    record = {"stream": "WAF", "url": "/admin/login.php?u=admin&p=123456",
              "username": "zhangsan", "domain": "oa.corp.local",
              "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/131"}
    clean, masked = redact.redact_record(record, level="feature")
    assert clean["url"] == "/admin/login.php?u=***&p=***"
    assert clean["username"].startswith("u_") and len(clean["username"]) == 8
    assert clean["domain"] == "内部域名"
    assert clean["ua"] == {"platform": "windows", "channel": "chrome"}
    assert masked == 4


def test_none_level_sends_nothing():
    clean, masked = redact.redact_record({"stream": "WAF"}, level="none")
    assert clean == {} and masked == 0


def test_full_level_allows_c_tier_fields_as_is():
    """full 档（管理员显式选择，慎重）：C 档字段原样外发，不再抛错/脱敏。"""
    record = {"stream": "WAF", "payload": "GET / HTTP/1.1",
              "cookie": "JSESSIONID=abc", "username": "zhangsan",
              "url": "/admin?token=abc", "raw_log": "..."}
    clean, masked = redact.redact_record(record, level="full")
    assert clean == record and masked == 0


def test_full_level_is_listed_as_a_level():
    assert redact.LEVELS == ("none", "summary", "feature", "full")


# ---------------------------------------------------------------- 脱敏单项

def test_url_templatizes_instance_segments():
    assert redact.mask_url("/user/12345/order") == "/user/{id}/order"
    assert redact.mask_url(
        "/files/550e8400-e29b-41d4-a716-446655440000") == "/files/{uuid}"
    assert redact.mask_url("/static/a1b2c3d4e5f6.js") == "/static/{hash}.js"


def test_url_keeps_shape_drops_values():
    """扫描器判定靠路径形状，参数值对判断没有价值且最容易夹带敏感值。"""
    masked = redact.mask_url("https://x.example.com/.env?token=abc&id=13800138000")
    assert masked == "/.env?token=***&id=***"
    assert "abc" not in masked and "13800138000" not in masked


def test_account_alias_is_stable_and_salt_dependent():
    first = redact.mask_account("zhangsan", "salt-a")
    assert first == redact.mask_account("zhangsan", "salt-a")
    assert first != redact.mask_account("zhangsan", "salt-b")
    assert first != redact.mask_account("lisi", "salt-a")


def test_domain_keeps_public_registrable_only():
    assert redact.mask_domain("a.b.example.com") == "example.com"
    assert redact.mask_domain("oa.corp.local") == "内部域名"
    assert redact.mask_domain("intranet") == "内部域名"


def test_ua_reduces_to_platform_and_channel():
    assert redact.mask_ua(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Lark/8.7") == {
            "platform": "ios", "channel": "feishu"}


# ---------------------------------------------------------------- 出网复检

@pytest.mark.parametrize("text,expected", [
    ("源地址 192.168.1.10 命中", "内网IP"),
    ("目标 10.0.0.0/8 网段过宽", "内网IP"),
    ("联系 ops@corp.com", "邮箱"),
    ("手机 13800138000", "手机号"),
    ("Cookie: JSESSIONID=abc123", "凭据键值"),
    ("token=abcdef", "凭据键值"),
    ("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP", "JWT"),
    ("mysql://root:pass@10.1.1.1:3306/aegis", "连接串"),
])
def test_scan_catches_private_material(text, expected):
    assert expected in redact.scan_sensitive(text)


def test_scan_allows_public_ip_and_plain_numbers():
    """外网攻击源 IP 属公开威胁情报，不能因为"看起来像 IP"就拦掉。"""
    assert redact.scan_sensitive("来源 8.8.8.8 命中 145 次，处置率 82%") == []


def test_scrub_then_scan_passes():
    """巡检摘要会带白名单网段：清洗后必须能通过复检，否则总结永远发不出去。"""
    raw = "白名单 3 条网段过宽：192.168.0.0/16, 10.0.0.0/8；联系人 ops@corp.com"
    assert redact.scan_sensitive(raw)
    clean, hits = redact.scrub_text(raw)
    assert hits == 3
    assert redact.scan_sensitive(clean) == []
    assert "{内网网段}" in clean and "{邮箱}" in clean


# ---------------------------------------------------------------- 统一出口

def _patch_ok(monkeypatch, captured: dict | None = None):
    monkeypatch.setattr(ai_client, "configured", lambda: True)
    monkeypatch.setattr(ai_client, "provider_of", lambda url=None: "ark")

    def fake(messages, **kwargs):
        if captured is not None:
            captured["content"] = messages[0]["content"]
        return "总结完成"

    monkeypatch.setattr(ai_client, "complete", fake)


def _patch_off(monkeypatch):
    monkeypatch.setattr(ai_client, "configured", lambda: False)


def _logs(status: str | None = None) -> list[AiCallLog]:
    with SessionLocal() as db:
        query = db.query(AiCallLog)
        if status:
            query = query.filter(AiCallLog.status == status)
        return query.all()


def test_send_skips_when_level_is_none(client, monkeypatch):
    _patch_ok(monkeypatch)

    with SessionLocal() as db:
        reply = ai.send(db=db, purpose="t", instruction="x", payload={"a": 1},
                        fields=["a"], level="none")

    assert reply.status == "skipped" and reply.text is None
    assert _logs() == []          # 没发就没必要写审计


def test_send_skips_when_not_configured(client, monkeypatch):
    _patch_off(monkeypatch)

    with SessionLocal() as db:
        reply = ai.send(db=db, purpose="t", instruction="x", payload={"a": 1},
                        fields=["a"], level="summary")

    assert reply.status == "skipped"
    assert _logs() == []


def test_send_blocks_sensitive_payload_without_calling_api(client, monkeypatch):
    """复检命中就地拒发：网络层一次都不能被调用。"""
    called = []
    monkeypatch.setattr(ai_client, "configured", lambda: True)
    monkeypatch.setattr(ai_client, "complete",
                        lambda *a, **k: called.append(1) or "不该到这里")

    with SessionLocal() as db:
        reply = ai.send(db=db, purpose="leak_test", instruction="x",
                        payload={"note": "内网 192.168.1.5 在扫描"},
                        fields=["note"], level="summary")

    assert reply.status == "blocked"
    assert called == []
    rows = _logs("blocked")
    assert len(rows) == 1
    assert "内网IP" in (rows[0].sensitive or [])


def test_send_full_level_records_rescan_hits_without_blocking(client, monkeypatch):
    """full 档：出口复检命中只写入审计 sensitive，不拦截，API 仍被调用。"""
    captured: dict = {}
    _patch_ok(monkeypatch, captured)

    with SessionLocal() as db:
        reply = ai.send(db=db, purpose="full_leak", instruction="x",
                        payload={"note": "内网 192.168.1.5 在扫描",
                                 "cookie": "JSESSIONID=abc"},
                        fields=["note"], level="full")

    assert reply.ok and "192.168.1.5" in captured["content"]
    row = _logs("ok")[0]
    assert row.level == "full"
    assert "内网IP" in (row.sensitive or [])
    assert not _logs("blocked")


def test_send_requires_audit_session(client, monkeypatch):
    _patch_ok(monkeypatch)
    with pytest.raises(ValueError):
        ai.send(db=None, purpose="t", instruction="x", payload={"a": 1},
                fields=["a"], level="summary")


def test_send_records_ok_call(client, monkeypatch):
    captured: dict = {}
    _patch_ok(monkeypatch, captured)

    with SessionLocal() as db:
        reply = ai.send(db=db, purpose="inspection_summary",
                        instruction="请总结", payload={"score": 88},
                        fields=["score"], redactions=2, level="summary")

    assert reply.ok and reply.text == "总结完成"
    assert "请总结" in captured["content"] and '"score": 88' in captured["content"]
    row = _logs("ok")[0]
    assert row.purpose == "inspection_summary"
    assert row.fields == ["score"]
    assert row.redactions == 2
    assert row.chars_in > 0 and row.chars_out > 0
    assert row.prompt_hash and row.reply_hash


def test_send_failure_falls_back(client, monkeypatch):
    monkeypatch.setattr(ai_client, "configured", lambda: True)
    monkeypatch.setattr(ai_client, "provider_of", lambda url=None: "ark")
    monkeypatch.setattr(ai_client, "complete",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("HTTP 401")))

    with SessionLocal() as db:
        reply = ai.send(db=db, purpose="t", instruction="x", payload={"a": 1},
                        fields=["a"], level="summary")

    assert reply.status == "failed" and reply.text is None
    assert "HTTP 401" in (_logs("failed")[0].error or "")


def test_recent_calls_masks_nothing_but_reports_fields(client, monkeypatch):
    captured: dict = {}
    _patch_ok(monkeypatch, captured)
    with SessionLocal() as db:
        ai.send(db=db, purpose="p1", instruction="x", payload={"a": 1},
                fields=["score", "metrics"], level="summary")
        rows = guard.recent_calls(db, limit=5)

    assert rows[0]["purpose"] == "p1"
    assert rows[0]["fields"] == ["score", "metrics"]
    assert rows[0]["status"] == "ok"


# ---------------------------------------------------------------- 巡检接入

def test_inspection_summary_survives_whitelist_cidr(client, monkeypatch):
    """「白名单风险」项会带内网网段，接入 AI 后不能因此永久被拦。"""
    from app.services import inspector

    _patch_ok(monkeypatch)
    checks = [{
        "key": "whitelist", "name": "白名单风险", "status": "warn",
        "summary": "3 条白名单网段过宽（小于 /16）：192.168.0.0/16, 10.0.0.0/8",
        "advice": "收敛到具体业务出口网段", "data": {},
    }]
    with SessionLocal() as db:
        text = inspector._llm_summary(checks, 72, {"detection_rate_24h": 0.82}, db)

    assert text == "总结完成"
    row = _logs("ok")[0]
    assert row.purpose == "inspection_summary"
    assert row.redactions >= 2          # 至少两个网段被换成占位符


def test_inspection_summary_without_db_returns_none():
    from app.services import inspector
    assert inspector._llm_summary([], 100, {}, None) is None


# ---------------------------------------------------------------- 只读接口

def test_ai_status_reports_configuration(client, auth_headers, monkeypatch):
    """页面要靠这里解释「为什么总结没有 AI 标签」，所以提示必须能自解释。"""
    _patch_off(monkeypatch)
    payload = client.get("/api/v1/ai/status", headers=auth_headers).json()["data"]

    assert payload["configured"] is False
    assert payload["level"] in payload["levels"]
    assert payload["stats"]["ok"] == 0
    assert payload["last_call"] is None
    assert any("未配置 AI 接口" in note["text"] for note in payload["notes"])
    # 字段范围要能给前端渲染，且不能把 C 档字段名当"可发字段"暴露出去
    assert "rule" in payload["field_scope"]["safe"]
    assert payload["field_scope"]["forbidden_count"] > 0


def test_ai_status_warns_on_full_level(client, auth_headers, monkeypatch):
    from app.runtime import runtime
    monkeypatch.setitem(runtime._values, "ai_external_level", "full")
    payload = client.get("/api/v1/ai/status", headers=auth_headers).json()["data"]

    assert payload["level"] == "full"
    assert any(note["level"] == "error" and "全量" in note["text"]
               for note in payload["notes"])


def test_ai_status_never_leaks_api_key(client, auth_headers):
    payload = client.get("/api/v1/ai/status", headers=auth_headers).json()["data"]
    body = str(payload)
    assert "api_key" not in payload
    assert "sk-" not in body


def test_ai_calls_returns_audit_rows(client, auth_headers, monkeypatch):
    _patch_ok(monkeypatch)
    with SessionLocal() as db:
        ai.send(db=db, purpose="p_ui", instruction="x", payload={"a": 1},
                fields=["score"], level="summary")

    payload = client.get("/api/v1/ai/calls?limit=10", headers=auth_headers).json()["data"]
    assert payload["items"][0]["purpose"] == "p_ui"
    assert payload["items"][0]["fields"] == ["score"]

    status = client.get("/api/v1/ai/status", headers=auth_headers).json()["data"]
    assert status["stats"]["ok"] == 1
    assert status["chars_in"] > 0
    assert status["last_call"]["purpose"] == "p_ui"


def test_ai_calls_requires_auth(client):
    assert client.get("/api/v1/ai/calls").status_code == 401
