"""凭据盗用专属 AI 复核：报文脱敏、样本采集、复核服务与 API。

硬约束贯穿全部用例：**凭据值不落库、不外发**——报文样本在采集阶段即脱敏
（credential_probe.mask_packet + redact.scrub_text），出口复检仍命中的样本
直接丢弃；复核结论只标注，不改候选严重度与封禁判定。
"""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest

from app.database import SessionLocal, utcnow
from app.models import PatrolCandidate, PatrolRun
from app.services import credential_probe, patrol, patrol_credential_ai as pcai
from app.services.ai import redact
from app.services.ai.guard import AiReply

SECRET_BASIC = "dXNlcjpwYXNz"
SECRET_TOKEN = "tok_9f8e7d6c5b4a3210fedcba"
SECRET_COOKIE = "ABCDEF1234567890abcdef"
SECRET_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
SECRET_DIGEST = "6629fae49393a05397450978507c4ef1"

RAW_PACKET = (
    "GET /portal/home HTTP/1.1\r\nHost: sso.corp.example\r\n"
    f"Authorization: Basic {SECRET_BASIC}\r\n"
    f"Cookie: JSESSIONID={SECRET_COOKIE}; _ga=GA1.2.3\r\n"
    "User-Agent: Mozilla/5.0\r\nX-Forwarded-For: 10.1.2.3"
)


def _assert_no_secret(text: str) -> None:
    for secret in (SECRET_BASIC, SECRET_TOKEN, SECRET_COOKIE, SECRET_JWT, SECRET_DIGEST):
        assert secret not in text


def _clean(text: str) -> str:
    masked, _ = credential_probe.mask_packet(text)
    scrubbed, _ = redact.scrub_text(masked)
    return scrubbed


# ---------------------------------------------------------------- 报文脱敏
def test_mask_packet_basic_header_keeps_carrier():
    out = _clean(RAW_PACKET)
    _assert_no_secret(out)
    assert "Authorization[Basic 已脱敏]" in out
    assert "Cookie[JSESSIONID 已脱敏" in out
    assert "_ga=GA1.2.3" in out                 # 分析类 Cookie 原样保留
    assert "/portal/home" in out                # 上下文保留
    assert redact.scan_sensitive(out) == []     # 出口复检可通过


def test_mask_packet_bearer_jwt():
    out = _clean(f"Authorization: Bearer {SECRET_JWT}\r\nHost: a")
    _assert_no_secret(out)
    assert "Authorization[Bearer 已脱敏]" in out
    assert redact.scan_sensitive(out) == []


def test_mask_packet_digest_masks_whole_value():
    """Digest 的 username=/response= 都是认证材料，按空白截断会漏 response。"""
    raw = (f'Authorization: Digest username="admin", realm="x", '
           f'response="{SECRET_DIGEST}"\r\nHost: a')
    out = _clean(raw)
    _assert_no_secret(out)
    assert "admin" not in out
    assert "Authorization[Digest 已脱敏]" in out
    assert redact.scan_sensitive(out) == []


def test_mask_packet_json_flattened_keeps_context():
    raw = json.dumps({
        "url": "/api/order", "authorization": f"Basic {SECRET_BASIC}",
        "cookie": f"PHPSESSID={SECRET_COOKIE}; theme=dark",
        "action": "block", "rule": "禁止外网", "src": "10.1.2.3",
    }, ensure_ascii=False)
    out = _clean(raw)
    _assert_no_secret(out)
    assert "/api/order" in out and "禁止外网" in out and "block" in out
    assert "theme=dark" in out
    assert redact.scan_sensitive(out) == []


def test_mask_packet_token_param_and_header():
    raw = f"url=/login?token={SECRET_TOKEN}&user=bob X-Auth-Token: {SECRET_TOKEN}"
    out = _clean(raw)
    _assert_no_secret(out)
    assert "user=bob" in out                    # 非凭据参数保留
    assert redact.scan_sensitive(out) == []


def test_mask_packet_empty_input():
    assert credential_probe.mask_packet("") == ("", 0)
    assert credential_probe.mask_packet(None) == ("", 0)
    assert credential_probe.mask_packet("-") == ("", 0)


def test_mask_packet_truncates_to_limit():
    out, _ = credential_probe.mask_packet("x" * 10000)
    assert len(out) <= credential_probe.PACKET_MAX


# ---------------------------------------------------------------- 样本采集
def _run_with_message(monkeypatch, packets: list[str], ip="45.33.92.7"):
    from tests.test_patrol import (THREE_STREAMS, FakeClient, graylog_message,
                                   patch_settings)
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    # 契约凭据列触发规则判定；message 列提供报文样本（两者职责分开：
    # 规则只读契约列，报文只作复核上下文，不参与判定）。
    payloads = {"waf-1": [
        graylog_message(f"m{i}", ip, action="reject", severity=2,
                        extra={"url": "/portal/home",
                               "authorization": f"Basic {SECRET_BASIC}",
                               "message": raw})
        for i, raw in enumerate(packets)]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        rows = db.query(PatrolCandidate).filter(PatrolCandidate.run_id == run.id).all()
        return run, rows


def test_capture_stores_masked_samples(client, monkeypatch):
    run, rows = _run_with_message(monkeypatch, [RAW_PACKET])
    assert run.status == "ok" and len(rows) == 1
    row = rows[0]
    assert row.severity == 5                    # 规则照常判严重
    samples = row.credential_samples
    assert isinstance(samples, list) and len(samples) == 1
    sample = samples[0]
    assert set(sample) == {"message_id", "ts", "stream", "text", "cred"}
    assert sample["message_id"] == "m0" and sample["stream"] == "WAF"
    _assert_no_secret(sample["text"])
    assert "Authorization[Basic 已脱敏]" in sample["text"]
    assert "10.1.2.3" not in sample["text"]     # 内网 IP 已换占位符
    assert redact.scan_sensitive(sample["text"]) == []


def test_capture_caps_at_three_samples(client, monkeypatch):
    _, rows = _run_with_message(monkeypatch, [RAW_PACKET] * 5)
    assert len(rows) == 1
    assert len(rows[0].credential_samples) == 3


def test_capture_without_message_column_still_hits(client, monkeypatch):
    """设备没给 message 列：规则照常判，只是没有报文样本（复核会跳过）。"""
    from tests.test_patrol import (THREE_STREAMS, FakeClient, graylog_message,
                                   patch_settings)
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    payloads = {"waf-1": [graylog_message(
        "n0", "45.33.92.8", action="reject", severity=2,
        extra={"url": "/x", "authorization": f"Basic {SECRET_BASIC}"})]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        row = db.query(PatrolCandidate).filter(PatrolCandidate.run_id == run.id).one()
        assert row.severity == 5
        # graylog_message 自带一条无凭据的默认 message，样本可存但无凭据原文；
        # 关键断言：落库内容不含凭据值
        for sample in row.credential_samples or []:
            _assert_no_secret(sample["text"])


def test_request_fields_message_only_for_alert_with_rule_enabled():
    stream = {"name": "WAF", "log_nature": "alert", "required_fields": ["ts", "src_ip"],
              "optional_fields": ["url"], "field_mapping": {}}
    out = patrol._request_fields(stream, extra=["message"])
    assert "message" in out and "timestamp" in out
    assert out.index("message") < out.index("url")   # 功能列排在复核字段前
    # 不传 extra 时不请求 message
    assert "message" not in patrol._request_fields(stream)


def test_build_search_arguments_message_conditional(monkeypatch):
    from tests.test_patrol import FakeClient, patch_settings
    patch_settings(monkeypatch)
    schema = {"properties": {k: {"type": "string"} for k in
                             ("stream_id", "query", "from", "to", "limit", "fields")}}
    cfg = patrol.load_config()
    alert = {"name": "WAF", "stream_id": "waf-1", "log_nature": "alert"}
    access = {"name": "ZTNA", "stream_id": "ztna-1", "log_nature": "access"}
    start, end = utcnow() - timedelta(minutes=5), utcnow()
    args = patrol.build_search_arguments(FakeClient(), alert, start, end, 100,
                                         cfg=cfg, schema=schema)
    assert "message" in args["fields"]
    args = patrol.build_search_arguments(FakeClient(), access, start, end, 100,
                                         cfg=cfg, schema=schema)
    assert "message" not in args["fields"]
    off = replace(cfg, thresholds={**cfg.thresholds,
                                   "credential_replay": {**cfg.thresholds["credential_replay"],
                                                         "enabled": 0}})
    args = patrol.build_search_arguments(FakeClient(), alert, start, end, 100,
                                         cfg=off, schema=schema)
    assert "message" not in args["fields"]


# ---------------------------------------------------------------- 复核服务
def _make_run_with_candidate(db, samples=None, ip="45.33.92.9"):
    run = PatrolRun(
        trigger="manual", mode="dry-run", status="ok",
        window_start=utcnow() - timedelta(minutes=5), window_end=utcnow(),
        fetched=3, candidate_count=1, summary={},
    )
    db.add(run)
    db.flush()
    db.add(PatrolCandidate(
        run_id=run.id, ip_value=ip, streams="WAF", hits=3, severity=5,
        rules=[{"key": "credential_replay", "name": "凭据盗用攻击", "count": 3}],
        decision="would_block",
        credential_samples=samples if samples is not None else [
            {"message_id": "m0", "ts": "2027-01-01T00:00:00", "stream": "WAF",
             "text": _clean(RAW_PACKET)}],
    ))
    db.commit()
    return run


def _enable(monkeypatch, level="summary"):
    monkeypatch.setattr(pcai.runtime, "ai_credential_review", True, raising=False)
    monkeypatch.setattr(pcai.ai_client, "configured", lambda: True)
    monkeypatch.setattr(pcai.ai_client, "model_name", lambda *a, **k: "test-model")
    monkeypatch.setattr(pcai.ai_guard, "current_level", lambda: level)


def test_enabled_requires_toggle_and_config(monkeypatch):
    monkeypatch.setattr(pcai.runtime, "ai_credential_review", False, raising=False)
    monkeypatch.setattr(pcai.ai_client, "configured", lambda: True)
    monkeypatch.setattr(pcai.ai_guard, "current_level", lambda: "summary")
    assert pcai.enabled() is False
    monkeypatch.setattr(pcai.runtime, "ai_credential_review", True, raising=False)
    assert pcai.enabled() is True
    monkeypatch.setattr(pcai.ai_guard, "current_level", lambda: "none")
    assert pcai.enabled() is False


def test_review_skips_when_toggle_off(client, monkeypatch):
    monkeypatch.setattr(pcai.runtime, "ai_credential_review", False, raising=False)
    monkeypatch.setattr(pcai.ai_client, "configured", lambda: True)
    with SessionLocal() as db:
        run = _make_run_with_candidate(db)
        result = pcai.review_run(db, run)
        assert result["status"] == "skipped"
        assert "未开启" in result["reason"]


def test_review_skips_without_candidates(client, monkeypatch):
    _enable(monkeypatch)
    with SessionLocal() as db:
        run = _make_run_with_candidate(db, samples=[])
        result = pcai.review_run(db, run)
        assert result["status"] == "skipped"


def test_review_skip_reason_reports_counts(client, monkeypatch):
    """跳过文案要能区分「没命中凭据规则」和「命中了但没留下样本」：
    带候选总数 / 凭据盗用命中数 / 留下样本条数 / AI 分析条数。"""
    _enable(monkeypatch)
    with SessionLocal() as db:
        run = _make_run_with_candidate(db, samples=[])
        db.add(PatrolCandidate(
            run_id=run.id, ip_value="45.33.92.10", streams="WAF",
            hits=20, severity=3,
            rules=[{"key": "waf_reject", "name": "WAF 高频拦截", "count": 20}],
            decision="would_block",
        ))
        db.commit()
        result = pcai.review_run(db, run)
        assert result["status"] == "skipped"
        msg = result["reason"]
        assert "候选 2 个" in msg
        assert "其中凭据盗用命中 1 个" in msg
        assert "留下样本 0 条" in msg
        assert "AI 分析 0 条" in msg
        assert result["candidates_total"] == 2
        assert result["credential_hits"] == 1
        assert result["sample_packets"] == 0
        assert result["ai_analyzed"] == 0


def test_build_payload_no_ip_and_capped_packets(client):
    with SessionLocal() as db:
        run = _make_run_with_candidate(db, samples=[
            {"message_id": f"m{i}", "ts": "", "stream": "WAF",
             "text": _clean(RAW_PACKET)} for i in range(5)])
        rows = pcai._credential_rows(db, run)
        payload = pcai.build_payload(run, rows)
        assert payload["candidates"][0]["key"] == "c1"
        assert len(payload["candidates"][0]["packets"]) == 3
        sent = json.dumps(payload, ensure_ascii=False)
        assert "45.33.92.9" not in sent         # 外发只有 c 编号
        _assert_no_secret(sent)
        assert redact.scan_sensitive(sent) == []


def test_review_parses_verdicts_and_backfills_ip(client, monkeypatch):
    _enable(monkeypatch)
    captured = {}

    def fake_send(**kw):
        captured.update(kw)
        return AiReply(json.dumps({
            "summary": "1 个候选为访问控制误拦",
            "findings": [{"candidate": "c1", "verdict": "误报",
                          "category": "access_control", "confidence": 85,
                          "reason": "策略名为禁止外网，请求为正常门户页",
                          "advice": "排除条件：rule 包含 禁止外网"}],
        }, ensure_ascii=False), "ok", "")

    monkeypatch.setattr(pcai.ai_guard, "send", fake_send)
    with SessionLocal() as db:
        run = _make_run_with_candidate(db)
        result = pcai.review_run(db, run, trigger="manual")
        assert result["status"] == "ok" and result["parsed"] is True
        assert result["ai_analyzed"] == 1 and result["candidates_total"] == 1
        finding = result["findings"][0]
        assert finding["verdict"] == "false_positive"   # 中文别名归一
        assert finding["confidence"] == 0.85            # 百分制归一
        assert finding["ip"] == "45.33.92.9"            # 页面回填，外发不含
        assert captured["purpose"] == "patrol_credential"
        _assert_no_secret(json.dumps(captured["payload"], ensure_ascii=False))
        # 只标注不处置：候选严重度与判定不变
        row = db.query(PatrolCandidate).filter(PatrolCandidate.run_id == run.id).one()
        assert row.severity == 5 and row.decision == "would_block"


def test_review_keeps_raw_text_when_not_json(client, monkeypatch):
    _enable(monkeypatch)
    monkeypatch.setattr(pcai.ai_guard, "send",
                        lambda **kw: AiReply("这是访问控制误拦", "ok", ""))
    with SessionLocal() as db:
        run = _make_run_with_candidate(db)
        result = pcai.review_run(db, run)
        assert result["status"] == "ok" and result["parsed"] is False
        assert result["text"] == "这是访问控制误拦"


def test_review_blocked_reply_is_status(client, monkeypatch):
    _enable(monkeypatch)
    monkeypatch.setattr(pcai.ai_guard, "send",
                        lambda **kw: AiReply(None, "blocked", "出口复检命中：凭据键值"))
    with SessionLocal() as db:
        run = _make_run_with_candidate(db)
        result = pcai.review_run(db, run)
        assert result["status"] == "blocked"


def test_should_review_gating(client, monkeypatch):
    _enable(monkeypatch)
    with SessionLocal() as db:
        run = _make_run_with_candidate(db)
        assert pcai.should_review(db, run) is True
        monkeypatch.setattr(pcai.runtime, "ai_credential_review", False, raising=False)
        assert pcai.should_review(db, run) is False


def test_run_patrol_auto_review_when_enabled(client, monkeypatch):
    _enable(monkeypatch)
    monkeypatch.setattr(pcai.ai_guard, "send", lambda **kw: AiReply(json.dumps({
        "summary": "误报", "findings": [
            {"candidate": "c1", "verdict": "false_positive", "confidence": 0.9,
             "reason": "访问控制", "advice": ""}],
    }, ensure_ascii=False), "ok", ""))
    run, rows = _run_with_message(monkeypatch, [RAW_PACKET])
    assert run.credential_ai and run.credential_ai["status"] == "ok"
    assert run.credential_ai["findings"][0]["ip"] == rows[0].ip_value
    # 复核结论不改候选
    assert rows[0].severity == 5 and rows[0].decision == "would_block"


def test_run_patrol_no_review_when_toggle_off(client, monkeypatch):
    monkeypatch.setattr(pcai.runtime, "ai_credential_review", False, raising=False)
    run, _ = _run_with_message(monkeypatch, [RAW_PACKET])
    assert run.credential_ai is None


# ---------------------------------------------------------------- API
def test_credential_ai_endpoint_updates_run(client, auth_headers, monkeypatch):
    with SessionLocal() as db:
        run = _make_run_with_candidate(db)
        run_id = run.id
    monkeypatch.setattr(pcai, "review_run", lambda db, run, trigger="auto": {
        "status": "ok", "parsed": True, "summary": "复核完成",
        "findings": [{"candidate": "c1", "ip": "45.33.92.9",
                      "verdict": "false_positive", "confidence": 0.9,
                      "reason": "访问控制", "advice": ""}],
        "model": "test-model", "level": "summary",
        "created_at": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "trigger": trigger, "candidates_total": 1,
    })
    resp = client.post(f"/api/v1/patrols/{run_id}/credential-ai", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]["credential_ai"]
    assert data["status"] == "ok" and data["summary"] == "复核完成"
    detail = client.get(f"/api/v1/patrols/{run_id}", headers=auth_headers).json()["data"]
    assert detail["credential_ai"]["summary"] == "复核完成"
    assert detail["candidates"][0]["credential_samples"]
    listed = client.get("/api/v1/patrols", headers=auth_headers).json()["data"]["items"]
    row = next(i for i in listed if i["id"] == run_id)
    assert row["credential_ai"]["summary"] == "复核完成"


def test_credential_ai_endpoint_404(client, auth_headers):
    resp = client.post("/api/v1/patrols/999999/credential-ai", headers=auth_headers)
    assert resp.status_code == 404


# ------------------------------------------------ 凭据画像（服务端解码，不含原文）
def _b64(raw: bytes) -> str:
    import base64
    return base64.b64encode(raw).decode()


def _jwt_raw(header: dict, payload: dict, sig: str = "sig_part_123456") -> str:
    import base64

    def seg(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{seg(header)}.{seg(payload)}.{sig}"


def test_profile_fields_decodes_without_leaking_values():
    admin_basic = _b64(b"admin:admin123")
    expired_jwt = _jwt_raw({"alg": "HS256"},
                           {"sub": "u1001", "preferred_username": "alice",
                            "exp": 1600000000})
    prof = credential_probe.profile_fields({
        "authorization": f"Basic {admin_basic}",
        "cookie": "JSESSIONID=ABCDEF1234567890abcdef1234567890; _ga=GA1.2.3",
        "headers": "X-Auth-Token: " + expired_jwt + "\nUser-Agent: curl/8.0",
        "query": "token=changeme", "url": "/portal/home",
    })
    by_kind = {p["kind"]: p for p in prof}
    basic = by_kind["authorization_basic"]
    assert basic["decodable"] is True and basic["has_colon"] is True
    assert basic["user_common"] is True and basic["pass_weak"] is True
    assert basic["user_len"] == 5 and basic["pass_len"] == 8
    jwt = by_kind["token_header"]
    assert jwt["alg"] == "HS256" and jwt["expiry"] == "expired"
    assert "sub" in jwt["claims"] and jwt["has_identity"] is True
    cookie = by_kind["session_cookie"]
    assert cookie["format"] == "hex32"
    assert cookie["auto_generated_session"] is True
    assert by_kind["token_param"]["placeholder"] is True
    blob = json.dumps(prof, ensure_ascii=False)
    for secret in (admin_basic, "admin123", "alice", "u1001",
                   "ABCDEF1234567890", "_ga=GA1.2.3"):
        assert secret not in blob
    assert redact.scan_sensitive(blob) == []


def test_profile_fields_alg_none_and_placeholder():
    none_jwt = _jwt_raw({"alg": "none"}, {"sub": "x"}, sig="")
    prof = credential_probe.profile_fields({
        "authorization": "Bearer " + none_jwt,
        "token": "undefined",
    })
    bearer = prof[0]
    assert bearer["kind"] == "authorization_bearer"
    assert bearer["token_type"] == "jwt"
    assert bearer["alg_none"] is True and bearer["signed"] is False
    field = prof[1]
    assert field["kind"] == "token_field" and field["placeholder"] is True


def test_profile_fields_garbage_basic_and_empty():
    # 截断/乱码的 Basic：能解出字节但无冒号，不判「默认账号」也不报错
    prof = credential_probe.profile_fields(
        {"authorization": "Basic " + _b64(b"not-a-userpass")})
    assert prof[0]["decodable"] is True and prof[0]["has_colon"] is False
    assert "user_common" not in prof[0]
    assert credential_probe.profile_fields({}) == []
    assert credential_probe.profile_fields({"cookie": "_ga=GA1.2.3; theme=dark"}) == []


def test_profile_fields_marks_empty_basic_credentials():
    """``Proxy-Authorization: Basic Og==`` 解出的是 ``:``（空账号+空口令）：
    画像明确标 empty_credentials，而不是让模型对着 user_len=0 自己猜。"""
    raw = ("GET /admin HTTP/1.1\r\nHost: x\r\n"
           "Proxy-Authorization: Basic Og==\r\nUser-Agent: curl/8.0")
    prof = credential_probe.profile_fields({"headers": raw})
    item = prof[0]
    assert item["carrier"] == "Proxy-Authorization"
    assert item["kind"] == "authorization_basic"
    assert item["decodable"] is True and item["has_colon"] is True
    assert item["empty_credentials"] is True
    assert item["user_len"] == 0 and item["pass_len"] == 0
    # 有真实账号口令（哪怕是默认口令）不算空凭据
    normal = credential_probe.profile_fields(
        {"authorization": "Basic " + _b64(b"admin:admin123")})
    assert normal[0]["empty_credentials"] is False
    # 空凭据仍属凭据载体：规则照常命中、报文照常脱敏（结论交给复核判误报）
    hits = credential_probe.scan({"headers": raw})
    assert [h.kind for h in hits] == ["authorization_basic"]
    assert "Basic 已脱敏" in credential_probe.mask_packet(raw)[0]
    # 复核指令明确要求模型认得这种「没带凭据」的载体
    assert "empty_credentials" in pcai.INSTRUCTION


def test_run_patrol_attaches_cred_profile_and_payload_carries_it(client, monkeypatch):
    """采集样本带 cred 画像（覆盖独立列 + 报文里出现的凭据），复核 payload 原样
    下发；整份 payload 仍通过出口复检且不含凭据原文。"""
    run, rows = _run_with_message(monkeypatch, [RAW_PACKET])
    sample = rows[0].credential_samples[0]
    prof = sample["cred"]
    kinds = {p["kind"] for p in prof}
    assert kinds == {"authorization_basic", "session_cookie"}
    cookie = next(p for p in prof if p["kind"] == "session_cookie")
    assert cookie["auto_generated_session"] is True
    payload = pcai.build_payload(run, [rows[0]])
    packet = payload["candidates"][0]["packets"][0]
    assert packet["cred"] == prof
    blob = json.dumps(payload, ensure_ascii=False)
    _assert_no_secret(blob)
    assert redact.scan_sensitive(blob) == []