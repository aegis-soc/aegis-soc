"""凭据盗用攻击（credential_replay）：已拦截的告警日志里还带着身份凭据。

用户诉求（2026-12-30）：WAF / 态势感知等告警类产品，**拦截**的日志里若带有
``Authorization: Basic`` 等凭据、token 或 Cookie，应升级为**严重告警**——
那代表黑客拿着盗来的凭据在继续攻击，处置不只是封 IP，还要吊销凭据。

这里锁四件事：
- 特征认得出来（Authorization 各方案 / JWT / 会话 Cookie / 令牌头与参数），
  且正常业务噪音（分析类 Cookie、Set-Cookie、CSRF、口令参数）不会命中；
- 规则只在「告警类 + 已拦截」上生效，访问类与放行/仅记录不计；
- 命中后严重度提升到 5（严重），且提升发生在**留痕之前**（跨窗补建同档）；
- **凭据原文绝不外泄**：证据、样本、落库结构、通知卡片、AI 外发（含 full 档）
  里都只有载体名 + 类型 + ``***``。
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.database import utcnow
from app.services import credential_probe as cp
from app.services import patrol, patrol_ai, patrol_notify, patrol_settings
from app.services.ai import redact

# 测试用凭据原文：任何一处输出里出现它们都算泄露
SECRET_BASIC = "dXNlcjpwYXNz"                     # user:pass 的 base64
SECRET_TOKEN = "tok_9f8e7d6c5b4a3210fedcba"
SECRET_COOKIE = "ABCDEF1234567890abcdef"
SECRET_JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
              "dozjgNryP4J3jVmNHl0w5N")
SECRETS = (SECRET_BASIC, SECRET_TOKEN, SECRET_COOKIE, SECRET_JWT,
           "user:pass", "Passw0rd!123")


def _record(ip: str, *, stream: str = "WAF", action: str = "reject",
            severity: int = 3, url: str = "/api/order", query: str = "",
            **cred) -> dict:
    return {"_stream": stream, "src_ip": ip, "action": action,
            "severity": severity, "rule_name": "generic",
            "url": url, "uri_query": query, **cred}


def _blob(candidate) -> str:
    """候选的全部可输出文本（落库结构 + 通知卡片），用于泄露断言。"""
    parts = [json.dumps(candidate.rules_payload(), ensure_ascii=False),
             json.dumps(candidate.evidence, ensure_ascii=False),
             json.dumps(candidate.samples, ensure_ascii=False)]
    payload = patrol_notify.candidates_payload([candidate])
    parts.append(json.dumps(payload, ensure_ascii=False))
    return "\n".join(parts)


def _assert_no_secret(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text, f"凭据原文泄露：{secret}"


# ---------------------------------------------------------------- 检测器
def test_authorization_schemes_are_detected():
    assert cp.scan({"authorization": f"Basic {SECRET_BASIC}"})[0].kind == "authorization_basic"
    assert cp.scan({"authorization": f"Bearer {SECRET_TOKEN}"})[0].kind == "authorization_bearer"
    assert cp.scan({"authorization": 'Digest username="admin", response="6629fae49393a05397450978507c4ef1"'})[0].kind == "authorization_digest"
    assert cp.scan({"authorization": f"Token {SECRET_TOKEN}"})[0].kind == "authorization_other"
    # 设备剥掉方案名、只留凭据体：仍是 Authorization 列的值
    assert cp.scan({"authorization": SECRET_TOKEN})[0].kind == "authorization_raw"


def test_bearer_jwt_is_classified_as_jwt():
    hits = cp.scan({"authorization": f"Bearer {SECRET_JWT}"})
    assert [h.kind for h in hits] == ["jwt"]


def test_empty_or_scheme_only_authorization_is_not_a_credential():
    for value in ("", "-", "null", "Basic", "Bearer", "Digest"):
        assert cp.scan({"authorization": value}) == [], value


def test_session_cookies_detected_and_analytics_ignored():
    hits = cp.scan({"cookie": f"JSESSIONID={SECRET_COOKIE}; _ga=GA1.2.123456789.1234567890; theme=dark"})
    assert [h.kind for h in hits] == ["session_cookie"]
    assert "JSESSIONID" in hits[0].carrier
    # connect.sid / laravel_session / ASP.NET_SessionId 都是会话凭据
    for name in ("connect.sid", "laravel_session", "ASP.NET_SessionId", "PHPSESSID"):
        assert cp.scan({"cookie": f"{name}={SECRET_COOKIE}"}), name
    # 分析类 / 偏好类 / 短值 / 登出占位一律不算
    assert cp.scan({"cookie": "_ga=GA1.2.123456789.1234567890; Hm_lvt_abc=1234567890"}) == []
    assert cp.scan({"cookie": "theme=dark; lang=zh-CN"}) == []
    assert cp.scan({"cookie": "sid=1"}) == []
    assert cp.scan({"cookie": "JSESSIONID=deleted"}) == []
    # sidebar 里的 sid 不是词边界命中
    assert cp.scan({"cookie": f"sidebar={SECRET_COOKIE}"}) == []


def test_header_blob_parsed_and_set_cookie_csrf_ignored():
    blob = ("GET /api HTTP/1.1\r\nHost: shop.example.com\r\n"
            f"Authorization: Basic {SECRET_BASIC}\r\n"
            f"Cookie: PHPSESSID={SECRET_COOKIE}\r\n"
            f"X-Auth-Token: {SECRET_TOKEN}\r\n"
            f"X-CSRF-Token: {SECRET_TOKEN}\r\n"
            f"Set-Cookie: JSESSIONID={SECRET_COOKIE}; Path=/")
    kinds = {h.kind for h in cp.scan({"headers": blob})}
    assert kinds == {"authorization_basic", "session_cookie", "token_header"}
    # 只有 Set-Cookie（服务端下发）不算客户端出示凭据
    assert cp.scan({"headers": f"Set-Cookie: JSESSIONID={SECRET_COOKIE}"}) == []
    assert cp.scan({"headers": f"X-CSRF-Token: {SECRET_TOKEN}"}) == []
    # 转义成字面量 \r\n 的头原文同样解析
    assert cp.scan({"headers": f"Authorization: Basic {SECRET_BASIC}\\r\\nHost: x"})


def test_token_column_and_url_param_detected():
    assert cp.scan({"token": SECRET_TOKEN})[0].kind == "token_field"
    assert cp.scan({"query": f"access_token={SECRET_TOKEN}&page=2"})[0].kind == "token_param"
    assert cp.scan({"url": f"/api/v1/user?token={SECRET_TOKEN}"})[0].kind == "token_param"
    # URL 自带 query 与独立 query 列合并后判定
    assert cp.scan({"url": "/api?x=1", "query": f"jwt={SECRET_JWT}"})
    # 普通业务参数、口令参数（登录尝试≠凭据重放）不算
    assert cp.scan({"query": "id=123&page=2&sort=desc"}) == []
    assert cp.scan({"query": "username=admin&password=Passw0rd!123"}) == []
    assert cp.scan({"token": "1"}) == []


def test_jwt_fallback_in_other_carriers():
    hits = cp.scan({"headers": f"X-Session: {SECRET_JWT}"})
    assert any(h.kind == "jwt" for h in hits)


def test_hits_are_capped_and_deduped():
    cookie = "; ".join(f"session{i}={SECRET_COOKIE}{i}" for i in range(12))
    hits = cp.scan({"authorization": f"Basic {SECRET_BASIC}", "cookie": cookie,
                    "token": SECRET_TOKEN, "query": f"access_token={SECRET_TOKEN}"})
    assert len(hits) <= cp.MAX_HITS
    assert len({(h.kind, h.carrier) for h in hits}) == len(hits)


def test_blank_inputs_return_nothing():
    assert cp.scan(None) == []
    assert cp.scan({}) == []
    assert cp.scan({"authorization": None, "cookie": "-", "headers": "",
                    "token": "null", "url": "/api", "query": ""}) == []


def test_evidence_is_masked_for_every_kind():
    hits = cp.scan({"authorization": f"Basic {SECRET_BASIC}",
                    "cookie": f"JSESSIONID={SECRET_COOKIE}",
                    "headers": f"X-Auth-Token: {SECRET_TOKEN}\r\nAuthorization: Bearer {SECRET_JWT}",
                    "token": SECRET_TOKEN,
                    "query": f"access_token={SECRET_TOKEN}"})
    assert hits
    for hit in hits:
        assert "***" in hit.evidence
        assert hit.kind in cp.CREDENTIAL_KINDS
        _assert_no_secret(hit.evidence)
        _assert_no_secret(json.dumps(hit.__dict__, ensure_ascii=False))


# ---------------------------------------------------------------- 规则接线
def test_waf_blocked_log_with_credential_escalates_to_critical():
    record = _record("45.33.90.1", action="reject", severity=2,
                     authorization=f"Basic {SECRET_BASIC}")
    candidates, _ = patrol.build_candidates([record], utcnow())
    assert candidates, "已拦截 + 带凭据必须单条即判"
    cand = candidates[0]
    assert cand.rule_counts["credential_replay"] == 1
    assert cand.severity == 5, "命中后严重度必须提到 5（严重）"
    assert cand.weight >= 5
    rule = next(r for r in cand.rules_payload() if r["key"] == "credential_replay")
    assert rule["name"] == "凭据盗用攻击"
    assert rule["evidence"] and "***" in rule["evidence"][0]
    assert patrol_notify.risk_level(cand.severity) == "critical"
    _assert_no_secret(_blob(cand))


@pytest.mark.parametrize("stream,action", [
    ("WAF", "reject"), ("WAF", "block"), ("WAF", "ban"),
    ("IPS", "block"), ("NTA", "reject"),
])
def test_fires_on_alert_products_when_intercepted(stream, action):
    record = _record("45.33.90.2", stream=stream, action=action,
                     cookie=f"PHPSESSID={SECRET_COOKIE}")
    candidates, _ = patrol.build_candidates(
        [record], utcnow(), stream_nature={"NTA": "alert"})
    assert candidates and "credential_replay" in candidates[0].rule_counts
    assert candidates[0].severity == 5


@pytest.mark.parametrize("action", ["pass", "observe", "audit", "unknown", "allow"])
def test_not_intercepted_does_not_fire(action):
    record = _record("45.33.90.3", action=action,
                     authorization=f"Basic {SECRET_BASIC}")
    candidates, _ = patrol.build_candidates([record], utcnow())
    assert all("credential_replay" not in c.rule_counts for c in candidates)


def test_access_class_stream_does_not_fire():
    """零信任全量访问日志每条都带 Cookie：按 IP 判必然误伤，不在本规则口径内。"""
    record = _record("45.33.90.4", stream="ZTNA", action="block",
                     cookie=f"JSESSIONID={SECRET_COOKIE}")
    candidates, _ = patrol.build_candidates(
        [record], utcnow(), stream_nature={"ZTNA": "access"})
    assert all("credential_replay" not in c.rule_counts for c in candidates)


def test_analytics_cookie_only_blocked_log_does_not_fire():
    record = _record("45.33.90.5", cookie="_ga=GA1.2.123456789.1234567890")
    candidates, _ = patrol.build_candidates([record], utcnow())
    assert candidates == []


def test_rule_switch_off_keeps_device_severity():
    record = _record("45.33.90.6", severity=2, authorization=f"Basic {SECRET_BASIC}")
    candidates, _ = patrol.build_candidates(
        [record], utcnow(), thresholds={"credential_replay": {"enabled": 0}})
    assert candidates == []          # 单条拦截告警本就不进候选
    # 与其它规则共存时：关掉只停这一条，严重度不再被提升
    records = [_record("45.33.90.7", severity=2, authorization=f"Basic {SECRET_BASIC}")
               for _ in range(6)]
    on, _ = patrol.build_candidates(records, utcnow())
    off, _ = patrol.build_candidates(
        records, utcnow(), thresholds={"credential_replay": {"enabled": 0}})
    assert on[0].severity == 5 and "credential_replay" in on[0].rule_counts
    assert "credential_replay" not in off[0].rule_counts
    assert off[0].severity == 2


def test_hits_threshold_and_count():
    records = [_record("45.33.90.8", authorization=f"Basic {SECRET_BASIC}")
               for _ in range(2)]
    # 门槛 2：单条不判
    one, _ = patrol.build_candidates(
        records[:1], utcnow(),
        thresholds={"credential_replay": {"enabled": 1, "hits": 2, "severity": 5}})
    assert one == []
    two, _ = patrol.build_candidates(
        records, utcnow(),
        thresholds={"credential_replay": {"enabled": 1, "hits": 2, "severity": 5}})
    assert two[0].rule_counts["credential_replay"] == 2
    # 计数按**日志条数**，不随载体个数放大（一个请求挂多个 Cookie 仍是一次事件）
    many, _ = patrol.build_candidates(
        [_record("45.33.90.9", authorization=f"Basic {SECRET_BASIC}",
                 cookie=f"JSESSIONID={SECRET_COOKIE}; PHPSESSID={SECRET_COOKIE}",
                 token=SECRET_TOKEN)], utcnow())
    assert many[0].rule_counts["credential_replay"] == 1


def test_severity_dim_is_configurable_and_never_downgrades():
    record = _record("45.33.90.10", severity=2, authorization=f"Basic {SECRET_BASIC}")
    lowered, _ = patrol.build_candidates(
        [record], utcnow(),
        thresholds={"credential_replay": {"enabled": 1, "hits": 1, "severity": 4}})
    assert lowered[0].severity == 4
    # 设备本来就报严重：取 max，不被降下来
    high, _ = patrol.build_candidates(
        [_record("45.33.90.11", severity=5, authorization=f"Basic {SECRET_BASIC}")],
        utcnow())
    assert high[0].severity == 5


def test_escalation_happens_before_ledger_so_cross_window_keeps_critical():
    """留痕 severity 也必须是 5：慢速盗用靠跨窗补建，补建出来的候选同档。"""
    records = [_record("45.33.90.12", severity=1, cookie=f"session={SECRET_COOKIE}")
               for _ in range(patrol.LEDGER_MIN_HITS)]
    ledger: dict = {}
    candidates, _ = patrol.build_candidates([records[0]], utcnow(), ledger=ledger)
    assert candidates[0].severity == 5
    assert ledger == {} or ledger["45.33.90.12"]["severity"] == 5
    ledger2: dict = {}
    patrol.build_candidates(records, utcnow(), ledger=ledger2)
    assert ledger2["45.33.90.12"]["severity"] == 5


def test_scan_counters_separate_intercepted_from_credential_columns():
    scan = patrol.empty_scan_stat()
    records = [
        _record("45.33.90.13", authorization=f"Basic {SECRET_BASIC}"),   # 拦截+凭据列
        _record("45.33.90.14", cookie="_ga=GA1.2.123456789.12345"),      # 拦截+列有值但非凭据
        _record("45.33.90.15"),                                          # 拦截+无凭据列
        _record("45.33.90.16", action="pass", authorization=f"Basic {SECRET_BASIC}"),
    ]
    patrol.build_candidates(records, utcnow(), scan=scan)
    assert scan["blocked_alert"] == 3
    assert scan["with_credential"] == 2
    rows = patrol.rule_scan_rows(scan, 0, {"credential_replay": 1}, {})
    row = next(r for r in rows if r["key"] == "credential_replay")
    assert row["scope"] == "带凭据列的已拦截告警日志"
    assert row["scanned"] == 2 and row["hits"] == 1 and row["floor"] == 1


def test_rule_meta_and_policy_defaults_match_constants():
    meta = patrol.rule_meta("credential_replay", patrol_settings.DEFAULT_THRESHOLDS)
    assert meta["weight"] == 5 and meta["enabled"] is True
    assert str(patrol.CREDENTIAL_REPLAY_HITS) in meta["threshold"]
    assert str(patrol.CREDENTIAL_SEVERITY) in meta["threshold"]
    policy = patrol_settings.DEFAULT_THRESHOLDS["credential_replay"]
    assert policy == {"enabled": 1, "hits": patrol.CREDENTIAL_REPLAY_HITS,
                      "severity": patrol.CREDENTIAL_SEVERITY}
    assert patrol._rule_dim("credential_replay", "hits") == patrol.CREDENTIAL_REPLAY_HITS
    assert patrol._rule_dim("credential_replay", "severity") == patrol.CREDENTIAL_SEVERITY
    # 越界值回退默认（severity 只能在 1–5）
    cfg = patrol_settings._thresholds({"credential_replay": {"hits": 0, "severity": 9}})
    assert cfg["credential_replay"]["hits"] == patrol.CREDENTIAL_REPLAY_HITS
    assert cfg["credential_replay"]["severity"] == patrol.CREDENTIAL_SEVERITY


def test_credential_columns_are_requested_for_alert_sources():
    for code in ("ips", "waf", "nta"):
        optional = patrol_settings.DEFAULT_OPTIONAL[code]
        for field in ("authorization", "cookie", "headers", "token"):
            assert field in optional, (code, field)
            assert field in patrol_settings.CONTRACT_FIELD_SET
            assert field in patrol.OPTIONAL_PRIORITY
    # 访问类（零信任）不请求凭据列：本规则不吃访问类
    assert "cookie" not in patrol_settings.DEFAULT_OPTIONAL["ztna"]
    stream = next(s for s in patrol_settings.DEFAULT_STREAMS if s["source_code"] == "waf")
    fields = patrol._request_fields(stream)
    assert {"authorization", "cookie", "headers", "token"} <= set(fields)
    assert len(fields) <= 32


def test_optional_fields_survive_normalization_without_truncation():
    """复核字段清单上限必须 ≥ 请求列预算（32）。

    原来 _string_list 默认截 16，而 IPS 默认清单正好 16 项：加凭据四列后
    任何一次保存（哪怕只改 value_mapping）都会把清单尾部静默截掉，规则从此
    空转且不报错。这里锁「归一化不丢列」与「回写再归一化仍不丢列」。
    """
    for code in ("ips", "waf", "nta"):
        stream = next(s for s in patrol_settings.DEFAULT_STREAMS
                      if s["source_code"] == code)
        once = patrol_settings.normalize_streams([dict(stream)])[0]
        assert once["optional_fields"] == list(patrol_settings.DEFAULT_OPTIONAL[code])
        twice = patrol_settings.normalize_streams([dict(once)])[0]
        assert twice["optional_fields"] == once["optional_fields"]
        assert {"authorization", "cookie", "headers", "token"} <= set(
            patrol._request_fields(twice))


def test_device_column_aliases_are_normalized():
    record = _record("45.33.90.17", http_authorization=f"Basic {SECRET_BASIC}")
    candidates, _ = patrol.build_candidates([record], utcnow())
    assert candidates and "credential_replay" in candidates[0].rule_counts
    record = _record("45.33.90.18", request_header=f"Authorization: Bearer {SECRET_TOKEN}")
    candidates, _ = patrol.build_candidates([record], utcnow())
    assert candidates and "credential_replay" in candidates[0].rule_counts


# ---------------------------------------------------------------- 外发边界
@pytest.mark.parametrize("level", ["summary", "feature", "full"])
def test_ai_payload_never_carries_credential_plaintext(level):
    record = _record("45.33.90.19", authorization=f"Basic {SECRET_BASIC}",
                     cookie=f"JSESSIONID={SECRET_COOKIE}", token=SECRET_TOKEN,
                     query=f"access_token={SECRET_TOKEN}")
    candidates, _ = patrol.build_candidates([record], utcnow())
    cand = candidates[0]
    row = {"ip_value": cand.ip, "streams": ",".join(sorted(cand.streams)),
           "severity": cand.severity, "hits": cand.hits,
           "rules": cand.rules_payload(), "evidence": cand.evidence,
           "samples": cand.samples}
    run = SimpleNamespace(summary={}, window_start=None, window_end=None,
                          fetched=1, candidate_count=1)
    payload = patrol_ai.build_payload(run, [row], level)
    text = json.dumps(payload, ensure_ascii=False)
    _assert_no_secret(text)
    # summary/feature 档出口复检必须干净（full 档只记录不拦截，但原文已脱敏）
    if level != "full":
        assert redact.scan_sensitive(text) == []


def test_notification_card_evidence_is_masked():
    record = _record("45.33.90.20", authorization=f"Basic {SECRET_BASIC}")
    candidates, _ = patrol.build_candidates([record], utcnow())
    candidates[0].decision = "would_block"
    payload = patrol_notify.candidates_payload(candidates)
    text = json.dumps(payload, ensure_ascii=False)
    _assert_no_secret(text)
    assert "凭据盗用攻击" in text


# ---------------------------------------------------------------- 整轮巡检
def test_run_patrol_persists_critical_candidate_and_ledger(client, monkeypatch):
    """整轮跑通：候选落库严重度 5、留痕同档、扫描量与执行流水都对得上。"""
    from app.database import SessionLocal
    from app.models import PatrolCandidate, PatrolIpRound
    from tests.test_patrol import (THREE_STREAMS, FakeClient, graylog_message,
                                   patch_settings)

    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    payloads = {"waf-1": [
        graylog_message(f"c{i}", "45.33.91.1", action="reject", severity=2,
                        extra={"url": "/api/order",
                               "authorization": f"Basic {SECRET_BASIC}"})
        for i in range(3)
    ]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        assert run.status == "ok"
        row = db.query(PatrolCandidate).filter(PatrolCandidate.run_id == run.id).one()
        assert row.severity == 5
        assert any(r["key"] == "credential_replay" and r["count"] == 3
                   for r in row.rules)
        _assert_no_secret(json.dumps(row.rules, ensure_ascii=False))
        _assert_no_secret(json.dumps(row.evidence, ensure_ascii=False))
        _assert_no_secret(json.dumps(row.samples, ensure_ascii=False))
        ledger = db.query(PatrolIpRound).filter(PatrolIpRound.run_id == run.id).one()
        assert ledger.severity == 5, "留痕同档，跨窗补建才不会掉回低危"
        scan = run.summary["scan"]
        assert scan["blocked_alert"] == 3 and scan["with_credential"] == 3
        rule_row = next(r for r in run.summary["rule_scan"]
                        if r["key"] == "credential_replay")
        assert rule_row["hits"] == 1 and rule_row["scanned"] == 3
        assert any("凭据盗用攻击" in s["msg"] for s in run.steps)
        _assert_no_secret(json.dumps(run.summary, ensure_ascii=False))


def test_run_patrol_self_check_when_credential_columns_missing(client, monkeypatch):
    """拦截有量、凭据列一条都没取到：必须报口径自检，而不是静默显示命中 0。"""
    from app.database import SessionLocal
    from tests.test_patrol import (THREE_STREAMS, FakeClient, graylog_message,
                                   patch_settings)

    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    payloads = {"waf-1": [graylog_message("n1", "45.33.91.2", action="reject",
                                          extra={"url": "/api/order"})]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        scan = run.summary["scan"]
        assert scan["blocked_alert"] == 1 and scan["with_credential"] == 0
        assert any("没取到凭据列" in s["msg"] and s["level"] == "warn"
                   for s in run.steps)
