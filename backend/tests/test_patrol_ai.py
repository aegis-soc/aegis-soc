"""日志巡检 AI 异常研判：外发脱敏边界、结果解析与自动/手动接线。

重点守三件事：
1. 发给模型的告警摘要只有白名单字段（无 IP / 账号 / 目标资产 / 报文原文）；
2. AI 回复解析失败或调用失败都降级落库，不影响巡检结果；
3. 有候选的轮次自动研判，无候选不调用；手动重跑接口可更新该轮结果。
"""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

from app.database import SessionLocal, utcnow
from app.models import PatrolCandidate, PatrolRun
from app.services import patrol, patrol_ai
from app.services.ai.guard import AiReply


def _fake_run(**overrides) -> SimpleNamespace:
    now = utcnow()
    base = dict(
        id=1, fetched=120, candidate_count=1,
        window_start=now - timedelta(minutes=5), window_end=now,
        summary={
            "streams": [
                {"name": "WAF", "fetched": 40, "log_nature": "alert",
                 "error": "http://secret-host.internal/api?token=abc"},
                {"name": "ZTNA", "fetched": 80, "log_nature": "access"},
            ],
            "rules": [{"key": "scan_sensitive_file", "name": "敏感文件探测", "count": 2}],
            "account_rules": [{"key": "acct_multi_ip", "name": "账号多地登录", "count": 1}],
            "nature_split": {
                "alert": {"records": 40},
                "access": {"records": 80, "accounts": 3, "anonymous_records": 4},
            },
            "account_total": 1,
        },
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _fake_candidate(**overrides) -> SimpleNamespace:
    now = utcnow()
    base = dict(
        ip_value="45.33.21.61", streams="WAF", hits=12, severity=3, created_at=now,
        rules=[{"key": "scan_sensitive_file", "name": "敏感文件探测", "count": 2,
                "weight": 4, "evidence": ["/etc/passwd"]}],
        evidence={
            "scan_sensitive_file": [
                "https://target.example/.env?token=supersecret → 10.2.3.4:443（oa.corp.local）",
                "user=alice password=123456",
                "/admin/12345",
            ],
            "auth_redirect_scan": ["/1.2.3.4/probe", "/probe/98765?q=alice"],
        },
        samples=["admin", "3 个账号", "/admin/12345"],
        history={"hits_1h": 3, "hits_24h": 12, "rounds_24h": 5, "persist_ratio": 0.4,
                 "note": "alice"},
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_build_payload_summary_hides_ips_accounts_and_raw_evidence():
    payload = patrol_ai.build_payload(_fake_run(), [_fake_candidate()], level="summary")
    blob = json.dumps(payload, ensure_ascii=False)
    # C 档：来源 IP、目标 IP、域名、账号、报文值、原始错误文本都不出现
    for secret in ("45.33.21.61", "10.2.3.4", "target.example", "oa.corp.local",
                   "supersecret", "alice", "123456", "secret-host.internal"):
        assert secret not in blob
    cand = payload["candidates"][0]
    assert cand["key"] == "c1"
    assert cand["streams"] == ["WAF"] and cand["severity"] == 3 and cand["hits"] == 12
    # 路径模板化：query 丢弃、数字/IP 段折叠，只保留形状
    assert cand["paths"] == ["/{ip}/probe", "/probe/{id}", "/.env", "/admin/{id}"]
    assert cand["rules"][0] == {"rule": "scan_sensitive_file", "name": "敏感文件探测",
                                "count": 2, "weight": 4}
    # 跨窗数字白名单；自由 note 不带
    assert cand["history"] == {"hits_1h": 3, "hits_24h": 12,
                               "rounds_24h": 5, "persist_ratio": 0.4}
    assert payload["streams"][0] == {"stream": "WAF", "fetched": 40,
                                     "nature": "alert", "status": "error"}
    assert payload["totals"]["accounts"] == 3
    assert payload["totals"]["account_anomalies"] == 1


def test_build_payload_feature_masks_query_values_not_names():
    row = _fake_candidate(samples=[], evidence={
        "scan_sensitive_file": ["https://target.example/.env?token=supersecret&next=/x",
                                "/admin/12345?q=alice"],
    })
    payload = patrol_ai.build_payload(_fake_run(), [row], level="feature")
    blob = json.dumps(payload, ensure_ascii=False)
    for secret in ("45.33.21.61", "target.example", "supersecret", "alice"):
        assert secret not in blob
    assert payload["candidates"][0]["paths"] == [
        "/.env?token=***&next=***", "/admin/{id}?q=***"]


def test_build_payload_full_level_includes_c_tier():
    """full 档（慎重）：真实 IP、原始证据、流错误原文与账号异常随摘要外发。"""
    run = _fake_run()
    run.summary = dict(run.summary, accounts=[
        {"account": "alice", "display_name": "张三", "hits": 5},
    ])
    payload = patrol_ai.build_payload(run, [_fake_candidate()], level="full")
    blob = json.dumps(payload, ensure_ascii=False)

    cand = payload["candidates"][0]
    assert cand["ip"] == "45.33.21.61"
    assert cand["paths"] == [
        "/1.2.3.4/probe",
        "/probe/98765?q=alice",
        "https://target.example/.env?token=supersecret → 10.2.3.4:443（oa.corp.local）",
        "user=alice password=123456",
        "/admin/12345",
        "admin",
    ]
    # 全量档仍受单候选最多 6 条证据的上限约束
    assert len(cand["paths"]) == patrol_ai.AI_MAX_PATHS_PER_CANDIDATE
    assert payload["streams"][0]["error"] == "http://secret-host.internal/api?token=abc"
    assert payload["account_findings"] == [{"account": "alice", "display_name": "张三",
                                            "hits": 5}]
    for secret in ("45.33.21.61", "alice", "supersecret", "10.2.3.4",
                   "secret-host.internal"):
        assert secret in blob


def test_analyze_run_full_level_uses_full_instruction(client, monkeypatch):
    db = SessionLocal()
    try:
        run = PatrolRun(
            trigger="manual", mode="dry-run", status="ok",
            window_start=utcnow() - timedelta(minutes=5), window_end=utcnow(),
            fetched=10, candidate_count=1, summary={"streams": [], "rules": []},
        )
        db.add(run); db.flush()
        db.add(PatrolCandidate(
            run_id=run.id, ip_value="45.33.21.61", streams="WAF", hits=6, severity=4,
            rules=[], samples=["/index.php?id=1"], evidence={}, decision="would_block",
        ))
        db.commit()
        captured = {}

        def fake_send(**kwargs):
            captured.update(kwargs)
            return AiReply("{}", "ok", "")

        monkeypatch.setattr(patrol_ai.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_ai.ai_client, "model_name", lambda *a, **k: "test-model")
        monkeypatch.setattr(patrol_ai.ai_guard, "current_level", lambda: "full")
        monkeypatch.setattr(patrol_ai.ai_guard, "send", fake_send)

        patrol_ai.analyze_run(db, run, trigger="manual")
    finally:
        db.close()

    assert captured["instruction"] == patrol_ai.FULL_INSTRUCTION
    assert captured["payload"]["candidates"][0]["ip"] == "45.33.21.61"
    assert "candidates.ip" in captured["fields"]


def test_analyze_run_parses_reply_and_maps_candidate_ip(client, monkeypatch):
    db = SessionLocal()
    try:
        run = PatrolRun(
            trigger="manual", mode="dry-run", status="ok",
            window_start=utcnow() - timedelta(minutes=5), window_end=utcnow(),
            fetched=10, candidate_count=1,
            summary={"streams": [], "rules": [], "nature_split": {},
                     "account_rules": [], "account_total": 0},
        )
        db.add(run)
        db.flush()
        db.add(PatrolCandidate(
            run_id=run.id, ip_value="45.33.21.61", streams="WAF", hits=6, severity=4,
            rules=[{"key": "web_attack_payload", "name": "URL 攻击载荷", "count": 6,
                    "weight": 5}],
            samples=["/index.php?id=1"], evidence={"web_attack_payload": ["/index.php?id=1"]},
            decision="would_block",
        ))
        db.commit()

        captured = {}

        def fake_send(**kwargs):
            captured.update(kwargs)
            return AiReply(json.dumps({
                "risk_level": "high",
                "summary": "存在 Web 攻击载荷，建议优先处置",
                "findings": [{"candidate": "C1", "label": "Web 注入攻击",
                              "risk": "high", "reason": "命中 URL 攻击载荷规则"}],
                "behavior": "访问行为高度可疑",
                "advice": ["核对候选日志原文", "按策略封禁"],
            }, ensure_ascii=False), "ok", "")

        monkeypatch.setattr(patrol_ai.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_ai.ai_client, "model_name", lambda *a, **k: "test-model")
        monkeypatch.setattr(patrol_ai.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(patrol_ai.ai_guard, "send", fake_send)

        result = patrol_ai.analyze_run(db, run, trigger="auto")
        assert result["status"] == "ok" and result["risk_level"] == "high"
        assert result["findings"][0]["candidate"] == "c1"
        assert result["findings"][0]["ip"] == "45.33.21.61"
        assert result["advice"] == ["核对候选日志原文", "按策略封禁"]
        assert result["model"] == "test-model"
        # 真正发出去的报文只有 c1 编号，不含候选 IP / 账号 / 原文
        assert captured["purpose"] == "patrol_analysis"
        sent = json.dumps(captured["payload"], ensure_ascii=False)
        assert "45.33.21.61" not in sent and "c1" in sent
        assert "id=1" not in sent
        assert captured["fields"] == patrol_ai.AUDIT_FIELDS
    finally:
        db.close()


def test_analyze_run_keeps_raw_text_when_reply_is_not_json(client, monkeypatch):
    db = SessionLocal()
    try:
        run = PatrolRun(
            trigger="manual", mode="dry-run", status="ok",
            window_start=utcnow() - timedelta(minutes=5), window_end=utcnow(),
            fetched=1, candidate_count=1, summary={},
        )
        db.add(run)
        db.commit()
        monkeypatch.setattr(patrol_ai.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_ai.ai_client, "model_name", lambda *a, **k: "test-model")
        monkeypatch.setattr(patrol_ai.ai_guard, "current_level", lambda: "summary")
        monkeypatch.setattr(patrol_ai.ai_guard, "send",
                            lambda **kw: AiReply("模型直接给了文字结论", "ok", ""))

        result = patrol_ai.analyze_run(db, run)
        assert result["status"] == "ok" and result["parsed"] is False
        assert result["text"] == "模型直接给了文字结论"
        assert "不是约定的 JSON" in result["error"]
    finally:
        db.close()


def test_analyze_run_skips_without_ai_configuration(client, monkeypatch):
    db = SessionLocal()
    try:
        run = PatrolRun(
            trigger="manual", mode="dry-run", status="ok",
            window_start=utcnow() - timedelta(minutes=5), window_end=utcnow(),
            fetched=0, candidate_count=0, summary={"account_total": 1},
        )
        db.add(run)
        db.commit()
        monkeypatch.setattr(patrol_ai.ai_client, "configured", lambda: False)
        result = patrol_ai.analyze_run(db, run)
        assert result["status"] == "skipped" and "AI 接入" in result["error"]

        monkeypatch.setattr(patrol_ai.ai_client, "configured", lambda: True)
        monkeypatch.setattr(patrol_ai.ai_guard, "current_level", lambda: "none")
        result = patrol_ai.analyze_run(db, run)
        assert result["status"] == "skipped" and "不外发" in result["error"]
    finally:
        db.close()


class _Client:
    def __init__(self, messages):
        self.messages = messages

    def call_tool(self, name, arguments=None):
        return {"messages": self.messages}


def _payload_message(ip: str) -> dict:
    return {"message": {
        "_id": "m-ai-1", "timestamp": utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "source": ip, "message": "waf reject",
        "fields": {"src_ip": ip, "waf_action": "REJECT", "severity": 4,
                   "rule_name": "SQL Injection", "r_url": "/item",
                   "uri_query": "id=1 union select 1,2"},
    }}


def test_run_patrol_auto_attaches_ai_analysis_when_candidates(client, monkeypatch):
    """有候选的轮次自动研判并把结果落库；发送内容不含候选 IP。"""
    captured = {}

    def fake_send(**kwargs):
        captured.update(kwargs)
        return AiReply(json.dumps({
            "risk_level": "suspicious",
            "summary": "发现一条 SQL 注入告警",
            "findings": [{"candidate": "c1", "label": "SQL 注入", "risk": "high",
                          "reason": "载荷命中"}],
            "behavior": "边界 WAF 拦截了一次注入",
            "advice": ["确认是否为业务测试"],
        }, ensure_ascii=False), "ok", "")

    monkeypatch.setattr(patrol_ai.ai_client, "configured", lambda: True)
    monkeypatch.setattr(patrol_ai.ai_client, "model_name", lambda *a, **k: "test-model")
    monkeypatch.setattr(patrol_ai.ai_guard, "current_level", lambda: "summary")
    monkeypatch.setattr(patrol_ai.ai_guard, "send", fake_send)

    db = SessionLocal()
    try:
        streams = [{
            "name": "WAF", "label": "WAF", "stream_id": "waf-1", "query": "",
            "source_code": "waf", "enabled": True, "log_nature": "alert",
            "field_mapping": {"action": "waf_action", "url": "r_url"},
        }]
        cfg = replace(patrol.load_config(db), url="http://mcp.test/mcp", token="t",
                      streams=streams, notify={"enabled": False})
        run = patrol.run_patrol(db, client=_Client([_payload_message("42.58.32.75")]),
                                cfg=cfg, trigger="manual")
        db.refresh(run)
        assert run.candidate_count == 1
        analysis = run.ai_analysis
        assert analysis and analysis["status"] == "ok"
        assert analysis["findings"][0]["ip"] == "42.58.32.75"
        assert captured["purpose"] == "patrol_analysis"
        assert "42.58.32.75" not in json.dumps(captured["payload"], ensure_ascii=False)
    finally:
        db.close()


def test_rerun_ai_analysis_endpoint_updates_run(client, auth_headers, monkeypatch):
    db = SessionLocal()
    try:
        run = PatrolRun(
            trigger="manual", mode="dry-run", status="ok",
            window_start=utcnow() - timedelta(minutes=5), window_end=utcnow(),
            fetched=1, candidate_count=1, summary={},
        )
        db.add(run)
        db.commit()
        run_id = run.id
    finally:
        db.close()

    monkeypatch.setattr(patrol_ai, "analyze_run", lambda db, run, trigger="auto": {
        "status": "ok", "risk_level": "normal", "summary": "未见明显异常",
        "findings": [], "advice": [], "model": "test-model",
        "level": "summary", "created_at": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "trigger": trigger, "parsed": True,
    })
    resp = client.post(f"/api/v1/patrols/{run_id}/ai-analysis", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]["ai_analysis"]
    assert data["status"] == "ok" and data["summary"] == "未见明显异常"
    detail = client.get(f"/api/v1/patrols/{run_id}", headers=auth_headers).json()["data"]
    assert detail["ai_analysis"]["summary"] == "未见明显异常"
    # 历史批次清单同样带每轮的 AI 研判结果（前端在历史清单里直接展示/展开）
    listed = client.get("/api/v1/patrols", headers=auth_headers).json()["data"]["items"]
    row = next(i for i in listed if i["id"] == run_id)
    assert row["ai_analysis"]["summary"] == "未见明显异常"
