"""平台健康体检 · 配置体检（第 13 项）：findings 判定与纳入健康分。

判定分两层测：
- 流级/规则级直接构造 ``PatrolConfig`` 调内部检查函数，精确控制契约、映射、
  32 列预算与最近一轮统计（``summary.streams`` / ``summary.scan``）；
- 接入/白名单/AI 走 ``collect(db)`` 与真实落库配置，覆盖读写路径。
"""
from __future__ import annotations

from app.database import SessionLocal, utcnow
from app.models import PatrolRuleWhitelist, PatrolRun, SystemSetting
from app.services import config_health, inspector, patrol_settings


# ---------------------------------------------------------------- 辅助
def _stream(**kw) -> dict:
    base = {
        "name": "IPS", "label": "IPS 入侵防御", "stream_id": "ips-s",
        "query": "", "source_code": "ips", "purpose": ["patrol"],
        "schema_version": "1.0",
        "required_fields": ["ts", "src_ip", "action", "severity"],
        "optional_fields": [],
        "field_mapping": {}, "value_mapping": {}, "ip_whitelist": [],
        "enabled": True, "log_nature": "alert", "max_records": 0,
    }
    base.update(kw)
    return base


def _save_clean(**over) -> None:
    data = {
        "enabled": True, "mcp_url": "https://graylog.lab/api/mcp",
        "mcp_token": "tok-clean", "mode": "assist",
        "notify": {"enabled": False},
        "thresholds": {"credential_replay": {"enabled": 0}},
        "streams": [_stream()],
    }
    data.update(over)
    with SessionLocal() as db:
        patrol_settings.save(db, data, operator="tester")


def _collect() -> dict:
    with SessionLocal() as db:
        return config_health.collect(db)


def _codes(findings: list[dict]) -> set[str]:
    return {f["code"] for f in findings}


def _by_code(findings: list[dict], code: str) -> dict:
    return next(f for f in findings if f["code"] == code)


def _stream_findings(stream_kwargs: dict, stats: dict[str, dict] | None = None) -> list[dict]:
    cfg = patrol_settings.PatrolConfig(
        streams=[_stream(**stream_kwargs)],
        thresholds={"credential_replay": {"enabled": 0}},
    )
    findings: list[dict] = []
    config_health._check_streams(cfg, stats or {}, findings)
    return findings


def _rule_findings(cfg: patrol_settings.PatrolConfig, scan: dict | None = None) -> list[dict]:
    findings: list[dict] = []
    config_health._check_rules(cfg, scan or {}, findings)
    return findings


def _upsert_setting(db, key: str, value: str) -> None:
    row = db.query(SystemSetting).filter(SystemSetting.skey == key).first()
    if row is None:
        db.add(SystemSetting(skey=key, svalue=value))
    else:
        row.svalue = value


# ---------------------------------------------------------------- 基线 / 评分
def test_clean_config_is_ok_and_info_does_not_affect_status(client):
    _save_clean(mode="dry-run")

    report = _collect()
    assert report["counts"]["fail"] == 0
    assert report["counts"]["warn"] == 0
    assert report["counts"]["info"] >= 1
    assert report["checked"]["streams"] == 1
    assert report["checked"]["rules"] == len(patrol_settings.DEFAULT_RULE_POLICY)
    codes = _codes(report["findings"])
    assert {"mode_dry_run", "notify_disabled"} <= codes
    assert report["last_run_at"] is None

    with SessionLocal() as db:
        result = inspector.check_config(db)
    assert result["status"] == "ok"
    assert result["summary"].startswith("配置自洽")
    assert result["data"]["counts"] == report["counts"]
    assert result["data"]["findings"]


def test_config_check_registered_with_weight_and_affects_health_score(client, auth_headers):
    assert inspector.CHECK_WEIGHTS["config"] == 1.5
    assert inspector.CHECK_NAMES["config"] == "配置体检"
    assert inspector.check_config in inspector.CHECKS

    _save_clean(mcp_url="", mcp_token="tok-clean")   # 制造一个配置阻断

    body = client.post("/api/v1/inspections/run", headers=auth_headers).json()["data"]
    check = next(c for c in body["checks"] if c["key"] == "config")
    assert check["status"] == "fail"
    assert "阻断" in check["summary"]
    assert any(f["code"] == "mcp_url_missing" for f in check["data"]["findings"])
    assert body["overall"] == "fail"
    assert body["score"] < 100

    weights = inspector.CHECK_WEIGHTS
    total = sum(weights.get(c["key"], 1.0) for c in body["checks"])
    expected = round(sum(c["score"] * weights.get(c["key"], 1.0)
                         for c in body["checks"]) / total)
    assert body["score"] == expected


# ---------------------------------------------------------------- 巡检接入
def test_patrol_missing_url_or_token_is_fail(client):
    _save_clean(mcp_url="", mcp_token="tok-clean")
    report = _collect()
    assert "mcp_url_missing" in _codes(report["findings"])
    with SessionLocal() as db:
        result = inspector.check_config(db)
    assert result["status"] == "fail"
    assert "阻断" in result["summary"]
    assert "巡检接入" in result["advice"]

    _save_clean(mcp_url="https://graylog.lab/api/mcp", clear_token=True)
    codes = _codes(_collect()["findings"])
    assert "mcp_token_missing" in codes
    assert "mcp_url_missing" not in codes


def test_patrol_disabled_notify_and_last_run(client):
    _save_clean(enabled=False, notify={"enabled": True})
    with SessionLocal() as db:
        db.add(PatrolRun(trigger="cron", mode="dry-run", status="failed",
                         window_start=utcnow(), window_end=utcnow(),
                         error="MCP 连接超时"))
        db.commit()
    codes = _codes(_collect()["findings"])
    assert {"patrol_disabled", "notify_no_webhook", "last_run_failed"} <= codes

    with SessionLocal() as db:
        db.add(PatrolRun(trigger="cron", mode="dry-run", status="degraded",
                         window_start=utcnow(), window_end=utcnow(),
                         error="部分源失败"))
        db.commit()
    report = _collect()
    codes = _codes(report["findings"])
    assert "last_run_failed" not in codes
    degraded = _by_code(report["findings"], "last_run_degraded")
    assert degraded["level"] == "info"


# ---------------------------------------------------------------- 流级：契约 / 映射 / 预算
def test_stream_contract_mapping_and_duplicate_findings():
    cfg = patrol_settings.PatrolConfig(
        streams=[
            _stream(name="A", label="A流", stream_id="a", field_mapping={"url": ""}),
            _stream(name="B", label="B流", stream_id="b", field_mapping={"url": "r_url"}),
            _stream(name="C", label="C流", stream_id="c",
                    required_fields=["ts", "src_ip", "action", "url"],
                    field_mapping={"url": "dup", "action": "dup"}),
            _stream(name="D", label="D流", stream_id="d",
                    required_fields=["src_ip", "action", "severity"]),
            _stream(name="E", label="E流", enabled=False, stream_id=""),
            _stream(name="F", label="F流", stream_id="", query=""),
            _stream(name="G", label="G流", stream_id="same"),
            _stream(name="H", label="H流", stream_id="same"),
        ],
        thresholds={"credential_replay": {"enabled": 0}},
    )
    findings: list[dict] = []
    config_health._check_streams(cfg, {}, findings)
    codes = _codes(findings)
    assert {"mapping_empty", "mapping_orphan", "mapping_duplicate",
            "contract_error", "unconfigured", "duplicate_source"} <= codes
    # 停用的流不参与体检
    assert "E流" not in {f["target"] for f in findings}

    assert _by_code(findings, "mapping_orphan")["target"] == "B流"
    assert "dup" in _by_code(findings, "mapping_duplicate")["detail"]
    err = _by_code(findings, "contract_error")
    assert err["level"] == "fail" and "ts" in err["detail"]
    dup_src = _by_code(findings, "duplicate_source")
    assert "G流" in dup_src["target"] and "H流" in dup_src["target"]
    assert all(f["fix"] and f["page"] for f in findings)


def test_all_streams_disabled_warns_no_enabled_stream():
    cfg = patrol_settings.PatrolConfig(
        streams=[_stream(enabled=False)],
        thresholds={"credential_replay": {"enabled": 0}},
    )
    findings: list[dict] = []
    config_health._check_streams(cfg, {}, findings)
    assert _codes(findings) == {"no_enabled_stream"}


def test_column_budget_flags_dropped_optional_fields():
    optional = [f"opt{i}" for i in range(40)]
    mapping = {name: f"col{i}" for i, name in enumerate(optional)}
    findings = _stream_findings({"optional_fields": optional, "field_mapping": mapping})
    budget = _by_code(findings, "column_budget")
    assert budget["level"] == "warn"
    assert "/32 列" in budget["detail"]


# ---------------------------------------------------------------- 流级：最近一轮统计
def test_required_field_fully_missing_fails_and_hints_mapping():
    stats = {"name": "IPS", "fetched": 100, "missing": {"ts": 0, "src_ip": 100},
             "required_fields": ["ts", "src_ip"]}
    findings = _stream_findings({}, {"IPS": stats})
    hit = _by_code(findings, "required_field_empty")
    assert hit["level"] == "fail"
    assert "src_ip 缺失 100/100" in hit["detail"]
    assert "按同名列 src_ip" in hit["detail"]

    findings = _stream_findings({"field_mapping": {"src_ip": "src_addr"}},
                                {"IPS": stats})
    assert "映射 src_ip → src_addr" in _by_code(
        findings, "required_field_empty")["detail"]


def test_required_field_partial_threshold():
    partial = _stream_findings({}, {"IPS": {
        "name": "IPS", "fetched": 100, "missing": {"src_ip": 60},
        "required_fields": ["src_ip"]}})
    assert "required_field_partial" in _codes(partial)
    assert "required_field_empty" not in _codes(partial)

    tiny = _stream_findings({}, {"IPS": {
        "name": "IPS", "fetched": 1000, "missing": {"src_ip": 4},
        "required_fields": ["src_ip"]}})
    assert "required_field_partial" not in _codes(tiny)
    assert "required_field_empty" not in _codes(tiny)

    just_over = _stream_findings({}, {"IPS": {
        "name": "IPS", "fetched": 1000, "missing": {"src_ip": 6},
        "required_fields": ["src_ip"]}})
    assert "required_field_partial" in _codes(just_over)


def test_optional_fields_skipped_or_never_present():
    skipped = _stream_findings({}, {"IPS": {
        "name": "IPS", "fetched": 50, "optional_fields": ["ua_raw"],
        "optional_skipped": ["ua_raw"]}})
    assert "optional_skipped" in _codes(skipped)
    assert "optional_field_empty" not in _codes(skipped)

    empty = _stream_findings({"field_mapping": {"device_id": "dev_id"}}, {"IPS": {
        "name": "IPS", "fetched": 50,
        "optional_fields": ["ua_raw", "device_id"],
        "optional_present": {"ua_raw": 50, "device_id": 0}}})
    hit = _by_code(empty, "optional_field_empty")
    assert "device_id" in hit["detail"] and "device_id → dev_id" in hit["detail"]


def test_fetch_failed_warns_with_error():
    findings = _stream_findings({}, {"IPS": {
        "name": "IPS", "fetched": 0, "error": "timeout"}})
    hit = _by_code(findings, "fetch_failed")
    assert hit["level"] == "warn" and "timeout" in hit["detail"]


# ---------------------------------------------------------------- 规则级
def test_all_rules_disabled_warns_and_skips_credential_checks():
    cfg = patrol_settings.PatrolConfig(
        streams=[_stream()],
        thresholds={k: {"enabled": 0} for k in patrol_settings.DEFAULT_RULE_POLICY},
    )
    codes = _codes(_rule_findings(cfg))
    assert "all_rules_disabled" in codes
    assert "credential_no_columns" not in codes


def test_credential_rule_requires_columns_and_data():
    cfg = patrol_settings.PatrolConfig(streams=[_stream()])
    findings = _rule_findings(cfg)
    hit = _by_code(findings, "credential_no_columns")
    assert hit["target"] == "IPS 入侵防御" and hit["level"] == "warn"

    with_col = patrol_settings.PatrolConfig(
        streams=[_stream(optional_fields=["headers"])])
    findings = _rule_findings(with_col, {"blocked_alert": 3, "with_credential": 0})
    codes = _codes(findings)
    assert "credential_no_columns" not in codes
    assert "credential_no_data" in codes

    findings = _rule_findings(with_col, {"blocked_alert": 3, "with_credential": 2})
    assert "credential_no_data" not in _codes(findings)


def test_exclusion_field_never_available_warns():
    cfg = patrol_settings.PatrolConfig(
        streams=[_stream()],
        thresholds={"credential_replay": {"enabled": 1, "exclusions": [
            {"field": "url", "match": "contains", "value": "/health"},
            {"field": "rule", "match": "contains", "value": "访问控制"},
        ]}},
    )
    hit = _by_code(_rule_findings(cfg), "exclusion_never_matches")
    referenced = hit["detail"].split("，")[0]
    assert "url" in referenced and "rule" not in referenced


# ---------------------------------------------------------------- 白名单 / AI
def test_collect_reports_whitelist_and_stream_whitelist_problems(client):
    _save_clean(streams=[_stream(ip_whitelist=["10.0.0.0/8", "bad-net"])])
    with SessionLocal() as db:
        db.add(PatrolRuleWhitelist(rule_key="removed_rule", ip_value="not-an-ip",
                                   remark=""))
        db.add(PatrolRuleWhitelist(rule_key="credential_replay",
                                   ip_value="45.33.21.77", remark="ok"))
        db.commit()

    report = _collect()
    codes = _codes(report["findings"])
    assert {"whitelist_unknown_rule", "whitelist_bad_ip",
            "stream_whitelist_bad_ip"} <= codes
    assert report["checked"]["whitelist"] == 2
    assert "not-an-ip" in _by_code(report["findings"], "whitelist_bad_ip")["detail"]
    bad_net = _by_code(report["findings"], "stream_whitelist_bad_ip")
    assert bad_net["target"] == "IPS 入侵防御" and "bad-net" in bad_net["detail"]


def test_ai_findings_follow_runtime_config(client):
    _save_clean()
    codes = _codes(_collect()["findings"])
    assert "ai_unconfigured" in codes
    assert "ai_review_unconfigured" not in codes

    with SessionLocal() as db:
        _upsert_setting(db, "ai_credential_review", "1")
        db.commit()
    report = _collect()
    codes = _codes(report["findings"])
    assert "ai_review_unconfigured" in codes
    assert _by_code(report["findings"], "ai_review_unconfigured")["level"] == "warn"

    with SessionLocal() as db:
        _upsert_setting(db, "ai_llm_base_url", "https://llm.test/v1")
        _upsert_setting(db, "ai_llm_api_key", "sk-test-plain")
        _upsert_setting(db, "ai_external_level", "full")
        db.commit()
    codes = _codes(_collect()["findings"])
    assert "ai_level_full" in codes
    assert "ai_review_unconfigured" not in codes
    assert "ai_unconfigured" not in codes
