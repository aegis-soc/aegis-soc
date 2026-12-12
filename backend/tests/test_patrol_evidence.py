"""巡检证据与载荷规则：规则名要能解释、证据要能核对。

这三件事一起测，因为它们互相依赖：
- ``rules_payload`` 带 desc/threshold（P0 的「规则说明」）；
- 证据按规则分桶（P1 的「凭什么命中」）；
- 载荷规则 ``web_attack_payload`` 单条即判，且证据就是那段参数（P3）。
"""
from __future__ import annotations

from datetime import datetime, timezone

from app.database import utcnow
from app.services import patrol


def _record(ip: str, *, stream: str = "WAF", action: str = "alert",
            url: str = "/item", query: str = "", severity: int = 3,
            rule: str = "generic") -> dict:
    return {
        "_stream": stream,
        "src_ip": ip,
        "action": action,
        "severity": severity,
        "rule_name": rule,
        "url": url,
        "uri_query": query,
    }


def _build(records: list[dict]):
    candidates, _ = patrol.build_candidates(records, utcnow())
    return candidates


def test_rules_payload_carries_desc_threshold_and_weight():
    candidates = _build([_record("8.8.4.4", query="id=1 union select 1,2")])
    assert candidates, "载荷命中必须进候选（单条即判）"
    rule = next(r for r in candidates[0].rules_payload() if r["key"] == "web_attack_payload")
    assert rule["weight"] == 5
    assert rule["desc"] and rule["threshold"]
    assert rule["count"] == 1


def test_payload_rule_needs_single_record_only():
    """与扫描规则相反：不需要频次，一条就够。"""
    candidates = _build([_record("8.8.4.3", query="q=%253Cscript%253Ealert(1)")])
    keys = {r["key"] for r in candidates[0].rules_payload()}
    assert "web_attack_payload" in keys
    evidence = next(r for r in candidates[0].rules_payload()
                    if r["key"] == "web_attack_payload")["evidence"]
    assert any("script_tag" in e for e in evidence)


def test_payload_not_triggered_by_business_query():
    candidates = _build([_record("8.8.4.2", url="/search", query="q=select")])
    keys = {r["key"] for r in candidates[0].rules_payload()} if candidates else set()
    assert "web_attack_payload" not in keys, "搜索框里打 select 不能命中载荷规则"


def test_scan_evidence_is_paths_not_rule_name():
    records = [_record("8.8.4.9", url="/.env"), _record("8.8.4.9", url="/.git/config")]
    candidates = _build(records)
    rule = next(r for r in candidates[0].rules_payload() if r["key"] == "scan_sensitive_file")
    assert rule["evidence"], "敏感文件扫描必须给出具体路径"
    assert any(".env" in e or ".git" in e for e in rule["evidence"])


def test_open_observation_evidence_names_the_spread():
    """IPS 告警未阻断：证据必须先说「铺开到什么程度」，再说动作原值。

    单条告警不构成候选（IPS 有误报），所以这里用 4 个端口的端口扫描形状触发。
    """
    records = [_record("8.8.4.10", stream="IPS", action="alert",
                       rule="SQL Injection") for _ in range(4)]
    for port, record in zip(("22", "80", "443", "3389"), records):
        record["dst_ip"] = "10.0.0.5"
        record["dst_port"] = port
    candidates = _build(records)
    rule = next(r for r in candidates[0].rules_payload() if r["key"] == "ips_observed")
    assert rule["evidence"], "IPS 告警未阻断要说明凭什么判"
    assert any("多端口" in e for e in rule["evidence"]), "达标维度要写在证据最前面"
    assert any("action=" in e for e in rule["evidence"]), "也要保留动作原值供核对"


def test_rule_catalog_exposes_every_rule():
    catalog = patrol.rule_catalog()
    assert {r["key"] for r in catalog["ip"]} == set(patrol.RULES)
    assert {r["key"] for r in catalog["account"]} == set(patrol.ACCOUNT_RULES)
    assert all(r["desc"] and r["threshold"] for r in catalog["ip"])


def test_window_end_timezone_does_not_break_payload():
    """回归：窗口终点带时区时，载荷判定与证据不能受影响。"""
    end = datetime(2026, 12, 12, 6, 0, tzinfo=timezone.utc)
    candidates, _ = patrol.build_candidates(
        [_record("8.8.4.11", query="file=../../../../etc/passwd")], end)
    assert candidates[0].payload_hits[0].category == "exploit"
