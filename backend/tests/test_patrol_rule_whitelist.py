"""巡检规则级 IP 白名单（历史候选行「加白」）：只豁免所选规则，后续不再候选。

需求（2026-12-20）：历史候选 IP 行上提供「加白」按钮，针对命中的规则（如
``auth_redirect_scan``）把该 IP 加白，后续巡检该规则不再把该 IP 列为候选；
同一 IP 命中的其它规则仍然照常判定，不做整 IP 屏蔽、不写系统白名单。
"""
from __future__ import annotations

from app.database import SessionLocal, utcnow
from app.models import OperationAudit, PatrolRuleWhitelist
from app.services import patrol

IP = "45.33.21.77"
RULES = ["auth_redirect_scan"]
URL = "/api/v1/patrols/rule-whitelist"


def _cleanup(ip: str = IP):
    db = SessionLocal()
    try:
        db.query(PatrolRuleWhitelist).filter(
            PatrolRuleWhitelist.ip_value == ip).delete()
        db.query(OperationAudit).filter(
            OperationAudit.op_type.in_(
                ["PATROL_RULE_WHITELIST_ADD", "PATROL_RULE_WHITELIST_REMOVE"])
        ).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------- 判定过滤
def test_apply_rule_whitelist_removes_only_matching_rule():
    cand = patrol.Candidate(
        ip=IP, hits=58, severity=3,
        rule_counts={"auth_redirect_scan": 8, "high_freq": 58},
        evidence={"auth_redirect_scan": ["/x1"], "high_freq": ["窗口内 58 条"]},
    )
    kept = patrol.apply_rule_whitelist([cand], {"auth_redirect_scan": {IP}})
    assert len(kept) == 1
    assert kept[0] is cand
    assert "auth_redirect_scan" not in cand.rule_counts
    assert "auth_redirect_scan" not in cand.evidence
    # 其它规则不受影响：只豁免这一条，不是把 IP 整体屏蔽
    assert cand.rule_counts == {"high_freq": 58}
    assert cand.evidence["high_freq"] == ["窗口内 58 条"]


def test_apply_rule_whitelist_drops_candidate_when_no_rule_left():
    cand = patrol.Candidate(ip=IP, hits=6, severity=3,
                            rule_counts={"auth_redirect_scan": 6})
    assert patrol.apply_rule_whitelist([cand], {"auth_redirect_scan": {IP}}) == []
    # 其它 IP / 其它规则白名单不影响它
    other = patrol.Candidate(ip=IP, hits=6, severity=3,
                             rule_counts={"auth_redirect_scan": 6})
    assert patrol.apply_rule_whitelist([other], {"auth_redirect_scan": {"45.33.21.78"}}) == [other]
    assert patrol.apply_rule_whitelist([other], {"high_freq": {IP}}) == [other]


def test_whitelist_does_not_touch_other_rules_in_pipeline():
    """同一 IP 因 6 个不同 redirect_auth 路径 + 63 次同路径命中两条规则：
    加白 auth_redirect_scan 后仍以 high_freq 留在候选里。"""
    items = [
        {"_stream": "ZTNA-AUTH", "src_ip": IP, "url": f"/x{i}",
         "l7_app_request_type": "redirect_auth", "severity": 3}
        for i in range(6)
    ] + [
        {"_stream": "ZTNA-AUTH", "src_ip": IP, "url": "/same",
         "l7_app_request_type": "redirect_auth", "severity": 3}
        for _ in range(57)
    ]
    candidates, _ = patrol.build_candidates(items, utcnow())
    cand = next(c for c in candidates if c.ip == IP)
    assert "auth_redirect_scan" in cand.rule_counts
    assert "high_freq" in cand.rule_counts
    kept = patrol.apply_rule_whitelist(candidates, {"auth_redirect_scan": {IP}})
    kept_ip = next(c for c in kept if c.ip == IP)
    assert "auth_redirect_scan" not in kept_ip.rule_counts
    assert "high_freq" in kept_ip.rule_counts


def test_load_rule_whitelist_reads_table(client, auth_headers):
    _cleanup()
    resp = client.post(URL, json={"ip": IP, "rule_keys": RULES, "remark": "正常业务出口"},
                       headers=auth_headers)
    assert resp.status_code == 200, resp.text
    db = SessionLocal()
    try:
        wl = patrol.load_rule_whitelist(db)
    finally:
        db.close()
    assert IP in wl.get("auth_redirect_scan", set())
    _cleanup()


# ---------------------------------------------------------------- 接口
def test_add_list_remove_roundtrip(client, auth_headers):
    _cleanup()
    resp = client.post(URL, json={"ip": IP, "rule_keys": RULES, "remark": "监控出口"},
                       headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["ip"] == IP and data["added"] == RULES
    assert IP in data["items"]["auth_redirect_scan"]

    # 重复加白幂等
    again = client.post(URL, json={"ip": IP, "rule_keys": RULES}, headers=auth_headers)
    assert again.status_code == 200
    assert again.json()["data"]["added"] == []

    got = client.get(URL, headers=auth_headers)
    assert got.status_code == 200
    assert IP in got.json()["data"]["items"]["auth_redirect_scan"]

    # 审计留痕：加白与移除各一条
    db = SessionLocal()
    try:
        ops = [a.op_type for a in db.query(OperationAudit).filter(
            OperationAudit.target_id == IP).all()]
        assert "PATROL_RULE_WHITELIST_ADD" in ops
    finally:
        db.close()

    removed = client.delete(URL, params={"ip": IP, "rule_key": "auth_redirect_scan"},
                            headers=auth_headers)
    assert removed.status_code == 200, removed.text
    assert removed.json()["data"]["removed"] is True
    assert IP not in removed.json()["data"]["items"].get("auth_redirect_scan", [])
    # 再删一次幂等：removed=False
    removed2 = client.delete(URL, params={"ip": IP, "rule_key": "auth_redirect_scan"},
                             headers=auth_headers)
    assert removed2.status_code == 200
    assert removed2.json()["data"]["removed"] is False
    _cleanup()


def test_items_endpoint_lists_filters_and_fields(client, auth_headers):
    ip2 = "45.33.21.78"
    _cleanup()
    _cleanup(ip2)
    try:
        client.post(URL, json={"ip": IP, "rule_keys": ["auth_redirect_scan"],
                               "remark": "正常业务出口"}, headers=auth_headers)
        client.post(URL, json={"ip": ip2, "rule_keys": ["high_freq"]},
                    headers=auth_headers)
        resp = client.get(URL + "/items", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()["data"]
        assert data["total"] == len(data["items"]) >= 2
        by_ip = {i["ip_value"]: i for i in data["items"]}
        row = by_ip[IP]
        assert row["rule_key"] == "auth_redirect_scan"
        assert row["rule_name"] == "认证重定向扫描"
        assert row["remark"] == "正常业务出口"
        assert row["created_by"]
        assert row["created_at"].endswith("Z")
        assert isinstance(row["id"], int)

        # IP 模糊筛选 + 规则精确筛选 + 组合无命中
        only = client.get(URL + "/items", params={"ip": "21.77"},
                          headers=auth_headers).json()["data"]
        assert [i["ip_value"] for i in only["items"]] == [IP]
        hf = client.get(URL + "/items", params={"rule_key": "high_freq"},
                        headers=auth_headers).json()["data"]
        assert [i["ip_value"] for i in hf["items"]] == [ip2]
        none = client.get(URL + "/items",
                          params={"ip": "21.77", "rule_key": "high_freq"},
                          headers=auth_headers).json()["data"]
        assert none == {"items": [], "total": 0}
        # 未知规则拒绝
        bad = client.get(URL + "/items", params={"rule_key": "no_such_rule"},
                         headers=auth_headers)
        assert bad.status_code == 400

        # 取消后明细同步消失
        client.delete(URL, params={"ip": IP, "rule_key": "auth_redirect_scan"},
                      headers=auth_headers)
        after = client.get(URL + "/items", params={"ip": IP},
                           headers=auth_headers).json()["data"]
        assert after["total"] == 0
    finally:
        _cleanup()
        _cleanup(ip2)


def test_add_whitelist_validation(client, auth_headers):
    # 未知规则
    bad_rule = client.post(URL, json={"ip": IP, "rule_keys": ["no_such_rule"]},
                           headers=auth_headers)
    assert bad_rule.status_code == 400
    assert "规则" in bad_rule.json()["msg"]
    # 非法 IP
    bad_ip = client.post(URL, json={"ip": "not-an-ip", "rule_keys": RULES},
                         headers=auth_headers)
    assert bad_ip.status_code == 400
    # 网段不支持：候选都是单 IP，存网段会永远匹配不上
    cidr = client.post(URL, json={"ip": "45.33.21.0/24", "rule_keys": RULES},
                       headers=auth_headers)
    assert cidr.status_code == 400
    assert "单个 IP" in cidr.json()["msg"]
    # 私网/保留地址不可加白（与候选口径一致）
    priv = client.post(URL, json={"ip": "10.32.1.9", "rule_keys": RULES},
                       headers=auth_headers)
    assert priv.status_code == 400
    # 空规则列表被 schema 拦下（项目统一把校验错误映射成 400）
    empty = client.post(URL, json={"ip": IP, "rule_keys": []}, headers=auth_headers)
    assert empty.status_code == 400


def test_delete_rejects_unknown_rule(client, auth_headers):
    resp = client.delete(URL, params={"ip": IP, "rule_key": "no_such_rule"},
                         headers=auth_headers)
    assert resp.status_code == 400
