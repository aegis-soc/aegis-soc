"""LBA 加白规则测试：匹配算子、风险豁免、内置预设默认关闭、API 与缓存失效。"""
from __future__ import annotations

import pytest

from app.database import SessionLocal
from app.models import LbaWhitelistRule
from app.services import lba_whitelist as wl


@pytest.fixture
def db():
    from app.database import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


FEISHU_RULE = {
    "id": 1, "name": "飞书全系客户端（预设）", "field": "ua_class", "operator": "in",
    "value": "feishu,feishu_mobile,feishu_pc", "scope": "device", "builtin": True,
}


def _user():
    return {
        "username": "zhang", "display_name": "张三",
        "devices": {"d1": {"ua_class": "feishu_pc", "ua_raw": "Lark/7.0 Windows",
                           "browser": "feishu", "browser_ver": "7",
                           "ips": {"8.8.8.8": {"internal": False, "country": "俄罗斯"}}}},
        "ip_7d": {"8.8.8.8": {"internal": False, "country": "俄罗斯",
                              "clients": ["feishu_pc"]}},
        "fails_window": 12, "ip_count_7d": 1, "country_count_7d": 1,
        "coop_only": True, "risk": "high",
        "timeline": [{"src_ip": "8.8.8.8", "status_code": 401, "domain": "oa.xx.com"}],
    }


# ---------------------------------------------------------------- 匹配算子
def test_match_operators():
    assert wl.match({"field": "ua_class", "operator": "in", "value": "feishu,feishu_pc"},
                    {"ua_class": "FEISHU_PC"})
    assert not wl.match({"field": "ua_class", "operator": "in", "value": "feishu"},
                        {"ua_class": "pc"})
    assert wl.match({"field": "ua_raw", "operator": "contains", "value": "lark"},
                    {"ua_raw": "Mozilla/5.0 Lark/7.0"})
    assert wl.match({"field": "url", "operator": "prefix", "value": "/health"},
                    {"url": "/healthz"})
    assert wl.match({"field": "ua_raw", "operator": "regex", "value": r"^Mozilla.*Feishu"},
                    {"ua_raw": "Mozilla/5.0 Feishu/7"})
    assert wl.match({"field": "src_ip", "operator": "cidr", "value": "10.0.0.0/8"},
                    {"src_ip": "10.1.2.3"})
    assert not wl.match({"field": "src_ip", "operator": "cidr", "value": "10.0.0.0/8"},
                        {"src_ip": "8.8.8.8"})
    assert not wl.match({"field": "ua_class", "operator": "eq", "value": "pc"}, {})
    assert not wl.match({"field": "ua_raw", "operator": "regex", "value": "["},
                        {"ua_raw": "x"})


# ---------------------------------------------------------------- 豁免口径
def test_fully_white_user_risk_signals_cleared():
    u = _user()
    wl.apply(None, [u], rules=[FEISHU_RULE])
    assert u["whitelisted"] is True
    assert u["risk_fails"] == 0            # 全白连失败次数也豁免
    assert u["risk_ip_count"] == 0
    assert u["risk_public_devices"] == 0
    assert u["white_device_keys"] == ["d1"]
    assert u["white_ips"] == ["8.8.8.8"]
    assert u["white_rules"] == ["飞书全系客户端（预设）"]
    # 事实展示字段保持不变（客户端分布图仍展示飞书设备）
    assert u["device_count"] if "device_count" in u else True
    assert len(u["devices"]) == 1 and len(u["timeline"]) == 1


def test_partial_white_keeps_other_devices():
    u = _user()
    u["devices"]["d2"] = {"ua_class": "pc", "ua_raw": "Chrome/131", "browser": "chrome",
                          "browser_ver": "131", "ips": {"1.2.3.4": {"internal": False,
                                                                      "country": "中国"}}}
    u["ip_7d"]["1.2.3.4"] = {"internal": False, "country": "中国", "clients": ["pc"]}
    u["fails_window"] = 3
    u["timeline"].append({"src_ip": "1.2.3.4", "status_code": 403, "domain": "oa.xx.com"})
    wl.apply(None, [u], rules=[FEISHU_RULE])
    assert u["whitelisted"] is False
    assert u["white_device_keys"] == ["d1"]
    assert u["risk_public_devices"] == 1   # PC 仍计入
    assert u["risk_ip_count"] == 1
    assert u["risk_country_count"] == 1
    assert u["risk_fails"] == 2            # 3 次失败扣除飞书那 1 次


def test_ip_and_event_scope_rules():
    u = _user()
    ip_rule = {"id": 2, "name": "测试网段", "field": "src_ip", "operator": "cidr",
               "value": "8.8.8.0/24", "scope": "ip"}
    wl.apply(None, [u], rules=[ip_rule])
    assert u["white_ips"] == ["8.8.8.8"]
    assert u["risk_ip_count"] == 0
    assert u["whitelisted"] is False       # 设备未白，不算全白用户

    u2 = _user()
    domain_rule = {"id": 3, "name": "健康检查", "field": "dst_domain", "operator": "eq",
                   "value": "oa.xx.com", "scope": "event"}
    wl.apply(None, [u2], rules=[domain_rule])
    assert u2["risk_fails"] == 11          # 事件级规则只扣失败，不见设备/IP


def test_no_rules_keeps_fields():
    u = _user()
    wl.apply(None, [u], rules=[])
    assert u["whitelisted"] is False
    assert u["risk_fails"] == 12


# ---------------------------------------------------------------- API
def test_preset_disabled_by_default_and_api_crud(db, client, auth_headers):
    """内置预设播种但默认关闭；一键启用后生效；内置不可删。"""
    row = db.query(LbaWhitelistRule).filter_by(builtin=1).first()
    assert row is not None and row.enabled == 0 and row.field == "ua_class"

    rules = client.get("/api/v1/lba/whitelist", headers=auth_headers).json()["data"]
    assert any(r["builtin"] and r["enabled"] == 0 for r in rules)

    created = client.post("/api/v1/lba/whitelist", json={
        "name": "测试账号", "field": "username", "operator": "eq", "value": "tester",
        "scope": "device", "enabled": True}, headers=auth_headers)
    assert created.status_code == 200
    rid = created.json()["data"]["id"]

    checked = client.post("/api/v1/lba/whitelist/check", json={"username": "tester"},
                          headers=auth_headers).json()["data"]
    assert checked["hit"] is True and checked["rules"][0]["name"] == "测试账号"

    deleted = client.delete(f"/api/v1/lba/whitelist/{rid}", headers=auth_headers)
    assert deleted.status_code == 200
    after = client.get("/api/v1/lba/whitelist", headers=auth_headers).json()["data"]
    assert all(r["id"] != rid for r in after)

    preset = client.post("/api/v1/lba/whitelist/preset/feishu", headers=auth_headers)
    assert preset.status_code == 200 and preset.json()["data"]["enabled"] == 1
    builtin_id = preset.json()["data"]["id"]
    assert client.delete(f"/api/v1/lba/whitelist/{builtin_id}",
                         headers=auth_headers).status_code == 400


def test_invalid_rule_rejected(client, auth_headers):
    resp = client.post("/api/v1/lba/whitelist", json={
        "name": "x", "field": "not_a_field", "operator": "eq", "value": "v",
        "scope": "device", "enabled": True}, headers=auth_headers)
    assert resp.status_code == 400


# ---------------------------------------------------------------- 风险依据与加白重算
def test_no_rules_keeps_original_risk():
    """无规则时 risk_* 用原统计值回填，等级不被改写。"""
    from app.services import lba
    u = _user()
    wl.apply(None, [u], rules=[])
    lba.finalize_risk([u])
    assert u["risk_fails"] == 12
    assert u["risk"] == "high"          # coop_only + fails≥10


def test_whitelist_recomputes_risk_level():
    """修复：apply 改了 risk_* 后必须重算 risk，否则启用飞书预设仍停在 high。"""
    from app.services import lba
    u = _user()
    wl.apply(None, [u], rules=[FEISHU_RULE])
    lba.finalize_risk([u])
    assert u["whitelisted"] is True
    assert u["risk_fails"] == 0
    assert u["risk"] == "low"
    assert u["risk_reasons"] == []


def test_risk_reason_single_high_signal():
    """1 IP / 1 设备 / 1 国家判高危时，依据只列命中项（失败次数）。"""
    from app.services import lba
    u = {
        "devices": {"d1": {"device_key": "d1",
                           "ips": {"1.2.3.4": {"internal": False}}}},
        "ip_7d": {"1.2.3.4": {"internal": False, "country": "中国"}},
        "ip_count_7d": 1, "country_count_7d": 1,
        "fails_window": 14, "coop_only": False,
    }
    level, reasons = lba._risk_assessment(u)
    assert level == "high"
    assert len(reasons) == 1
    assert "401/403 失败 14 次" in reasons[0]


def test_risk_reason_lists_all_high_signals():
    from app.services import lba
    u = {"devices": {}, "ip_7d": {}, "ip_count_7d": 9, "country_count_7d": 3,
         "fails_window": 14, "coop_only": False,
         "risk_public_devices": 6, "risk_country_count": 3, "risk_fails": 14}
    level, reasons = lba._risk_assessment(u)
    assert level == "high" and len(reasons) == 3
    assert any("公网客户端指纹 6 个" in r for r in reasons)
    assert any("跨 3 个国家" in r for r in reasons)
    assert any("401/403 失败 14 次" in r for r in reasons)
