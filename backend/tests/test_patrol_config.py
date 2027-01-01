"""日志巡检配置测试：库优先、token 掩码、留空不改、权限与草稿试连。

重点验证四条「安全边界」：
1. token 永远不会通过接口回到前端（只回 ``token_set`` + 尾号）；
2. 保存时 token 留空不改、只有 ``clear_token`` 才清空；
3. 改配置需要管理员（``system:*``），普通运营账号被拒；
4. 试连用草稿配置，不落库。
"""
from __future__ import annotations

import pytest

from app.common import BizError
from app.config import settings
from app.database import SessionLocal, utcnow
from app.models import SystemRole, SystemUser
from app.security import hash_password
from app.services import patrol, patrol_settings


# ---------------------------------------------------------------- 服务层
def test_defaults_come_from_env(client):
    with SessionLocal() as db:
        cfg = patrol_settings.load(db, base=settings)
    assert cfg.source == "env"
    assert cfg.auth == "token"
    assert [s["name"] for s in cfg.streams] == ["IPS", "WAF", "ZTNA"]


def test_ztna_default_mapping_prefilled():
    """零信任流未显式配映射时预填真机实测映射（2026-11-26 Fields 面板）。"""
    streams = patrol_settings.normalize_streams([{"name": "ZTNA", "stream_id": "zzz"}])
    ztna = streams[0]
    assert ztna["source_code"] == "ztna"
    assert "username" in ztna["required_fields"]          # employee_* 取数靠它
    assert ztna["field_mapping"]["url"] == "request_uri"
    assert ztna["field_mapping"]["status_code"] == "response_status"
    assert ztna["field_mapping"]["ua_raw"] == "request_user_agent"
    assert ztna["field_mapping"]["ua_class"] == "ua_is_pc"
    assert ztna["field_mapping"]["username"] == "employee_id"
    assert ztna["field_mapping"]["display_name"] == "employee_name"


def test_ztna_empty_mapping_falls_back_to_defaults():
    """空映射对零信任等于自毁，必须补回设备实测映射（2026-12-13 真机）。

    旧语义「显式 {} 视为用户清空、不覆盖」会让一次空表单保存永久锁死：
    请求清单去要 `username`（设备没有这列）→ 返回无身份 → 全匿名 → 整条丢弃，
    而且不产生任何可报的错误。其他源不受影响。
    """
    streams = patrol_settings.normalize_streams([
        {"name": "ZTNA", "stream_id": "zzz", "field_mapping": {}},
        {"name": "IPS", "stream_id": "iii"},
    ])
    assert streams[0]["field_mapping"]["username"] == "employee_id"
    assert streams[0]["field_mapping"]["url"] == "request_uri"
    assert streams[0]["field_mapping"]["status_code"] == "response_status"
    assert streams[0]["field_mapping"]["ua_class"] == "ua_is_pc"
    assert streams[0]["field_mapping"]["display_name"] == "employee_name"
    assert streams[1]["field_mapping"] == {}          # 告警类源不预置


def test_ztna_partial_mapping_merges_over_defaults():
    """只配一条时其余仍按默认补：人常常只发现一个字段不对，不该要求配全 6 条。"""
    streams = patrol_settings.normalize_streams([
        {"name": "ZTNA", "stream_id": "zzz",
         "field_mapping": {"username": "employee_no"}},      # 用户改成工号
    ])
    mapping = streams[0]["field_mapping"]
    assert mapping["username"] == "employee_no"              # 用户值优先
    assert mapping["url"] == "request_uri"                   # 其余仍补默认
    assert mapping["display_name"] == "employee_name"


def test_waf_mapping_merges_over_defaults():
    streams = patrol_settings.normalize_streams([
        {"name": "WAF", "stream_id": "www", "field_mapping": {"action": "act"}},
    ])
    mapping = streams[0]["field_mapping"]
    assert mapping["action"] == "act"
    assert mapping["url"] == "r_url"


def test_save_then_load_roundtrip(client):
    with SessionLocal() as db:
        saved = patrol_settings.save(db, {
            "enabled": True,
            "mcp_url": "https://graylog.lab/api/mcp",
            "mcp_token": "secret-token-123456",
            "mcp_auth": "token",
            "streams": [
                {"name": "IPS", "label": "IPS", "stream_id": "aaa", "query": "action:alert"},
                {"name": "WAF", "label": "WAF", "stream_id": "bbb", "query": ""},
            ],
            "interval_seconds": 120,
            "overlap_seconds": 30,
            "repeat_hours": 48,
        }, operator="admin")
        assert saved.source == "db"
        assert saved.token == "secret-token-123456"
        assert saved.interval == 120

        reloaded = patrol_settings.load(db)
        assert reloaded.url == "https://graylog.lab/api/mcp"
        assert reloaded.enabled is True
        # 只给了两条流也保留，不再强行补第三条
        assert [s["stream_id"] for s in reloaded.streams] == ["aaa", "bbb"]
        assert reloaded.streams[0]["query"] == "action:alert"
        assert reloaded.updated_by == "admin"


def test_public_never_exposes_token(client):
    with SessionLocal() as db:
        cfg = patrol_settings.save(db, {
            "mcp_url": "https://graylog.lab/api/mcp",
            "mcp_token": "abcdef1234567890",
        }, operator="admin")
        payload = patrol_settings.public(cfg)
    assert "mcp_token" not in payload
    assert payload["token_set"] is True
    assert payload["token_hint"] == "abcd***7890"


def test_blank_token_keeps_previous_and_clear_works(client):
    with SessionLocal() as db:
        patrol_settings.save(db, {"mcp_url": "https://a/api/mcp", "mcp_token": "keep-me"}, operator="admin")
        # 改地址、token 留空 → 保留原 token（避免"改个 URL 把凭证冲掉"）
        kept = patrol_settings.save(db, {"mcp_url": "https://b/api/mcp"}, operator="admin")
        assert kept.token == "keep-me"
        # 显式清除
        cleared = patrol_settings.save(db, {"clear_token": True}, operator="admin")
        assert cleared.token == ""
        assert patrol_settings.public(cleared)["token_set"] is False


def test_validation_rejects_bad_values(client):
    with SessionLocal() as db:
        with pytest.raises(BizError):
            patrol_settings.save(db, {"mcp_url": "graylog.lab/api/mcp"}, operator="admin")
        with pytest.raises(BizError):
            patrol_settings.save(db, {"mcp_auth": "magic"}, operator="admin")
        with pytest.raises(BizError):
            patrol_settings.save(db, {"interval_seconds": 5}, operator="admin")


# ---------------------------------------------------------------- 接口层
def test_api_get_and_save_config(client, auth_headers):
    response = client.get("/api/v1/patrols/config", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["data"]["source"] == "env"

    response = client.put("/api/v1/patrols/config", headers=auth_headers, json={
        "enabled": True,
        "mcp_url": "https://graylog.lab/api/mcp",
        "mcp_token": "tok-abcdefghijkl",
        "mcp_auth": "token",
        "streams": [{"name": "IPS", "label": "IPS", "stream_id": "s1", "query": ""}],
    })
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["source"] == "db"
    assert data["token_set"] is True
    assert "mcp_token" not in data          # 明文不得回前端
    assert data["streams"][0]["stream_id"] == "s1"

    again = client.get("/api/v1/patrols/config", headers=auth_headers).json()["data"]
    assert again["mcp_url"] == "https://graylog.lab/api/mcp"
    assert again["enabled"] is True


def test_api_save_requires_admin(client):
    with SessionLocal() as db:
        # bootstrap 已内置 admin/operator/auditor 三个角色，这里只确保有运营账号
        if db.query(SystemRole).filter(SystemRole.role_code == "operator").first() is None:
            db.add(SystemRole(
                role_code="operator", role_name="安全运营",
                permission_json=["alert:*", "ioc:*", "inspection:read", "inspection:run"],
            ))
            db.flush()
        if db.query(SystemUser).filter(SystemUser.username == "op1").first() is None:
            db.add(SystemUser(
                username="op1", password_hash=hash_password("Op@123456"),
                role_code="operator", status=1,
            ))
        db.commit()

    login = client.post("/api/v1/auth/login", json={"username": "op1", "password": "Op@123456"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['data']['access_token']}"}

    # 读可以，写不行
    assert client.get("/api/v1/patrols/config", headers=headers).status_code == 200
    denied = client.put("/api/v1/patrols/config", headers=headers, json={"mcp_url": "https://evil/api/mcp"})
    assert denied.status_code == 403
    assert client.post("/api/v1/patrols/mcp/test", headers=headers, json={}).status_code == 403


def test_probe_uses_draft_without_persisting(client, auth_headers, monkeypatch):
    captured: dict = {}

    class _Stub:
        transport = "streamable-http"

        def describe(self):
            return {"server": {"name": "stub"}, "tools": [], "protocol_version": "x"}

    def _build(cfg=None, db=None):
        captured["url"] = cfg.url
        captured["token"] = cfg.token
        return _Stub()

    monkeypatch.setattr(patrol, "build_client", _build)
    # 试连只关心地址/token 透传与不落库，流发现整体打桩
    monkeypatch.setattr(patrol, "discover_streams_detailed",
                        lambda *a, **k: {"streams": [], "attempts": []})

    response = client.post("/api/v1/patrols/mcp/test", headers=auth_headers, json={
        "mcp_url": "https://draft.lab/api/mcp", "mcp_token": "draft-token",
    })
    assert response.status_code == 200
    assert response.json()["data"]["error"] == ""
    assert captured == {"url": "https://draft.lab/api/mcp", "token": "draft-token"}

    # 试连不落库：GET 仍是环境变量状态
    assert client.get("/api/v1/patrols/config", headers=auth_headers).json()["data"]["source"] == "env"


def test_run_patrol_uses_saved_config(client, auth_headers, monkeypatch):
    body = client.put("/api/v1/patrols/config", headers=auth_headers, json={
        "mcp_url": "https://saved.lab/api/mcp",
        "mcp_token": "saved-token",
        "streams": [{"name": "IPS", "label": "IPS", "stream_id": "s-ips", "query": ""}],
        "repeat_hours": 12,
    })
    assert body.status_code == 200

    class FakeClient:
        def tool_schema(self, name):
            return {"properties": {"stream_id": {"type": "string"}, "query": {"type": "string"}}}

        def call_tool(self, name, arguments=None):
            # 时间戳必须落在本轮窗口内：巡检按新增区间裁剪掉取数重叠段，
            # 陈旧时间戳（设备时钟漂移）会被裁掉——这是有意行为，见
            # test_patrol_history.test_clip_drops_overlap_but_keeps_unparsable。
            #
            # 四条日志打四个端口：IPS 告警未阻断改成「多点/高频」口径之后，
            # 单条 observe 不再进候选（IPS 本身有误报），这里用端口扫描的
            # 形状只是为了验证「用保存的配置真的取到数并产出候选」这条链路。
            ts = utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
            return {"messages": [
                {"message": {
                    "_id": f"m{i}", "timestamp": ts,
                    "fields": {"src_ip": "45.33.20.10", "action": "alert",
                               "severity": 5, "rule_name": "sql-injection",
                               "dst_ip": "10.0.0.5", "dst_port": port},
                }}
                for i, port in enumerate(("22", "80", "443", "3389"))
            ]}

    monkeypatch.setattr(patrol, "build_client", lambda *a, **k: FakeClient())

    run = client.post("/api/v1/patrols/run", headers=auth_headers).json()["data"]
    assert run["status"] == "ok"
    assert run["fetched"] == 4
    assert run["candidate_count"] == 1
    summary = run["summary"]
    assert summary["mcp"]["url"] == "https://saved.lab/api/mcp"
    assert summary["mcp"]["config_source"] == "db"
    assert summary["streams"][0]["stream_id"] == "s-ips"


# ---------------------------------------------------------------- 形状阈值（页面可配）
def test_thresholds_default_partial_and_clamped(client):
    """阈值：默认值可读、局部提交只改提交的维度、非法值回默认。"""
    with SessionLocal() as db:
        cfg = patrol_settings.load(db, base=settings)
        assert cfg.thresholds["ips_observed"] == {
            "enabled": 1, "targets": 3, "ports": 4, "domains": 3, "hits": 8}
        assert cfg.thresholds["waf_observed"] == {
            "enabled": 1, "targets": 3, "ports": 4, "domains": 3, "urls": 3}
        # 全部规则都有独立开关与默认值（不只形状两条）
        assert cfg.thresholds["slow_scan"] == {
            "enabled": 1, "hits": 200, "rounds": 24}
        assert cfg.thresholds["acct_cross_domain"]["enabled"] == 1
        assert set(cfg.thresholds) == set(patrol.RULES) | set(patrol.ACCOUNT_RULES)

        saved = patrol_settings.save(db, {
            "thresholds": {"ips_observed": {"targets": 5, "hits": 20}},
        }, operator="admin")
        need = saved.thresholds["ips_observed"]
        assert (need["targets"], need["hits"]) == (5, 20)
        assert need["ports"] == 4        # 没提交的维度保持原值
        assert saved.thresholds["waf_observed"]["targets"] == 3   # 另一条不受影响
        assert saved.thresholds["waf_observed"]["urls"] == 3

        # 0 / 越界都不接受：阈值变 0 会让规则变成「全判」，比配错更危险
        bad = patrol_settings.save(db, {
            "thresholds": {"waf_observed": {"urls": 0, "ports": 9999}},
        }, operator="admin")
        assert bad.thresholds["waf_observed"]["urls"] == 3
        assert bad.thresholds["waf_observed"]["ports"] == 4
        assert bad.thresholds["ips_observed"]["targets"] == 5   # 前一次保存不被冲掉

        # 旧配置里 WAF 的 hits 维度已废弃：读取时忽略，不能把 urls 冲掉
        legacy = patrol_settings.load(db, base=settings)
        monkeypatch_row = {"thresholds": {"waf_observed": {"hits": 9}}}
        assert patrol_settings._thresholds(
            monkeypatch_row["thresholds"])["waf_observed"] == {
                "enabled": 1, "targets": 3, "ports": 4, "domains": 3, "urls": 3}
        assert legacy.thresholds["waf_observed"]["urls"] == 3


def test_api_thresholds_roundtrip_and_rule_text(client, auth_headers):
    """接口往返 + 规则说明里的门槛必须是**生效值**（页面调了 3→7 要看得到）。"""
    saved = client.put("/api/v1/patrols/config", headers=auth_headers, json={
        "thresholds": {"ips_observed": {"targets": 7, "hits": 30}},
    })
    assert saved.status_code == 200
    data = saved.json()["data"]
    assert data["thresholds"]["ips_observed"]["targets"] == 7
    assert data["thresholds"]["ips_observed"]["hits"] == 30

    again = client.get("/api/v1/patrols/config", headers=auth_headers).json()["data"]
    assert again["thresholds"]["ips_observed"]["targets"] == 7

    rules = client.get("/api/v1/patrols/rules", headers=auth_headers).json()["data"]["ip"]
    ips = next(r for r in rules if r["key"] == "ips_observed")
    assert "≥7 目标 IP" in ips["threshold"] and "≥30 条" in ips["threshold"]
    waf = next(r for r in rules if r["key"] == "waf_observed")
    assert "≥3 目标 IP" in waf["threshold"]          # WAF 仍用默认值
    assert "≥3 个不同 URL" in waf["threshold"] and "≥8 条" not in waf["threshold"]


def test_api_save_full_thresholds_with_exclusions_and_disable_rule(client, auth_headers):
    """页面整表保存：thresholds 里既有 0/1 开关、数值维度，也有 exclusions 列表。

    回归（2027-01-01 现场）：``PatrolConfigIn.thresholds`` 曾声明为
    ``dict[str, dict[str, int | bool]]``，列表型 ``exclusions`` 被 Pydantic 拒绝 →
    前端每次整表提交（``credential_replay`` 恒带 ``exclusions`` 数组）都 400
    「参数校验失败」，表现为关掉「长驻攻击源（跨窗）」时提示 400。
    """
    saved = client.put("/api/v1/patrols/config", headers=auth_headers, json={
        "thresholds": {
            "persistent_source": {"enabled": 0, "rounds": 48, "hits": 100},
            "credential_replay": {"enabled": 1, "hits": 1, "severity": 5,
                                  "exclusions": []},
        },
    })
    assert saved.status_code == 200, saved.text
    data = saved.json()["data"]
    assert data["thresholds"]["persistent_source"]["enabled"] == 0
    assert data["thresholds"]["credential_replay"]["exclusions"] == []

    again = client.put("/api/v1/patrols/config", headers=auth_headers, json={
        "thresholds": {
            "credential_replay": {"enabled": 1, "hits": 1, "severity": 5,
                                  "exclusions": [
                                      {"field": "threat_type", "match": "contains",
                                       "value": "访问控制"}]},
        },
    })
    assert again.status_code == 200, again.text
    rows = again.json()["data"]["thresholds"]["credential_replay"]["exclusions"]
    assert rows == [{"field": "threat_type", "match": "contains", "value": "访问控制"}]

    got = client.get("/api/v1/patrols/config", headers=auth_headers).json()["data"]
    assert got["thresholds"]["persistent_source"]["enabled"] == 0
    assert got["thresholds"]["credential_replay"]["exclusions"][0]["value"] == "访问控制"
