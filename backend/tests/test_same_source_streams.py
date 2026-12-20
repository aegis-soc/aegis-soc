"""同源多流（如 ZTNA + ZTNA-AUTH）与认证前流告警类巡检。

背景：零信任主流排除了带 ``l7_app_request_type`` 的日志（302 认证重定向/匿名访问），
需要同 source_code 再建一条 ``ZTNA-AUTH`` 流把它们接进来；设为告警类后直接复用
现有 URL 扫描规则产出 IP 候选（可封禁），不需要新增访问类规则。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.services import lba, patrol, patrol_settings


def _create_ztna_auth(client, headers):
    resp = client.post(
        "/api/v1/log-sources",
        json={
            "name": "ZTNA-AUTH",
            "source_code": "ztna",
            "label": "零信任接入-认证前",
            "stream_id": "norm-ztna",
            "query": "l7_app_request_type:redirect_auth",
            "purpose": ["patrol"],
            "log_nature": "alert",
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]


# ---------------------------------------------------------------- 配置归一化
def test_normalize_allows_multiple_streams_per_source_by_name():
    raw = [dict(s) for s in patrol_settings.DEFAULT_STREAMS] + [{
        "name": "ZTNA-AUTH", "source_code": "ztna", "log_nature": "alert",
        "purpose": ["patrol"],
    }]
    streams = patrol_settings.normalize_streams(raw)
    names = [s["name"] for s in streams]
    assert "ZTNA" in names and "ZTNA-AUTH" in names
    new = next(s for s in streams if s["name"] == "ZTNA-AUTH")
    assert new["source_code"] == "ztna"
    assert new["log_nature"] == "alert"
    assert new["purpose"] == ["patrol"]
    # 认证前流（ztna + alert）默认契约不含身份列，含认证前扫描依赖字段
    assert "username" not in new["required_fields"]
    for field in ("ts", "src_ip", "url", "l7_app_request_type", "dst_domain"):
        assert field in new["required_fields"]


def test_normalize_dedupes_by_name_not_source_code():
    raw = [
        {"name": "ZTNA", "source_code": "ztna", "label": "first"},
        {"name": "ztna", "source_code": "ztna", "label": "duplicate-name"},
        {"name": "ZTNA-AUTH", "source_code": "ztna", "label": "second"},
    ]
    streams = patrol_settings.normalize_streams(raw)
    by_name = {s["name"]: s for s in streams}
    assert set(by_name) == {"ZTNA", "ZTNA-AUTH"}
    assert by_name["ZTNA"]["label"] == "first"       # 同名保留第一条


def test_preauth_stream_validation_skips_identity_warning():
    preauth = {
        "name": "ZTNA-AUTH", "source_code": "ztna", "log_nature": "alert",
        "required_fields": ["ts", "src_ip", "url", "l7_app_request_type"],
    }
    errors, warnings = patrol_settings.validate_stream(preauth)
    assert not errors
    assert not any("username" in w for w in warnings)
    assert any("dst_domain" in w for w in warnings)

    access = {
        "name": "ZTNA", "source_code": "ztna", "log_nature": "access",
        "required_fields": ["ts", "src_ip", "url"],
    }
    _, access_warnings = patrol_settings.validate_stream(access)
    assert any("username" in w for w in access_warnings)


# ---------------------------------------------------------------- API
def test_create_second_stream_same_source_and_list(client, auth_headers):
    data = _create_ztna_auth(client, auth_headers)
    src = data["source"]
    assert src["name"] == "ZTNA-AUTH"
    assert src["source_code"] == "ztna"
    assert src["log_nature"] == "alert"
    assert src["purpose"] == ["patrol"]
    assert isinstance(data.get("errors"), list)

    listing = client.get("/api/v1/log-sources", headers=auth_headers).json()["data"]["items"]
    ztna_rows = [i for i in listing if i["source_code"] == "ztna"]
    assert {i["name"] for i in ztna_rows} == {"ZTNA", "ZTNA-AUTH"}


def test_create_rejects_duplicate_name_and_bad_source(client, auth_headers):
    _create_ztna_auth(client, auth_headers)
    dup = client.post(
        "/api/v1/log-sources",
        json={"name": "ztna-auth", "source_code": "ztna"},
        headers=auth_headers,
    )
    assert dup.status_code == 409

    bad = client.post(
        "/api/v1/log-sources",
        json={"name": "FOO", "source_code": "unknown"},
        headers=auth_headers,
    )
    assert bad.status_code == 400


def test_update_by_stream_name_only_touches_that_stream(client, auth_headers):
    _create_ztna_auth(client, auth_headers)
    resp = client.put(
        "/api/v1/log-sources/ZTNA-AUTH",
        json={"query": "l7_app_request_type:redirect_auth", "required_fields": [
            "ts", "src_ip", "url", "l7_app_request_type"]},
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["source"]["name"] == "ZTNA-AUTH"

    listing = client.get("/api/v1/log-sources", headers=auth_headers).json()["data"]["items"]
    by_name = {i["name"]: i for i in listing if i["source_code"] == "ztna"}
    assert by_name["ZTNA-AUTH"]["query"] == "l7_app_request_type:redirect_auth"
    assert by_name["ZTNA"]["query"] == ""             # 主流未被波及
    assert "username" in by_name["ZTNA"]["required_fields"]


def test_probe_resolves_stream_name_and_legacy_source_code(client, auth_headers, monkeypatch):
    _create_ztna_auth(client, auth_headers)
    cfg_resp = client.put("/api/v1/patrols/config",
                          json={"mcp_url": "http://mcp.test.local/api/mcp"},
                          headers=auth_headers)
    assert cfg_resp.status_code == 200, cfg_resp.text
    seen: list[str] = []

    def fake_probe(target, cfg=None, minutes=None, limit=20):
        seen.append(str(target.get("name")))
        return {"fetched": 1, "fields_present": {}, "optional_present": {}}

    monkeypatch.setattr(patrol, "probe_stream", fake_probe)
    resp = client.post("/api/v1/log-sources/ZTNA-AUTH/probe", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["stream_name"] == "ZTNA-AUTH"
    assert resp.json()["data"]["source_code"] == "ztna"

    # 旧路径按 source_code 仍定位到该源第一条流（ZTNA）
    resp2 = client.post("/api/v1/log-sources/ztna/probe", headers=auth_headers)
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["data"]["stream_name"] == "ZTNA"
    assert seen == ["ZTNA-AUTH", "ZTNA"]

    missing = client.post("/api/v1/log-sources/NO-SUCH-STREAM/probe", headers=auth_headers)
    assert missing.status_code == 404


# ---------------------------------------------------------------- LBA 选流
def test_lba_ztna_stream_requires_lba_purpose():
    cfg = SimpleNamespace(streams=[
        {"name": "ZTNA-AUTH", "source_code": "ztna", "purpose": ["patrol"], "enabled": True},
        {"name": "ZTNA", "source_code": "ztna", "purpose": ["lba", "patrol"], "enabled": True},
    ])
    assert lba._ztna_stream(cfg)["name"] == "ZTNA"

    legacy = SimpleNamespace(streams=[
        {"name": "ZTNA", "source_code": "ztna", "enabled": True},
    ])
    assert lba._ztna_stream(legacy)["name"] == "ZTNA"


# ---------------------------------------------------------------- 认证前扫描进候选
def _preauth_record(ip: str, path: str, ts: datetime) -> dict:
    return {
        "_stream": "ZTNA-AUTH",
        "ts": ts.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": ip,
        "dst_ip": "10.32.242.21",
        "dst_domain": "rds.example.com",
        "url": path,
        "status_code": "302",
        "l7_app_request_type": "redirect_auth",
        "action": "reject",
    }


def _candidates_for(nature: str):
    end = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    paths = ["/.env", "/.git/config", "/www.zip", "/admin/login", "/phpinfo.php",
             "/backup.sql", "/config.php.bak"]
    items = [_preauth_record("8.8.8.8", p, end - timedelta(seconds=i))
             for i, p in enumerate(paths)]
    cands, _ = patrol.build_candidates(
        items, end, stream_nature={"ZTNA-AUTH": nature},
    )
    return cands


def test_preauth_alert_stream_reaches_ip_candidates():
    cands = _candidates_for("alert")
    by_ip = {c.ip: c for c in cands}
    assert "8.8.8.8" in by_ip
    rules = by_ip["8.8.8.8"].rule_counts
    assert any(k in rules for k in ("scan_sensitive_file", "scan_dir_bruteforce",
                                    "scan_multi_vector", "high_freq"))


def test_preauth_access_stream_does_not_reach_ip_candidates():
    cands = _candidates_for("access")
    assert all(c.ip != "8.8.8.8" for c in cands) or not cands


def test_preauth_alert_internal_source_still_skipped():
    end = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    items = [_preauth_record("10.1.2.3", "/.env", end - timedelta(seconds=1))]
    proxy_stats = {"count": 0, "ips": {}}
    cands, _ignored = patrol.build_candidates(
        items, end, stream_nature={"ZTNA-AUTH": "alert"},
        proxy_stats=proxy_stats,
    )
    assert all(c.ip != "10.1.2.3" for c in cands)
    # 私网源按代理源单列统计，绝不进入可封禁候选
    assert proxy_stats["count"] == 1
