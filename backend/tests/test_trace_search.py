"""全局搜索：输入归一、时间窗、模式配置、本地 5 层溯源、关系/时间线、实时任务与分片取数。"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from app.cache import cache
from app.common import BizError
from app.database import SessionLocal, utcnow
from app.models import (
    AlertEvent,
    DeviceTask,
    EdgeEventHourly,
    IocDomainDetail,
    IocIndicator,
    IocIpDetail,
    IpWhitelist,
    OperationAudit,
    PatrolCandidate,
    PatrolIpRound,
    PatrolRun,
    PatrolSetting,
    SecurityDevice,
    SystemRole,
    SystemSetting,
    SystemUser,
    ThreatDomain,
)
from app.security import hash_password
from app.services import patrol, trace_search
from app.services.mcp_client import McpError

TARGET_IP = "45.83.220.10"
CIDR_IP = "45.83.220.77"
WHITELIST_IP = "45.83.220.88"
OTHER_SRC = "45.83.220.30"
DOMAIN = "codex.com.ai"


def _pack(value: str) -> tuple[bytes, int]:
    network = ipaddress.ip_network(value, strict=False)
    return network.network_address.packed.ljust(16, b"\x00"), network.prefixlen


# ---------------------------------------------------------------- 输入归一 / 时间窗（纯函数）
def test_normalize_query_accepts_ip_domain_url_and_rejects_bad():
    assert trace_search.normalize_query(TARGET_IP)["kind"] == "ip"
    assert trace_search.normalize_query(f"{TARGET_IP}:443")["value"] == TARGET_IP
    assert trace_search.normalize_query(f"[2001:db8::1]:8080")["value"] == "2001:db8::1"
    assert trace_search.normalize_query("2001:db8::1")["value"] == "2001:db8::1"

    got = trace_search.normalize_query("https://Evil.Example.com/a/b?x=1")
    assert got["kind"] == "domain" and got["value"] == "evil.example.com"
    assert trace_search.normalize_query("sub.codex.com.ai/path")["value"] == "sub.codex.com.ai"
    assert trace_search.normalize_query("Codex.com.ai.")["value"] == "codex.com.ai"
    assert trace_search.normalize_query("  codex.com.ai  ")["value"] == "codex.com.ai"

    for bad in ("", "   ", "not a domain", "foo", "a..b", "bad_host!", "x" * 600):
        with pytest.raises(BizError) as exc:
            trace_search.normalize_query(bad)
        assert exc.value.http_status == 400
    with pytest.raises(BizError):
        trace_search.normalize_query("http://")
    with pytest.raises(BizError):
        trace_search.normalize_query("bad\x00value")


def test_resolve_window_range_validation_and_custom():
    now = datetime(2026, 12, 19, 12, 0, 0)
    for key, seconds in trace_search.RANGE_SECONDS.items():
        win = trace_search.resolve_window(key, now=now)
        assert (win["end"] - win["start"]).total_seconds() == seconds
        assert win["live_capped"] is False and win["key"] == key

    default = trace_search.resolve_window("", now=now)
    assert default["key"] == "7d"

    all_win = trace_search.resolve_window("all", now=now)
    assert all_win["start"] is None and all_win["live_capped"] is True
    assert (all_win["end"] - all_win["live_start"]).days == trace_search.LIVE_MAX_DAYS

    custom = trace_search.resolve_window(
        "", start="2026-12-18T08:00:00+08:00", end="2026-12-18T12:00:00Z", now=now,
    )
    assert custom["key"] == "custom"
    assert custom["start"] == datetime(2026, 12, 18, 0, 0)
    assert custom["end"] == datetime(2026, 12, 18, 12, 0)

    with pytest.raises(BizError):
        trace_search.resolve_window("2d", now=now)
    with pytest.raises(BizError):
        trace_search.resolve_window("", start="2026-12-18T00:00:00Z", now=now)
    with pytest.raises(BizError):
        trace_search.resolve_window(
            "", start="2026-12-19T00:00:00Z", end="2026-12-18T00:00:00Z", now=now,
        )
    with pytest.raises(BizError):
        trace_search.resolve_window(
            "", start="2026-10-01T00:00:00Z", end="2026-12-18T00:00:00Z", now=now,
        )
    with pytest.raises(BizError):
        trace_search.resolve_window("", start="not-a-time", end="2026-12-18T00:00:00Z", now=now)


# ---------------------------------------------------------------- 模式配置
def test_mode_config_api_audit_and_permissions(client, auth_headers):
    cfg = client.get("/api/v1/trace/config", headers=auth_headers)
    assert cfg.status_code == 200, cfg.text
    data = cfg.json()["data"]
    assert data["mode"] == "local"
    assert set(data["modes"]) == {"local", "full"}
    assert data["default_range"] == "7d"
    assert "7d" in data["range_keys"] and "all" in data["range_keys"]
    assert data["limits"]["live_slice_limit"] == 5000
    assert data["limits"]["live_max_per_stream"] == 20000

    bad = client.put("/api/v1/trace/config", headers=auth_headers, json={"mode": "fast"})
    assert bad.status_code == 400
    with SessionLocal() as db:
        assert trace_search.get_mode(db) == "local"

    saved = client.put("/api/v1/trace/config", headers=auth_headers, json={"mode": "full"})
    assert saved.status_code == 200, saved.text
    assert saved.json()["data"]["mode"] == "full"
    with SessionLocal() as db:
        assert trace_search.get_mode(db) == "full"
        row = db.query(SystemSetting).filter_by(skey=trace_search.MODE_KEY).one()
        assert row.svalue == "full"
        audit = db.query(OperationAudit).filter_by(op_type="TRACE_SEARCH_CONFIG_UPDATE").one()
        assert json.loads(audit.content) == {"mode": "full"}
        assert audit.operator == "admin"

    # 请求级 mode 覆盖默认值，但必须合法
    overridden = client.get("/api/v1/trace/search",
                            params={"q": TARGET_IP, "mode": "local"},
                            headers=auth_headers)
    assert overridden.status_code == 200, overridden.text
    assert overridden.json()["data"]["mode"] == "local"
    assert overridden.json()["data"]["job"] is None
    denied = client.get("/api/v1/trace/search",
                        params={"q": TARGET_IP, "mode": "bogus"}, headers=auth_headers)
    assert denied.status_code == 400

    # 只读角色：可查、可看配置，不能改
    with SessionLocal() as db:
        if db.query(SystemRole).filter(SystemRole.role_code == "operator").first() is None:
            db.add(SystemRole(role_code="operator", role_name="安全运营",
                              permission_json=["inspection:read", "alert:read"]))
            db.flush()
        if db.query(SystemUser).filter(SystemUser.username == "trace_op").first() is None:
            db.add(SystemUser(username="trace_op",
                              password_hash=hash_password("Op@123456"),
                              role_code="operator", status=1))
        db.commit()
    login = client.post("/api/v1/auth/login",
                        json={"username": "trace_op", "password": "Op@123456"})
    assert login.status_code == 200, login.text
    op_headers = {"Authorization": f"Bearer {login.json()['data']['access_token']}"}
    assert client.get("/api/v1/trace/config", headers=op_headers).status_code == 200
    assert client.get("/api/v1/trace/search", params={"q": TARGET_IP},
                      headers=op_headers).status_code == 200
    assert client.put("/api/v1/trace/config", headers=op_headers,
                      json={"mode": "local"}).status_code == 403
    # 无任何权限的用户连配置都读不到
    client.put("/api/v1/trace/config", headers=auth_headers, json={"mode": "local"})


# ---------------------------------------------------------------- 本地 5 层数据夹具
def _seed_ip_ioc(db, value: str, *, status: str = "active", source_type: str = "IPS",
                 expire_delta: timedelta | None = timedelta(days=1), cidr: bool = False,
                 remark: str = "") -> IocIndicator:
    now = utcnow()
    row = IocIndicator(
        ioc_type="IP", ioc_value=value, normalized_value=value, status=status,
        confidence=90.0, risk_level="high",
        expire_at=(now + expire_delta) if expire_delta is not None else None,
        remark=remark or "测试封禁", source_type=source_type, alert_id="evt-1",
        geo_country="US", geo_province="California", geo_city="LA", geo_isp="ISP",
        created_by="admin",
    )
    db.add(row)
    db.flush()
    packed, prefix = _pack(value)
    db.add(IocIpDetail(ioc_id=row.id, ip_bin=packed, prefix_len=prefix,
                       address_family=4, cidr=value if cidr else None))
    return row


def _seed_local_layers() -> None:
    now = utcnow()
    with SessionLocal() as db:
        # bootstrap 已内置一台演示设备（id 非固定），没有时补建一台用于任务展示
        device = db.query(SecurityDevice).order_by(SecurityDevice.id.asc()).first()
        if device is None:
            device = SecurityDevice(device_code="fw-1", name="边界防火墙",
                                    plugin_code="fw", status="online", auto_dispatch=1)
            db.add(device)
            db.flush()

        exact = _seed_ip_ioc(db, TARGET_IP, remark="精确封禁")
        _seed_ip_ioc(db, "45.83.220.0/24", cidr=True, source_type="TI",
                     expire_delta=timedelta(days=3), remark="网段封禁")
        expired = _seed_ip_ioc(db, TARGET_IP, status="disabled", expire_delta=-timedelta(days=1),
                               remark="已解封旧记录")
        assert expired.id != exact.id

        packed, _ = _pack(WHITELIST_IP)
        db.add(IpWhitelist(ip_value=WHITELIST_IP, prefix_len=32, ip_bin=packed,
                           cidr_flag=0, status=1, remark="业务白名单", created_by="admin"))

        db.add(DeviceTask(
            task_no="TRACE-T-001", ioc_id=exact.id, ioc_type="IP", ioc_value=TARGET_IP,
            device_id=device.id, plugin_code="fw", operation="BLOCK", task_status="SUCCESS",
            request_id="trace-req-1", result_msg="下发成功", created_at=now - timedelta(minutes=10),
            finished_at=now - timedelta(minutes=9),
        ))

        # 域名黑名单（通配）
        dom = IocIndicator(
            ioc_type="DOMAIN", ioc_value="*.evil.example", normalized_value="*.evil.example",
            status="active", source_type="TI", expire_at=now + timedelta(days=2),
            remark="通配封禁", created_by="admin",
        )
        db.add(dom)
        db.flush()
        db.add(IocDomainDetail(ioc_id=dom.id, match_mode="wildcard",
                               root_domain="evil.example", is_wildcard=1))

        # 巡检：两轮（一轮在 7d 窗口内，一轮窗口外）
        run_in = PatrolRun(id=1, trigger="cron", mode="dry-run", status="ok",
                           window_start=now - timedelta(minutes=35),
                           window_end=now - timedelta(minutes=30),
                           created_at=now - timedelta(minutes=30), summary={"candidates": 1})
        run_old = PatrolRun(id=2, trigger="cron", mode="dry-run", status="ok",
                            window_start=now - timedelta(days=10),
                            window_end=now - timedelta(days=10) + timedelta(minutes=5),
                            created_at=now - timedelta(days=10))
        db.add_all([run_in, run_old])
        db.flush()
        db.add(PatrolCandidate(
            run_id=1, ip_value=TARGET_IP, streams="IPS,WAF", hits=7, severity=3,
            rules=[{"key": "waf_reject", "name": "WAF 拒绝高频", "count": 5,
                    "threshold": "≥5", "desc": "窗口内 WAF 拒绝达到阈值",
                    "evidence": ["/admin/login", "/.env"]}],
            samples=["/admin/login"],
            decision="would_block", decision_reason="单窗 5 条 WAF 拒绝",
            first_seen=now - timedelta(minutes=29), last_seen=now - timedelta(minutes=31),
        ))
        db.add(PatrolCandidate(
            run_id=2, ip_value=TARGET_IP, streams="IPS", hits=2, severity=1,
            decision="skipped_internal", decision_reason="窗口外旧轮",
        ))
        db.add(PatrolIpRound(
            run_id=1, ip_value=TARGET_IP, agg_start=now - timedelta(minutes=35),
            agg_end=now - timedelta(minutes=30), hits=7, waf_rejects=4, brute_logins=1,
            streams="IPS,WAF", severity=3,
        ))

        # IPS/WAF 小时聚合：一条以目标 IP 为攻击源（含目标 IP 明细），一条以它为目的地
        db.add(EdgeEventHourly(
            source_code="ips", bucket=now - timedelta(hours=1), requests=8,
            src_ips=json.dumps({TARGET_IP: 6, OTHER_SRC: 2}),
            proxy_ips=json.dumps({TARGET_IP: 1}),
            actions=json.dumps({"block": 5, "alert": 2}),
            ip_detail=json.dumps({
                TARGET_IP: {"d": {"10.0.0.5:443": 4}, "h": {"web.example.com": 4},
                            "a": {"block": 5},
                            "c": {"扫描探测": 5}, "r": {"规则A": 5}},
            }),
            last_active=now - timedelta(hours=1),
        ))
        db.add(EdgeEventHourly(
            source_code="waf", bucket=now - timedelta(hours=2), requests=3,
            src_ips=json.dumps({OTHER_SRC: 3}),
            proxy_ips="{}", actions=json.dumps({"reject": 3}),
            ip_detail=json.dumps({
                OTHER_SRC: {"d": {"45.83.220.10:443": 3}, "a": {"reject": 3}},
            }),
            last_active=now - timedelta(hours=2),
        ))
        # 窗口外旧桶（7d 不命中，30d 命中）
        db.add(EdgeEventHourly(
            source_code="nta", bucket=now - timedelta(days=20), requests=2,
            src_ips=json.dumps({TARGET_IP: 2}), proxy_ips="{}", actions=json.dumps({"alert": 2}),
            ip_detail="{}", last_active=now - timedelta(days=20),
        ))

        # 告警记录
        db.add(AlertEvent(
            alert_id="evt-1", source_system="graylog", title=f"WAF 爆破告警 {TARGET_IP}",
            severity="high", risk_level="high", confidence=95.0,
            src_ips=[TARGET_IP], raw_payload=json.dumps({"src_ip": TARGET_IP}),
            ioc_candidates=[{"ioc_type": "IP", "value": TARGET_IP},
                            {"ioc_type": "DOMAIN", "value": DOMAIN}],
            status="pending", received_at=now - timedelta(minutes=45),
        ))
        db.add(AlertEvent(
            alert_id="evt-2", source_system="graylog", title="无关告警",
            severity="low", risk_level="low", src_ips=["1.1.1.1"],
            raw_payload="{}", status="pending", received_at=now - timedelta(minutes=50),
        ))
        db.add(AlertEvent(
            alert_id="evt-old", source_system="graylog", title=f"旧告警 {TARGET_IP}",
            severity="high", risk_level="high", src_ips=[TARGET_IP],
            raw_payload="{}", status="done", received_at=now - timedelta(days=10),
        ))

        # 恶意域名台账
        db.add(ThreatDomain(
            domain=DOMAIN, threat_names="黑产团伙", app_name="dns", hit_count=2,
            first_seen=now - timedelta(days=2), last_seen=now - timedelta(hours=3),
            last_src_ip=TARGET_IP, source_label="微步 IPS · 出向",
            sample={"onesig_object": DOMAIN},
        ))
        db.commit()


def test_patrol_layer_truncation_evidence_and_ztna_auth_stream(client):
    """超过 200 条候选时给出 total/truncated，证据与命中流可选回可读标签。"""
    now = utcnow()
    with SessionLocal() as db:
        db.add(PatrolRun(
            id=50, trigger="cron", mode="dry-run", status="ok",
            window_start=now - timedelta(minutes=5), window_end=now, created_at=now,
        ))
        db.flush()
        db.add_all([
            PatrolCandidate(
                run_id=50, ip_value=TARGET_IP, streams="ZTNA-AUTH", hits=3, severity=2,
                rules=[{"key": "auth_redirect_scan", "name": "认证前重定向扫描", "count": 2,
                        "threshold": "≥2",
                        "evidence": ["/login?redirect=http://evil.example", "/admin"]}],
                samples=["/login?redirect=http://evil.example"],
                decision="would_block", decision_reason="认证前流多次重定向探测",
                first_seen=now - timedelta(minutes=4), last_seen=now - timedelta(minutes=1),
            )
            for _ in range(203)
        ])
        db.commit()

    with SessionLocal() as db:
        win = trace_search.resolve_window("24h", now=now)
        info = trace_search.normalize_query(TARGET_IP)
        layer = trace_search._layer_patrol(db, info, win)

    assert layer["total"] == 203 and layer["count"] == 200 and layer["truncated"] is True
    first = layer["items"][0]
    assert first["streams"] == ["ZTNA-AUTH"]
    assert first["rules"][0]["evidence"] == ["/login?redirect=http://evil.example", "/admin"]
    assert first["samples"] == ["/login?redirect=http://evil.example"]
    # 标签表只收与流名不同的展示名；未配置独立标签的流（如 ZTNA-AUTH）由前端原样展示流名
    assert all(key == key.upper() for key in layer["stream_labels"])


def test_local_ip_search_all_layers_relations_and_timeline(client, auth_headers):
    _seed_local_layers()

    resp = client.get("/api/v1/trace/search",
                      params={"q": TARGET_IP, "range": "7d", "mode": "local"},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()["data"]
    assert body["query"] == {"raw": TARGET_IP, "value": TARGET_IP, "kind": "ip"}
    assert body["mode"] == "local" and body["job"] is None
    assert body["window"]["key"] == "7d" and body["window"]["live_capped"] is False

    local = body["local"]
    counts = local["counts"]
    assert counts["blacklist"] == 3        # 精确 + /24 网段 + 已解封旧记录
    assert counts["patrol"] == 1           # 窗口内候选（窗口外那轮不计）
    assert counts["edge"] == 2             # ips 源角色 + waf 目的角色（20 天前旧桶不计）
    assert counts["alerts"] == 1           # evt-1（旧告警 evt-old 不计）
    assert counts["threat_domain"] == 0    # 台账按域名查
    assert counts["total"] == 7
    assert local["timeline_truncated"] is False

    bl = local["layers"]["blacklist"]
    assert bl["total"] == 3 and not bl["truncated"]
    values = {it["ioc_value"] for it in bl["items"]}
    assert values == {TARGET_IP, "45.83.220.0/24"}
    exact_item = next(it for it in bl["items"]
                      if it["ioc_value"] == TARGET_IP and it["status"] == "active")
    assert exact_item["active_now"] is True and exact_item["source_label"] == "IPS 阻断"
    assert exact_item["geo"] == "US California LA ISP"
    assert bl["summary"]["statuses"] == {"active": 2, "disabled": 1}
    assert bl["summary"]["active_now"] == 2 and bl["summary"]["tasks"] == 1
    assert bl["whitelist"]["hit"] is False

    assert len(bl["tasks"]) == 1
    task = bl["tasks"][0]
    with SessionLocal() as db:
        device_name = db.get(SecurityDevice, task["device_id"]).name
    assert task["task_no"] == "TRACE-T-001" and task["device_name"] == device_name
    assert task["task_status"] == "SUCCESS"

    patrol_layer = local["layers"]["patrol"]
    assert patrol_layer["count"] == 1 and patrol_layer["total"] == 1
    cand = patrol_layer["items"][0]
    assert cand["decision"] == "would_block" and cand["decision_label"] == "可封禁"
    assert cand["hits"] == 7 and cand["streams"] == ["IPS", "WAF"]
    assert cand["rules"] == [{
        "key": "waf_reject", "name": "WAF 拒绝高频", "count": 5,
        "threshold": "≥5", "desc": "窗口内 WAF 拒绝达到阈值",
        "evidence": ["/admin/login", "/.env"],
    }]
    assert cand["samples"] == ["/admin/login"]
    assert patrol_layer["stream_labels"]["IPS"] == "IPS 入侵防御"
    assert patrol_layer["stream_labels"]["WAF"] == "WAF 应用防火墙"
    assert patrol_layer["summary"]["decisions"] == {"would_block": 1}
    assert patrol_layer["summary"]["hits_total"] == 7
    assert len(patrol_layer["rounds"]) == 1
    assert patrol_layer["rounds"][0]["hits"] == 7
    assert patrol_layer["rounds"][0]["waf_rejects"] == 4
    assert patrol_layer["summary"]["runs_in_window"] == 1

    edge = local["layers"]["edge"]
    assert edge["count"] == 2
    by_code = {it["source_code"]: it for it in edge["items"]}
    ips_row = by_code["ips"]
    assert ips_row["roles"] == ["src", "proxy"]
    assert ips_row["hits"] == 7 and ips_row["src_hits"] == 6 and ips_row["proxy_hits"] == 1
    assert ips_row["dst_ips"] == {"10.0.0.5:443": 4}
    assert ips_row["dst_domains"] == {"web.example.com": 4}
    assert ips_row["actions"] == {"block": 5}
    assert ips_row["cats"] == {"扫描探测": 5}
    assert ips_row["source_label"] == "IPS 入侵防御"
    waf_row = by_code["waf"]
    assert waf_row["roles"] == ["dst"] and waf_row["hits"] == 3
    assert waf_row["dst_domains"] == {}      # 目的角色不归属源侧域名
    assert waf_row["srcs"] == [{"ip": OTHER_SRC, "count": 3}]
    assert edge["summary"]["hits_total"] == 10
    assert edge["summary"]["sources"] == {"ips": 7, "waf": 3}

    alerts = local["layers"]["alerts"]
    assert alerts["count"] == 1
    alert = alerts["items"][0]
    assert alert["alert_id"] == "evt-1"
    assert alert["matched_fields"] == ["title", "src_ips", "ioc_candidates", "raw_payload"]
    assert alerts["summary"]["statuses"] == {"pending": 1}

    assert local["layers"]["threat_domain"]["supported"] is False

    # 时间线：本地事件按时间倒序合并，带层级与来源
    timeline = local["timeline"]
    assert timeline and timeline == sorted(timeline, key=lambda e: e["ts"], reverse=True)
    kinds = {e["kind"] for e in timeline}
    assert {"blacklist", "patrol", "edge", "alerts"} <= kinds
    bl_events = [e for e in timeline if e["kind"] == "blacklist"]
    assert any(e["title"].startswith("黑名单记录") and e["level"] == "danger" for e in bl_events)
    assert any(e["title"].startswith("封禁任务") and e["level"] == "success" for e in bl_events)
    assert any(e["title"].startswith("巡检判定") and "可封禁" in e["title"] for e in timeline)
    edge_events = [e for e in timeline if e["kind"] == "edge"]
    # ips 行是该 IP 作为攻击源（danger），waf 行是作为目的地址（warning）
    assert any(e["level"] == "danger" and "IPS" in e["title"] for e in edge_events)
    assert any(e["level"] == "warning" and "目的地址" in e["title"] for e in edge_events)
    alert_events = [e for e in timeline if e["kind"] == "alerts"]
    assert alert_events and alert_events[0]["level"] == "danger" and alert_events[0]["data"]["status"] == "pending"
    # 旧告警（10 天前）不在 7d 窗口时间线里
    assert all(e["data"].get("alert_id") != "evt-old" for e in alert_events)

    # 关系图：中心 + 同源/目的 IP（connect）、告警里的关联域名（alert）
    rel = local["relations"]
    assert rel["center"] == f"ip:{TARGET_IP}"
    center = rel["nodes"][0]
    assert center["is_center"] is True and center["kind"] == "ip"
    edge_map = {(e["source"], e["target"]): e for e in rel["edges"]}
    assert ("ip:10.0.0.5" in {n["id"] for n in rel["nodes"]})
    assert ("ip:45.83.220.30" in {n["id"] for n in rel["nodes"]})
    assert ("domain:codex.com.ai" in {n["id"] for n in rel["nodes"]})
    assert ("domain:web.example.com" in {n["id"] for n in rel["nodes"]})
    conn = edge_map.get((f"ip:{TARGET_IP}", "ip:10.0.0.5"))
    assert conn and conn["type"] == "connect" and conn["count"] == 4
    dst_domain_edge = edge_map.get((f"ip:{TARGET_IP}", "domain:web.example.com"))
    assert dst_domain_edge and dst_domain_edge["type"] == "domain"
    assert dst_domain_edge["count"] == 4
    src_edge = edge_map.get((f"ip:{TARGET_IP}", f"ip:{OTHER_SRC}"))
    assert src_edge and src_edge["type"] == "connect" and src_edge["count"] == 3
    dom_edge = edge_map.get((f"ip:{TARGET_IP}", "domain:codex.com.ai"))
    assert dom_edge and dom_edge["type"] == "alert"
    assert all(e["source"] == f"ip:{TARGET_IP}" for e in rel["edges"])
    assert not rel["truncated"]


def test_local_ip_search_cidr_only_and_whitelist(client, auth_headers):
    _seed_local_layers()

    # 仅命中 /24 网段（无精确 IOC 行）
    cidr = client.get("/api/v1/trace/search",
                      params={"q": CIDR_IP, "range": "7d", "mode": "local"},
                      headers=auth_headers).json()["data"]["local"]
    assert cidr["counts"]["blacklist"] == 1
    assert cidr["layers"]["blacklist"]["items"][0]["ioc_value"] == "45.83.220.0/24"
    assert cidr["counts"]["alerts"] == 0
    assert [e["kind"] for e in cidr["timeline"]] == ["blacklist"]
    assert cidr["relations"]["edges"] == []

    # 白名单命中
    wl = client.get("/api/v1/trace/search",
                    params={"q": WHITELIST_IP, "range": "7d", "mode": "local"},
                    headers=auth_headers).json()["data"]["local"]
    assert wl["counts"]["blacklist"] == 1     # /24 网段仍然命中
    check = wl["layers"]["blacklist"]["whitelist"]
    assert check["hit"] is True
    assert check["match"] == f"{WHITELIST_IP}/32"
    assert [e["ip_value"] for e in check["entries"]] == [WHITELIST_IP]
    assert check["entries"][0]["remark"] == "业务白名单"


def test_local_domain_search_blacklist_threat_domain_and_alerts(client, auth_headers):
    _seed_local_layers()

    # 台账：精确 / 父域 / 子域都能命中
    for query in (DOMAIN, "sub.codex.com.ai", "codex.com.ai"):
        resp = client.get("/api/v1/trace/search",
                          params={"q": query, "range": "7d", "mode": "local"},
                          headers=auth_headers)
        assert resp.status_code == 200, resp.text
        local = resp.json()["data"]["local"]
        assert local["counts"]["threat_domain"] == 1, query
        row = local["layers"]["threat_domain"]["items"][0]
        assert row["domain"] == DOMAIN and row["threat_names"] == "黑产团伙"
        assert row["hit_count"] == 2 and row["last_src_ip"] == TARGET_IP
        assert local["counts"]["patrol"] == 0 and local["layers"]["patrol"]["supported"] is False
        assert local["counts"]["edge"] == 0 and local["layers"]["edge"]["supported"] is False
        kinds = {e["kind"] for e in local["timeline"]}
        assert "threat_domain" in kinds
        # 域名作为中心，台账里的来源 IP 进入关联关系
        rel = local["relations"]
        assert rel["center"] == f"domain:{query}"
        ids = {n["id"]: n for n in rel["nodes"]}
        assert f"ip:{TARGET_IP}" in ids
        # 查子域时台账命中的父域也作为域名节点入图（中心自身不重复入图）
        if query == "sub.codex.com.ai":
            assert f"domain:{DOMAIN}" in ids and ids[f"domain:{DOMAIN}"]["kind"] == "domain"
        threat_edge = next(e for e in rel["edges"] if e["target"] == f"ip:{TARGET_IP}")
        assert threat_edge["type"] in {"threat", "alert"}

    # 通配黑名单域名：父域 / 子域都命中
    for query in ("evil.example", "a.evil.example"):
        local = client.get("/api/v1/trace/search",
                           params={"q": query, "range": "7d", "mode": "local"},
                           headers=auth_headers).json()["data"]["local"]
        bl = local["layers"]["blacklist"]
        assert bl["count"] == 1, query
        assert bl["items"][0]["ioc_value"] == "*.evil.example"
        assert bl["items"][0]["ioc_type"] == "DOMAIN"

    # 告警里 ioc_candidates 含域名：精确域名能命中，且按域名查时目的 IP 层不支持
    local = client.get("/api/v1/trace/search",
                       params={"q": DOMAIN, "range": "7d", "mode": "local"},
                       headers=auth_headers).json()["data"]["local"]
    assert local["counts"]["alerts"] == 1
    alert = local["layers"]["alerts"]["items"][0]
    assert alert["matched_fields"] == ["ioc_candidates"]
    # 无关域名全 0
    empty = client.get("/api/v1/trace/search",
                       params={"q": "nothing.example.org", "range": "7d", "mode": "local"},
                       headers=auth_headers).json()["data"]["local"]
    assert empty["counts"]["total"] == 0
    assert empty["timeline"] == []
    assert list(empty["relations"]["edges"]) == []


def test_local_search_layer_failure_is_isolated(client, monkeypatch):
    _seed_local_layers()

    def boom(*_a, **_k):
        raise RuntimeError("edge layer down")

    monkeypatch.setattr(trace_search, "_layer_edge", boom)
    info = trace_search.normalize_query(TARGET_IP)
    win = trace_search.resolve_window("7d")
    with SessionLocal() as db:
        result = trace_search.local_search(db, info, win)
    assert result["layers"]["edge"]["count"] == 0
    assert "edge layer down" in result["layers"]["edge"]["error"]
    assert result["layers"]["blacklist"]["count"] == 3
    assert result["layers"]["patrol"]["count"] == 1
    assert result["counts"]["edge"] == 0
    assert result["counts"]["total"] == 5


def test_local_search_window_all_and_bad_query(client, auth_headers):
    _seed_local_layers()
    body = client.get("/api/v1/trace/search",
                      params={"q": TARGET_IP, "range": "all", "mode": "local"},
                      headers=auth_headers).json()["data"]
    assert body["window"]["key"] == "all"
    assert body["window"]["start"] is None
    assert body["window"]["live_capped"] is True
    local = body["local"]
    # all：巡检窗口外那轮、20 天前 edge 桶都回来；alerts 本地只夹近 30 天
    assert local["counts"]["patrol"] == 2
    assert local["counts"]["edge"] == 3
    assert any(it["source_code"] == "nta" for it in local["layers"]["edge"]["items"])
    assert local["counts"]["alerts"] == 2  # evt-1 + 10 天前的 evt-old（≤30 天）

    # 30d 窗口同样覆盖 20 天前 edge 桶
    month = client.get("/api/v1/trace/search",
                       params={"q": TARGET_IP, "range": "30d", "mode": "local"},
                       headers=auth_headers).json()["data"]["local"]
    assert month["counts"]["edge"] == 3 and month["counts"]["patrol"] == 2

    bad = client.get("/api/v1/trace/search", params={"q": "not a ip"}, headers=auth_headers)
    assert bad.status_code == 400
    assert client.get("/api/v1/trace/search",
                      params={"q": TARGET_IP, "range": "2d"},
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/trace/search",
                      params={"q": TARGET_IP, "start": "2026-12-01T00:00:00Z"},
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/trace/search", headers=auth_headers).status_code in (400, 422)


# ---------------------------------------------------------------- Lucene 查询与字段预算
def test_graylog_fields_and_live_query_respect_mapping():
    stream = {
        "label": "微步 IPS",
        "source_code": "ips",
        "stream_id": "stream-1",
        "field_mapping": {"src_ip": "attacker_ip", "dst_domain": "http_host"},
    }
    fields = trace_search.graylog_fields_for(stream, "ip")
    assert fields[0] == "attacker_ip"
    assert "source_ip" in fields and "destination_ip" in fields
    dom_fields = trace_search.graylog_fields_for(stream, "domain")
    assert dom_fields[0] == "http_host"
    assert "dst_domain" in dom_fields

    # 映射列优先；IP 查询用等值 + 全文，不拼通配
    q = trace_search.build_live_query("ip", TARGET_IP, stream)
    assert q.startswith('(attacker_ip:"45.83.220.10"')
    assert f'"{TARGET_IP}"' in q and ":*" not in q

    # 域名：转小写、转义引号、加字段通配与全文通配
    dq = trace_search.build_live_query("domain", 'Evil"Codex.COM.ai', stream)
    assert 'http_host:"evil\\"codex.com.ai"' in dq
    assert 'http_host:*evil\\"codex.com.ai*' in dq
    assert 'message:*evil\\"codex.com.ai*' in dq
    assert dq.startswith("(") and " OR " in dq

    # 请求列：预算内补上 src/dst/url/domain/action/username/rule 映射列
    req_stream = {
        "field_mapping": {"src_ip": "attacker_ip", "dst_ip": "target_ip",
                          "url": "request_url", "dst_domain": "http_host",
                          "action": "disposition", "username": "account",
                          "rule": "signature"},
        "required_fields": ["src_ip", "action"],
        "optional_fields": ["username", "rule"],
    }
    req = trace_search._live_request_fields(req_stream)
    for col in ("attacker_ip", "target_ip", "request_url", "http_host",
                "disposition", "account", "signature", "timestamp"):
        assert col in req, col
    assert len(req) <= 32 and len(set(req)) == len(req)


# ---------------------------------------------------------------- 分片取数
def test_initial_slices_cover_window_newest_first():
    start = datetime(2026, 1, 1, 0, 0, 0)
    cases = {1: 1, 4: 1, 12: 3, 24: 6, 48: 2, 72: 3, 7 * 24: 7, 30 * 24: 10}
    for hours, expected in cases.items():
        end = start + timedelta(hours=hours)
        slices = trace_search._initial_slices(start, end)
        assert len(slices) == expected, hours
        assert slices[0][1] == end and slices[-1][0] == start
        for s, e in slices:
            assert e > s
            assert start <= s < e <= end
        assert slices == sorted(slices, key=lambda x: x[1], reverse=True)
        for a, b in zip(slices, slices[1:]):
            assert a[0] == b[1]  # 首尾相接不重叠不留缝
    assert trace_search._initial_slices(start, start) == []


def test_collect_splits_full_slice_binary_newest_half_first():
    end = datetime(2026, 1, 1, 4, 0, 0)
    start = end - timedelta(hours=4)
    calls: list[tuple[datetime, datetime]] = []

    def fetch(s, e, limit):
        calls.append((s, e))
        if (e - s).total_seconds() > 3600:
            return [{"burst": 1}, {"burst": 2}][:limit]
        return [{"slice": s.isoformat()}]

    progress: list[dict] = []
    got = trace_search.collect_stream_records(
        fetch, start, end, slice_limit=2, max_total=100,
        min_slice_seconds=60, max_calls=20, on_progress=progress.append,
    )
    assert got["error"] == "" and got["truncated"] is False and got["cancelled"] is False
    # 4h 整片 → 二分 2h → 新半 2h 再二分 1h；旧半 2h 同样再二分 1h。
    # 1h 片返回 1 条（未打满）不再二分：共 1 + 1 + 2 + 1 + 2 = 7 次
    assert got["calls"] == 7 and len(calls) == 7
    # 先拉较新的一半（新半在前）
    assert calls[1] == (datetime(2026, 1, 1, 2, 0), datetime(2026, 1, 1, 4, 0))
    assert calls[2] == (datetime(2026, 1, 1, 3, 0), datetime(2026, 1, 1, 4, 0))
    assert calls[3] == (datetime(2026, 1, 1, 2, 0), datetime(2026, 1, 1, 3, 0))
    assert got["records"] == [
        {"slice": datetime(2026, 1, 1, 3, 0).isoformat()},
        {"slice": datetime(2026, 1, 1, 2, 0).isoformat()},
        {"slice": datetime(2026, 1, 1, 1, 0).isoformat()},
        {"slice": datetime(2026, 1, 1, 0, 0).isoformat()},
    ]
    assert progress and progress[-1]["fetched"] == 4


def test_collect_stops_on_max_total_max_calls_error_and_cancel():
    end = datetime(2026, 1, 1, 12, 0, 0)
    start = end - timedelta(hours=12)      # 3 片（每片 4h）

    # max_total 截断
    got = trace_search.collect_stream_records(
        lambda s, e, limit: [{"n": 1}, {"n": 2}, {"n": 3}][:limit],
        start, end, slice_limit=3, max_total=4, min_slice_seconds=10 ** 6, max_calls=10,
    )
    assert got["truncated"] is True and got["calls"] == 2 and len(got["records"]) == 4
    assert got["error"] == ""

    # max_calls 截断
    got = trace_search.collect_stream_records(
        lambda s, e, limit: [{"n": 1}],
        start, end, slice_limit=5, max_total=100, min_slice_seconds=60, max_calls=2,
    )
    assert got["truncated"] is True and got["calls"] == 2 and len(got["records"]) == 2

    # 单片打满且已到最小分片粒度 → 标记截断但仍收下
    got = trace_search.collect_stream_records(
        lambda s, e, limit: [{"n": 1}, {"n": 2}][:limit],
        start, end, slice_limit=2, max_total=100, min_slice_seconds=10 ** 6, max_calls=10,
    )
    assert got["truncated"] is True and len(got["records"]) == 6 and got["calls"] == 3

    # 单次调用异常：保留已取到的记录并带出错误
    calls = {"n": 0}

    def flaky(s, e, limit):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("mcp boom")
        return [{"n": 1}]

    got = trace_search.collect_stream_records(
        flaky, start, end, slice_limit=5, max_total=100,
        min_slice_seconds=60, max_calls=10,
    )
    assert got["error"] == "mcp boom"
    assert got["calls"] == 2 and got["records"] == [{"n": 1}]
    assert got["truncated"] is False

    # 取消标记：在分片边界生效，保留已取到的
    flag = {"stop": False}
    calls = {"n": 0}

    def cancelling(s, e, limit):
        calls["n"] += 1
        flag["stop"] = True
        return [{"n": calls["n"]}]

    got = trace_search.collect_stream_records(
        cancelling, start, end, slice_limit=5, max_total=100,
        min_slice_seconds=60, max_calls=10, cancel_check=lambda: flag["stop"],
    )
    assert got["cancelled"] is True
    assert got["records"] == [{"n": 1}] and got["calls"] == 1


# ---------------------------------------------------------------- 实时记录归一与聚合
def test_aggregate_live_records_filters_groups_and_relations():
    stream = {"label": "微步 IPS", "source_code": "ips", "stream_id": "s1"}
    info = trace_search.normalize_query(TARGET_IP)
    start = datetime(2026, 12, 19, 0, 0)
    end = datetime(2026, 12, 19, 1, 0)
    records = [
        {"timestamp": "2026-12-19T00:50:00Z", "src_ip": f"{TARGET_IP}:41234",
         "dst_ip": "45.83.220.30:443", "dst_domain": "codex.com.ai",
         "url": f"http://codex.com.ai/login?ip={TARGET_IP}", "action": "block",
         "rule_name": "规则A", "username": "alice", "message": f"命中 {TARGET_IP}"},
        {"timestamp": "2026-12-19T00:40:00Z", "src_ip": TARGET_IP,
         "dst_ip": "45.83.220.31", "dst_domain": "codex.com.ai",
         "action": "alert", "rule_name": "规则B", "username": "bob",
         "message": "other"},
        {"timestamp": "2026-12-19T00:30:00Z", "src_ip": TARGET_IP,
         "dst_ip": "45.83.220.31", "action": "block", "message": "again"},
        # 不匹配：任何字段都不含目标 IP
        {"timestamp": "2026-12-19T00:20:00Z", "src_ip": "1.1.1.1", "action": "block"},
        # 只有 message 列带目标 → 也算命中
        {"timestamp": "2026-12-19T00:10:00Z", "message": f"raw text {TARGET_IP}",
         "src_ip": "45.83.220.31:80", "action": "reject"},
        "not-a-dict",
    ]
    agg = trace_search.aggregate_live_records(records, info, stream, start, end)
    assert agg["matched"] == 4
    assert agg["action_counts"] == {"block": 2, "observe": 1, "reject": 1}
    assert agg["top_src"] == [
        {"value": TARGET_IP, "count": 3},
        {"value": "45.83.220.31", "count": 1},
    ]
    assert agg["top_dst"] == [
        {"value": "45.83.220.31", "count": 2},
        {"value": "45.83.220.30", "count": 1},
    ]
    assert agg["top_domain"] == [{"value": "codex.com.ai", "count": 2}]
    assert agg["top_user"] == [{"value": "alice", "count": 1}, {"value": "bob", "count": 1}]
    assert any(u["value"].startswith("http://codex.com.ai/login") for u in agg["top_url"])
    assert agg["first_ts"] == "2026-12-19T00:10:00"
    assert agg["last_ts"] == "2026-12-19T00:50:00"

    # 时间线：按 (时间桶, 流, 动作) 分组，带计数与规则
    timeline = agg["timeline"]
    assert len(timeline) == 4
    block_items = [t for t in timeline if t["action"] == "block"]
    assert len(block_items) == 2 and sum(t["count"] for t in block_items) == 2
    newest_block = next(t for t in block_items if t["ts"] == "2026-12-19T00:50:00")
    assert newest_block["stream"] == "微步 IPS"
    assert newest_block["sample"]["src_ip"] == TARGET_IP
    assert newest_block["rules"] == [{"name": "规则A", "count": 1}]
    observe = next(t for t in timeline if t["action"] == "observe")
    assert observe["rules"] == [{"name": "规则B", "count": 1}]
    reject = next(t for t in timeline if t["action"] == "reject")
    assert reject["count"] == 1 and reject["stream"] == "微步 IPS"

    # 样例：最新的在前，已压成展示字段
    samples = agg["samples"]
    assert len(samples) == 4
    assert samples[0]["ts"] == "2026-12-19T00:50:00"
    assert samples[0]["src_ip"] == TARGET_IP and samples[0]["src_port"] == "41234"
    assert samples[0]["dst_ip"] == "45.83.220.30" and samples[0]["dst_port"] == "443"
    assert samples[0]["domain"] == "codex.com.ai"
    assert samples[0]["action_norm"] == "block"
    assert "message" in samples[0]["matched_fields"]

    # 关系：同源目的 IP、域名、用户（中心自身不进入）
    targets = agg["relation_targets"]
    assert f"ip:{TARGET_IP}" not in targets
    assert "ip:45.83.220.30" in targets and targets["ip:45.83.220.30"]["rel"] == "connect"
    assert "domain:codex.com.ai" in targets
    assert "user:alice" in targets and targets["user:alice"]["rel"] == "user"
    assert "user:alice" in targets
    exported = json.loads(json.dumps(targets, ensure_ascii=False))
    assert exported["ip:45.83.220.30"]["count"] >= 1
    assert "block" in exported["ip:45.83.220.30"]["actions"]


# ---------------------------------------------------------------- 实时任务（全量模式）
def _seed_patrol_streams() -> None:
    with SessionLocal() as db:
        db.add(PatrolSetting(
            id=1, enabled=1, mcp_url="http://graylog.local/mcp", mcp_token="t",
            mcp_auth="token", mcp_tool="search_messages", mcp_stream_tool="list_streams",
            mcp_args="", interval_seconds=300, overlap_seconds=60, max_records=2000,
            timeout_seconds=30, repeat_hours=24, ineffective_hits=3, mode="dry-run",
            streams=[
                {"name": "IPS", "label": "微步 IPS", "source_code": "ips",
                 "stream_id": "stream-ips-1", "enabled": True},
                {"name": "WAF", "label": "WAF", "source_code": "waf",
                 "stream_id": "stream-waf-1", "enabled": True},
                {"name": "NTA", "label": "NTA", "source_code": "nta",
                 "stream_id": "stream-nta-1", "enabled": False},
                {"name": "空流", "label": "空流", "source_code": "x",
                 "stream_id": "", "enabled": True},
            ],
        ))
        db.commit()


class _StubClient:
    pass


def test_full_mode_live_job_polls_and_finishes(client, auth_headers, monkeypatch):
    _seed_patrol_streams()
    calls: list[dict] = []

    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: _StubClient())

    def fake_mcp_search(client, cfg, schema, stream, query, start, end, limit, fields):
        calls.append({"stream": stream["label"], "query": query, "fields": fields,
                      "limit": limit, "span": (end - start).total_seconds()})
        if stream["label"] == "微步 IPS":
            return [{
                "timestamp": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "src_ip": f"{TARGET_IP}:40000", "dst_ip": "45.83.220.30:443",
                "dst_domain": "codex.com.ai", "url": "http://codex.com.ai/a",
                "action": "block", "rule_name": "规则A", "username": "alice",
                "message": f"hit {TARGET_IP}",
            }]
        return []

    monkeypatch.setattr(trace_search, "_mcp_search", fake_mcp_search)

    # 默认模式 local（未改配置）→ 即使 status 有数据也不起任务
    local_resp = client.get("/api/v1/trace/search",
                            params={"q": TARGET_IP, "range": "1h"},
                            headers=auth_headers).json()["data"]
    assert local_resp["mode"] == "local" and local_resp["job"] is None
    assert calls == []

    # 请求级 mode=full 覆盖默认；单流失败隔离由下面的用例覆盖
    started = client.get("/api/v1/trace/search",
                         params={"q": TARGET_IP, "range": "1h", "mode": "full"},
                         headers=auth_headers)
    assert started.status_code == 200, started.text
    data = started.json()["data"]
    assert data["mode"] == "full"
    job = data["job"]
    assert job and job["id"] and job["status"] in {"queued", "running", "done"}
    job_id = job["id"]

    # 轮询直到终态（线程任务很快）
    import time as _time
    final = None
    for _ in range(200):
        polled = client.get(f"/api/v1/trace/jobs/{job_id}", headers=auth_headers)
        assert polled.status_code == 200, polled.text
        final = polled.json()["data"]
        if final["status"] in {"done", "failed", "cancelled"}:
            break
        _time.sleep(0.02)
    assert final is not None and final["status"] == "done", final
    result = final["result"]
    assert result["status"] == "ok" and result["cancelled"] is False
    assert result["matched"] == 1 and result["fetched"] == 1
    assert result["window"]["capped"] is False
    names = [s["name"] for s in result["streams"]]
    assert names == ["微步 IPS", "WAF"]         # 停用/无 stream_id 的流不进任务
    by_name = {s["name"]: s for s in result["streams"]}
    assert by_name["微步 IPS"]["status"] == "ok" and by_name["微步 IPS"]["matched"] == 1
    assert by_name["微步 IPS"]["stream_id"] == "stream-ips-1"
    assert by_name["WAF"]["status"] == "empty" and by_name["WAF"]["matched"] == 0
    assert result["stats"]["actions"] == {"block": 1}
    assert result["stats"]["top_dst"][0]["value"] == "45.83.220.30"
    assert result["stats"]["top_domain"][0]["value"] == "codex.com.ai"
    assert result["timeline"] and result["timeline"][0]["kind"] == "live"
    assert result["timeline"][0]["action"] == "block"
    assert result["samples"][0]["src_ip"] == TARGET_IP
    rel = result["relations"]
    assert rel["center"] == f"ip:{TARGET_IP}"
    assert {n["id"] for n in rel["nodes"]} >= {"ip:45.83.220.30", "domain:codex.com.ai",
                                               "user:alice"}
    assert result["first_ts"] and result["last_ts"]
    # 查询确实按映射列拼、带上了请求列预算
    assert calls and all(c["stream"] in {"微步 IPS", "WAF"} for c in calls)
    assert all(TARGET_IP in c["query"] for c in calls)
    assert all(c["limit"] == trace_search.LIVE_SLICE_LIMIT for c in calls)
    assert all(c["span"] <= 3600 for c in calls)
    assert all(isinstance(c["fields"], list) and c["fields"] for c in calls)

    # 任务不存在
    missing = client.get("/api/v1/trace/jobs/does-not-exist", headers=auth_headers)
    assert missing.status_code == 404
    assert client.post("/api/v1/trace/jobs/does-not-exist/cancel",
                       headers=auth_headers).status_code == 404


def test_full_mode_job_isolates_stream_errors(client, auth_headers, monkeypatch):
    _seed_patrol_streams()
    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: _StubClient())

    def fake_mcp_search(client, cfg, schema, stream, query, start, end, limit, fields):
        if stream["label"] == "微步 IPS":
            raise RuntimeError("mcp stream ips down")
        return [{"timestamp": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "src_ip": "45.83.220.31", "action": "block",
                 "message": f"with {TARGET_IP}"}]

    monkeypatch.setattr(trace_search, "_mcp_search", fake_mcp_search)
    data = client.get("/api/v1/trace/search",
                      params={"q": TARGET_IP, "range": "1h", "mode": "full"},
                      headers=auth_headers).json()["data"]
    job_id = data["job"]["id"]

    import time as _time
    final = None
    for _ in range(200):
        final = client.get(f"/api/v1/trace/jobs/{job_id}", headers=auth_headers).json()["data"]
        if final["status"] in {"done", "failed", "cancelled"}:
            break
        _time.sleep(0.02)
    assert final and final["status"] == "done", final
    result = final["result"]
    assert result["status"] == "partial"
    by_name = {s["name"]: s for s in result["streams"]}
    assert by_name["微步 IPS"]["status"] == "error"
    assert "mcp stream ips down" in by_name["微步 IPS"]["error"]
    assert by_name["WAF"]["status"] == "ok" and by_name["WAF"]["matched"] >= 1
    assert result["matched"] >= 1


def test_full_mode_cancel_and_no_streams(client, auth_headers, monkeypatch):
    # 无已启用流：任务直接 failed，不起线程
    cfg = SimpleNamespace(streams=[{"label": "停用", "enabled": False, "stream_id": ""}])
    info = trace_search.normalize_query(TARGET_IP)
    win = trace_search.resolve_window("1h")
    job = trace_search.create_live_job(info, win, cfg)
    assert job["status"] == "failed"
    assert "没有已启用的日志流" in job["error"]
    assert trace_search.get_job(job["id"]) is not None

    # 取消：只对运行中任务写取消标记并标记 cancel_requested
    fake_id = "tracecancel01"
    trace_search._save_job({
        "id": fake_id, "status": "running", "query": TARGET_IP, "kind": "ip",
        "range_key": "1h", "start": None, "end": None, "capped": False,
        "progress": {"total": 1, "done": 0, "streams": []}, "result": None,
        "error": "", "created_at": None, "updated_at": None, "cancel_requested": False,
    })
    resp = client.post(f"/api/v1/trace/jobs/{fake_id}/cancel", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["cancel_requested"] is True
    assert cache.get(f"{trace_search.CANCEL_PREFIX}{fake_id}")
    after = client.get(f"/api/v1/trace/jobs/{fake_id}", headers=auth_headers).json()["data"]
    assert after["cancel_requested"] is True and after["status"] == "running"

    # 已完成的任务不再接受取消标记
    done_id = "tracedone01"
    trace_search._save_job({
        "id": done_id, "status": "done", "query": TARGET_IP, "kind": "ip",
        "range_key": "1h", "start": None, "end": None, "capped": False,
        "progress": {"total": 1, "done": 1, "streams": []}, "result": {"status": "ok"},
        "error": "", "created_at": None, "updated_at": None, "cancel_requested": False,
    })
    done_resp = client.post(f"/api/v1/trace/jobs/{done_id}/cancel", headers=auth_headers)
    assert done_resp.status_code == 200
    assert done_resp.json()["data"]["cancel_requested"] is False
    assert cache.get(f"{trace_search.CANCEL_PREFIX}{done_id}") is None


def test_full_mode_search_uses_saved_config_and_caps_window(client, auth_headers, monkeypatch):
    _seed_patrol_streams()
    client.put("/api/v1/trace/config", headers=auth_headers, json={"mode": "full"})
    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: _StubClient())
    monkeypatch.setattr(trace_search, "_mcp_search",
                        lambda *a, **k: [])
    # range=all：实时层夹到近 30 天并在窗口与任务上标注 capped
    data = client.get("/api/v1/trace/search", params={"q": TARGET_IP, "range": "all"},
                      headers=auth_headers).json()["data"]
    assert data["mode"] == "full"
    assert data["window"]["live_capped"] is True
    job = data["job"]
    assert job["capped"] is True
    assert job["start"] and job["end"]
    import time as _time
    for _ in range(200):
        polled = client.get(f"/api/v1/trace/jobs/{job['id']}",
                            headers=auth_headers).json()["data"]
        if polled["status"] in {"done", "failed", "cancelled"}:
            break
        _time.sleep(0.02)
    result = polled["result"]
    assert result["window"]["capped"] is True
    assert result["status"] == "ok"
    # 空结果时流状态为 empty，样例/时间线为空
    assert result["matched"] == 0 and result["samples"] == [] and result["timeline"] == []
    assert all(s["status"] == "empty" for s in result["streams"])


# ---------------------------------------------------------------- 实时取数时间形态（Graylog 7.1 range_seconds）
def test_relative_range_tool_queries_whole_window_once(client, monkeypatch):
    """只声明 range_seconds 的工具：7d 不能切 7 片，否则最近命中重复 7 次。"""
    info = trace_search.normalize_query(TARGET_IP)
    stream = {"label": "零信任接入", "name": "ZTNA", "stream_id": "sid-ztna",
              "source_code": "ztna", "field_mapping": {}, "query": ""}
    end = datetime(2026, 12, 22, 10, 0, 0)
    start = end - timedelta(days=7)
    schema = {"properties": {
        "streams": {"type": "array"}, "query": {"type": "string"},
        "range_seconds": {"type": "integer"}, "limit": {"type": "integer"},
        "fields": {"type": "array"},
    }}

    class RelClient:
        def tool_schema(self, name):
            return schema

    calls: list[dict] = []

    def fake_mcp(cl, cfg, sch, st, query, s, e, limit, fields):
        calls.append({"s": s, "e": e, "limit": limit})
        return [
            {"_id": "m1", "timestamp": "2026-12-22T09:00:00Z",
             "src_ip": TARGET_IP, "action": "block"},
            {"_id": "m2", "timestamp": "2026-12-22T09:00:00Z",
             "src_ip": TARGET_IP, "action": "block"},
        ]

    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: RelClient())
    monkeypatch.setattr(trace_search, "_mcp_search", fake_mcp)
    res = trace_search._stream_partial(
        info, stream, SimpleNamespace(tool="search_messages"), start, end)
    assert len(calls) == 1                       # 整窗只查一次
    assert calls[0]["s"] == start and calls[0]["e"] == end
    assert calls[0]["limit"] == trace_search.LIVE_SLICE_LIMIT
    assert res["status"] == "ok" and res["matched"] == 2 and res["fetched"] == 2
    assert res["partial"]["matched"] == 2
    assert res["window_seconds"] == 7 * 86400

    # map_arguments 实际发出的是 range_seconds=整窗秒数，且不带 from/to
    args = patrol.map_arguments(schema, stream_id="sid-ztna", query="x",
                                start=start, end=end, limit=100, fields=["timestamp"])
    assert args["range_seconds"] == 7 * 86400 and "from" not in args


def test_mcp_search_tool_is_error_raises_and_retries_without_fields():
    """工具级 isError 不能静默当 0 条：带 fields 被拒先退回无 fields，仍失败则抛出文本。"""
    schema = {"properties": {"query": {"type": "string"}, "stream_id": {"type": "string"},
                             "range_seconds": {"type": "integer"}, "limit": {"type": "integer"},
                             "fields": {"type": "array"}}}
    start = datetime(2026, 12, 15, 10, 0, 0)
    end = datetime(2026, 12, 22, 10, 0, 0)
    calls: list[dict] = []

    class FieldRejectClient:
        def call_tool(self, name, arguments):
            calls.append(dict(arguments))
            if arguments.get("fields"):
                return {"isError": True,
                        "content": [{"type": "text", "text": "unknown fields: url"}]}
            return {"content": [{"type": "text", "text": json.dumps(
                {"messages": [{"_id": "m1", "src_ip": TARGET_IP}]})}]}

    got = trace_search._mcp_search(FieldRejectClient(), SimpleNamespace(tool="search_messages"),
                                   schema, {"stream_id": "s1"}, "q", start, end, 100,
                                   ["src_ip", "url"])
    assert len(calls) == 2 and "fields" not in calls[1]
    assert [r["_id"] for r in got] == ["m1"]

    class AlwaysErrorClient:
        def call_tool(self, name, arguments):
            return {"isError": True, "content": [{"type": "text", "text": "limit too large"}]}

    with pytest.raises(McpError) as exc:
        trace_search._mcp_search(AlwaysErrorClient(), SimpleNamespace(tool="search_messages"),
                                 schema, {"stream_id": "s1"}, "q", start, end, 5000, [])
    assert "limit too large" in str(exc.value)


def test_relative_retry_shrinks_limit_then_window_and_marks_truncated(monkeypatch):
    """range_seconds/limit 被服务端拒绝时按阶梯降级重试，并标注窗口缩短（truncated）。"""
    info = trace_search.normalize_query(TARGET_IP)
    stream = {"label": "零信任接入", "name": "ZTNA", "stream_id": "sid-ztna",
              "source_code": "ztna", "field_mapping": {}, "query": ""}
    start = datetime(2026, 12, 15, 10, 0, 0)
    end = datetime(2026, 12, 22, 10, 0, 0)
    schema = {"properties": {
        "streams": {"type": "array"}, "query": {"type": "string"},
        "range_seconds": {"type": "integer"}, "limit": {"type": "integer"},
        "fields": {"type": "array"},
    }}

    class RelClient:
        def tool_schema(self, name):
            return schema

    seen: list[tuple[int, int]] = []

    def fake_mcp(cl, cfg, sch, st, query, s, e, limit, fields):
        span = int((e - s).total_seconds())
        seen.append((span, limit))
        if limit > 1000:
            raise McpError("MCP 工具返回错误：limit must be <= 1000")
        if span > 86400:
            raise McpError("MCP 工具返回错误：range_seconds must be <= 86400")
        return [{"_id": "m1", "timestamp": "2026-12-22T09:00:00Z",
                 "src_ip": TARGET_IP, "action": "block"}]

    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: RelClient())
    monkeypatch.setattr(trace_search, "_mcp_search", fake_mcp)
    res = trace_search._stream_partial(
        info, stream, SimpleNamespace(tool="search_messages"), start, end)
    assert seen == [(7 * 86400, 5000), (7 * 86400, 1000), (86400, 1000)]
    assert res["status"] == "ok" and res["matched"] == 1
    assert res["truncated"] is True and res["window_seconds"] == 86400


def test_relative_retry_reports_error_instead_of_silent_zero(monkeypatch):
    """降级全失败时流状态为 error 并带错误文本，而不是显示取回 0。"""
    info = trace_search.normalize_query(TARGET_IP)
    stream = {"label": "WAF", "name": "WAF", "stream_id": "sid-waf",
              "source_code": "waf", "field_mapping": {}, "query": ""}
    start = datetime(2026, 12, 22, 9, 0, 0)
    end = datetime(2026, 12, 22, 10, 0, 0)
    schema = {"properties": {"streams": {"type": "array"}, "query": {"type": "string"},
                             "range_seconds": {"type": "integer"}, "limit": {"type": "integer"},
                             "fields": {"type": "array"}}}

    class ErrClient:
        def tool_schema(self, name):
            return schema

    def fake_mcp(*args, **kwargs):
        raise McpError("MCP 工具返回错误：invalid query syntax")

    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: ErrClient())
    monkeypatch.setattr(trace_search, "_mcp_search", fake_mcp)
    res = trace_search._stream_partial(
        info, stream, SimpleNamespace(tool="search_messages"), start, end)
    assert res["status"] == "error" and res["fetched"] == 0
    assert "invalid query syntax" in res["error"]


def test_dedupe_records_only_by_graylog_message_id():
    """按 Graylog 全局消息 ID 去重；无 ID 的记录原样保留，不按内容误删。"""
    recs = [{"_id": "a", "src_ip": "1.1.1.1"}, {"_id": "a", "src_ip": "1.1.1.1"},
            {"src_ip": "1.1.1.1"}, {"src_ip": "1.1.1.1"},
            {"gl2_message_id": "b"}, {"gl2_message_id": "b"}]
    out = trace_search._dedupe_records(recs)
    assert len(out) == 4


def test_unique_live_streams_keeps_child_and_excludes_from_broad():
    """同 stream_id 的通配流与子流都保留：子流独立统计，通配流查询排除子流避免重复。"""
    streams = [
        {"label": "零信任接入", "stream_id": "s1", "query": "", "enabled": True},
        {"label": "零信任接入-认证前", "stream_id": "s1",
         "query": "l7_app_request_type:redirect_auth", "enabled": True},
        {"label": "零信任-匿名", "stream_id": "s1",
         "query": "l7_app_request_type:anonymous_access", "enabled": True},
        {"label": "WAF", "stream_id": "s2", "query": "", "enabled": True},
    ]
    picked = trace_search._unique_live_streams(streams)
    assert [s["label"] for s in picked] == [
        "零信任接入", "零信任接入-认证前", "零信任-匿名", "WAF"]
    assert picked[0]["exclude_queries"] == [
        "l7_app_request_type:redirect_auth", "l7_app_request_type:anonymous_access"]
    assert "exclude_queries" not in picked[1] and "exclude_queries" not in picked[3]
    broad_query = trace_search.build_live_query("ip", TARGET_IP, picked[0])
    assert "AND NOT (l7_app_request_type:redirect_auth)" in broad_query
    assert "AND NOT (l7_app_request_type:anonymous_access)" in broad_query
    child_query = trace_search.build_live_query("ip", TARGET_IP, picked[1])
    assert child_query.startswith("(l7_app_request_type:redirect_auth) AND (")
    assert "NOT" not in child_query
    # 完全相同的 (stream_id, query) 重复配置只保留一条
    dup = trace_search._unique_live_streams(
        streams[1:3] + [dict(streams[1], label="重复")])
    assert [s["label"] for s in dup] == ["零信任接入-认证前", "零信任-匿名"]
    # 子流都未启用（不在 streams 里）时通配流不排除任何条件
    only_broad = trace_search._unique_live_streams([streams[0], streams[3]])
    assert "exclude_queries" not in only_broad[0]


def test_shared_stream_id_child_stream_reported_independently(monkeypatch):
    """共用 stream_id 的两条流各自查询、独立返回命中；通配流查询带排除、子流带自身条件。"""
    info = trace_search.normalize_query(TARGET_IP)
    broad = {"label": "零信任接入", "name": "ZTNA", "stream_id": "sid-ztna",
             "source_code": "ztna", "field_mapping": {}, "query": ""}
    child = {"label": "零信任接入-认证前", "name": "ZTNA-AUTH", "stream_id": "sid-ztna",
             "source_code": "ztna", "field_mapping": {},
             "query": "l7_app_request_type:redirect_auth"}
    streams = trace_search._unique_live_streams([broad, child])
    start = datetime(2026, 12, 15, 10, 0, 0)
    end = datetime(2026, 12, 22, 10, 0, 0)
    schema = {"properties": {
        "streams": {"type": "array"}, "query": {"type": "string"},
        "range_seconds": {"type": "integer"}, "limit": {"type": "integer"},
        "fields": {"type": "array"},
    }}

    class RelClient:
        def tool_schema(self, name):
            return schema

    queries: list[str] = []

    def fake_mcp(cl, cfg, sch, st, query, s, e, limit, fields):
        queries.append(query)
        ts = "2026-12-22T09:00:00Z" if "redirect_auth" in query and "NOT" not in query \
            else "2026-12-22T08:00:00Z"
        return [{"_id": f"id-{len(queries)}", "timestamp": ts,
                 "src_ip": TARGET_IP, "action": "block"}]

    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: RelClient())
    monkeypatch.setattr(trace_search, "_mcp_search", fake_mcp)
    cfg = SimpleNamespace(tool="search_messages")
    results = [trace_search._stream_partial(info, s, cfg, start, end) for s in streams]
    assert len(queries) == 2
    assert "AND NOT (l7_app_request_type:redirect_auth)" in queries[0]
    assert queries[1].startswith("(l7_app_request_type:redirect_auth) AND (")
    assert [r["matched"] for r in results] == [1, 1]
    assert results[1]["name"] == "零信任接入-认证前" and results[1]["status"] == "ok"


def test_build_live_query_combines_stream_base_query():
    stream = {"label": "零信任认证前", "query": "l7_app_request_type:redirect_auth",
              "field_mapping": {}}
    query = trace_search.build_live_query("ip", TARGET_IP, stream)
    assert query.startswith("(l7_app_request_type:redirect_auth) AND (")
    assert TARGET_IP in query
    plain = trace_search.build_live_query("ip", TARGET_IP, {"field_mapping": {}})
    assert not plain.startswith("(") or "redirect_auth" not in plain


# ---------------------------------------------------------------- 诊断辅助
def test_diag_fields_and_config_info(client, auth_headers):
    _seed_patrol_streams()
    info = client.get("/api/v1/trace/config", headers=auth_headers).json()["data"]
    assert [s["stream_id"] for s in info["streams"]] == ["stream-ips-1", "stream-waf-1"]

    # 纯函数：normalize_query 对 URL 中的端口 / 路径处理
    assert trace_search.normalize_query("http://evil.example:8080/x")["value"] == "evil.example"
    assert trace_search.normalize_query("https://45.83.220.10:8443/x")["value"] == TARGET_IP
