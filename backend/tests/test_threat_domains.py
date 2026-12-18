"""恶意域名清单：采集、去重累计、增量水位、配置校验与「只备查不封禁」边界。"""
from __future__ import annotations

from datetime import datetime, timedelta

from app.database import SessionLocal, utcnow
from app.models import DeviceTask, IocIndicator, PatrolSetting, ThreatDomain
from app.services import threat_domains


def _seed_ips_stream(stream_id: str = "stream-ips-1") -> None:
    with SessionLocal() as db:
        db.add(PatrolSetting(
            id=1, enabled=0, mcp_url="http://graylog.local/mcp", mcp_token="t",
            mcp_auth="token", mcp_tool="search_messages", mcp_stream_tool="list_streams",
            mcp_args="", interval_seconds=300, overlap_seconds=60, max_records=2000,
            timeout_seconds=30, repeat_hours=24, ineffective_hits=3, mode="dry-run",
            streams=[{"name": "IPS", "label": "IPS 入侵防御", "source_code": "ips",
                      "stream_id": stream_id, "enabled": True}],
        ))
        db.commit()


def _raw_records() -> list[dict]:
    return [
        {"timestamp": "2026-12-18T10:00:00.000Z", "onesig_object": "Codex.com.ai.",
         "onesig_app_name": "dns", "onesig_threat_name": "黑产团伙", "src_ip": "10.0.0.5:41234"},
        {"timestamp": "2026-12-18T10:05:00.000Z", "onesig_object": "codex.com.ai",
         "onesig_app_name": "dns", "onesig_threat_name": "黑产团伙", "src_ip": "10.0.0.6"},
        {"timestamp": "2026-12-18T10:06:00.000Z", "onesig_object": "evil.example.net",
         "onesig_app_name": "dns", "onesig_threat_name": "恶意软件", "src_ip": "10.0.0.7"},
        # 非法/非域名值必须被丢弃
        {"timestamp": "2026-12-18T10:07:00.000Z", "onesig_object": "1.2.3.4",
         "onesig_app_name": "dns", "onesig_threat_name": "黑产团伙"},
        {"timestamp": "2026-12-18T10:08:00.000Z", "onesig_object": "not a domain",
         "onesig_app_name": "dns", "onesig_threat_name": "黑产团伙"},
        {"timestamp": "2026-12-18T10:09:00.000Z", "onesig_app_name": "dns"},
    ]


def test_collect_upserts_domains_and_never_blocks(client, auth_headers, monkeypatch):
    _seed_ips_stream("stream-ips-1")
    calls: list[dict] = []

    def fake_fetch(cfg, stream_id, start, end, db, limit=None):
        calls.append({"stream_id": stream_id, "start": start, "end": end, "query": cfg["query"]})
        # 只有最后一个窗口（贴近 now）返回数据：回填按天切片，不能每个切片都灌同一批
        return _raw_records() if abs((utcnow() - end).total_seconds()) < 120 else []

    monkeypatch.setattr(threat_domains, "_fetch_slice", fake_fetch)

    resp = client.post("/api/v1/threat-domains/collect", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["status"] == "ok"
    assert data["fetched"] == len(_raw_records())
    assert data["domains"] == 2
    assert data["new"] == 2
    assert data["updated"] == 0
    # 默认回填 7 天、按天切片；stream_id 复用 IPS 数据源，查询用本模块自己的 query
    assert len(calls) == 7
    assert {c["stream_id"] for c in calls} == {"stream-ips-1"}
    assert calls[0]["query"] == "onesig_app_name:dns"

    with SessionLocal() as db:
        rows = {r.domain: r for r in db.query(ThreatDomain).all()}
        assert set(rows) == {"codex.com.ai", "evil.example.net"}
        codex = rows["codex.com.ai"]
        assert codex.hit_count == 2
        assert codex.threat_names == "黑产团伙"
        assert codex.app_name == "dns"
        assert codex.last_src_ip == "10.0.0.6"
        assert codex.first_seen == datetime(2026, 12, 18, 10, 0)
        assert codex.last_seen == datetime(2026, 12, 18, 10, 5)
        assert codex.source_label == "IPS 入侵防御"
        assert codex.sample["onesig_object"] == "codex.com.ai"
        # 只备查：不建 IOC、不生成任务
        assert db.query(IocIndicator).count() == 0
        assert db.query(DeviceTask).count() == 0

    # 列表 + 过滤
    listed = client.get("/api/v1/threat-domains", headers=auth_headers).json()["data"]
    assert listed["total"] == 2
    assert listed["items"][0]["domain"] == "evil.example.net"      # 最近命中倒序
    assert listed["items"][1]["threat_names"] == ["黑产团伙"]
    filtered = client.get("/api/v1/threat-domains",
                          params={"keyword": "codex", "threat": "黑产"},
                          headers=auth_headers).json()["data"]
    assert [i["domain"] for i in filtered["items"]] == ["codex.com.ai"]

    overview = client.get("/api/v1/threat-domains/overview",
                          headers=auth_headers).json()["data"]
    assert overview["total"] == 2
    assert {t["name"] for t in overview["threats"]} == {"黑产团伙", "恶意软件"}
    assert overview["last_status"] == "ok"

    export = client.get("/api/v1/threat-domains/export", headers=auth_headers)
    assert export.status_code == 200
    body = export.content.decode("utf-8-sig")
    assert "域名" in body and "codex.com.ai" in body and "黑产团伙" in body


def test_collect_incremental_uses_cursor_and_respects_interval(client, auth_headers, monkeypatch):
    _seed_ips_stream()
    calls: list[tuple[datetime, datetime]] = []

    def fake_fetch(cfg, stream_id, start, end, db, limit=None):
        calls.append((start, end))
        return _raw_records()[:2] if abs((utcnow() - end).total_seconds()) < 120 else []

    monkeypatch.setattr(threat_domains, "_fetch_slice", fake_fetch)
    first = client.post("/api/v1/threat-domains/collect", headers=auth_headers).json()["data"]
    assert first["status"] == "ok"
    assert len(calls) == 7

    with SessionLocal() as db:
        cursor = db.get(threat_domains.ThreatDomainSetting, 1).cursor_end
    assert cursor is not None

    calls.clear()
    second = client.post("/api/v1/threat-domains/collect", headers=auth_headers).json()["data"]
    assert second["status"] == "ok"
    assert second["mode"] == "incremental"
    assert len(calls) == 1                          # 增量只取一段，不重复回填全天
    assert calls[0][0] == cursor
    assert second["updated"] == 1                   # 已有域名再次命中 → 累计而非新建
    with SessionLocal() as db:
        row = db.query(ThreatDomain).filter_by(domain="codex.com.ai").one()
        assert row.hit_count == 4                   # 2 + 2

    # cron 在间隔内跳过
    with SessionLocal() as db:
        skipped = threat_domains.run_collect(db, trigger="cron")
    assert skipped["status"] == "skipped"


def test_collect_error_keeps_cursor(client, auth_headers, monkeypatch):
    _seed_ips_stream()
    monkeypatch.setattr(threat_domains, "_fetch_slice",
                        lambda cfg, sid, s, e, db, limit=None:
                        _raw_records()[:1] if abs((utcnow() - e).total_seconds()) < 120 else [])
    ok = client.post("/api/v1/threat-domains/collect", headers=auth_headers).json()["data"]
    assert ok["status"] == "ok"
    with SessionLocal() as db:
        cursor = db.get(threat_domains.ThreatDomainSetting, 1).cursor_end

    def boom(*a, **k):
        raise RuntimeError("mcp down")

    monkeypatch.setattr(threat_domains, "_fetch_slice", boom)
    failed = client.post("/api/v1/threat-domains/collect", headers=auth_headers)
    assert failed.status_code == 200
    body = failed.json()["data"]
    assert body["status"] == "error"
    assert "mcp down" in body["message"]
    with SessionLocal() as db:
        row = db.get(threat_domains.ThreatDomainSetting, 1)
        assert row.cursor_end == cursor              # 失败不推进水位，下轮重试同段
        assert row.last_status == "error"


def test_config_roundtrip_validation_and_cursor_reset(client, auth_headers):
    _seed_ips_stream("stream-ips-9")
    cfg = client.get("/api/v1/threat-domains/config", headers=auth_headers).json()["data"]
    assert cfg["stream_ready"] is True
    assert cfg["effective_stream_id"] == "stream-ips-9"
    assert cfg["query"] == "onesig_app_name:dns"
    assert any(s["source_code"] == "ips" for s in cfg["streams"])

    saved = client.put("/api/v1/threat-domains/config", headers=auth_headers, json={
        "enabled": False, "query": "onesig_app_name:dns AND onesig_threat_name:黑产团伙",
        "interval_seconds": 600, "backfill_days": 14, "record_src_ip": False,
        "threat_field": "onesig_threat_name", "source_label": "微步 IPS · 出向",
    })
    assert saved.status_code == 200, saved.text
    got = saved.json()["data"]
    assert got["enabled"] is False
    assert got["interval_seconds"] == 600
    assert got["backfill_days"] == 14
    assert got["record_src_ip"] is False
    assert got["effective_source_label"] == "微步 IPS · 出向"

    # 非法配置被拒
    assert client.put("/api/v1/threat-domains/config", headers=auth_headers,
                      json={"query": ""}).status_code == 400
    assert client.put("/api/v1/threat-domains/config", headers=auth_headers,
                      json={"domain_field": "bad field!"}).status_code == 400
    assert client.put("/api/v1/threat-domains/config", headers=auth_headers,
                      json={"interval_seconds": 30}).status_code in (400, 422)

    # 切换查询后旧水位作废
    from app.models import ThreatDomainSetting
    with SessionLocal() as db:
        row = db.get(ThreatDomainSetting, 1)
        row.cursor_end = utcnow() - timedelta(hours=1)
        db.commit()
    client.put("/api/v1/threat-domains/config", headers=auth_headers,
               json={"query": "onesig_app_name:dns"})
    with SessionLocal() as db:
        assert db.get(ThreatDomainSetting, 1).cursor_end is None


def test_manual_backfill_days_overrides_window(client, auth_headers, monkeypatch):
    _seed_ips_stream()
    calls: list[tuple[datetime, datetime]] = []
    monkeypatch.setattr(threat_domains, "_fetch_slice",
                        lambda cfg, sid, s, e, db, limit=None: calls.append((s, e)) or [])
    resp = client.post("/api/v1/threat-domains/collect",
                       params={"backfill_days": 2}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert len(calls) == 2
