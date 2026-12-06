"""边界安全产品分析测试：预聚合去重、只读本地报表、动态数据源清单、API。

MCP 取数层 mock 掉，只测合并与读数逻辑。
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from app.database import SessionLocal
from app.models import EdgeCollectState, EdgeEventHourly
from app.services import edge_analysis, edge_collector, patrol_settings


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


NOW = datetime(2026, 12, 3, 18, 0, 0)


def _rec(ip, seen_at, action="block", severity="high"):
    return {"seen_at": seen_at, "src_ip": ip, "action": action,
            "severity": severity, "rule": "rule-1"}


def test_norm_records_reads_contract_fields():
    """字段映射后的契约字段 src_ip/action/severity 被正确归一。"""
    records = [
        {"src_ip": "8.8.8.8", "ts": "2026-12-03 17:30:00",
         "action": "block", "severity": "high"},
        {"src_ip": "", "action": "block"},  # 无 IP 的坏行跳过
    ]
    out = edge_collector._norm_records(records, NOW)
    assert len(out) == 1
    assert out[0]["src_ip"] == "8.8.8.8"
    assert out[0]["action"] == "block" and out[0]["severity"] == "high"


def test_merge_dedupes_overlapping_batches(db):
    """两轮重叠：重复事件不重计；src_ips/actions/severities 按原值汇总。"""
    base = NOW - timedelta(minutes=3)
    recs = [_rec("8.8.8.8", base + timedelta(seconds=i)) for i in range(3)]
    recs.append(_rec("1.1.1.1", base + timedelta(seconds=50), action="alert", severity="low"))
    edge_collector.merge_records(db, "ips", recs)
    row = db.query(EdgeEventHourly).filter_by(source_code="ips").one()
    assert row.requests == 4
    assert json.loads(row.src_ips) == {"8.8.8.8": 3, "1.1.1.1": 1}
    assert json.loads(row.actions) == {"block": 3, "alert": 1}
    assert json.loads(row.severities) == {"high": 3, "low": 1}

    # 第二轮完全重叠 + 1 条新增：重复的 skip，新增计数
    more = [_rec("8.8.8.8", base + timedelta(seconds=i)) for i in range(3)]
    more.append(_rec("9.9.9.9", base + timedelta(seconds=90)))
    # 这 3 条 8.8.8.8 与第一轮的 base+0/1/2 秒时间戳相同 → 去重；9.9.9.9 新增
    edge_collector.merge_records(db, "ips", more)
    db.refresh(row)
    assert row.requests == 5
    assert json.loads(row.src_ips)["9.9.9.9"] == 1


def test_overview_reads_store_only(db, monkeypatch):
    """报表只读本地预聚合，聚合出攻击IP/动作/级别/趋势/Top IP。"""
    from app.services import lba
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    recs = [_rec("8.8.8.8", NOW - timedelta(minutes=10) + timedelta(seconds=i))
            for i in range(3)]  # 时间戳不同，避免被事件键去重
    recs.append(_rec("1.1.1.1", NOW - timedelta(minutes=5), action="alert", severity="low"))
    edge_collector.merge_records(db, "ips", recs)
    db.commit()

    ov = edge_analysis.overview(db, source_code="ips", range_key="24h", refresh=True)
    assert ov["source"] == "store"
    assert ov["requests_total"] == 4
    assert ov["src_ip_count"] == 2
    assert ov["action_breakdown"] == {"block": 3, "alert": 1}
    assert ov["severity_breakdown"] == {"high": 3, "low": 1}
    assert ov["top_ips"][0] == {"ip": "8.8.8.8", "count": 3}
    assert len(ov["trend"]) >= 1


def test_overview_empty_store(db, monkeypatch):
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    ov = edge_analysis.overview(db, source_code="waf", range_key="24h", refresh=True)
    assert ov["source"] == "store_empty"
    assert ov["requests_total"] == 0 and ov["src_ip_count"] == 0


def test_overview_rejects_bad_source(db):
    from app.common import BizError
    with pytest.raises(BizError):
        edge_analysis.overview(db, source_code="ztna", range_key="24h")


def test_overview_situ_alias_maps_to_nta(db, monkeypatch):
    """历史路径 /analysis/situ（态感）归一到 nta，不再 400。"""
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    ov = edge_analysis.overview(db, source_code="situ", range_key="24h", refresh=True)
    assert ov["source_code"] == "nta"
    assert ov["source"] == "store_empty"


def test_purpose_edge_flag_survives_normalize():
    """purpose 含 edge 的源规范化后仍保留 edge（菜单/采集器依赖它）。"""
    streams = patrol_settings.normalize_streams([
        {"name": "IPS", "purpose": ["patrol", "edge"], "stream_id": "abc"},
    ])
    assert "edge" in streams[0]["purpose"]
    cfg = type("C", (), {"streams": streams})()
    assert [s["source_code"] for s in edge_collector.edge_streams(cfg)] == ["ips"]


def test_api_overview_and_sources(client, auth_headers, monkeypatch):
    """API：报表与数据源清单可见；报表只读本地。"""
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    with SessionLocal() as db:
        edge_collector.merge_records(
            db, "waf", [_rec("6.6.6.6", NOW - timedelta(minutes=2), action="deny")])
        db.commit()
    resp = client.get("/api/v1/edge/overview?source=waf&range=24h&refresh=true",
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["src_ip_count"] == 1
    assert data["action_breakdown"] == {"deny": 1}

    src = client.get("/api/v1/edge/sources", headers=auth_headers)
    assert src.status_code == 200
    codes = [i["source_code"] for i in src.json()["data"]["items"]]
    assert "ips" in codes and "waf" in codes


def test_norm_records_c_scheme_proxy_split():
    """C 方案：配白名单取 XFF 真实客户端；没配时代理源单列不进攻击榜。"""
    from app.services import ip_verdict

    raw = {
        "src_ip": "10.20.30.10", "source_ip": "10.20.30.10",
        "xff_raw": "203.0.113.77, 10.20.30.10",
        "ts": "2026-12-03 17:30:00", "action": "block", "severity": "high",
    }
    trusted = ip_verdict.IpVerdictConfig(trusted_proxy_cidrs=("10.20.30.0/24",))
    judged = [dict(raw)]
    ip_verdict.apply(judged, trusted)
    out = edge_collector._norm_records(judged, NOW, trusted)
    assert out[0]["src_ip"] == "203.0.113.77"
    assert out[0]["proxy_ip"] == ""

    plain = ip_verdict.IpVerdictConfig()
    judged2 = [dict(raw)]
    ip_verdict.apply(judged2, plain)
    out2 = edge_collector._norm_records(judged2, NOW, plain)
    assert out2[0]["src_ip"] == "10.20.30.10"
    assert out2[0]["proxy_ip"] == "10.20.30.10"


def test_overview_splits_proxy_ips_from_top(db, monkeypatch):
    """报表：Top 攻击 IP 不含代理源，proxy_ips 单列展示。"""
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    recs = [
        {**_rec("10.20.30.10", NOW - timedelta(minutes=6)), "proxy_ip": "10.20.30.10"},
        _rec("203.0.113.77", NOW - timedelta(minutes=5)),
    ]
    edge_collector.merge_records(db, "waf", recs)
    db.commit()
    ov = edge_analysis.overview(db, "waf", "24h", refresh=True)
    assert [i["ip"] for i in ov["top_ips"]] == ["203.0.113.77"]
    assert [i["ip"] for i in ov["proxy_ips"]] == ["10.20.30.10"]
    assert ov["proxy_ip_count"] == 1
