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
    """字段映射后的契约字段 src_ip/action/dst_ip 被正确归一。

    severity 不再进归一结果：真机 0/20，页面已取消「严重级别分布」。
    """
    records = [
        {"src_ip": "8.8.8.8", "ts": "2026-12-03 17:30:00",
         "action": "block", "severity": "high", "dst_ip": "10.0.0.5"},
        {"src_ip": "", "action": "block"},  # 无 IP 的坏行跳过
    ]
    out = edge_collector._norm_records(records, NOW)
    assert len(out) == 1
    assert out[0]["src_ip"] == "8.8.8.8"
    assert out[0]["action"] == "block" and out[0]["dst_ip"] == "10.0.0.5"
    assert "severity" not in out[0]


def test_merge_dedupes_overlapping_batches(db):
    """两轮重叠：重复事件不重计；src_ips/actions 按原值汇总。"""
    base = NOW - timedelta(minutes=3)
    recs = [_rec("8.8.8.8", base + timedelta(seconds=i)) for i in range(3)]
    recs.append(_rec("1.1.1.1", base + timedelta(seconds=50), action="alert", severity="low"))
    edge_collector.merge_records(db, "ips", recs)
    row = db.query(EdgeEventHourly).filter_by(source_code="ips").one()
    assert row.requests == 4
    assert json.loads(row.src_ips) == {"8.8.8.8": 3, "1.1.1.1": 1}
    assert json.loads(row.actions) == {"block": 3, "alert": 1}
    # severities 已停写（真机 0/20、页面取消该图）：新桶不再累加，列留空
    assert row.severities is None

    # 第二轮完全重叠 + 1 条新增：重复的 skip，新增计数
    more = [_rec("8.8.8.8", base + timedelta(seconds=i)) for i in range(3)]
    more.append(_rec("9.9.9.9", base + timedelta(seconds=90)))
    # 这 3 条 8.8.8.8 与第一轮的 base+0/1/2 秒时间戳相同 → 去重；9.9.9.9 新增
    edge_collector.merge_records(db, "ips", more)
    db.refresh(row)
    assert row.requests == 5
    assert json.loads(row.src_ips)["9.9.9.9"] == 1


def test_overview_reads_store_only(db, monkeypatch):
    """报表只读本地预聚合，聚合出攻击IP/动作/趋势/Top IP（不再出级别分布）。"""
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
    # 严重级别分布已取消：severity 在真机实测 0/20，空图只会误导
    assert "severity_breakdown" not in ov
    assert ov["top_ips"][0]["ip"] == "8.8.8.8" and ov["top_ips"][0]["count"] == 3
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


# ---------------------------------------------------------------- Top IP 明细
# 2026-12-12：Top 源 IP 从「只有次数」扩到「目标 IP / 动作三分 / 攻击分类」。
# 三个维度都在采集侧按桶累加，读数侧只合并榜单里的 IP。

def _raw(ip, seen_at, action="1", dst="10.0.0.5", rule="SQL注入攻击",
         url="/a?id=1", threat=None, domain=None):
    rec = {"src_ip": ip, "ts": seen_at.strftime("%Y-%m-%d %H:%M:%S"),
           "action": action, "severity": "high", "rule": rule,
           "dst_ip": dst, "url": url}
    if threat:
        rec["threat_type"] = threat
    if domain is not None:
        rec["dst_domain"] = domain
    return rec


def _norm(rows, action_map=None):
    """走真实归一链路（raw → 契约字段 + 动作桶 + 分类），不手搓中间结构。"""
    return edge_collector._norm_records(rows, NOW, action_map=action_map)


def test_norm_records_extracts_dst_action_bucket_and_category():
    """dst_ip / 动作桶 / 攻击分类在归一阶段就派生好，聚合层不再猜。"""
    from app.services import attack_cat
    out = edge_collector._norm_records([_raw("8.8.8.8", NOW)], NOW,
                                       action_map={"1": "block"})
    assert out[0]["dst_ip"] == "10.0.0.5"
    assert out[0]["act"] == "blocked"          # 1 → block（value_mapping）→ 拦截
    assert out[0]["cat"] == attack_cat.categorize("SQL注入攻击")
    assert out[0]["cat"] == "sqli"
    # 原始值仍原样保留给动作分布图，不被折算值覆盖
    assert out[0]["action"] == "1"


# 2026-12-12：值映射「配了不生效」回归。配置是 {字段: {原始值: 标准词}} 两层，
# 归一链路只认拆过层的那一层；整份结构直传会让 .get("1") 永远落空。
def test_action_map_of_unwraps_field_level():
    """配置 → 动作映射：必须拆掉字段层，只取 action 那一组。"""
    stream = {"value_mapping": {"action": {"1": "observe", "3": "block"}}}
    assert edge_collector.action_map_of(stream) == {"1": "observe", "3": "block"}
    # 没配（或配在别的字段名下）就是空表，不猜
    assert edge_collector.action_map_of({}) == {}
    assert edge_collector.action_map_of({"value_mapping": None}) == {}
    assert edge_collector.action_map_of({"value_mapping": {"severity": {"3": "high"}}}) == {}
    assert edge_collector.action_map_of({"value_mapping": {"action": "bad"}}) == {}


def test_action_map_of_feeds_normalize_bucket():
    """走真实链路：配置里的 1/3 → 仅记录 / 拦截，而不是全落「未知」。"""
    stream = {"value_mapping": {"action": {"1": "observe", "3": "block"}}}
    amap = edge_collector.action_map_of(stream)
    assert _norm([_raw("8.8.8.8", NOW, action="1")], amap)[0]["act"] == "monitored"
    assert _norm([_raw("8.8.8.8", NOW, action="3")], amap)[0]["act"] == "blocked"
    # 整份两层结构直传是错的（.get("1") 落空 → 关键词兜底 → unknown）：
    # 这条断言是防回退的护栏，别改成「能过就行」
    assert _norm([_raw("8.8.8.8", NOW, action="1")], stream["value_mapping"])[0]["act"] == "unknown"



def test_action_bucket_three_way_split():
    """拦截 / 通过 / 封禁 三分：observe 单列「仅记录」，不混进「通过」。"""
    assert edge_collector._action_bucket("block") == "blocked"
    assert edge_collector._action_bucket("reject") == "blocked"
    assert edge_collector._action_bucket("ban") == "banned"
    assert edge_collector._action_bucket("pass") == "passed"
    assert edge_collector._action_bucket("observe") == "monitored"
    assert edge_collector._action_bucket("audit") == "monitored"
    assert edge_collector._action_bucket("whatever") == "unknown"


def test_categorize_uses_word_boundary_for_ascii():
    """ASCII 关键词按词边界：'Threat Detected' 不许命中 rat（曾是真事故）。"""
    from app.services import attack_cat
    assert attack_cat.categorize("Threat Detected") == "other"
    assert attack_cat.categorize("powershell 执行") == "other"      # shell 不许命中 powershell
    assert attack_cat.categorize("WebShell upload blocked") == "webshell"
    assert attack_cat.categorize("Apache Log4j2 RCE") == "exploit"
    assert attack_cat.categorize("Nmap port scan") == "scan"
    assert attack_cat.categorize("SSH brute force") == "bruteforce"
    assert attack_cat.categorize("命令执行攻击") == "exploit"
    # 设备直接给了契约 threat_type 就采信，不再按规则名猜
    assert attack_cat.categorize("某厂商自定义名称", threat_type="c2") == "c2"
    assert attack_cat.categorize("", "", "/upload/shell.jsp") == "webshell"


def test_merge_builds_ip_detail_per_bucket(db):
    """明细按桶累加：同一 IP 的目标 IP / 动作 / 分类各自计数。"""
    base = NOW - timedelta(minutes=10)
    recs = [
        _raw("8.8.8.8", base + timedelta(seconds=0), action="block", threat="sqli"),
        _raw("8.8.8.8", base + timedelta(seconds=1), action="pass", threat="scan"),
        _raw("8.8.8.8", base + timedelta(seconds=2), action="block", dst="10.0.0.9",
             threat="sqli"),
    ]
    edge_collector.merge_records(db, "waf", _norm(recs))
    row = db.query(EdgeEventHourly).filter_by(source_code="waf").one()
    detail = json.loads(row.ip_detail)["8.8.8.8"]
    assert detail["d"] == {"10.0.0.5": 2, "10.0.0.9": 1}
    assert detail["a"] == {"blocked": 2, "passed": 1}
    assert detail["c"] == {"sqli": 2, "scan": 1}

    # 完全重叠的第二轮：事件键去重同时挡住明细重复累加
    edge_collector.merge_records(db, "waf", _norm(recs))
    db.refresh(row)
    detail = json.loads(row.ip_detail)["8.8.8.8"]
    assert detail["a"] == {"blocked": 2, "passed": 1}


def test_merge_detail_order_is_count_desc_then_capped(db, monkeypatch):
    """每个 IP 的目标 IP 按计数降序截断，长尾丢弃不影响 Top。"""
    monkeypatch.setattr(edge_collector, "DST_CAP", 2)
    base = NOW - timedelta(minutes=20)
    recs = [_raw("8.8.8.8", base + timedelta(seconds=i), dst=f"10.0.0.{i}")
            for i in range(5)]
    recs.append(_raw("8.8.8.8", base + timedelta(seconds=9), dst="10.0.0.0"))
    edge_collector.merge_records(db, "waf", _norm(recs))
    row = db.query(EdgeEventHourly).filter_by(source_code="waf").one()
    dst = json.loads(row.ip_detail)["8.8.8.8"]["d"]
    assert len(dst) == 2 and dst["10.0.0.0"] == 2


def test_trim_detail_keeps_only_ips_that_survive_in_src_ips():
    """明细裁剪以 src_ips 计数为准：留下的一定覆盖页面可见的 Top。"""
    src_ips = {f"1.1.1.{i}": i + 1 for i in range(10)}
    detail = {ip: {"a": {"blocked": cnt}} for ip, cnt in src_ips.items()}
    trimmed = edge_collector._trim_detail(detail, src_ips)
    assert len(trimmed) == 10                     # cap 200 > 10，全留
    detail["2.2.2.2"] = {"a": {"blocked": 1}}     # 不在 src_ips 里的孤儿明细
    assert "2.2.2.2" not in edge_collector._trim_detail(detail, src_ips)


def test_overview_attaches_detail_to_top_ips(db, monkeypatch):
    """读数侧：Top IP 带目标 IP、动作（固定顺序）、分类、规则名。"""
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    base = NOW - timedelta(minutes=30)
    recs = [
        _raw("8.8.8.8", base + timedelta(seconds=0), action="block",
             rule="SQL注入攻击", threat="sqli"),
        _raw("8.8.8.8", base + timedelta(seconds=1), action="ban",
             rule="WebShell 上传", threat="webshell"),
        _raw("8.8.8.8", base + timedelta(seconds=2), action="pass", dst="10.0.0.7",
             rule="目录扫描", threat="scan"),
        _raw("1.1.1.1", base + timedelta(seconds=3), action="alert", rule="目录扫描"),
    ]
    edge_collector.merge_records(db, "ips", _norm(recs))
    db.commit()
    ov = edge_analysis.overview(db, "ips", "24h", refresh=True)
    top = ov["top_ips"][0]
    assert top["ip"] == "8.8.8.8" and top["count"] == 3
    assert [d["ip"] for d in top["dst_ips"]] == ["10.0.0.5", "10.0.0.7"]
    # 固定顺序：封禁 → 拦截 → 仅记录 → 通过 → 未知
    assert list(top["actions"]) == ["banned", "blocked", "passed"]
    assert top["actions"] == {"banned": 1, "blocked": 1, "passed": 1}
    cats = {c["key"]: c["count"] for c in top["categories"]}
    assert cats == {"sqli": 1, "webshell": 1, "scan": 1}
    assert top["rules"][0]["count"] == 1 and len(top["rules"]) == 2


def test_overview_detail_empty_when_no_detail_column(db, monkeypatch):
    """老数据没有 ip_detail：明细字段为空列表，页面显示「—」而不是拿次数冒充。"""
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    with SessionLocal() as session:
        session.add(EdgeEventHourly(source_code="nta", bucket=NOW - timedelta(minutes=5),
                                    requests=5, src_ips=json.dumps({"7.7.7.7": 5}),
                                    proxy_ips="{}", actions=json.dumps({"block": 5}),
                                    severities="{}", event_keys="[]",
                                    last_active=NOW - timedelta(minutes=5)))
        session.commit()
    ov = edge_analysis.overview(db, "nta", "24h", refresh=True)
    assert ov["top_ips"][0]["ip"] == "7.7.7.7"
    assert ov["top_ips"][0]["dst_ips"] == []
    assert ov["top_ips"][0]["dst_domains"] == []
    assert ov["top_ips"][0]["actions"] == {}
    assert ov["top_ips"][0]["categories"] == []
# ---------------------------------------------------------------- 目标域名（2026-12-19）
# 边界安全产品（IPS / WAF / NTA）Top IP 需要目标域名：只取设备给的契约字段
# dst_domain（或别名 host/domain/hostname）；没给就空着，不从 URL 派生。

def test_norm_records_extracts_dst_domain_and_blanks_when_absent():
    out = edge_collector._norm_records([
        _raw("8.8.8.8", NOW, domain="Web.Example.COM"),
        _raw("8.8.8.9", NOW),                      # 没给目标域名
        _raw("8.8.8.10", NOW, url="https://x.com/a"),  # 有 URL 但没有 dst_domain
    ], NOW)
    assert out[0]["dst_domain"] == "web.example.com"
    assert out[1]["dst_domain"] == ""
    assert out[2]["dst_domain"] == ""             # 不从 URL 猜


def test_merge_accumulates_domain_detail_per_bucket(db):
    base = NOW - timedelta(minutes=10)
    recs = [
        _raw("8.8.8.8", base + timedelta(seconds=0), domain="a.example.com"),
        _raw("8.8.8.8", base + timedelta(seconds=1), domain="a.example.com"),
        _raw("8.8.8.8", base + timedelta(seconds=2), domain="b.example.com"),
        _raw("8.8.8.8", base + timedelta(seconds=3)),   # 无域名：不写 h 维
    ]
    edge_collector.merge_records(db, "ips", _norm(recs))
    row = db.query(EdgeEventHourly).filter_by(source_code="ips").one()
    detail = json.loads(row.ip_detail)["8.8.8.8"]
    assert detail["h"] == {"a.example.com": 2, "b.example.com": 1}
    assert detail["d"] == {"10.0.0.5": 4}         # 目标 IP 计数不受影响


def test_merge_omits_domain_dimension_when_none_provided(db):
    edge_collector.merge_records(db, "waf", _norm([_raw("8.8.8.8", NOW - timedelta(minutes=5))]))
    row = db.query(EdgeEventHourly).filter_by(source_code="waf").one()
    detail = json.loads(row.ip_detail)["8.8.8.8"]
    assert "h" not in detail


def test_trim_detail_caps_domains(monkeypatch):
    monkeypatch.setattr(edge_collector, "DOMAIN_CAP", 2)
    src_ips = {"1.1.1.1": 10}
    detail = {"1.1.1.1": {"h": {"a.com": 5, "b.com": 3, "c.com": 1}}}
    trimmed = edge_collector._trim_detail(detail, src_ips)
    assert trimmed["1.1.1.1"]["h"] == {"a.com": 5, "b.com": 3}


def test_overview_attaches_dst_domains_to_top_ips(db, monkeypatch):
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: NOW)
    base = NOW - timedelta(minutes=15)
    recs = [
        _raw("8.8.8.8", base + timedelta(seconds=0), domain="a.example.com"),
        _raw("8.8.8.8", base + timedelta(seconds=1), domain="a.example.com"),
        _raw("8.8.8.8", base + timedelta(seconds=2), domain="b.example.com"),
        _raw("1.1.1.1", base + timedelta(seconds=3)),   # 无域名
    ]
    edge_collector.merge_records(db, "nta", _norm(recs))
    db.commit()
    ov = edge_analysis.overview(db, "nta", "24h", refresh=True)
    by_ip = {item["ip"]: item for item in ov["top_ips"]}
    assert by_ip["8.8.8.8"]["dst_domains"] == [
        {"domain": "a.example.com", "count": 2},
        {"domain": "b.example.com", "count": 1},
    ]
    assert by_ip["1.1.1.1"]["dst_domains"] == []
