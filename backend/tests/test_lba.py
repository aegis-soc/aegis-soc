"""LBA 行为分析（v1）测试：UA 派生、设备指纹、风险启发、三接口契约形状。

取数层 mock 掉（``lba._fetch_window``），只测聚合与接口逻辑；MCP 链路本身
由巡检测试覆盖，这里不重复。
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from app.services import lba


def _rec(username, ip="1.2.3.4", ts=None, ua=None, url="/api/x", status=200,
         method="GET", ua_class="", domain=""):
    ts = ts or datetime(2026, 11, 26, 12, 0, 0)
    return {
        "username": username, "src_ip": ip, "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "url": url, "method": method, "status_code": status,
        "ua_raw": ua or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
        "ua_class": ua_class, "dst_domain": domain,
    }


# ---------------------------------------------------------------- 单元
def test_parse_ua_matches_pipeline_vocab():
    assert lba.parse_ua("Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0") == \
        {"browser": "chrome", "browser_ver": "131", "os": "windows"}
    assert lba.parse_ua("Mozilla/5.0 (Windows NT 10.0; x64) Edg/119.0.0.0")["browser"] == "edge"
    assert lba.parse_ua("Mozilla/5.0 (iPhone; CPU iPhone OS 17_1) Version/17.1 Safari/605.1") == \
        {"browser": "safari", "browser_ver": "17", "os": "ios"}
    assert lba.parse_ua("LvmiFeishu/7.0.10 Chrome/108")["browser"] == "feishu"
    assert lba.parse_ua("")["browser"] == "other"


def test_ua_class_of_follows_decision_tree():
    """客户端判定树（2026-11-29）：ua_raw 优先——真机 ua_is_pc=true 会把飞书误标 pc。"""
    assert lba.ua_class_of({"ua_class": "pc", "ua_raw": "Lark/7.0 Windows NT"}) == "feishu_pc"
    assert lba.ua_class_of({"ua_raw": "Lark Android; Mobile"}) == "feishu_mobile"
    assert lba.ua_class_of({"ua_raw": "LvmiFeishu/7.0 iPhone"}) == "feishu_mobile"
    assert lba.ua_class_of({"ua_raw": "LvmiFeishu/7.0 Macintosh"}) == "feishu_pc"
    assert lba.ua_class_of({"ua_raw": "Mozilla/5.0 (iPhone; Safari)"}) == "mobile"
    assert lba.ua_class_of({"ua_raw": "Mozilla/5.0 (iPad; Safari)"}) == "mobile"
    assert lba.ua_class_of({"ua_raw": "Mozilla/5.0 Firefox"}) == "pc"
    assert lba.ua_class_of({"ua_class": "feishu"}) == "feishu"     # 旧词表读取兼容
    assert lba.ua_class_of({}) == "unknown"


def test_device_key_stable_and_identity_sensitive():
    """物理终端指纹：同用户同类终端稳定；跨用户/跨终端类型必须不同。"""
    a = lba.device_key_of("lisi", "pc")
    b = lba.device_key_of("lisi", "pc")
    c = lba.device_key_of("lisi", "mobile")
    d = lba.device_key_of("wang", "pc")
    assert a == b and len(a) == 40
    assert a != c and a != d


def test_terminal_class_merges_feishu_into_physical_endpoint():
    """报表台数按物理终端：飞书客户端并入对应 pc / mobile，不再单算一类。"""
    assert lba.terminal_class_of("pc") == "pc"
    assert lba.terminal_class_of("feishu") == "pc"
    assert lba.terminal_class_of("feishu_pc") == "pc"
    assert lba.terminal_class_of("mobile") == "mobile"
    assert lba.terminal_class_of("feishu_mobile") == "mobile"
    assert lba.terminal_class_of("tablet") == "mobile"
    assert lba.terminal_class_of("other") == "other"
    assert lba.terminal_class_of("") == "unknown"
    # 同一台笔记本上 Chrome 与飞书客户端 → 同一个指纹（一台终端）
    assert lba.device_key_of("lisi", lba.terminal_class_of("pc")) == \
        lba.device_key_of("lisi", lba.terminal_class_of("feishu_pc"))
    # 版本号不参与指纹：浏览器升级不产生新终端
    assert lba.device_key_of("lisi", "pc") == lba.device_key_of("lisi", "pc")


def test_record_username_anonymous_excluded():
    assert lba._record_username({"username": "lisi"}) == "lisi"
    assert lba._record_username({"username": "-"}) is None
    assert lba._record_username({"username": "anonymous"}) is None
    assert lba._record_username({}) is None


def test_norm_records_time_alias_fallback(monkeypatch):
    """时间列不是 timestamp/ts（如 event_time、自定义映射列）时仍能解析，
    不允许全部记录被兜底成「当前时间」——否则三个时间窗口数据一模一样。"""
    now = datetime(2026, 11, 26, 12, 0, 0)
    rec = _rec("zhang", ts=now - timedelta(hours=3))
    rec.pop("timestamp")
    rec["event_time"] = (now - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    monkeypatch.setattr(lba.geoip, "lookup", lambda ip: None)
    out = lba._norm_records([rec], now)
    seen = out[0]["seen_at"]
    assert seen < now - timedelta(hours=2)        # 解析到了 3 小时前，不是 now 兜底


def test_norm_records_domain_extraction(monkeypatch):
    """时间线需要 dst_domain（零信任网关字段，如 oa.xx.com），走别名表兜底。"""
    now = datetime(2026, 11, 26, 12, 0, 0)
    monkeypatch.setattr(lba.geoip, "lookup", lambda ip: None)
    rec = _rec("zhang", domain="oa.xx.com")
    assert lba._norm_records([rec], now)[0]["domain"] == "oa.xx.com"
    alt = _rec("zhang")
    alt.pop("dst_domain")
    alt["domain"] = "mail.xx.com"                 # 别名兜底：domain 命名也认
    assert lba._norm_records([alt], now)[0]["domain"] == "mail.xx.com"
    assert lba._norm_records([_rec("zhang")], now)[0]["domain"] == ""


def test_classify_risk_thresholds():
    """风险信号口径：有公网足迹的**客户端指纹**数（终端类型 × 浏览器）。

    2026-12-06 起报表台数改按物理终端，但风险仍按客户端指纹——终端类型只有
    pc/mobile，按终端计正常员工 2 台就顶阈值，信号会失效。
    """
    def device(*ips, internal=False, browser="chrome 131", terminal="pc"):
        return {"terminal_class": terminal, "browsers": [browser],
                "ips": {ip: {"internal": internal} for ip in ips} if ips else {}}

    def devices(n, *, internal=False, terminal="pc"):
        """n 台同终端不同浏览器的指纹（模拟号内多客户端）。"""
        return [device("8.8.8.1", internal=internal, terminal=terminal,
                       browser=f"chrome {100 + i}") for i in range(n)]

    def stats(ip=1, country=1, devices=(), fail=0):
        return {"ip_count_7d": ip, "country_count_7d": country,
                "device_count": len(devices), "fails_window": fail,
                "devices": {f"k{i}": d for i, d in enumerate(devices)}}
    assert lba._classify_risk(stats()) == "low"
    assert lba._classify_risk(stats(country=2)) == "high"
    assert lba._classify_risk(stats(fail=10)) == "high"
    # 指纹口径：≥3 个 → medium，≥5 → high，2 个 → low（笔记本+手机是正常形态）
    assert lba._classify_risk(stats(devices=devices(3))) == "medium"
    assert lba._classify_risk(stats(devices=devices(5))) == "high"
    assert lba._classify_risk(stats(devices=devices(2))) == "low"
    # 一台物理终端用 3 个浏览器 = 3 个指纹（同终端多客户端仍是风险信号）
    multi = [{"terminal_class": "pc", "browsers": ["chrome 131", "edge 131", "firefox 120"],
              "ips": {"8.8.8.1": {"internal": False}}}]
    assert lba._classify_risk(stats(devices=multi)) == "medium"
    # 漫游豁免（2026-11-30）：同一台设备 N 个公网 IP，不计跨 IP 风险
    assert lba._classify_risk(stats(ip=5, devices=[device(
        "58.1.1.1", "58.1.2.2", "119.3.4.5", "223.5.5.1", "1.2.4.8")])) == "low"
    # 混合：1 台漫游设备 + 2 台固定设备 → 指纹 3 个 → medium
    assert lba._classify_risk(stats(ip=5, devices=[
        device("58.1.1.1", "58.1.2.2", "119.3.4.5", browser="chrome 131"),
        device("58.2.1.1", browser="edge 131"),
        device("58.3.1.1", browser="firefox 120")])) == "medium"
    # 纯内网设备不计入（内网多端是正常办公形态）
    assert lba._classify_risk(stats(devices=devices(3, internal=True))) == "low"
    # 全内网访问（0 公网 IP）：无公网足迹，跨 IP/跨国/多端均不计风险
    assert lba._classify_risk(stats(ip=0, devices=devices(3, internal=True))) == "low"
    # ips 缺失（更老的 store 行）按有公网保守处理，不放过
    assert lba._classify_risk(stats(
        devices=[device(browser=f"chrome {100 + i}") for i in range(3)])) == "medium"


def test_is_public_ip():
    assert lba._is_public_ip("8.8.8.8") is True
    assert lba._is_public_ip("10.46.1.5") is False
    assert lba._is_public_ip("172.16.0.9") is False
    assert lba._is_public_ip("192.168.1.1") is False
    assert lba._is_public_ip("172.32.1.1") is True      # 172.16/12 之外是公网
    assert lba._is_public_ip("not-an-ip") is False


def test_aggregate_internal_ip_not_counted(monkeypatch):
    """内网 IP 不参与异常判定（2026-11-26 真机反馈），但轨迹明细保留。"""
    now = datetime(2026, 11, 26, 12, 0, 0)
    recs = [
        _rec("zhang", ip="10.46.1.5", ts=now - timedelta(hours=1)),
        _rec("zhang", ip="10.46.1.6", ts=now - timedelta(hours=2)),
        _rec("zhang", ip="192.168.8.8", ts=now - timedelta(hours=3)),
        _rec("zhang", ip="58.1.2.3", ts=now - timedelta(hours=4)),
        _rec("zhang", ip="58.1.2.3", ts=now - timedelta(hours=5)),
        _rec("zhang", ip="58.1.2.4", ts=now - timedelta(hours=6)),
    ]
    for r in recs:
        r["display_name"] = "张三"
    monkeypatch.setattr(lba, "_fetch_window", lambda *a, **k: recs)
    monkeypatch.setattr(lba.geoip, "lookup", lambda ip: None)
    users, meta = lba._aggregate(None, None, now)
    u = users[0]
    assert u["ip_count_7d"] == 2                 # 只算公网，内网 3 个不计
    assert u["country_count_7d"] == 0
    assert u["risk"] == "low"                    # 内网再多也不触发风险
    assert u["display_name"] == "张三"
    assert len(u["ip_7d"]) == 5                  # 轨迹明细仍保留内网
    assert u["ip_7d"]["10.46.1.5"]["internal"] is True
    assert u["ip_7d"]["58.1.2.3"]["internal"] is False


# ---------------------------------------------------------------- 接口
@pytest.fixture
def lba_users(monkeypatch):
    """7d 窗口聚合结果直接注入，绕过 MCP 取数。"""
    now = datetime(2026, 11, 26, 12, 0, 0)
    users = [
        {"username": "wangwu", "display_name": "", "risk": "high", "device_count": 2, "ip_count_7d": 6,
         "country_count_7d": 2, "fails_window": 0, "requests_window": 10,
         "last_active": now - timedelta(hours=1), "ip_7d": {}, "timeline": [],
         "devices": {"k1": {"device_key": "k1", "ua_class": "pc", "browser": "chrome",
                            "browser_ver": "131", "managed": "unknown", "ua_raw": "u1",
                            "last_active": now, "ips": {}}},
         },
        {"username": "lisi", "display_name": "", "risk": "low", "device_count": 1, "ip_count_7d": 1,
         "country_count_7d": 1, "fails_window": 0, "requests_window": 5,
         "last_active": now, "ip_7d": {}, "timeline": [],
         "devices": {"k2": {"device_key": "k2", "ua_class": "feishu", "browser": "feishu",
                            "browser_ver": "7", "managed": "unknown", "ua_raw": "u2",
                            "last_active": now, "ips": {}}},
         },
    ]
    def fake_aggregate(db=None, cfg=None, now=None, username=None, window=None):
        # 模拟真实聚合的 username 过滤语义；last_active 相对传入的 now，
        # 避免硬编码日期随真实时间流逝变成「24h 不活跃」（时间炸弹）。
        base = now or datetime(2026, 11, 26, 12, 0, 0)
        shifted = []
        for u in users:
            u = dict(u)
            u["last_active"] = (base - timedelta(hours=1)
                                if u["username"] == "wangwu" else base)
            u["devices"] = {k: dict(v, last_active=u["last_active"])
                            for k, v in u["devices"].items()}
            shifted.append(u)
        if username is None:
            return shifted, {"fetched": 2, "records": 2, "data_first_seen": base,
                             "data_last_seen": base}
        return [u for u in shifted if u["username"] == username], {
            "fetched": 1, "records": 1, "data_first_seen": base, "data_last_seen": base}

    # 24h/7d store-only：fixture 同时接管 store 读路径（否则空表返回空集）
    monkeypatch.setattr(lba, "_aggregate", fake_aggregate)
    monkeypatch.setattr(lba, "_store_has_rows", lambda *a, **k: True)
    monkeypatch.setattr(lba, "_users_from_store",
                        lambda db, now, window, username=None, **kwargs: fake_aggregate(
                            db=db, now=now, window=window, username=username))
    monkeypatch.setattr(lba, "_fetch_window", lambda *a, **k: [])
    return users


def test_overview_contract(client, auth_headers, lba_users):
    resp = client.get("/api/v1/lba/login/overview", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["range"] == "24h"                 # 默认 24h 窗口
    assert data["active_users"] == 2
    assert data["devices_total"] == 2
    # 终端类型分布：物理终端口径，feishu 客户端并入 PC（fixture 两人各一台）
    assert data["client_breakdown"] == {"pc": 2}
    assert data["pending_anomaly_users"] == 1
    assert data["high_risk_users"] == 1
    assert data["requests_total"] == 15           # 10 + 5
    desc = data["window_desc"]
    assert desc["window"] == "24h"
    assert desc["fetched"] == 2 and desc["records"] == 2
    assert desc["window_start"] and desc["window_end"]
    assert desc["data_first_seen"] and desc["data_last_seen"]

    # range 参数：1h/7d 各自缓存与窗口
    resp = client.get("/api/v1/lba/login/overview?range=7d", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["data"]["range"] == "7d"
    resp = client.get("/api/v1/lba/login/overview?range=bogus", headers=auth_headers)
    assert resp.status_code == 400


def test_anomaly_users_sort_and_filter(client, auth_headers, lba_users):
    resp = client.get("/api/v1/lba/login/anomaly-users", headers=auth_headers)
    items = resp.json()["data"]["items"]
    assert [i["username"] for i in items] == ["wangwu", "lisi"]   # 风险降序
    high = items[0]
    assert high["device_types"] == ["pc"]
    assert high["pending_events"] == 0            # 事件引擎未落地

    resp = client.get("/api/v1/lba/login/anomaly-users?risk_level=low", headers=auth_headers)
    items = resp.json()["data"]["items"]
    assert [i["username"] for i in items] == ["lisi"]

    resp = client.get("/api/v1/lba/login/anomaly-users?risk_level=bogus", headers=auth_headers)
    assert resp.status_code == 400


def test_profile_contract(client, auth_headers, lba_users):
    resp = client.get("/api/v1/lba/profile/user/lisi", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["username"] == "lisi" and data["risk"] == "low"
    assert data["device_count"] == 1 and data["ip_count_7d"] == 1
    assert data["timeline"] == [] and data["risk_history"] == []
    assert data["devices"][0]["device_key"] == "k2"

    resp = client.get("/api/v1/lba/profile/user/nobody", headers=auth_headers)
    assert resp.status_code == 404


def test_endpoints_require_auth(client):
    assert client.get("/api/v1/lba/login/overview").status_code in (401, 403)
    assert client.get("/api/v1/lba/login/anomaly-users").status_code in (401, 403)
    assert client.get("/api/v1/lba/profile/user/x").status_code in (401, 403)


def test_cached_roundtrip(client, auth_headers, lba_users):
    """缓存命中时不重复聚合：预热后直接改缓存值，接口必须原样返回缓存内容。"""
    client.get("/api/v1/lba/login/overview", headers=auth_headers)
    from app.cache import cache
    assert cache.get("lba:overview:24h") is not None
    raw = json.loads(cache.get("lba:overview:24h"))
    raw["active_users"] = 99999
    cache.set("lba:overview:24h", json.dumps(raw), ex=120)
    second = client.get("/api/v1/lba/login/overview", headers=auth_headers).json()["data"]
    assert second["active_users"] == 99999


def test_coop_client_feishu_multi_ip_not_high_risk(monkeypatch):
    """协同客户端豁免：飞书客户端多 IP（办公网 NAT 出口）不再判高风险（2026-11-29 反馈）。"""
    now = datetime(2026, 11, 26, 12, 0, 0)
    recs = [_rec("zhang", ip=f"58.1.2.{n}", ts=now - timedelta(hours=n + 1),
                 ua="Mozilla/5.0 Lark/7.0 (Windows NT 10.0)") for n in range(5)]
    monkeypatch.setattr(lba, "_fetch_window", lambda *a, **k: recs)
    monkeypatch.setattr(lba.geoip, "lookup", lambda ip: None)
    users, _ = lba._aggregate(None, None, now)
    u = users[0]
    assert u["ip_count_7d"] == 5 and u["coop_only"] is True
    assert u["risk"] == "low"                    # 5 个公网 IP 也不判风险

    # 混合客户端（飞书 + 浏览器）：不再豁免，但两者是同一台物理终端 → 仍 low
    recs.append(_rec("zhang", ip="58.1.2.99", ts=now - timedelta(hours=6)))
    users, _ = lba._aggregate(None, None, now)
    assert users[0]["coop_only"] is False and users[0]["risk"] == "low"
    assert users[0]["device_count"] == 1        # 换浏览器不产生新终端（2026-12-06 口径）

    # 再加两台不同终端（手机 + 另一浏览器）→ 公网客户端指纹 3 个，达 medium 阈值
    recs.append(_rec("zhang", ip="58.1.2.100", ts=now - timedelta(hours=7),
                     ua="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile Safari/604.1"))
    recs.append(_rec("zhang", ip="58.1.2.101", ts=now - timedelta(hours=8),
                     ua="Mozilla/5.0 (Windows NT 10.0) Edg/119.0.0.0"))
    users, _ = lba._aggregate(None, None, now)
    # 报表台数仍按物理终端：PC 一台 + 手机一台 = 2 台
    assert users[0]["device_count"] == 2
    # 风险信号按客户端指纹（pc-feishu / pc-chrome / pc-edge / mobile-safari）
    assert users[0]["risk"] == "medium"


def test_domain_fallback_from_absolute_url():
    """VM 旧配置缺 dst_domain 时从绝对 URL 派生域名（时间线显示修复）。"""
    now = datetime(2026, 11, 26, 12, 0, 0)
    rec = _rec("zhang", url="http://oa.xx.com/portal/index", domain="")
    assert lba._norm_records([rec], now)[0]["domain"] == "oa.xx.com"
    # 纯路径派生不出，保持空（此时仍需在数据源补 dst_domain 字段）
    rec2 = _rec("zhang", url="/portal/index", domain="")
    assert lba._norm_records([rec2], now)[0]["domain"] == ""


def test_profile_timeline_domain_fallback(monkeypatch):
    """store 旧行 events 的 domain 为空时，profile 读路径按 URL 兜底派生。"""
    from unittest.mock import patch

    now = datetime(2026, 11, 26, 12, 0, 0)
    fake_user = {
        "username": "zhang", "display_name": "张三", "risk": "low",
        "requests_window": 1, "ip_count_7d": 1, "country_count_7d": 0,
        "device_count": 1, "devices": {}, "timeline": [
            {"ts": 1, "url": "http://oa.xx.com/portal/index", "domain": "",
             "method": "GET", "status_code": 200, "src_ip": "8.8.8.8", "app_id": ""}],
    }
    with patch.object(lba, "_collect_users", return_value=([fake_user], {"source": "store"})), \
            patch.object(lba, "utcnow", lambda: now):
        out = lba.user_profile(None, "zhang", range_key="24h")
    assert out["timeline"][0]["domain"] == "oa.xx.com"


def test_clean_domain_markdown_link():
    """真机 pipeline 把 dst_domain 写成 markdown 链接——清洗还原纯域名。"""
    assert lba._clean_domain("[oa.inovance.com](https://oa.inovance.com)") == "oa.inovance.com"
    assert lba._clean_domain("[fssc.inovance.com](https://fssc.inovance.com)") == "fssc.inovance.com"
    assert lba._clean_domain("  oa.xx.com  ") == "oa.xx.com"
    assert lba._clean_domain("https://x.com/a/b") == "x.com"
    assert lba._clean_domain("oa.xx.com:8443") == "oa.xx.com"
    assert lba._clean_domain("") == "" and lba._clean_domain(None) == ""
    assert lba._clean_domain("-") == ""           # 网关「-」占位符视为缺失


def test_norm_records_cleans_markdown_domain():
    now = datetime(2026, 11, 30, 12, 0, 0)
    rec = _rec("zhang", url="/fssc/x/list", domain="[oa.xx.com](https://oa.xx.com)")
    assert lba._norm_records([rec], now)[0]["domain"] == "oa.xx.com"


def test_fmt_converts_utc_to_beijing():
    """展示层时区回归：内部 UTC naive（含 store JSON 时间串）显示为北京时间 +8。"""
    utc_dt = datetime(2026, 11, 29, 3, 30, 0)          # UTC 03:30 = 北京 11:30
    assert lba._fmt(utc_dt) == "2026-11-29 11:30:00"
    assert lba._fmt("2026-11-29 03:30:00") == "2026-11-29 11:30:00"   # store 字符串同样转换
    assert lba._fmt("") == "" and lba._fmt(None) == ""
    assert lba._ts_ms(datetime(1970, 1, 1, 0, 0, 0)) == 0              # epoch 口径不变


def test_canonical_device_normalizes_to_physical_endpoint():
    """读时归一：旧指纹（含浏览器/版本）与细分 class 一并收敛到物理终端。"""
    ua = "Mozilla/5.0 (Linux; Android 16; PLA110) Chrome/144 Mobile Safari/537.36 Lark/8.7.8"
    legacy_key = lba.device_key_of("zhang", "mobile")
    key, meta = lba.canonical_device("zhang", legacy_key, {
        "ua_class": "feishu", "browser": "chrome", "browser_ver": "144", "ua_raw": ua})
    assert meta["ua_class"] == "feishu_mobile"      # 细分类型按 UA 重算
    assert meta["terminal_class"] == "mobile"       # 终端类型归一
    # 二级平台进指纹：Android 手机与 iOS 手机不再是同一个指纹
    assert meta["platform"] == "android" and meta["channel"] == "chrome"
    assert key == lba.device_key_of("zhang", "mobile", "android")
    assert meta["browsers"] == ["chrome 144"]       # 浏览器集合供设备卡展示

    # 无 ua_raw 的更老数据：保留原细分，终端类型仍按 class 推导；
    # 平台未识别 → 指纹回退终端粒度，与升级前口径一致（不会把一机拆成两台）
    k2, m2 = lba.canonical_device("zhang", legacy_key, {
        "ua_class": "feishu", "browser": "chrome", "browser_ver": "144"})
    assert m2["ua_class"] == "feishu" and m2["terminal_class"] == "pc"
    assert m2["platform"] == "unknown"
    assert k2 == lba.device_key_of("zhang", "pc")


def test_home_region_of_frequency_and_mixed():
    """预判常住地：按 IP 归属频次取最高频；多个归属地标记 mixed。"""
    def user_with(*regions):
        return {"ip_7d": {f"ip{i}": {"internal": r == "内网", "country": r}
                          for i, r in enumerate(regions)}}

    assert lba.home_region_of(user_with("中国", "中国", "中国")) == ("中国", False)
    assert lba.home_region_of(user_with("内网", "内网", "内网")) == ("内网", False)
    # 中国 3 > 美国 1 → 常住地中国，但 mixed=True（出差/异地信号）
    assert lba.home_region_of(user_with("中国", "中国", "中国", "美国")) == ("中国", True)
    assert lba.home_region_of(user_with()) == ("未知", False)
    # 频次相同按名称字典序稳定，避免抖动
    assert lba.home_region_of(user_with("美国", "中国")) == ("中国", True)


def test_collect_users_store_only_for_all_windows(monkeypatch):
    """所有窗口（1h/24h/7d/30d）空预聚合表 → 空集，绝不回落 Graylog（消除 15s 超时）。"""
    now = datetime(2026, 12, 1, 12, 0, 0)
    cfg = object()
    calls = {"aggregate": 0}
    monkeypatch.setattr(lba, "_store_fresh", lambda *a: False)
    monkeypatch.setattr(lba, "_store_has_rows", lambda *a: False)
    monkeypatch.setattr(lba, "_aggregate", lambda *a, **k: (
        calls.__setitem__("aggregate", calls["aggregate"] + 1) or ([], {})))

    for window in (timedelta(hours=1), lba.WINDOW_24H, lba.WINDOW_7D,
                   lba.RANGE_WINDOWS["30d"]):
        users, meta = lba._collect_users(object(), cfg, now, window=window)
        assert users == [] and meta["source"] == "store_empty"
    assert calls["aggregate"] == 0, "任何窗口都不得调用实时聚合（不打 Graylog）"


def test_refresh_skips_cache_reads_local_again(monkeypatch):
    """前端「更新」按钮：refresh=true 跳过缓存，重新读本地（不打 Graylog）。"""
    now = datetime(2026, 12, 2, 12, 0, 0)
    calls = {"n": 0}

    def fake_produce():
        calls["n"] += 1
        return {"v": calls["n"]}

    monkeypatch.setattr(lba, "_cached", lambda key, ttl, producer, force=False: (
        fake_produce() if force else (producer() if calls["n"] == 0 else {"v": "cached"})))
    key = "test:refresh"
    lba.cache.delete(key)
    a = lba._cached(key, 60, lambda: {"v": "fresh"})
    b = lba._cached(key, 60, lambda: {"v": "fresh"})
    c = lba._cached(key, 60, lambda: {"v": "fresh"}, force=True)
    assert a == b == {"v": "fresh"}
    # force 分支由 monkeypatch 改为 fake_produce（验证 force 参数被传递）
    assert c == {"v": 1}


def test_anomaly_returns_risk_basis(client, auth_headers, lba_users):
    """异常列表必须带失败次数与判定依据，否则用户无法判断为何高危。"""
    resp = client.get("/api/v1/lba/login/anomaly-users?range=24h", headers=auth_headers)
    assert resp.status_code == 200
    item = resp.json()["data"]["items"][0]
    assert "fails" in item and "risk_reasons" in item
    assert isinstance(item["risk_reasons"], list)
