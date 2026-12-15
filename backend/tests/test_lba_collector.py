"""LBA 采集器测试：水位增量、重叠去重、小时桶合并、页面读数回退。

MCP 取数层 mock 掉（``patrol._fetch_stream``），只测合并与读数逻辑。
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta

import pytest

from app.database import SessionLocal
from app.models import LbaCollectState, LbaUserHourly
from app.services import lba, lba_collector


def _norm_rec(username, seen_at, ip="8.8.8.8", url="/api/x", status=200,
              method="GET", domain="oa.xx.com"):
    """构造 _norm_records 出参形状的记录（真实字段由 lba._norm_records 产出）。"""
    return {
        "username": username, "display_name": "张三" if username else "",
        "internal": False, "src_ip": ip, "seen_at": seen_at,
        "url": url, "method": method, "status_code": status,
        "app_id": "", "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
        "ua_class": "pc", "browser": "chrome", "browser_ver": "131", "os": "windows",
        "domain": domain, "country": "", "city": "", "isp": "",
    }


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


NOW = datetime(2026, 11, 28, 18, 0, 0)


def test_merge_dedupes_overlapping_batches(db):
    """两轮采集窗口重叠：重复事件不重复计数、不重复入库。"""
    base = NOW - timedelta(minutes=3)
    recs = [_norm_rec("zhang", base + timedelta(seconds=i)) for i in range(5)]
    recs.append(_norm_rec("zhang", base + timedelta(seconds=99), status=401))
    lba_collector.merge_records(db, recs)
    db.flush()
    row = db.query(LbaUserHourly).filter_by(username="zhang").one()
    assert row.requests == 6 and row.fails == 1

    # 第二轮完全重叠 + 1 条新增：重复的不计，新增的计入
    second = recs + [_norm_rec("zhang", base + timedelta(seconds=120), url="/api/new")]
    lba_collector.merge_records(db, second)
    db.flush()
    row = db.query(LbaUserHourly).filter_by(username="zhang").one()
    assert row.requests == 7 and row.fails == 1
    assert len(lba_collector._load_json(row.events, [])) == 7


def test_merge_hour_buckets_and_counters(db):
    """同一用户跨小时分桶；域名/IP/设备明细与失败计数正确合并。"""
    base = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    recs = [
        _norm_rec("zhang", base + timedelta(minutes=10), status=401),
        _norm_rec("zhang", base + timedelta(minutes=70), ip="9.9.9.9", domain="mail.xx.com"),
    ]
    lba_collector.merge_records(db, recs)
    db.flush()
    rows = db.query(LbaUserHourly).filter_by(username="zhang").order_by(LbaUserHourly.bucket).all()
    assert len(rows) == 2
    assert rows[0].requests == 1 and rows[0].fails == 1
    assert rows[1].requests == 1 and rows[1].fails == 0
    assert lba_collector._load_json(rows[1].domains, {}).get("mail.xx.com") == 1
    assert "9.9.9.9" in lba_collector._load_json(rows[1].ips, {})
    events = lba_collector._load_json(rows[1].events, [])
    assert events[0]["domain"] == "mail.xx.com"
    assert rows[1].ips and "9.9.9.9" in lba_collector._load_json(rows[1].ips, {})
    assert lba_collector._load_json(rows[1].ips, {})["9.9.9.9"]["clients"] == ["pc"]


def test_run_collect_advances_watermark(db, monkeypatch):
    """拉到数据推进水位到最新 seen_at；空轮推进到 now-重叠，窗口不越滚越大。"""
    fetch_calls: list[tuple[datetime, datetime]] = []

    def fake_fetch(client, stream, start, end, limit, cfg=None):
        fetch_calls.append((start, end))
        return ([_norm_rec("zhang", end - timedelta(minutes=1))], {"fetched": 1, "error": ""})

    monkeypatch.setattr(lba_collector.patrol, "_fetch_stream", fake_fetch)
    monkeypatch.setattr(lba_collector.patrol, "load_config", lambda db=None: None)
    monkeypatch.setattr(lba_collector.lba, "_ztna_stream", lambda cfg: {"name": "ztna"})
    monkeypatch.setattr(lba_collector.patrol, "build_client", lambda cfg: None)
    monkeypatch.setattr(lba_collector.lba, "_norm_records", lambda raw, fb: raw)

    r1 = lba_collector.run_collect(db)
    assert r1["fetched"] == 1
    state = db.query(LbaCollectState).filter_by(source_code="ztna").one()
    wm1 = state.watermark

    def fake_empty(client, stream, start, end, limit, cfg=None):
        fetch_calls.append((start, end))
        return ([], {"fetched": 0, "error": ""})

    monkeypatch.setattr(lba_collector.patrol, "_fetch_stream", fake_empty)
    lba_collector.run_collect(db)
    state = db.query(LbaCollectState).filter_by(source_code="ztna").one()
    assert state.watermark >= wm1                # 空轮水位只进不退
    start2, _ = fetch_calls[-1]
    assert start2 < state.watermark              # 起点含重叠窗口


def test_run_collect_counts_anonymous(db, monkeypatch):
    """拉到的记录全都没有身份字段：条数照记，且流量必须落表（不再整条丢弃）。

    真机 2026-12-13：4,033 条 / 0 用户。旧实现把匿名记录 ``continue`` 丢掉，
    于是「身份列没映射」表现为「预聚合表数小时不涨」，页面把一次采集事故显示成
    「该时段没有登录行为」。现在的口径：匿名进 ``(anonymous)`` 占位主体，
    用户数仍为 0（不虚高），但 requests/IP/时段全部保留。
    """
    def fake_fetch(client, stream, start, end, limit, cfg=None):
        return ([_norm_rec(None, end - timedelta(minutes=1)),
                 _norm_rec(None, end - timedelta(minutes=2))],
                {"fetched": 2, "error": ""})

    monkeypatch.setattr(lba_collector.patrol, "_fetch_stream", fake_fetch)
    monkeypatch.setattr(lba_collector.patrol, "load_config", lambda db=None: None)
    monkeypatch.setattr(lba_collector.lba, "_ztna_stream", lambda cfg: {"name": "ztna"})
    monkeypatch.setattr(lba_collector.patrol, "build_client", lambda cfg: None)
    monkeypatch.setattr(lba_collector.lba, "_norm_records", lambda raw, fb: raw)

    result = lba_collector.run_collect(db)
    state = db.query(LbaCollectState).filter_by(source_code="ztna").one()
    assert (result["fetched"], result["anonymous"]) == (2, 2)
    assert (state.last_fetched, state.last_users, state.last_anonymous) == (2, 0, 2)
    assert "anon=2" in state.last_message
    # 采集器自报代码版本：只升一半时，页面戳来自 api、结果来自 worker
    assert "rev=" in state.last_message
    # 匿名流量落表，但不计入用户数
    rows = db.query(LbaUserHourly).all()
    assert len(rows) == 1
    assert rows[0].username == lba_collector.ANON_USER
    assert rows[0].requests == 2
    assert db.query(LbaUserHourly).filter(
        LbaUserHourly.username != lba_collector.ANON_USER).count() == 0


def test_run_collect_marks_error(db, monkeypatch):
    def fake_error(client, stream, start, end, limit, cfg=None):
        return ([], {"fetched": 0, "error": "connection refused"})
    monkeypatch.setattr(lba_collector.patrol, "_fetch_stream", fake_error)
    monkeypatch.setattr(lba_collector.patrol, "load_config", lambda db=None: None)
    monkeypatch.setattr(lba_collector.lba, "_ztna_stream", lambda cfg: {"name": "ztna"})
    monkeypatch.setattr(lba_collector.patrol, "build_client", lambda cfg: None)

    result = lba_collector.run_collect(db)
    assert "connection refused" in result["error"]
    state = db.query(LbaCollectState).filter_by(source_code="ztna").one()
    assert state.last_status == "error"


def test_overview_reads_store_and_falls_back(db, client, auth_headers, monkeypatch):
    """采集器健康 → 读预聚合表；未运行 → 回落实时聚合（不发 MCP 请求）。"""
    from app.database import SessionLocal as _SL
    from app.services import lba_collector as col

    bucket = NOW.replace(minute=0, second=0, microsecond=0)
    row = LbaUserHourly(username="zhang", display_name="张三", bucket=bucket,
                        requests=3, fails=0, last_active=bucket + timedelta(minutes=30))
    row.ips = '{"8.8.8.8": {"first": "%s", "last": "%s", "internal": false, "country": "", "city": "", "isp": ""}}' % (
        (bucket - timedelta(hours=2)).isoformat(sep=" "), (bucket + timedelta(minutes=30)).isoformat(sep=" "))
    row.devices = '{"k1": {"ua_class": "pc", "browser": "chrome", "browser_ver": "131", "ua_raw": "u", "last_active": "%s"}}' % (
        (bucket + timedelta(minutes=30)).isoformat(sep=" "))
    row.domains = '{"oa.xx.com": 3}'
    row.events = '[{"k": "a", "ts": %d, "url": "/x", "domain": "oa.xx.com", "method": "GET", "status_code": 200, "src_ip": "8.8.8.8", "app_id": ""}]' % int(
        (bucket + timedelta(minutes=30)).timestamp() * 1000)
    row.event_keys = '["a"]'
    db.add(row)
    db.add(LbaCollectState(source_code="ztna", last_run_at=NOW, last_status="ok",
                           watermark=NOW, fetched_total=10))
    db.commit()

    # 测试的 NOW 是固定的，页面用真实 utcnow()——把「新鲜度」窗口放宽到覆盖 NOW，
    # 并把页面时钟钉在 NOW，避免真实时间流逝造成窗口错位
    monkeypatch.setattr(lba, "STORE_FRESH_AFTER", timedelta(days=3650))
    monkeypatch.setattr(lba, "utcnow", lambda: NOW)

    resp = client.get("/api/v1/lba/login/overview?range=24h", headers=auth_headers)
    data = resp.json()["data"]
    assert data["window_desc"]["source"] == "store"
    assert data["active_users"] == 1
    assert data["requests_total"] == 3
    assert data["devices_total"] == 1

    # 采集器停摆（last_status=error）但预聚合有数据 → 仍读 store（2026-11-30
    # store 优先策略：回 Graylog 实时拉 24h/7d 会超前端 15s 超时）
    db2 = _SL()
    try:
        state = db2.query(LbaCollectState).filter_by(source_code="ztna").one()
        state.last_status = "error"
        db2.commit()
    finally:
        db2.close()
    resp = client.get("/api/v1/lba/login/overview?range=1h", headers=auth_headers)
    assert resp.json()["data"]["window_desc"]["source"] == "store"
    lba.cache.delete("lba:overview:1h")      # 清缓存，下一分支才真正走取数

    # 预聚合表清空 → 所有窗口都返回 store_empty，绝不回落 Graylog（2026-12-02
    # 全窗口 store-only：任何窗口实时拉 Graylog 都可能超前端 15s）
    db2 = _SL()
    try:
        db2.query(LbaUserHourly).delete()
        db2.commit()
    finally:
        db2.close()
    lba.cache.delete("lba:overview:1h")
    resp = client.get("/api/v1/lba/login/overview?range=1h", headers=auth_headers)
    assert resp.json()["data"]["window_desc"]["source"] == "store_empty"


def test_device_payload_tolerates_legacy_store_rows():
    """真机回归：老版本 store 设备 JSON 没有 ips/managed，payload 不再 KeyError。"""
    legacy = {"device_key": "k1", "ua_class": "pc", "browser": "chrome",
              "browser_ver": "131", "ua_raw": "u", "last_active": "2026-11-28 18:00:00"}
    out = lba._device_payload(legacy)
    assert out["ips"] == [] and out["managed"] == "unknown"
    # store JSON 时间串是 UTC，payload 展示层转北京时间（+8）
    assert out["last_active"] == "2026-11-29 02:00:00"

    # collector 新格式（first_seen/last_seen）与旧 ips 明细（first/last）都兼容
    new = {**legacy, "ips": {"8.8.8.8": {"first_seen": "2026-11-28 17:00:00",
                                         "last_seen": "2026-11-28 18:00:00",
                                         "internal": False, "country": "美国"}}}
    out = lba._device_payload(new)
    assert out["ips"][0]["ip"] == "8.8.8.8" and out["ips"][0]["last_seen"] == "2026-11-29 02:00:00"


def test_merge_stores_device_ips(db):
    """采集器给设备记 IP 明细（用户详情页设备卡片数据源）。"""
    base = NOW - timedelta(minutes=10)
    recs = [_norm_rec("zhang", base, ip="8.8.8.8"),
            _norm_rec("zhang", base + timedelta(minutes=1), ip="9.9.9.9")]
    lba_collector.merge_records(db, recs)
    db.flush()
    row = db.query(LbaUserHourly).filter_by(username="zhang").one()
    devices = lba_collector._load_json(row.devices, {})
    ips = devices["k1"]["ips"] if "k1" in devices else next(iter(devices.values()))["ips"]
    assert set(ips) == {"8.8.8.8", "9.9.9.9"}
    assert ips["8.8.8.8"]["last_seen"] == lba_collector._ts_str(base)


def test_run_collect_backfills_when_truncated(db, monkeypatch):
    """真机回归：单次拉取被截断 → 回溯分页补拉，消除水位缺口（三窗口一样根因）。"""
    from app.services.lba_collector import FETCH_LIMIT

    calls: list[tuple[datetime, datetime]] = []
    newest = NOW - timedelta(minutes=5)
    older = NOW - timedelta(days=3)

    def fake_fetch(client, stream, start, end, limit, cfg=None):
        calls.append((start, end))
        if len(calls) == 1:
            return ([_norm_rec("zhang", newest)], {"fetched": limit, "error": ""})
        return ([_norm_rec("zhang", older)], {"fetched": 1, "error": ""})

    monkeypatch.setattr(lba_collector.patrol, "_fetch_stream", fake_fetch)
    monkeypatch.setattr(lba_collector.patrol, "load_config", lambda db=None: None)
    monkeypatch.setattr(lba_collector.lba, "_ztna_stream", lambda cfg: {"name": "ztna"})
    monkeypatch.setattr(lba_collector.patrol, "build_client", lambda cfg: None)
    monkeypatch.setattr(lba_collector.lba, "_norm_records", lambda raw, fb: raw)

    result = lba_collector.run_collect(db)
    assert len(calls) == 2                       # 第一批截断后回溯了一轮
    assert calls[1][1] == newest - timedelta(seconds=1)   # 第二批从首批最旧时间往前
    assert result["fetched"] == 2
    state = db.query(LbaCollectState).filter_by(source_code="ztna").one()
    assert state.watermark == newest             # 水位仍是最新
    buckets = {r.bucket for r in db.query(LbaUserHourly).all()}
    assert lba_collector._bucket_of(older) in buckets   # 老数据已入库


def test_fit_json_guards_text_column():
    """真机回归：重度用户 JSON 超 64KB 被截断成非法串 → 时间线空白。"""
    import json as _json

    from app.services.lba_collector import JSON_SAFE_BYTES, _fit_json

    # 200 条长事件（url/domain 各 255 字符）→ 必超 TEXT 限
    big = [{"k": f"k{i}", "ts": i, "url": "x" * 255, "domain": "域" * 100,
            "method": "GET", "status_code": 200, "src_ip": "8.8.8.8", "app_id": ""}
           for i in range(200)]
    text = _fit_json(big)
    assert len(text.encode("utf-8")) <= JSON_SAFE_BYTES
    parsed = _json.loads(text)                  # 必须仍是合法 JSON
    assert 0 < len(parsed) < 200                # 丢最旧保最新，非空
    assert parsed[0]["ts"] == big[0]["ts"]      # 裁剪保头部（调用方已按最新在前排序）

    small = _fit_json([{"k": "a", "ts": 1}])
    assert _json.loads(small) == [{"k": "a", "ts": 1}]    # 未超限原样保留

    big_dict = {f"10.0.0.{i}": {"first": "2026-11-29 10:00:00", "last": "2026-11-29 11:00:00",
                                "internal": True, "country": "", "city": "", "isp": "",
                                "clients": ["pc"]} for i in range(500)}
    text = _fit_json(big_dict)
    assert len(text.encode("utf-8")) <= JSON_SAFE_BYTES and _json.loads(text)


def test_profile_store_timeline_not_blank(db, monkeypatch):
    """profile 走 store 路径时时间线必须非空（24h 空白回归）。"""
    from app.database import utcnow as real_utcnow

    from app.services import lba_collector as col

    now = NOW
    recs = [_norm_rec("zhang", now - timedelta(minutes=i), url=f"/api/p{i}")
            for i in range(3)]
    col.merge_records(db, recs)
    db.flush()

    # NOW 固定，页面时钟必须钉在 NOW（真实时间已过 24h 窗口，数据会查空）
    monkeypatch.setattr(lba, "utcnow", lambda: NOW)
    monkeypatch.setattr(lba, "STORE_FRESH_AFTER", timedelta(days=3650))
    db.add(LbaCollectState(source_code="ztna", watermark=NOW, last_run_at=NOW,
                           last_status="ok"))           # merge_records 不写状态行，需手工给
    db.flush()
    profile = lba.user_profile(db, "zhang", range_key="24h")
    assert profile["requests"] >= 3
    assert len(profile["timeline"]) == 3
    assert profile["timeline"][0]["url"].startswith("/api/p")


def test_store_device_merge_across_classification_versions(db, monkeypatch):
    """判定树换版：旧桶 class=feishu、新桶 class=feishu_mobile，同一 UA
    读路径必须归并成一个设备（同一指纹），且跨桶设备 IP 明细 union。"""
    bucket_old = NOW.replace(minute=0) - timedelta(hours=2)
    bucket_new = NOW.replace(minute=0)
    la_old = (bucket_old + timedelta(minutes=30)).isoformat(sep=" ")
    la_new = (bucket_new + timedelta(minutes=10)).isoformat(sep=" ")
    ua = ("Mozilla/5.0 (Linux; Android 16; PLA110) AppleWebKit/537.36 "
          "Chrome/144.0.7559.59 Mobile Safari/537.36 Lark/8.7.8")
    # 历史存储里的旧指纹（2026-12-06 前含浏览器与版本）：同一台手机的两个桶
    legacy_key = hashlib.sha1(b"zhang|feishu|chrome|144").hexdigest()
    new_key = hashlib.sha1(b"zhang|feishu_mobile|chrome|144").hexdigest()
    assert legacy_key != new_key

    r_old = LbaUserHourly(username="zhang", bucket=bucket_old, requests=1,
                          fails=0, last_active=bucket_old + timedelta(minutes=30))
    r_old.devices = json.dumps({
        legacy_key: {"ua_class": "feishu", "browser": "chrome", "browser_ver": "144",
                     "ua_raw": ua, "last_active": la_old,
                     "ips": {"183.211.64.86": {"first_seen": la_old, "last_seen": la_old,
                                               "internal": False, "country": "中国",
                                               "city": "苏州市", "isp": "移动"}}}})
    r_new = LbaUserHourly(username="zhang", bucket=bucket_new, requests=1,
                          fails=0, last_active=bucket_new + timedelta(minutes=10))
    r_new.devices = json.dumps({
        new_key: {"ua_class": "feishu_mobile", "browser": "chrome", "browser_ver": "144",
                  "ua_raw": ua, "last_active": la_new,
                  "ips": {"183.211.64.86": {"first_seen": la_new, "last_seen": la_new,
                                            "internal": False, "country": "中国",
                                            "city": "苏州市", "isp": "移动"}}}})
    db.add_all([r_old, r_new])
    db.flush()

    monkeypatch.setattr(lba, "utcnow", lambda: NOW)
    users, _ = lba._users_from_store(db, NOW, timedelta(days=7))
    user = users[0]
    assert user["device_count"] == 1
    dev = next(iter(user["devices"].values()))
    assert dev["ua_class"] == "feishu_mobile"
    assert dev["last_active"] == la_new
    ip_meta = dev["ips"]["183.211.64.86"]
    assert ip_meta["first_seen"] == la_old and ip_meta["last_seen"] == la_new


def test_run_collect_reports_domain_ratio(db, monkeypatch):
    """采集状态行带 ``domain=X/Y``：判断域名缺是「没请求」还是「设备不给」。

    2026-12-14 真机：试取有 dst_domain，页面域名却是 ``-``。状态行若只有
    ``fetched/users/anon``，采集器有没有收到 dst_domain 根本看不出来。
    """
    def fake_fetch(client, stream, start, end, limit, cfg=None):
        return ([_norm_rec("zhang", end - timedelta(minutes=1), domain="oa.xx.com"),
                 _norm_rec("li", end - timedelta(minutes=2), domain="")],
                {"fetched": 2, "error": ""})

    monkeypatch.setattr(lba_collector.patrol, "_fetch_stream", fake_fetch)
    monkeypatch.setattr(lba_collector.patrol, "load_config", lambda db=None: None)
    monkeypatch.setattr(lba_collector.lba, "_ztna_stream", lambda cfg: {"name": "ztna"})
    monkeypatch.setattr(lba_collector.patrol, "build_client", lambda cfg: None)
    monkeypatch.setattr(lba_collector.lba, "_norm_records", lambda raw, fb: raw)

    lba_collector.run_collect(db)
    state = db.query(LbaCollectState).filter_by(source_code="ztna").one()
    assert "domain=1/2" in state.last_message
