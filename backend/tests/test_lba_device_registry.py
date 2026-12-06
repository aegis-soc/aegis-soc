"""LBA 设备台账测试（2026-12-06）。

背景：概览「识别设备数量」原先从 hourly 的 devices JSON 现算，只覆盖
``CANDIDATE_USER_LIMIT=300`` 个候选用户，与全量活跃用户数口径不一致
（真机 6000 用户 / 300 设备）。台账把设备变成写入时维护、读取时一条 COUNT。
"""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from app.database import SessionLocal
from app.models import LbaDeviceRegistry, LbaUserHourly
from app.services import lba, lba_collector

from tests.test_lba_collector import NOW, _norm_rec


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


def _rec(username, seen_at=None, ua_class="pc", browser="chrome", ver="131",
         ua_raw="Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0"):
    rec = _norm_rec(username, seen_at or NOW - timedelta(minutes=5))
    rec.update({"ua_class": ua_class, "browser": browser, "browser_ver": ver,
                "ua_raw": ua_raw})
    return rec


def test_sync_devices_merges_browsers_per_physical_endpoint(db):
    """同一台 PC 上 Chrome 与 Edge → 一台终端；换手机 → 第二台。"""
    lba_collector._sync_devices(db, [
        _rec("lisi", ua_class="pc", browser="chrome", ver="120"),
        _rec("lisi", ua_class="pc", browser="edge", ver="120"),
        _rec("lisi", ua_class="feishu_mobile", browser="feishu", ver="8.7",
             ua_raw="Mozilla/5.0 (iPhone) Lark/8.7"),
    ])
    db.flush()

    rows = db.query(LbaDeviceRegistry).filter_by(username="lisi").all()
    assert len(rows) == 2                                  # PC 一台 + 手机一台
    by_class = {r.terminal_class: r for r in rows}
    assert set(by_class) == {"pc", "mobile"}
    pc_browsers = json.loads(by_class["pc"].browsers)
    assert set(pc_browsers) == {"chrome 120", "edge 120"}   # 同终端多浏览器合并
    assert by_class["mobile"].ua_class == "feishu_mobile"   # 细分类型仍保留


def test_sync_devices_is_idempotent(db):
    records = [_rec("wang", ua_class="pc")]
    lba_collector._sync_devices(db, records)
    db.flush()
    lba_collector._sync_devices(db, records)
    db.flush()
    assert db.query(LbaDeviceRegistry).filter_by(username="wang").count() == 1


def test_overview_devices_total_reads_registry_not_candidates(db, monkeypatch):
    """核心回归：设备数必须来自台账全量，不能被候选集 300 截断。

    造 320 个用户各一台 PC，远多于 CANDIDATE_USER_LIMIT；台账里补一台
    *不在候选集* 的设备，概览必须把它算进去。
    """
    assert lba.CANDIDATE_USER_LIMIT == 300
    base = NOW.replace(minute=0)
    for i in range(320):
        db.add(LbaUserHourly(username=f"u{i:03d}", bucket=base, requests=1, fails=0,
                             last_active=base))
    db.add(LbaUserHourly(username="outsider", bucket=base, requests=1, fails=0,
                         last_active=base))
    db.flush()

    # 台账：321 个用户各一台 PC + outsider 额外一台手机 = 322 台
    lba_collector._sync_devices(db, [_rec(f"u{i:03d}", base) for i in range(320)])
    lba_collector._sync_devices(db, [
        _rec("outsider", base), _rec("outsider", base, ua_class="mobile",
                                     ua_raw="Mozilla/5.0 (iPhone) Safari")])
    db.flush()

    monkeypatch.setattr(lba, "utcnow", lambda: NOW)
    monkeypatch.setattr(lba.cache, "get", lambda *_a, **_k: None)
    monkeypatch.setattr(lba.cache, "set", lambda *_a, **_k: None)
    data = lba.login_overview(db, range_key="24h")

    assert data["device_scope"] == "registry"
    assert data["devices_total"] == 322        # 全量，非候选集 300
    assert data["active_users"] == 321
    assert data["client_breakdown"]["pc"] == 321
    assert data["client_breakdown"]["mobile"] == 1


def test_overview_falls_back_to_candidates_when_registry_empty(db, monkeypatch):
    """台账未回填（0 行）时退回候选集口径，并显式标记，避免把 300 当真值。"""
    base = NOW.replace(minute=0)
    row = LbaUserHourly(username="u1", bucket=base, requests=1, fails=0,
                        last_active=base)
    device_key = lba.device_key_of("u1", "pc")
    row.devices = json.dumps({
        device_key: {"ua_class": "pc", "browser": "chrome", "browser_ver": "131",
                     "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
                     "last_active": base.isoformat(sep=" "), "ips": {}}})
    db.add(row)
    db.flush()

    monkeypatch.setattr(lba, "utcnow", lambda: NOW)
    monkeypatch.setattr(lba.cache, "get", lambda *_a, **_k: None)
    monkeypatch.setattr(lba.cache, "set", lambda *_a, **_k: None)
    data = lba.login_overview(db, range_key="24h")

    assert data["device_scope"] == "candidates"
    assert data["devices_total"] == 1          # 候选集里的这台


def test_user_detail_device_card_has_terminal_class_and_browsers(db, monkeypatch):
    """用户详情设备卡：terminal_class + browsers 集合（物理终端口径）。"""
    base = NOW.replace(minute=0)
    row = LbaUserHourly(username="zhao", bucket=base, requests=2, fails=0,
                        last_active=base)
    old_key = "legacy-hash-not-a-real-sha1"
    row.devices = json.dumps({
        old_key: {"ua_class": "pc", "browser": "chrome", "browser_ver": "131",
                  "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
                  "last_active": base.isoformat(sep=" "),
                  "ips": {"1.2.3.4": {"first_seen": base.isoformat(sep=" "),
                                     "last_seen": base.isoformat(sep=" "),
                                     "internal": False, "country": "中国",
                                     "city": "", "isp": ""}}}})
    db.add(row)
    db.flush()

    monkeypatch.setattr(lba, "utcnow", lambda: NOW)
    users, _ = lba._users_from_store(db, NOW, timedelta(days=7))
    dev = next(iter(users[0]["devices"].values()))
    payload = lba._device_payload(dev)
    assert payload["terminal_class"] == "pc"
    assert payload["platform"] == "windows" and payload["channel"] == "chrome"
    assert payload["browsers"] == ["chrome 131"]
    # 旧指纹被重算成物理终端指纹（用户 × 平台）
    assert payload["device_key"] == lba.device_key_of("zhao", "pc", "windows")


def test_backfill_cli_rebuilds_registry_from_hourly(db, monkeypatch):
    """回填命令：从 hourly 的旧指纹重算并写入台账，--rebuild 清空后重建。"""
    from app.cli import backfill_lba_devices as cli

    base = NOW.replace(minute=0)
    for i in range(3):
        row = LbaUserHourly(username=f"b{i}", bucket=base, requests=1, fails=0,
                            last_active=base)
        row.devices = json.dumps({
            f"old-{i}": {"ua_class": "pc", "browser": "chrome", "browser_ver": "130",
                         "ua_raw": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0",
                         "last_active": base.isoformat(sep=" "),
                         "ips": {"8.8.8.8": {"first_seen": base.isoformat(sep=" "),
                                             "last_seen": base.isoformat(sep=" ")}}}})
        db.add(row)
    db.commit()

    result = cli.run(rebuild=True, db=db)
    assert result["devices"] == 3
    assert db.query(LbaDeviceRegistry).count() == 3

    again = cli.run(rebuild=True, db=db)   # 幂等：重建后仍是 3 行
    assert again["devices"] == 3
    assert db.query(LbaDeviceRegistry).count() == 3
