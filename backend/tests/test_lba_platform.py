"""LBA 终端子分类测试（2026-12-06 二次修订）。

用户口径：物理终端只有 PC / 移动两个大类，但要有子分类——PC 下分
Windows/macOS/Linux，移动下分 Android/iOS/HarmonyOS，移动端还要能看出
「飞书端」。因此引入三层：

- 一级 ``terminal_class``：pc / mobile / other（台数大类）
- 二级 ``platform``：windows / macos / linux / android / ios / harmony（**参与台数**）
- 三级 ``channel``：feishu / chrome / edge ...（只做入口解释，**不参与台数**）

为什么 platform 参与：一台 Windows 笔记本 + 一台 Linux 服务器确实是两台物理
终端；同一台机器上装飞书与 Chrome 仍是一台（channel 不算）。
"""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from app.database import SessionLocal
from app.models import LbaDeviceRegistry, LbaUserHourly
from app.services import lba, lba_collector

from tests.test_lba_collector import NOW, _norm_rec

WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"
MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15"
LINUX = "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"
ANDROID = "Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131 Mobile Safari"
IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1"
IOS_FEISHU = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Lark/8.7.8"
HARMONY = "Mozilla/5.0 (Phone; OpenHarmony 4.0; ArkWeb/4.1) Mobile Safari/537.36"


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


def _rec(username, ua_raw=WIN, ua_class="pc", browser="chrome", ver="131"):
    rec = _norm_rec(username, NOW - timedelta(minutes=5))
    rec.update({"ua_class": ua_class, "browser": browser, "browser_ver": ver,
                "ua_raw": ua_raw})
    return rec


def test_platform_of_recognizes_six_families():
    """六类平台都能识别，且 iOS/鸿蒙不会被错判成 macOS/Linux。"""
    cases = {
        "windows": WIN, "macos": MAC, "linux": LINUX,
        "android": ANDROID, "ios": IOS, "harmony": HARMONY,
    }
    for expected, ua in cases.items():
        assert lba.platform_of({"ua_raw": ua}) == expected, expected
    # 回归：iPhone 的 UA 里带 "like Mac OS X"，旧顺序会判成 macos
    assert lba.parse_ua(IOS)["os"] == "ios"
    # 回归：OpenHarmony 的 UA 带 Linux 段，旧顺序会落到 PC 下的 Linux
    assert lba.parse_ua(HARMONY)["os"] == "harmony"
    # 无 ua_raw（早期 store 行）→ unknown，指纹回退终端粒度
    assert lba.platform_of({"ua_class": "pc"}) == "unknown"
    assert lba.platform_of({"ua_raw": "curl/8.4.0"}) == "other"


def test_terminal_of_platform_corrects_ua_tree():
    """平台优先校正终端：鸿蒙/安卓手机不会被 UA 判定树算成 PC。"""
    assert lba.terminal_of_platform("harmony") == "mobile"
    assert lba.terminal_of_platform("android") == "mobile"
    assert lba.terminal_of_platform("ios") == "mobile"
    assert lba.terminal_of_platform("linux") == "pc"
    assert lba.terminal_of_platform("unknown") == ""
    _, meta = lba.canonical_device("u", "k", {
        "ua_class": "pc", "browser": "chrome", "ua_raw": HARMONY})
    assert meta["terminal_class"] == "mobile" and meta["platform"] == "harmony"


def test_device_key_separates_platforms_but_not_browsers():
    """平台进指纹（Windows ≠ Linux），浏览器不进指纹（同机换浏览器仍一台）。"""
    assert (lba.device_key_of("u", "pc", "windows")
            != lba.device_key_of("u", "pc", "linux"))
    # 未识别平台回退终端粒度，与升级前口径完全一致
    assert lba.device_key_of("u", "pc", "unknown") == lba.device_key_of("u", "pc")
    assert lba.device_key_of("u", "pc", "other") == lba.device_key_of("u", "pc")


def test_sync_devices_counts_two_pcs_with_different_os(db):
    """同一用户的 Windows 笔记本 + Linux 服务器 = 2 台 PC；同机换浏览器仍 1 台。"""
    lba_collector._sync_devices(db, [
        _rec("zhou", ua_raw=WIN, browser="chrome"),
        _rec("zhou", ua_raw=WIN, browser="edge"),
        _rec("zhou", ua_raw=LINUX, browser="firefox"),
    ])
    db.flush()

    rows = db.query(LbaDeviceRegistry).filter_by(username="zhou").all()
    assert len(rows) == 2
    by_platform = {r.platform: r for r in rows}
    assert set(by_platform) == {"windows", "linux"}
    assert set(json.loads(by_platform["windows"].browsers)) == {"chrome 131", "edge 131"}
    assert by_platform["windows"].channel == "edge"      # 最近一次入口
    assert {r.terminal_class for r in rows} == {"pc"}


def test_sync_devices_keeps_feishu_channel_on_mobile(db):
    """移动飞书端：平台 ios + 入口 feishu，设备卡能直接标「移动 · iOS · 飞书端」。"""
    lba_collector._sync_devices(db, [
        _rec("qian", ua_raw=IOS_FEISHU, ua_class="feishu_mobile",
             browser="feishu", ver="8.7"),
    ])
    db.flush()
    row = db.query(LbaDeviceRegistry).filter_by(username="qian").one()
    assert (row.terminal_class, row.platform, row.channel) == ("mobile", "ios", "feishu")
    assert row.ua_class == "feishu_mobile"


def _overview(db, monkeypatch):
    monkeypatch.setattr(lba, "utcnow", lambda: NOW)
    monkeypatch.setattr(lba.cache, "get", lambda *_a, **_k: None)
    monkeypatch.setattr(lba.cache, "set", lambda *_a, **_k: None)
    return lba.login_overview(db, range_key="24h")


def test_overview_device_tree_has_three_levels(db, monkeypatch):
    """概览 device_tree：终端 → 平台 → 入口，入口为并集（可大于台数）。"""
    base = NOW.replace(minute=0)
    for name in ("a", "b"):
        db.add(LbaUserHourly(username=name, bucket=base, requests=1, fails=0,
                             last_active=base))
    db.flush()
    lba_collector._sync_devices(db, [
        _rec("a", ua_raw=WIN, browser="chrome"),
        _rec("a", ua_raw=WIN, browser="feishu", ua_class="feishu_pc"),
        _rec("a", ua_raw=LINUX, browser="firefox"),
        _rec("b", ua_raw=IOS_FEISHU, ua_class="feishu_mobile", browser="feishu"),
        _rec("b", ua_raw=ANDROID, ua_class="mobile", browser="chrome"),
    ])
    db.flush()

    data = _overview(db, monkeypatch)
    assert data["device_scope"] == "registry"
    assert data["devices_total"] == 4                       # win/linux/ios/android
    tree = {node["terminal"]: node for node in data["device_tree"]}
    assert set(tree) == {"pc", "mobile"}
    assert tree["pc"]["count"] == 2
    assert tree["mobile"]["count"] == 2
    pc = {p["platform"]: p for p in tree["pc"]["platforms"]}
    assert set(pc) == {"windows", "linux"}
    # 入口是「这台机器用过的客户端」并集，所以 Windows 这台同时计入 chrome 与 feishu
    assert pc["windows"]["count"] == 1
    assert pc["windows"]["channels"] == {"chrome": 1, "feishu": 1}
    mb = {p["platform"]: p for p in tree["mobile"]["platforms"]}
    assert mb["ios"]["channels"] == {"feishu": 1}
    assert mb["android"]["channels"] == {"chrome": 1}
    # 一级汇总仍保留，向后兼容
    assert data["client_breakdown"] == {"pc": 2, "mobile": 2}


def test_overview_fallback_also_carries_tree(db, monkeypatch):
    """台账未回填时回退候选集，但 device_tree 结构不变（页面无需分支逻辑）。"""
    base = NOW.replace(minute=0)
    row = LbaUserHourly(username="u1", bucket=base, requests=1, fails=0,
                        last_active=base)
    row.devices = json.dumps({
        "legacy": {"ua_class": "pc", "browser": "chrome", "browser_ver": "131",
                   "ua_raw": WIN, "last_active": base.isoformat(sep=" "), "ips": {}}})
    db.add(row)
    db.flush()

    data = _overview(db, monkeypatch)
    assert data["device_scope"] == "candidates"
    assert data["devices_total"] == 1
    assert data["device_tree"][0]["platforms"][0]["platform"] == "windows"


def test_backfill_recomputes_platform_from_hourly(db, monkeypatch):
    """回填命令：老指纹行按 ua_raw 重算平台，Windows + Linux 拆成两条台账。"""
    from app.cli import backfill_lba_devices as cli

    base = NOW.replace(minute=0)
    row = LbaUserHourly(username="feng", bucket=base, requests=2, fails=0,
                        last_active=base)
    row.devices = json.dumps({
        "k1": {"ua_class": "pc", "browser": "chrome", "browser_ver": "131",
               "ua_raw": WIN, "last_active": base.isoformat(sep=" "), "ips": {}},
        "k2": {"ua_class": "pc", "browser": "firefox", "browser_ver": "128",
               "ua_raw": LINUX, "last_active": base.isoformat(sep=" "), "ips": {}},
    })
    db.add(row)
    db.commit()          # 回填用同一会话，必须先落库才能被批读扫到

    result = cli.run(rebuild=True, db=db)
    db.commit()
    assert result["devices"] == 2
    rows = db.query(LbaDeviceRegistry).filter_by(username="feng").all()
    assert {r.platform for r in rows} == {"windows", "linux"}
    assert {r.terminal_class for r in rows} == {"pc"}
