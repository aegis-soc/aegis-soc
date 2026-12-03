"""首屏收窄优化回归（2026-12-03 真机 1 万用户 timeout）。

覆盖三件事：
1. SQL 层候选集把用户数压到上限内；
2. 概览/列表路径不解析整桶的 events JSON；
3. 异常列表高危/中危全给，低风险只补最新 LIST_LOW_FILL 条。
"""
from __future__ import annotations

from datetime import datetime, timedelta

from app.database import Base, SessionLocal, engine
from app.models import LbaUserHourly
from app.services import lba

NOW = datetime(2026, 12, 3, 12, 0, 0)


def _reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def _add_user(db, username: str, fails: int = 0, minutes_ago: int = 0,
              bucket_delta: timedelta | None = None):
    db.add(LbaUserHourly(
        username=username, display_name="",
        bucket=bucket_delta or (NOW - timedelta(hours=1)),
        requests=10, fails=fails,
        ips="{}", devices="{}", events="[]", event_keys="[]",
        last_active=NOW - timedelta(minutes=minutes_ago),
    ))


def test_candidate_limit_bounds_users():
    """SQL 候选集：造 20 用户，limit=5 时只画像 ≤5 个。"""
    _reset_db()
    with SessionLocal() as db:
        for i in range(20):
            _add_user(db, f"u{i:02d}", fails=10 if i == 0 else 0, minutes_ago=i)
        db.commit()

        narrow, meta = lba._users_from_store(
            db, NOW, timedelta(hours=24), limit_users=5)
        assert meta["candidates"] is not None and meta["candidates"] <= 5
        assert len(narrow) <= 5
        # 失败倾向轨必须把 u00 抓进来（fails=10）
        assert "u00" in {u["username"] for u in narrow}

        full, full_meta = lba._users_from_store(db, NOW, timedelta(hours=24))
        assert len(full) == 20
        assert full_meta["candidates"] is None


def test_whole_buckets_skip_events_json(monkeypatch):
    """整桶行（非边界桶）在 with_timeline=False 时不解析 events。"""
    _reset_db()
    with SessionLocal() as db:
        _add_user(db, "u1")
        db.commit()

        calls: list[str] = []
        original = lba._loads_json

        def spy(text):
            calls.append(text or "")
            return original(text)

        monkeypatch.setattr(lba, "_loads_json", spy)
        lba._users_from_store(db, NOW, timedelta(hours=24),
                              with_timeline=False, limit_users=1)
        # 只有 ips + devices 两个 JSON 被解析；events 是 "[]" 不应出现
        assert "[]" not in calls
        assert len(calls) == 2


def test_anomaly_low_fill(monkeypatch):
    """高危/中危全部保留，低风险只补最新 20 条。"""
    now = NOW

    def _user(name: str, risk: str, minutes_ago: int):
        return {
            "username": name, "display_name": "", "risk": risk,
            "risk_fails": 12 if risk == "high" else 0, "risk_reasons": [],
            "device_count": 1, "devices": {}, "ip_count_7d": 1,
            "country_count_7d": 1, "home_region": "中国", "home_region_mixed": False,
            "whitelisted": False, "white_rules": [],
            "last_active": now - timedelta(minutes=minutes_ago),
        }

    users = [_user("attacker", "high", 0)]
    users += [_user(f"low{i:02d}", "low", i + 1) for i in range(30)]
    monkeypatch.setattr(lba, "_collect_users", lambda *a, **k: (users, {}))
    monkeypatch.setattr(lba.lba_whitelist, "apply", lambda *a, **k: None)
    monkeypatch.setattr(lba, "finalize_risk", lambda *a, **k: None)

    result = lba.anomaly_users(db=None, range_key="24h", page=1, page_size=25)
    assert result["total"] == 1 + lba.LIST_LOW_FILL
    assert result["items"][0]["risk"] == "high"
    assert result["items"][0]["username"] == "attacker"
    # 低风险取的是最新 20 个（low00..low19）
    assert {i["username"] for i in result["items"] if i["risk"] == "low"} == {
        f"low{i:02d}" for i in range(lba.LIST_LOW_FILL)}

    # 显式筛 low 时不做截断
    result_low = lba.anomaly_users(db=None, risk_level="low", range_key="24h")
    assert result_low["total"] == 30


# ---------------------------------------------------------------- 用户/IP 搜索
def test_search_by_username_and_ip():
    """搜索：用户名模糊 + IP 精确（JSON key 边界，避免子串误命中）。"""
    import json
    _reset_db()
    with SessionLocal() as db:
        db.add(LbaUserHourly(
            username="zhangsan", display_name="张三",
            bucket=NOW - timedelta(hours=1), requests=10, fails=0,
            ips=json.dumps({"10.1.2.3": {"internal": True}, "8.8.8.8": {}}),
            devices="{}", events="[]", event_keys="[]", last_active=NOW))
        db.add(LbaUserHourly(
            username="lisi", display_name="李四",
            bucket=NOW - timedelta(hours=2), requests=5, fails=0,
            ips=json.dumps({"110.1.2.3": {}}),
            devices="{}", events="[]", event_keys="[]",
            last_active=NOW - timedelta(minutes=30)))
        db.commit()

        by_name = lba.search_users(db, "zhang")
        assert len(by_name) == 1 and by_name[0]["username"] == "zhangsan"
        assert by_name[0]["match_type"] == "text"

        by_cn = lba.search_users(db, "李四")
        assert len(by_cn) == 1 and by_cn[0]["username"] == "lisi"

        by_ip = lba.search_users(db, "10.1.2.3")
        assert len(by_ip) == 1 and by_ip[0]["username"] == "zhangsan"
        assert by_ip[0]["match_type"] == "ip"
        # IP 子串不能误命中 110.1.2.3
        assert "lisi" not in {u["username"] for u in by_ip}

        assert lba.search_users(db, "") == []


def test_search_api(client, auth_headers):
    resp = client.get("/api/v1/lba/search?q=nobody", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["data"] == []
