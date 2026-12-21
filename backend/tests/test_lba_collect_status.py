"""采集状态判据测试：把「窗口 0 条」拆成六种可区分的成因。

用户实测「近 24 小时有数据、近 1 小时完全无数据」，页面上这两种 0 长得
一模一样（`data_last_seen` 为空）。判据一旦混读，就会把「采集停摆」当
成「最近没人登录」——所以每个 verdict 都要有独立用例钉住。
"""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.database import SessionLocal, utcnow
from app.models import LbaCollectState, LbaUserHourly
from app.services import lba, lba_collector

NOW = datetime(2026, 12, 13, 11, 50, 0)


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


@pytest.fixture(autouse=True)
def _freeze(monkeypatch):
    """把采集器的 now 钉死，否则 lag_minutes 会随着测试机时钟漂。"""
    monkeypatch.setattr(lba_collector, "utcnow", lambda: NOW)


def _state(db, **kw):
    row = LbaCollectState(source_code="ztna",
                          watermark=kw.pop("watermark", NOW - timedelta(minutes=2)),
                          last_run_at=kw.pop("last_run_at", NOW - timedelta(minutes=1)),
                          last_status=kw.pop("last_status", "ok"),
                          last_message=kw.pop("last_message", "fetched=0 users=0"),
                          **kw)
    db.add(row)
    db.commit()
    return row


def _hour(db, username="zhang", bucket=None, last_active=None):
    row = LbaUserHourly(
        username=username, bucket=bucket or NOW.replace(minute=0, second=0, microsecond=0),
        last_active=last_active or NOW - timedelta(minutes=10),
        requests=3, fails=0, events="[]", ips="{}", devices="{}",
        display_name="张三")
    db.add(row)
    db.commit()
    return row


def test_unconfigured_when_collector_never_ran(db):
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "unconfigured"
    assert st["configured"] is False
    assert st["fresh"] is False


def test_stale_when_collector_stopped(db):
    """16 分钟没跑：窗口空是采集停摆，此时 data_last_seen 仍可能很久以前。"""
    _state(db, last_run_at=NOW - timedelta(minutes=16), last_fetched=0, last_users=0)
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "stale"
    assert st["fresh"] is False
    assert st["lag_minutes"] == 16


def test_stale_wins_over_status_ok(db):
    """状态还写着 ok，但已经一小时没跑了——不能报「正常」。"""
    _state(db, last_run_at=NOW - timedelta(hours=1), last_status="ok",
           last_fetched=120, last_users=8)
    assert lba_collector.collect_status(db)["verdict"] == "stale"


@pytest.mark.parametrize("status,verdict", [("error", "error"), ("skipped", "skipped")])
def test_error_and_skipped_pass_through(db, status, verdict):
    _state(db, last_status=status, last_message="boom", last_fetched=0, last_users=0)
    st = lba_collector.collect_status(db)
    assert st["verdict"] == verdict
    assert st["last_message"] == "boom"


def test_upstream_empty_is_the_only_healthy_zero(db):
    """上游真没日志：采集器刚跑过、取回 0 条。这是唯一「0 但正常」的分支。"""
    _state(db, last_fetched=0, last_users=0, last_status="ok")
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "upstream_empty"
    assert st["fresh"] is True


def test_parse_lost_when_fetched_but_nobody_landed(db):
    """拉回 300 条却 0 个用户：字段映射/时间戳解析出了问题，是真故障。"""
    _state(db, last_fetched=300, last_users=0)
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "parse_lost"
    assert st["last_fetched"] == 300


def test_anonymous_only_when_all_records_lack_identity(db):
    """真机 2026-12-13：4,033 条全匿名（employee_id 没映射出来）。

    与 parse_lost 同为「fetched>0 且 users=0」，但处置完全不同：这里要改
    field_mapping，不是查时间戳解析。混成一个 verdict 就会指错方向。
    """
    _state(db, last_fetched=4033, last_users=0, last_anonymous=4033)
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "anonymous_only"
    assert st["last_anonymous"] == 4033


def test_anonymous_but_some_users_landed_is_ok(db):
    """部分匿名是正常形态（未登录访问/健康检查），不该报故障。"""
    _state(db, last_fetched=100, last_users=7, last_anonymous=40)
    assert lba_collector.collect_status(db)["verdict"] == "ok"


def test_ok_when_data_landed(db):
    _state(db, last_fetched=300, last_users=12)
    _hour(db)
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "ok"
    assert st["last_users"] == 12
    assert st["rows"] == 1
    assert st["data_last_seen"]
    assert st["data_last_bucket"]


def test_latest_bucket_and_last_active_come_from_independent_lookups(db):
    """MAX(bucket) / MAX(last_active) 分开查：最大值可以来自不同行。

    回归 2026-12-21 现场慢 SQL：两列写进一条 SELECT MAX(...) 导致大表全表扫描。
    """
    _state(db, last_fetched=2, last_users=2)
    old_bucket = NOW - timedelta(hours=5)
    new_bucket = NOW - timedelta(hours=1)
    old_last = NOW - timedelta(hours=4)
    new_last = NOW - timedelta(minutes=2)
    _hour(db, "u_old", bucket=old_bucket, last_active=old_last)
    # 新桶这一行的 last_active 故意更早：两列的最大值分别来自不同行
    _hour(db, "u_new", bucket=new_bucket, last_active=old_last - timedelta(hours=1))
    st = lba_collector.collect_status(db, light=True)
    assert st["data_last_bucket"] == lba._fmt(new_bucket)
    assert st["data_last_seen"] == lba._fmt(old_last)
    assert st["rows"] == -1


def test_non_light_count_uses_primary_key_count(db):
    _state(db, last_fetched=2, last_users=2)
    _hour(db, "u1")
    _hour(db, "u2", bucket=NOW - timedelta(hours=2))
    st = lba_collector.collect_status(db)
    assert st["rows"] == 2


def test_light_skips_count_but_keeps_verdict(db):
    _state(db, last_fetched=5, last_users=1)
    _hour(db)
    st = lba_collector.collect_status(db, light=True)
    assert st["rows"] == -1            # 首屏不数全表
    assert st["verdict"] == "ok"


def test_collect_hint_is_slim_and_safe(db):
    _state(db, last_fetched=0, last_users=0)
    hint = lba._collect_hint(db)
    assert hint["verdict"] == "upstream_empty"
    assert "rows" not in hint          # 概览不需要全表行数
    assert hint["last_anonymous"] == 0  # 页面提示要用它算「全匿名」，不能漏
    assert lba._collect_hint(None) == {}


def test_mark_failure_resets_counts(db):
    """失败轮不能沿用上一轮的条数：否则页面会拿旧 fetched 去解释新故障。"""
    _state(db, last_fetched=300, last_users=12, last_anonymous=5)
    lba_collector._mark(db, NOW, "error", "graylog timeout")
    st = lba_collector.collect_status(db)
    assert st["verdict"] == "error"
    assert (st["last_fetched"], st["last_users"], st["last_anonymous"]) == (0, 0, 0)


def test_overview_payload_carries_collect_hint(client, auth_headers):
    """页面靠 window_desc.collect 出提示——字段名是前后端契约，掉了就静默失灵。"""
    from app.database import SessionLocal
    with SessionLocal() as s:
        # 冻结时钟是 NOW，state 也用 NOW，避免被判 stale
        s.add(LbaCollectState(source_code="ztna", last_run_at=NOW,
                              last_status="ok", last_message="fetched=0 users=0",
                              last_fetched=0, last_users=0))
        s.commit()
    resp = client.get("/api/v1/lba/login/overview?range=1h", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    hint = data["window_desc"]["collect"]
    assert hint["verdict"] == "upstream_empty"
    assert hint["last_fetched"] == 0
    assert hint["fresh"] is True
    # 概览里不带全表行数（light 模式），避免首屏多一次 COUNT(*)
    assert "rows" not in hint
