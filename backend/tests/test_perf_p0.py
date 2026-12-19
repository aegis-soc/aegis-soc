"""P0 容量与性能优化回归（2026-12-19）。

覆盖四类改动（都不改表结构、不动封禁链路）：
1. 大查询瘦身：LBA 非时间线只取窄列 + 边界桶单独批量补 events；
   边界分析概览主查询排除 ip_detail/event_keys，明细仅按主键补取一次；
2. 索引 / 分页计数 / 列表与指标：分页计数单实体单表走 count(主键)，
   告警/巡检列表 SQL 不取 raw_payload/checks，任务指标由 SQL GROUP BY；
3. 缓存与上限保护：首页大盘 30s 缓存但 kill_switch 实时；分层账本
   30s 缓存 + refresh 跳过；封禁缺口归因告警扫描上限与 truncated 标记；
4. 巡检首屏减负与互斥锁：latest/{id} 的 candidates=false 不查候选表；
   同一时刻只允许一轮巡检，定时任务遇锁返回 skipped。
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.api.v1 import dashboard as dashboard_api
from app.cache import cache
from app.common import BizError, count_select
from app.config import settings
from app.database import SessionLocal, engine, utcnow
from app.models import (
    AlertEvent,
    AutomationPolicy,
    DeviceTask,
    InspectionReport,
    IocIndicator,
    LbaUserHourly,
    PatrolCandidate,
    PatrolRun,
)
from app.services import ban_layers, edge_analysis, edge_collector, lba, patrol
from app.services import security_metrics as metrics
from tests.conftest import graylog_payload
from tests.test_patrol import THREE_STREAMS, FakeClient, patch_settings


@contextmanager
def capture_sql():
    """捕获当前连接上执行的 SQL（语句 + 参数），用于断言走了窄查询。"""
    captured: list[tuple[str, object]] = []

    def _before(conn, cursor, statement, parameters, context, executemany):
        captured.append((statement, parameters))

    event.listen(engine, "before_cursor_execute", _before)
    try:
        yield captured
    finally:
        event.remove(engine, "before_cursor_execute", _before)


def _param_values(params: object) -> list[object]:
    if isinstance(params, dict):
        return list(params.values())
    if isinstance(params, (list, tuple)):
        return list(params)
    return [params]


# ------------------------------------------------------------------ P0-2 计数 / 列表
def test_count_select_uses_pk_for_single_entity_and_falls_back(client):
    """单实体单表计数走 count(pk)；GROUP BY / DISTINCT / 多列 / JOIN 回退派生表。"""
    plain = str(count_select(select(AlertEvent)))
    assert "count(alert_event.id)" in plain.lower()
    assert "from (select" not in plain.lower()

    grouped = str(count_select(select(PatrolRun).group_by(PatrolRun.trigger)))
    assert "from (select" in grouped.lower()

    distinct = str(count_select(select(PatrolRun.id).distinct()))
    assert "from (select" in distinct.lower()

    multi = str(count_select(select(PatrolRun.id, PatrolRun.status)))
    assert "from (select" in multi.lower()

    joined = str(
        count_select(
            select(PatrolCandidate).join(PatrolRun, PatrolCandidate.run_id == PatrolRun.id)
        )
    )
    assert "from (select" in joined.lower()


def test_list_endpoints_skip_big_columns_and_count_pk(client, auth_headers):
    """告警与巡检报告列表：SQL 不读 LONGTEXT/JSON，计数直接 count(主键)。"""
    now = utcnow()
    with SessionLocal() as db:
        db.add(AlertEvent(
            alert_id="perf-alert-1", title="巡检", status="processed",
            raw_payload='{"items":[]}', risk_level="high",
            created_at=now, received_at=now,
        ))
        db.add(InspectionReport(
            score=88, overall="ok", trigger="manual", duration_ms=12,
            checks=[{"key": "a", "status": "ok"}], metrics={"k": 1},
            summary="s", created_at=now,
        ))
        db.commit()

    with capture_sql() as sqls:
        resp = client.get("/api/v1/alerts", params={"page": 1, "page_size": 20},
                          headers=auth_headers)
    assert resp.status_code == 200, resp.text
    rows = resp.json()["data"]["items"]
    assert rows and "raw_payload" not in rows[0]
    alert_sql = [s.lower() for s, _ in sqls if "alert_event" in s.lower()]
    assert alert_sql
    assert all("alert_event.raw_payload" not in s for s in alert_sql)
    assert not any("from (select alert_event" in s for s in alert_sql)
    assert any("count(alert_event.id)" in s for s in alert_sql)

    with capture_sql() as sqls:
        resp = client.get("/api/v1/inspections/reports",
                          params={"page": 1, "page_size": 20}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    items = resp.json()["data"]["items"]
    assert items and items[0]["checks"] is None
    report_sql = [s.lower() for s, _ in sqls if "inspection_report" in s.lower()]
    assert report_sql
    assert all("inspection_report.checks" not in s for s in report_sql)
    assert not any("from (select inspection_report" in s for s in report_sql)
    assert any("count(inspection_report.id)" in s for s in report_sql)


def test_task_metrics_uses_sql_group_by(client, auth_headers):
    """任务指标：数据库 GROUP BY 计数，不再把 (status, id) 全表拉进 Python。"""
    with SessionLocal() as db:
        for idx, status in enumerate(["SUCCESS", "SUCCESS", "FAILED", "PENDING"]):
            db.add(DeviceTask(
                task_no=f"PERF-T-{idx}", ioc_type="IP", ioc_value=f"45.33.90.{idx + 1}",
                device_id=1, plugin_code="fw", operation="BLOCK",
                task_status=status, request_id=f"perf-req-{idx}",
            ))
        db.commit()

    with capture_sql() as sqls:
        resp = client.get("/api/v1/tasks/metrics/summary", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    summary = resp.json()["data"]["summary"]
    assert summary == {"SUCCESS": 2, "FAILED": 1, "PENDING": 1}

    metric_sql = [s.lower() for s, _ in sqls if "device_task.task_status" in s.lower()]
    assert metric_sql
    assert any("group by" in s and "count(device_task.id)" in s for s in metric_sql)
    assert not any("select device_task.task_status, device_task.id" in s for s in metric_sql)


# ------------------------------------------------------------------ P0-1 LBA / 边界瘦身
def _add_lba(db, username: str, bucket: datetime, *, requests: int = 10,
             fails: int = 0, events: str = "[]",
             last_active: datetime | None = None) -> LbaUserHourly:
    row = LbaUserHourly(
        username=username, display_name="",
        bucket=bucket, requests=requests, fails=fails,
        ips="{}", devices="{}", domains="{}",
        events=events, event_keys="[]",
        last_active=last_active or bucket,
    )
    db.add(row)
    db.flush()
    return row


def test_lba_users_narrow_columns_and_boundary_trim(client):
    """非时间线场景主查询不取 events/domains，边界桶单独批量补 events 并裁剪。"""
    now = datetime(2026, 12, 19, 12, 30, 0)
    window = timedelta(minutes=45)          # start = 11:45，11:00 桶是边界桶
    start = now - window
    start_ms = lba._ts_ms(start)
    events = json.dumps([
        {"ts": start_ms - 1000, "status_code": 401},   # 窗口外：必须被裁掉
        {"ts": start_ms + 1000, "status_code": 200},   # 窗口内
        {"ts": start_ms + 2000, "status_code": 403},   # 窗口内（失败）
    ])
    with SessionLocal() as db:
        boundary = _add_lba(db, "u_bound", bucket=now - timedelta(hours=1, minutes=30),
                            requests=99, fails=99, events=events)
        whole = _add_lba(db, "u_whole", bucket=now - timedelta(minutes=10),
                         requests=5, fails=1, events=json.dumps([{"ts": 1}]))
        db.commit()
        boundary_id, whole_id = boundary.id, whole.id

        with capture_sql() as sqls:
            users, _meta = lba._users_from_store(db, now, window, with_timeline=False)
        by_name = {u["username"]: u for u in users}
        assert by_name["u_bound"]["requests_window"] == 2
        assert by_name["u_bound"]["fails_window"] == 1
        assert by_name["u_whole"]["requests_window"] == 5
        assert by_name["u_whole"]["fails_window"] == 1

        stmts = [(s.lower(), p) for s, p in sqls]
        main = next(s for s, _ in stmts if "lba_user_hourly.username" in s)
        assert "lba_user_hourly.events" not in main
        assert "event_keys" not in main
        assert "domains" not in main
        event_queries = [(s, p) for s, p in stmts if "lba_user_hourly.events" in s]
        assert len(event_queries) == 1
        values = _param_values(event_queries[0][1])
        assert boundary_id in values and whole_id not in values

        # 需要时间线时：主查询直接带 events，不再发第二条补取语句
        with capture_sql() as tl_sqls:
            lba._users_from_store(db, now, window, with_timeline=True)
        assert len(tl_sqls) == 1
        assert "lba_user_hourly.events" in tl_sqls[0][0].lower()


def test_candidate_usernames_single_group_by(client):
    """候选用户：一次分组取 SUM(fails)/MAX(last_active)，内存里双轨各截一半。"""
    now = datetime(2026, 12, 19, 12, 0, 0)
    with SessionLocal() as db:
        b1 = now - timedelta(hours=2)
        b2 = now - timedelta(hours=1)
        # 风险轨：u_risk1 跨两个桶合计 fails=100；u_risk2 fails=50
        _add_lba(db, "u_risk1", b1, fails=60, last_active=now - timedelta(hours=5))
        _add_lba(db, "u_risk1", b2, fails=40, last_active=now - timedelta(hours=4))
        _add_lba(db, "u_risk2", b2, fails=50, last_active=now - timedelta(hours=3))
        _add_lba(db, "u_mid", b2, fails=30, last_active=now - timedelta(minutes=30))
        _add_lba(db, "u_fresh1", b2, fails=0, last_active=now - timedelta(minutes=1))
        _add_lba(db, "u_fresh2", b2, fails=0, last_active=now - timedelta(minutes=40))
        db.commit()

        with capture_sql() as sqls:
            picked = lba._candidate_usernames(db, now - timedelta(hours=24), now, 4)
        # 风险轨 top2 = risk1/risk2；活跃轨 top2 = fresh1/mid；fresh2 落选
        assert picked == {"u_risk1", "u_risk2", "u_fresh1", "u_mid"}
        assert len(sqls) == 1
        stmt = sqls[0][0].lower()
        assert "group by" in stmt and "order by" not in stmt
        assert lba._candidate_usernames(db, now - timedelta(hours=24), now, 0) == set()


def _raw_edge(ip, seen_at, *, action="1", dst="10.0.0.5",
              rule="SQL注入攻击", threat=None):
    rec = {"src_ip": ip, "ts": seen_at.strftime("%Y-%m-%d %H:%M:%S"),
           "action": action, "severity": "high", "rule": rule,
           "dst_ip": dst, "url": "/a?id=1"}
    if threat:
        rec["threat_type"] = threat
    return rec


def test_edge_overview_main_query_excludes_detail_columns(client, monkeypatch):
    """边界概览主查询不带 ip_detail/event_keys；Top IP 明细按主键单独补取一次。"""
    now = datetime(2026, 12, 19, 18, 0, 0)
    monkeypatch.setattr(edge_analysis, "utcnow", lambda: now)
    base = now - timedelta(minutes=10)
    recs = [
        _raw_edge("203.0.113.50", base, action="block",
                  rule="SQL注入攻击", threat="sqli"),
        _raw_edge("203.0.113.50", base + timedelta(seconds=1), action="ban",
                  rule="WebShell 上传", dst="10.0.0.7", threat="webshell"),
        _raw_edge("198.51.100.9", base + timedelta(seconds=2), action="alert",
                  rule="目录扫描", threat="scan"),
    ]
    with SessionLocal() as db:
        edge_collector.merge_records(db, "waf", edge_collector._norm_records(recs, now))
        db.commit()
        with capture_sql() as sqls:
            ov = edge_analysis.overview(db, "waf", "24h", refresh=True)

    top = next(i for i in ov["top_ips"] if i["ip"] == "203.0.113.50")
    assert top["count"] == 2
    assert [d["ip"] for d in top["dst_ips"]] == ["10.0.0.5", "10.0.0.7"]
    assert top["actions"] == {"banned": 1, "blocked": 1}

    stmts = [s.lower() for s, _ in sqls]
    main = next(s for s in stmts if "edge_event_hourly.src_ips" in s)
    assert "edge_event_hourly.ip_detail" not in main
    assert "event_keys" not in main
    detail = [s for s in stmts if "edge_event_hourly.ip_detail" in s]
    assert len(detail) == 1
    assert "event_keys" not in detail[0]
    assert all("edge_event_hourly.*" not in s for s in stmts)


# ------------------------------------------------------------------ P0-3 缓存与上限
def test_dashboard_cache_and_realtime_kill_switch(client, auth_headers, monkeypatch):
    """大盘整页 30s 缓存；kill_switch 不随缓存延迟，坏缓存自愈重建。"""
    now = utcnow()
    with SessionLocal() as db:
        db.add(AlertEvent(
            alert_id="dash-perf-1", title="巡检", status="processed",
            raw_payload='{"items":[]}', risk_level="high",
            created_at=now, received_at=now,
        ))
        db.commit()

    calls = {"n": 0}
    orig = dashboard_api._build

    def spy(db):
        calls["n"] += 1
        return orig(db)

    monkeypatch.setattr(dashboard_api, "_build", spy)

    with capture_sql() as sqls:
        r1 = client.get("/api/v1/dashboard", headers=auth_headers)
    assert r1.status_code == 200, r1.text
    data1 = r1.json()["data"]
    assert calls["n"] == 1
    assert data1["kill_switch"] is False
    assert data1["recent_alerts"]
    assert "raw_payload" not in data1["recent_alerts"][0]
    assert not any("alert_event.raw_payload" in s.lower() for s, _ in sqls)

    cache.set_kill_switch(True)
    r2 = client.get("/api/v1/dashboard", headers=auth_headers)
    assert r2.status_code == 200, r2.text
    assert calls["n"] == 1                       # 命中缓存，没有重新统计
    assert r2.json()["data"]["kill_switch"] is True

    # 缓存内容被污染（非 JSON）时删除并重建，而不是 500
    cache.set(dashboard_api.CACHE_KEY, "{bad json", ex=30)
    r3 = client.get("/api/v1/dashboard", headers=auth_headers)
    assert r3.status_code == 200, r3.text
    assert calls["n"] == 2


def _ioc(value: str, source: str) -> IocIndicator:
    return IocIndicator(
        ioc_type="IP", ioc_value=value, normalized_value=value,
        status="active", source_type=source,
    )


def test_ban_layers_collect_cache_refresh_and_invalidate(client):
    """分层账本 30s 缓存；refresh=True 跳过缓存；invalidate 清前缀。"""
    with SessionLocal() as db:
        db.add(_ioc("45.33.20.201", "GRAYLOG"))
        db.commit()
        first = ban_layers.collect(db, 7)
        assert first["first_layer"]["ips"] == 1

        db.add(_ioc("45.33.20.202", "GRAYLOG"))
        db.commit()
        cached = ban_layers.collect(db, 7)
        assert cached["first_layer"]["ips"] == 1     # 30s 内直接复用缓存

        refreshed = ban_layers.collect(db, 7, refresh=True)
        assert refreshed["first_layer"]["ips"] == 2

        db.add(_ioc("45.33.20.203", "GRAYLOG"))
        db.commit()
        ban_layers.invalidate()
        invalidated = ban_layers.collect(db, 7)
        assert invalidated["first_layer"]["ips"] == 3

        other_days = ban_layers.collect(db, 3)
        assert other_days["window_days"] == 3
        assert other_days["first_layer"]["ips"] == 3


def test_gap_breakdown_marks_truncated_when_alert_scan_capped(client, monkeypatch):
    """缺口归因告警扫描有上限：截断时显式标记 truncated 并返回上限值。"""
    with Session(bind=engine) as db:
        db.query(AutomationPolicy).update({"enabled": 0})
        db.commit()
    for idx in range(3):
        resp = client.post(
            f"/api/v1/alerts/graylog?secret={settings.graylog_webhook_secret}",
            json=graylog_payload(f"evt-perf-gap-{idx}", f"45.77.9.{idx + 1}"),
        )
        assert resp.status_code == 200, resp.text

    with Session(bind=engine) as db:
        monkeypatch.setattr(metrics, "ALERT_SCAN_LIMIT", 2)
        capped = metrics.gap_breakdown(db)
    assert capped["truncated"] is True
    assert capped["alert_scan_limit"] == 2
    assert capped["alerts"] == 2
    assert capped["detected_ips"] == 2

    with Session(bind=engine) as db:
        monkeypatch.setattr(metrics, "ALERT_SCAN_LIMIT", 10)
        full = metrics.gap_breakdown(db)
    assert full["truncated"] is False
    assert full["alert_scan_limit"] == 10
    assert full["alerts"] == 3
    assert full["detected_ips"] == 3


# ------------------------------------------------------------------ P0-4 巡检首屏与互斥锁
def _seed_patrol_run(db) -> int:
    now = utcnow()
    run = PatrolRun(
        trigger="cron", mode="dry-run", status="ok",
        window_start=now - timedelta(minutes=5), window_end=now,
        fetched=10, candidate_count=1, would_block=1, blocked=0,
        summary={"note": "perf"}, steps=[{"msg": "x"}],
        created_by="tester", created_at=now,
    )
    db.add(run)
    db.flush()
    db.add(PatrolCandidate(
        run_id=run.id, ip_value="45.33.71.10", hits=3, severity=3, streams="WAF",
        rules=[{"key": "waf_reject", "name": "WAF 拒绝高频", "count": 3}],
        decision="would_block", decision_reason="测试",
        first_seen=now, last_seen=now, created_at=now,
    ))
    db.commit()
    return run.id


def test_patrol_candidates_false_skips_candidate_table(client, auth_headers):
    """candidates=false 只返回轻量头：SQL 完全不查 patrol_candidate。"""
    with SessionLocal() as db:
        run_id = _seed_patrol_run(db)

    with capture_sql() as sqls:
        resp = client.get("/api/v1/patrols/latest",
                          params={"candidates": "false"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["id"] == run_id
    assert data["candidates"] == []
    assert data["fetched"] == 10 and data["steps"] == [{"msg": "x"}]
    assert not any("patrol_candidate" in s.lower() for s, _ in sqls)

    resp = client.get("/api/v1/patrols/latest", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert [c["ip_value"] for c in resp.json()["data"]["candidates"]] == ["45.33.71.10"]

    with capture_sql() as sqls:
        resp = client.get(f"/api/v1/patrols/{run_id}",
                          params={"candidates": "false"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["candidates"] == []
    assert not any("patrol_candidate" in s.lower() for s, _ in sqls)

    resp = client.get(f"/api/v1/patrols/{run_id}", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert len(resp.json()["data"]["candidates"]) == 1


def test_run_patrol_lock_blocks_concurrent_and_releases(client, monkeypatch):
    """巡检互斥：已有锁时直接 409 不落批次；正常结束/异常都释放自己的锁。"""
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    assert cache.set_nx(patrol.PATROL_LOCK_KEY, "other-token", ex=60)
    with SessionLocal() as db:
        with pytest.raises(BizError) as excinfo:
            patrol.run_patrol(db, trigger="manual", client=FakeClient({}))
        assert excinfo.value.code == 409
        assert excinfo.value.http_status == 409
        assert "正在执行" in excinfo.value.msg
        assert db.query(PatrolRun).count() == 0
        # 没拿到锁的调用不能误删别人的锁
        assert cache.get(patrol.PATROL_LOCK_KEY) == "other-token"

        cache.delete(patrol.PATROL_LOCK_KEY)
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient({}))
        assert run.id is not None
    assert cache.get(patrol.PATROL_LOCK_KEY) is None


def test_run_patrol_lock_released_on_unexpected_error(client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("规则引擎炸了")

    monkeypatch.setattr(patrol, "_run_patrol", boom)
    with SessionLocal() as db:
        with pytest.raises(RuntimeError):
            patrol.run_patrol(db, trigger="manual")
    assert cache.get(patrol.PATROL_LOCK_KEY) is None


def test_run_patrol_task_skips_when_locked(client, monkeypatch):
    """定时任务遇锁返回 skipped，不再叠一轮巡检。"""
    from workers import tasks as worker_tasks

    assert cache.set_nx(patrol.PATROL_LOCK_KEY, "manual-token", ex=60)
    monkeypatch.setattr(
        patrol, "load_config",
        lambda db=None: SimpleNamespace(enabled=True, interval=0),
    )
    result = worker_tasks.run_patrol_task()
    assert result == {"skipped": "已有巡检正在执行，请稍后再试"}
    assert cache.get(patrol.PATROL_LOCK_KEY) == "manual-token"


# ------------------------------------------------------------------ 索引与迁移一致性
def test_p0_indexes_declared_and_migrated():
    from pathlib import Path
    from app.models import LbaUserHourly as LbaModel

    def index_names(model):
        return {(i.name, tuple(c.name for c in i.columns)) for i in model.__table__.indexes}

    assert ("idx_alert_created", ("created_at",)) in index_names(AlertEvent)
    assert ("idx_alert_status_created", ("status", "created_at")) in index_names(AlertEvent)
    assert (
        "idx_lba_user_hour_scan",
        ("bucket", "username", "requests", "fails", "last_active"),
    ) in index_names(LbaModel)

    root = Path(__file__).resolve().parents[2]
    init_sql = (root / "sql" / "init.sql").read_text(encoding="utf-8")
    migrate = root / "sql" / "migrate_20261219_p0_perf.sql"
    assert migrate.exists()
    migrate_sql = migrate.read_text(encoding="utf-8")
    for name in ("idx_alert_created", "idx_alert_status_created", "idx_lba_user_hour_scan"):
        assert name in init_sql, f"init.sql 缺 {name}"
        assert name in migrate_sql, f"迁移脚本缺 {name}"
