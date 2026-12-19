"""巡检历史查询性能回归：打开巡检页的两个重接口必须走窄查询/索引计划。

2026-12-19 现场：AI 分析 → 日志巡检打开后「历史候选 IP」「历史批次」一直转圈，
很久才报超时；候选标签切到 3d 反而偶尔能出。根因不是前端，是表随巡检轮次长起来后：
1. 历史批次列表：paginate 的计数把 select(PatrolRun) 整行（含 steps/summary 大 JSON）
   塞进派生表 count，MySQL 优化器不保证裁列/合并 → 每次翻页先物化整表 JSON；
2. 历史候选 IP：JOIN + ORDER BY patrol_run.created_at LIMIT 2000 依赖优化器选
   patrol_run 作驱动表，候选表大了可能退化成全表扫 patrol_candidate + filesort；
   且第二段把窗口内所有出现过的 IP（最多 2,000 条）的大 JSON 明细都捞出来，
   响应其实只回 limit 条；
3. 同页封禁分层统计按 patrol_candidate.decision+created_at、ioc_indicator
   ioc_type+created_at 过滤，两张表都没复合索引，每次全表扫。
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import event

from app.database import SessionLocal, engine, utcnow
from app.models import PatrolCandidate, PatrolRun

A_IP = "45.33.71.10"
B_IP = "45.33.71.20"


def _run(db, *, created, steps=None, summary=None, **kw) -> PatrolRun:
    run = PatrolRun(
        trigger="cron", mode="dry-run", status="ok",
        window_start=created - timedelta(minutes=5), window_end=created,
        fetched=10, candidate_count=0, would_block=0, blocked=0,
        summary=summary if summary is not None else {},
        steps=steps, created_at=created, **kw,
    )
    db.add(run)
    db.flush()
    return run


def _cand(db, run, *, ip, hits=3, severity=3, streams="WAF",
          decision="would_block", created, reason="测试原因",
          rules=None, history=None) -> PatrolCandidate:
    row = PatrolCandidate(
        run_id=run.id, ip_value=ip, streams=streams, hits=hits,
        severity=severity,
        rules=rules if rules is not None else [
            {"key": "waf_reject", "name": "WAF 拒绝高频", "count": hits},
        ],
        decision=decision, decision_reason=reason,
        first_seen=created, last_seen=created, history=history,
        created_at=created,
    )
    db.add(row)
    db.flush()
    return row


def test_recent_candidates_spans_run_chunks_and_returns_only_limit(client, auth_headers):
    """窗口内轮次超过单批 200 个也要全部聚合到；明细只给最终返回的 limit 条。"""
    from app.api.v1 import patrols

    now = utcnow()
    total_runs = patrols.RECENT_RUN_CHUNK + 5      # 205 轮，跨两批
    with SessionLocal() as db:
        runs = []
        # 按时间从旧到新插入（id 随创建时间递增，与生产一致）
        for idx in range(total_runs):
            created = now - timedelta(minutes=5 * (total_runs - idx))
            runs.append(_run(db, created=created))
        oldest, second_chunk_run, newest = runs[0], runs[2], runs[-1]

        # 最新一轮：A 的最近判定；第二批（旧轮次）：A 的历史轮次 + 只有它出现的 B
        _cand(db, newest, ip=A_IP, hits=7, severity=3, streams="WAF,IPS",
              decision="would_block", created=newest.created_at,
              reason="通过全部闸门，dry-run 未下发",
              history={"hits_24h": 9, "rounds_24h": 2})
        _cand(db, second_chunk_run, ip=A_IP, hits=2, severity=4, streams="WAF",
              decision="skipped_repeat", created=second_chunk_run.created_at,
              reason="24h 内已被巡检标记过")
        _cand(db, oldest, ip=B_IP, hits=5, severity=2,
              decision="skipped_whitelist", created=oldest.created_at,
              reason="命中白名单 45.33.71.0/24")

        newest_id, oldest_id = newest.id, oldest.id
        newest_created, oldest_created = newest.created_at, oldest.created_at
        db.commit()

    resp = client.get("/api/v1/patrols/candidates/recent",
                      params={"hours": 24, "limit": 50}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]

    assert data["runs_in_window"] == total_runs
    assert data["scanned"] == 3
    assert data["total"] == 2 and data["returned"] == 2
    assert data["truncated"] is False
    by_ip = {item["ip_value"]: item for item in data["items"]}
    assert set(by_ip) == {A_IP, B_IP}

    a = by_ip[A_IP]                     # 跨两批合并；最近一轮取最新轮
    assert a["rounds"] == 2
    assert a["hits"] == 7 and a["hits_total"] == 9
    assert a["severity"] == 4           # 跨轮取最大
    assert a["streams"] == ["WAF", "IPS"]
    assert a["decision"] == "would_block"
    assert a["rules"][0]["count"] == 7  # 明细来自最近一轮
    assert a["history"] == {"hits_24h": 9, "rounds_24h": 2}
    assert a["last_run_id"] == newest_id
    assert a["last_run_at"][:10] == newest_created.isoformat()[:10]
    assert a["last_window_start"] is not None and a["last_window_end"] is not None
    assert a["mode"] == "dry-run"

    b = by_ip[B_IP]                     # 只在第二批（最旧一轮）出现
    assert b["rounds"] == 1 and b["hits"] == 5
    assert b["decision"] == "skipped_whitelist"
    assert b["rules"][0]["key"] == "waf_reject"
    assert b["decision_reason"] == "命中白名单 45.33.71.0/24"
    assert b["last_run_id"] == oldest_id
    assert b["last_run_at"][:10] == oldest_created.isoformat()[:10]

    # limit=1：total 仍是窗口内全部 IP，但只返回 1 条且明细完整
    resp = client.get("/api/v1/patrols/candidates/recent",
                      params={"hours": 24, "limit": 1}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["total"] == 2 and data["returned"] == 1
    assert len(data["items"]) == 1
    assert data["items"][0]["ip_value"] == A_IP
    assert data["items"][0]["decision"] == "would_block"
    assert data["items"][0]["rules"] and data["items"][0]["rules"][0]["count"] == 7


def test_list_runs_count_and_rows_never_select_steps(client, auth_headers):
    """历史批次的计数/列表都不能读 steps 大 JSON；分页总数和顺序仍正确。"""
    now = utcnow()
    with SessionLocal() as db:
        older = _run(db, created=now - timedelta(minutes=10),
                     steps=[{"i": 1, "msg": "x" * 200}], summary={"note": "old"})
        newer = _run(db, created=now - timedelta(minutes=5),
                     steps=[{"i": 1, "msg": "y" * 200}], summary={"note": "new"})
        # 老测试假设：列表不返回 steps，但 summary 等其余列仍在
        older_id, newer_id = older.id, newer.id
        db.commit()

    captured: list[str] = []

    def _before(conn, cursor, statement, parameters, context, executemany):
        captured.append(statement)

    event.listen(engine, "before_cursor_execute", _before)
    try:
        resp = client.get("/api/v1/patrols",
                          params={"page": 1, "page_size": 1}, headers=auth_headers)
    finally:
        event.remove(engine, "before_cursor_execute", _before)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["total"] == 2 and len(data["items"]) == 1
    assert data["items"][0]["id"] == newer_id
    assert "steps" not in data["items"][0]
    assert data["items"][0]["summary"] == {"note": "new"}

    sqls = "\n".join(captured).lower()
    assert "patrol_run.steps" not in sqls
    # 计数单独数主键，不是把整行（含 JSON）塞进派生表再 count
    assert any("count(patrol_run.id)" in s.lower() for s in captured)
    assert not any("from (select patrol_run.id" in s.lower() for s in captured)

    # 第二页拿到另一条
    resp = client.get("/api/v1/patrols",
                      params={"page": 2, "page_size": 1}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["total"] == 2 and data["items"][0]["id"] == older_id
    assert "steps" not in data["items"][0]


def test_patrol_perf_indexes_declared():
    """巡检页/首页封禁分层查询依赖的复合索引必须存在（init.sql / 迁移一致）。"""
    cand_idx = {(i.name, tuple(c.name for c in i.columns))
                for i in PatrolCandidate.__table__.indexes}
    assert ("idx_patrol_decision_created", ("decision", "created_at")) in cand_idx

    from app.models import IocIndicator
    ioc_idx = {(i.name, tuple(c.name for c in i.columns))
               for i in IocIndicator.__table__.indexes}
    assert ("idx_ioc_type_created", ("ioc_type", "created_at")) in ioc_idx

    from pathlib import Path
    missing = []
    root = Path(__file__).resolve().parents[2]
    init_sql = (root / "sql" / "init.sql").read_text(encoding="utf-8")
    for name in ("idx_patrol_decision_created", "idx_ioc_type_created"):
        if name not in init_sql:
            missing.append(f"init.sql 缺 {name}")
    migrate = root / "sql" / "migrate_20261219_patrol_perf.sql"
    assert migrate.exists()
    migrate_sql = migrate.read_text(encoding="utf-8")
    for name in ("idx_patrol_decision_created", "idx_ioc_type_created"):
        if name not in migrate_sql:
            missing.append(f"迁移脚本缺 {name}")
    assert not missing, "; ".join(missing)
