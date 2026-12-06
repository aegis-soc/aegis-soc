"""跨窗判定：解决「5 分钟只看这 5 分钟」的慢速攻击漏检。

单窗模型的结构性缺陷：攻击者把速率压到每 5 分钟 4 条，就同时躲过
高频(50) / WAF REJECT(5) / 爆破(10) 全部阈值；8 小时累计 384 条也不触发。
更糟的是没命中规则的 IP **连候选都不进**，跨窗累计连原料都没有。

这一组测试守住三条：
1. 留痕发生在规则阈值之前（低量 IP 也要留下本轮计数）；
2. 跨窗累计能把「每轮 4 条 × 96 轮」补建成候选；
3. 取数重叠段不计入累计（否则 24h 虚增 20%，阈值被悄悄拉低）。
"""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from app.database import SessionLocal, utcnow
from app.models import PatrolIpRound, PatrolRun
from app.services import patrol, retention

IP = "45.33.20.81"


def _snap(db, ip: str, end, hits: int, *, run_id: int, waf: int = 0,
          brute: int = 0, streams: str = "WAF", severity: int = 4) -> None:
    """插一条巡检留痕快照（模拟某轮巡检的产物）。"""
    db.add(PatrolIpRound(
        run_id=run_id, ip_value=ip, agg_start=end - timedelta(minutes=5), agg_end=end,
        hits=hits, waf_rejects=waf, brute_logins=brute, streams=streams,
        severity=severity, first_seen=end, last_seen=end,
    ))


def _cfg(**overrides) -> patrol.PatrolConfig:
    base = dict(
        enabled=True, url="http://mcp.test/mcp", token="test-token",
        max_records=500, interval=300, overlap=60,
        streams=[{"name": "IPS", "label": "IPS", "stream_id": "ips-1", "query": "",
                  "log_nature": "alert", "enabled": True}],
    )
    base.update(overrides)
    return patrol.PatrolConfig(**base)


class FakeClient:
    def __init__(self, payloads: dict[str, list[dict]] | None = None,
                 error: str | None = None):
        self.payloads = payloads or {}
        self.error = error

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        if self.error:
            from app.services.mcp_client import McpError
            raise McpError(self.error)
        stream = str((arguments or {}).get("stream_id") or "")
        return {"messages": self.payloads.get(stream, [])}


# ---------------------------------------------------------------- 留痕层
def test_clip_drops_overlap_but_keeps_unparsable(client):
    end = utcnow()
    agg = end - timedelta(minutes=4)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    items = [
        {"timestamp": (agg - timedelta(seconds=30)).strftime(fmt)},   # 上一轮已统计
        {"timestamp": (agg + timedelta(seconds=30)).strftime(fmt)},   # 本轮新增
        {"src_ip": "45.33.20.81"},                                    # 无时间戳：宁可多算
    ]
    kept, dropped = patrol._clip_to_new(items, agg, end)
    assert dropped == 1
    assert len(kept) == 2


def test_ledger_records_below_rule_threshold(client):
    """已阻断的 IPS 命中不触发任何规则，但必须留痕——慢速 IP 全靠这个。"""
    items = [{"src_ip": IP, "_stream": "IPS", "action": "block", "severity": 3}
             for _ in range(4)]
    ledger: dict = {}
    candidates, _ = patrol.build_candidates(items, utcnow(), ledger=ledger)
    assert candidates == []                      # 已阻断：无规则命中，不进候选
    assert ledger[IP]["hits"] == 4               # 但本轮计数留下了
    assert ledger[IP]["streams"] == ["IPS"]


def test_ledger_skips_noise_below_min_hits(client):
    items = [{"src_ip": IP, "_stream": "IPS", "action": "block", "severity": 3}
             for _ in range(2)]
    ledger: dict = {}
    patrol.build_candidates(items, utcnow(), ledger=ledger)
    assert ledger == {}                          # 低于 LEDGER_MIN_HITS，不留痕


def test_ledger_excludes_access_only_candidates(client):
    """访问类的「同源多账号」不是告警事件，写进告警留痕会让 24h 累计失去语义。"""
    items = [{"src_ip": IP, "_stream": "ZTNA", "username": f"u{i}"} for i in range(5)]
    ledger: dict = {}
    candidates, _ = patrol.build_candidates(items, utcnow(), ledger=ledger)
    assert candidates[0].rule_counts.get("ip_multi_account") == 5
    assert IP not in ledger
    assert candidates[0].from_access is True


# ---------------------------------------------------------------- 跨窗判定
def test_apply_history_rebuilds_slow_scan_candidate(client):
    """25 轮 × 8 条 = 200 条：每一轮都低于任何阈值，只有跨窗才看得见。"""
    now = utcnow()
    with SessionLocal() as db:
        for i in range(25):
            _snap(db, IP, now - timedelta(minutes=5 * (25 - i)), 8, run_id=i + 1)
        db.commit()

        candidates, added = patrol.apply_history(db, [], now)

        assert added == 1
        assert candidates[0].ip == IP
        assert candidates[0].from_history is True
        assert candidates[0].hist_hits_24h == 200
        assert candidates[0].hist_rounds_24h == 25
        assert "slow_scan" in candidates[0].rule_counts
        assert candidates[0].rule_counts["slow_scan"] == 25


def test_apply_history_below_threshold_stays_silent(client):
    """24 轮 × 8 条 = 192，差 8 条就不补建——阈值必须硬。"""
    now = utcnow()
    with SessionLocal() as db:
        for i in range(24):
            _snap(db, IP, now - timedelta(minutes=5 * (24 - i)), 8, run_id=i + 1)
        db.commit()
        candidates, added = patrol.apply_history(db, [], now)
        assert added == 0
        assert candidates == []


def test_apply_history_detects_slow_bruteforce_in_one_hour(client):
    """12 轮 × 2 次 REJECT = 24 次/小时，单窗 2 次永远低于阈值 5。"""
    now = utcnow()
    with SessionLocal() as db:
        for i in range(12):
            _snap(db, IP, now - timedelta(minutes=5 * i), 1, run_id=i + 1, waf=2)
        db.commit()
        candidates, added = patrol.apply_history(db, [], now)
        assert added == 1
        assert candidates[0].hist_waf_1h == 24
        assert "slow_bruteforce" in candidates[0].rule_counts


def test_apply_history_detects_persistent_source(client):
    """48 轮 × 3 条 = 144：条数不高但一直有，是心跳/回连的形状。"""
    now = utcnow()
    with SessionLocal() as db:
        for i in range(48):
            _snap(db, IP, now - timedelta(minutes=5 * i), 3, run_id=i + 1)
        db.commit()
        candidates, added = patrol.apply_history(db, [], now)
        assert added == 1
        assert "persistent_source" in candidates[0].rule_counts
        assert "slow_scan" not in candidates[0].rule_counts     # 24h 累计未达 200


def test_apply_history_enriches_existing_candidate(client):
    """本轮已进候选的 IP 也要带上 1h/24h 统计，供页面展示与闸门复核。"""
    now = utcnow()
    with SessionLocal() as db:
        for i in range(25):
            _snap(db, IP, now - timedelta(minutes=5 * (25 - i)), 8, run_id=i + 1)
        db.commit()

        existing = patrol.Candidate(ip=IP, hits=6, severity=4)
        existing.add_rule("waf_observed")
        candidates, added = patrol.apply_history(db, [existing], now)

        assert added == 0
        assert len(candidates) == 1
        assert candidates[0].hist_hits_24h == 200
        assert candidates[0].persist_ratio == round(25 / 288, 3)
        assert "waf_observed" in candidates[0].rule_counts     # 本轮规则保留
        assert "slow_scan" in candidates[0].rule_counts         # 跨窗规则叠加


def test_history_ignores_rows_outside_window(client):
    """两天前的快照不进 24h 累计；保留表清理前后都不能误判。"""
    now = utcnow()
    with SessionLocal() as db:
        for i in range(30):
            _snap(db, IP, now - timedelta(days=2, minutes=5 * i), 8, run_id=i + 1)
        db.commit()
        assert patrol.load_history(db, now) == {}


# ---------------------------------------------------------------- 端到端
def test_run_patrol_writes_ledger_and_summary(client):
    now = utcnow()
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    payload = {"ips-1": [
        {"timestamp": (now - timedelta(minutes=1)).strftime(fmt), "src_ip": IP,
         "action": "block", "severity": 3},
        {"timestamp": (now - timedelta(minutes=1)).strftime(fmt), "src_ip": IP,
         "action": "block", "severity": 3},
        {"timestamp": (now - timedelta(minutes=1)).strftime(fmt), "src_ip": IP,
         "action": "block", "severity": 3},
    ]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", now=now,
                                client=FakeClient(payload), cfg=_cfg())
        rows = db.query(PatrolIpRound).filter(PatrolIpRound.run_id == run.id).all()
        assert len(rows) == 1
        assert rows[0].hits == 3
        assert rows[0].agg_end == now
        assert run.summary["history"]["ledger_ips"] == 1
        assert run.summary["history"]["candidates_added"] == 0
        assert run.summary["coverage"]["status"] == "full"
        assert run.fetched == 3


def test_run_patrol_reports_coverage_gap(client):
    """上一轮在 8 小时前：6h 回看上限会截掉 2 小时，必须显式报缺口。"""
    now = utcnow()
    with SessionLocal() as db:
        db.add(PatrolRun(trigger="cron", mode="dry-run", status="ok",
                         window_start=now - timedelta(hours=8, minutes=5),
                         window_end=now - timedelta(hours=8)))
        db.commit()

        run = patrol.run_patrol(db, trigger="cron", now=now,
                                client=FakeClient({}), cfg=_cfg())

        coverage = run.summary["coverage"]
        assert coverage["status"] == "partial"
        assert coverage["gap_seconds"] >= 7000        # ≈ 2 小时
        assert coverage["gap_from"] and coverage["gap_to"]


def test_run_patrol_marks_failed_stream_as_missed(client):
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="cron", client=FakeClient(error="连接被拒绝"),
                                cfg=_cfg())
        coverage = run.summary["coverage"]
        assert run.status == "failed"
        assert coverage["status"] == "partial"
        assert coverage["missed_streams"][0]["name"] == "IPS"


# ---------------------------------------------------------------- 保留期
def test_cleanup_removes_expired_patrol_rounds(client):
    now = utcnow()
    with SessionLocal() as db:
        _snap(db, IP, now - timedelta(days=3), 10, run_id=1)      # 过期
        _snap(db, IP, now - timedelta(hours=1), 10, run_id=2)     # 保留
        db.commit()

        result = retention.cleanup_hourly(db, now=now, patrol_days=2)

        assert result["patrol_deleted"] == 1
        assert db.query(PatrolIpRound).count() == 1
