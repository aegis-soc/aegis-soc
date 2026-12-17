"""封禁分层账本与「已封仍命中」检测。

这两块是第二层（AI 巡检）的价值证明：
1. 第一层 Graylog 告警封了什么、第二层巡检补了什么，必须能分开算；
2. 已封 IP 在窗口内仍持续命中 → 不是"要不要封"，是"封了没挡住"，必须单独报。
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta

from app.database import SessionLocal, utcnow
from app.models import IocIndicator, PatrolCandidate
from app.services import ban_layers, patrol
from app.services.patrol import Candidate


def _ioc(value: str, source: str, status: str = "active") -> IocIndicator:
    return IocIndicator(
        ioc_type="IP", ioc_value=value, normalized_value=value,
        status=status, source_type=source,
    )


# ---------------------------------------------------------------- 已封仍命中
def test_apply_gates_marks_ineffective_when_still_seen(client):
    with SessionLocal() as db:
        db.add(_ioc("45.33.20.61", "GRAYLOG"))
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=3)

        still_seen = Candidate(ip="45.33.20.61", hits=8)
        patrol.apply_gates(db, [still_seen], utcnow(), cfg)

        assert still_seen.decision == "ban_ineffective"
        assert "封禁未生效" in still_seen.decision_reason
        assert "Graylog" in still_seen.decision_reason     # 指出是谁封的
        assert still_seen.ban_records == 1                 # 黑名单只有 1 条，命中有 8 条


def test_apply_gates_skips_existing_below_threshold(client):
    with SessionLocal() as db:
        db.add(_ioc("45.33.20.62", "WAF"))
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=3)

        rare = Candidate(ip="45.33.20.62", hits=2)          # 零星回包不算失效
        patrol.apply_gates(db, [rare], utcnow(), cfg)

        assert rare.decision == "skipped_existing"


def test_apply_gates_uses_configured_threshold(client):
    with SessionLocal() as db:
        db.add(_ioc("45.33.20.63", "PATROL"))
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=1)

        one_hit = Candidate(ip="45.33.20.63", hits=1)
        patrol.apply_gates(db, [one_hit], utcnow(), cfg)

        assert one_hit.decision == "ban_ineffective"


def test_apply_gates_treats_pre_ban_logs_as_existing(client):
    """封禁下发前的日志不算未生效：告警先到、封禁后到，窗口里必然有几条封前记录。"""
    ban = datetime(2026, 12, 7, 6, 25, 44)
    with SessionLocal() as db:
        db.add(IocIndicator(
            ioc_type="IP", ioc_value="45.33.22.1", normalized_value="45.33.22.1",
            status="active", source_type="WAF", created_at=ban, updated_at=ban,
        ))
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=3)

        candidate = Candidate(
            ip="45.33.22.1", hits=3,
            first_seen=ban - timedelta(seconds=8),
            last_seen=ban - timedelta(seconds=7),
        )
        patrol.apply_gates(db, [candidate], utcnow(), cfg)

        assert candidate.decision == "skipped_existing"
        assert "封前" in candidate.decision_reason


def test_apply_gates_ignores_pre_ban_hits_for_threshold(client):
    """封前记录不能凑失效阈值：3 条里 2 条封前、仅 1 条封后 → 不算未生效。"""
    ban = datetime(2026, 12, 7, 6, 25, 44)
    with SessionLocal() as db:
        db.add(IocIndicator(
            ioc_type="IP", ioc_value="45.33.22.2", normalized_value="45.33.22.2",
            status="active", source_type="WAF", created_at=ban, updated_at=ban,
        ))
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=3)

        candidate = Candidate(
            ip="45.33.22.2", hits=3,
            first_seen=ban - timedelta(minutes=2),
            last_seen=ban + timedelta(seconds=12),
            hit_times=[ban - timedelta(minutes=2), ban - timedelta(seconds=30),
                       ban + timedelta(seconds=12)],
        )
        patrol.apply_gates(db, [candidate], utcnow(), cfg)

        assert candidate.decision == "skipped_existing"
        assert candidate.after_ban_hits == 1
        assert candidate.after_ban_first_seen == ban + timedelta(seconds=12)
        assert "封后仅命中 1 次" in candidate.decision_reason
        assert candidate.ban_records == 0          # 未判未生效，不算封禁流水条数

        # 阈值只按封后命中数算：同样 hits=3 但全在封后 → 未生效
        all_after = Candidate(
            ip="45.33.22.2", hits=3,
            first_seen=ban + timedelta(seconds=8),
            last_seen=ban + timedelta(seconds=30),
            hit_times=[ban + timedelta(seconds=8), ban + timedelta(seconds=20),
                       ban + timedelta(seconds=30)],
        )
        patrol.apply_gates(db, [all_after], utcnow(), cfg)
        assert all_after.decision == "ban_ineffective"
        assert all_after.after_ban_hits == 3
        assert all_after.ban_records == 1
        assert "封后仍命中 3 次" in all_after.decision_reason
        assert "12-07" not in all_after.decision_reason   # 时间交给独立列


def test_apply_gates_uses_latest_active_ban_record(client):
    """同一 IP 多条 active 流水：取最近一次下发，与明细展示口径一致。

    旧代码不排序，可能拿更早一条 active；日志都在最新封禁之前却判了未生效。
    """
    older = datetime(2026, 12, 7, 6, 15, 0)
    latest = datetime(2026, 12, 7, 6, 25, 44)
    with SessionLocal() as db:
        db.add_all([
            IocIndicator(
                ioc_type="IP", ioc_value="45.33.22.3", normalized_value="45.33.22.3",
                status="active", source_type="IPS", created_at=older, updated_at=older,
            ),
            IocIndicator(
                ioc_type="IP", ioc_value="45.33.22.3", normalized_value="45.33.22.3",
                status="active", source_type="WAF", created_at=latest, updated_at=latest,
            ),
        ])
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=3)

        candidate = Candidate(
            ip="45.33.22.3", hits=4,
            first_seen=latest - timedelta(minutes=1),
            last_seen=latest - timedelta(seconds=7),
            hit_times=[latest - timedelta(seconds=40), latest - timedelta(seconds=30),
                       latest - timedelta(seconds=20), latest - timedelta(seconds=7)],
        )
        patrol.apply_gates(db, [candidate], utcnow(), cfg)

        assert candidate.decision == "skipped_existing"
        assert candidate.banned_at == latest
        assert candidate.banned_source == "WAF"
        assert candidate.after_ban_hits == 0
        assert "封前记录" in candidate.decision_reason


def test_whitelist_wins_over_ineffective(client):
    """白名单优先：即便已在黑名单且仍在命中，也先按白名单豁免处理。"""
    from app.models import IpWhitelist

    with SessionLocal() as db:
        db.add(IpWhitelist(ip_value="45.33.20.64", ip_bin=b"\x00" * 16, prefix_len=32,
                           cidr_flag=0, status=1, remark="监控探针"))
        db.add(_ioc("45.33.20.64", "GRAYLOG"))
        db.commit()
        cfg = replace(patrol.load_config(db), ineffective_hits=1)

        candidate = Candidate(ip="45.33.20.64", hits=50)
        patrol.apply_gates(db, [candidate], utcnow(), cfg)

        assert candidate.decision == "skipped_whitelist"


# ---------------------------------------------------------------- 分层账本
def test_ban_layers_splits_first_and_second_layer(client):
    with SessionLocal() as db:
        db.add_all([
            _ioc("45.33.20.71", "WAF"),       # 第一层：Graylog 告警按设备归类
            _ioc("45.33.20.72", "GRAYLOG"),   # 第一层：拿不到设备信息时的回退来源
            _ioc("45.33.20.71", "PATROL"),    # 第二层：与第一层重合
            _ioc("45.33.20.73", "PATROL"),    # 第二层：净增
            _ioc("45.33.20.74", "MANUAL"),    # 人工，不计入任一层
        ])
        db.commit()

        stats = ban_layers.collect(db, 7)

        assert stats["first_layer"]["ips"] == 2
        assert set(stats["first_layer"]["sources"]) == {"WAF", "GRAYLOG"}
        assert stats["second_layer"]["ips"] == 2
        assert stats["overlap_ips"] == 1
        assert stats["second_layer_unique_ips"] == 1
        assert stats["union_ips"] == 3
        assert stats["first_layer_only_ips"] == 1
        assert stats["second_layer_share"] == round(2 / 3, 3)
        assert stats["second_layer_increment_share"] == round(1 / 3, 3)
        assert [o["source"] for o in stats["other_sources"]] == ["MANUAL"]


def test_ban_layers_counts_ineffective_and_decisions(client):
    with SessionLocal() as db:
        db.add_all([
            PatrolCandidate(run_id=1, ip_value="45.33.20.61", hits=9,
                            decision="ban_ineffective", decision_reason="封禁未生效"),
            PatrolCandidate(run_id=2, ip_value="45.33.20.61", hits=12,
                            decision="ban_ineffective", decision_reason="封禁未生效"),
            PatrolCandidate(run_id=2, ip_value="45.33.20.65", hits=1,
                            decision="skipped_existing"),
            PatrolCandidate(run_id=2, ip_value="45.33.20.66", hits=30,
                            decision="would_block"),
        ])
        db.commit()

        stats = ban_layers.collect(db, 7)

        assert stats["ineffective_count"] == 2          # 记录数
        assert len(stats["ineffective_ips"]) == 1       # 同一 IP 只报一次
        assert stats["ineffective_ips"][0]["hits"] == 12  # 同一 IP 取最新一条
        assert stats["decisions"]["skipped_existing"] == 1
        assert stats["decisions"]["would_block"] == 1


def test_ban_layers_empty_window_returns_zeros(client):
    with SessionLocal() as db:
        stats = ban_layers.collect(db, 7)

        assert stats["first_layer"]["ips"] == 0
        assert stats["union_ips"] == 0
        assert stats["second_layer_share"] == 0.0
        assert stats["ineffective_ips"] == []


def test_ban_layers_ineffective_timeline(client):
    """「封禁未生效」必须给出时间线：什么时候封、封后什么时候又出现。

    同一 IP 连续多轮被判未生效时，明细按 IP 去重但轮数/累计命中要累加；
    封禁时间取最近一次 active 下发，首现取窗口期内最早的一条日志。
    """
    now = utcnow()
    ban_at = now - timedelta(minutes=30)
    with SessionLocal() as db:
        db.add(IocIndicator(
            ioc_type="IP", ioc_value="45.33.21.10",
            normalized_value="45.33.21.10", status="active",
            source_type="WAF", created_at=ban_at, updated_at=ban_at,
        ))
        db.add_all([
            # 最新一轮：封后 5 分钟又出现
            PatrolCandidate(run_id=2, ip_value="45.33.21.10", hits=4,
                            decision="ban_ineffective", decision_reason="封禁未生效",
                            first_seen=now - timedelta(minutes=25),
                            last_seen=now - timedelta(minutes=2), created_at=now),
            # 上一轮：更早的日志
            PatrolCandidate(run_id=1, ip_value="45.33.21.10", hits=6,
                            decision="ban_ineffective", decision_reason="封禁未生效",
                            first_seen=now - timedelta(minutes=25),
                            last_seen=now - timedelta(minutes=24),
                            created_at=now - timedelta(minutes=5)),
        ])
        db.commit()

        stats = ban_layers.collect(db, 7)
        row = next(r for r in stats["ineffective_ips"] if r["ip"] == "45.33.21.10")

        assert row["rounds"] == 2
        assert row["hits"] == 4                  # 最新一轮命中
        assert row["hits_total"] == 10           # 窗口内累计
        assert row["ban_source"] == "WAF"
        assert row["ban_source_label"] == "WAF 阻断"
        assert row["ban_records"] == 1           # 黑名单 1 条，不是 3 条
        assert row["ban_at"] == ban_at.isoformat() + "Z"
        assert row["after_ban_seconds"] == 300   # 封后 5 分钟，精确到秒
        assert row["reason"].endswith("封禁未生效")   # 时间交给独立列，不再塞进文本
        assert row["after_ban_minutes"] == 5     # 封后 5 分钟仍在命中
        assert row["first_seen"] < row["last_seen"]


def test_ban_layers_hides_legacy_pre_ban_false_positive(client):
    """旧口径落库的封前记录不再列为未生效（实测 12-17 两条例行）。"""
    now = utcnow()
    ban_at = now - timedelta(minutes=5)
    with SessionLocal() as db:
        db.add(IocIndicator(
            ioc_type="IP", ioc_value="45.33.21.11",
            normalized_value="45.33.21.11", status="active",
            source_type="IPS", created_at=ban_at, updated_at=ban_at,
        ))
        # 整轮都在封禁前：明显是封前记录
        db.add(PatrolCandidate(
            run_id=3, ip_value="45.33.21.11", hits=5,
            decision="ban_ineffective", decision_reason="封禁未生效",
            first_seen=now - timedelta(minutes=20),
            last_seen=now - timedelta(minutes=19), created_at=now,
        ))
        # 封前+封后混合的旧行：没有逐条时间，无法复核封后是否达阈值，同样不列
        db.add(PatrolCandidate(
            run_id=3, ip_value="45.33.21.12", hits=3,
            decision="ban_ineffective", decision_reason="封禁未生效",
            first_seen=now - timedelta(minutes=7),
            last_seen=now - timedelta(minutes=4, seconds=58), created_at=now,
        ))
        db.add(IocIndicator(
            ioc_type="IP", ioc_value="45.33.21.12",
            normalized_value="45.33.21.12", status="active",
            source_type="WAF", created_at=ban_at, updated_at=ban_at,
        ))
        db.commit()

        stats = ban_layers.collect(db, 7)

        assert stats["ineffective_ips"] == []
        assert stats["ineffective_ip_count"] == 0
        assert stats["ineffective_count"] == 0


def test_ban_layers_uses_stored_post_ban_evidence(client):
    """新口径行直接展示落库的封后命中数/封后首末时间，不再被后续重封拉出负间隔。"""
    now = utcnow()
    ban_at = now - timedelta(minutes=40)
    later_reban = now - timedelta(minutes=1)
    with SessionLocal() as db:
        db.add_all([
            IocIndicator(
                ioc_type="IP", ioc_value="45.33.21.14",
                normalized_value="45.33.21.14", status="active",
                source_type="WAF", created_at=ban_at, updated_at=ban_at,
            ),
            # 之后的另一次 active 下发：历史行仍应展示判定当时的 ban 时间
            IocIndicator(
                ioc_type="IP", ioc_value="45.33.21.14",
                normalized_value="45.33.21.14", status="active",
                source_type="PATROL", created_at=later_reban, updated_at=later_reban,
            ),
        ])
        db.add(PatrolCandidate(
            run_id=9, ip_value="45.33.21.14", hits=6,
            decision="ban_ineffective", decision_reason="封禁未生效",
            first_seen=ban_at - timedelta(minutes=2),
            last_seen=ban_at + timedelta(minutes=8),
            banned_at=ban_at, banned_source="WAF", after_ban_hits=3,
            after_ban_first_seen=ban_at + timedelta(minutes=5),
            after_ban_last_seen=ban_at + timedelta(minutes=8),
            created_at=now,
        ))
        db.commit()

        stats = ban_layers.collect(db, 7)
        row = next(r for r in stats["ineffective_ips"] if r["ip"] == "45.33.21.14")

        assert row["hits"] == 3                 # 只算封后命中，不是窗口总命中 6
        assert row["hits_total"] == 3
        assert row["ban_at"] == ban_at.isoformat() + "Z"
        assert row["ban_source"] == "WAF"
        assert row["ban_source_label"] == "WAF 阻断"
        assert row["first_seen"] == (ban_at + timedelta(minutes=5)).isoformat() + "Z"
        assert row["after_ban_seconds"] == 300
        assert row["after_ban_minutes"] == 5
        assert "封后仍命中 3 次" in row["reason"]
        assert row["ban_records"] == 2          # 黑名单流水 2 条（含后来那次）


def test_build_candidates_records_each_hit_time():
    """候选必须带逐条命中时间，否则 apply_gates 无法按封禁时刻切分封前/封后。"""
    now = utcnow()
    items = [{
        "src_ip": "45.33.20.95", "_stream": "WAF", "action": "pass",
        "severity": 4, "dst_ip": "10.0.0.5", "dst_port": "80",
        "r_url": f"/admin/p{i}",
        "timestamp": (now - timedelta(minutes=3 - i)).isoformat() + "Z",
    } for i in range(3)]
    candidates, _ = patrol.build_candidates(items, now)
    candidate = next(c for c in candidates if c.ip == "45.33.20.95")
    assert candidate.hits == 3
    assert len(candidate.hit_times) == 3
    assert sorted(candidate.hit_times) == candidate.hit_times


def test_ineffective_payload_carries_ban_time():
    banned = datetime(2026, 12, 7, 12, 0, 0)
    candidate = Candidate(
        ip="45.33.21.12", hits=5, decision="ban_ineffective",
        banned_at=banned, banned_source="WAF",
        first_seen=banned + timedelta(minutes=3),
        last_seen=banned + timedelta(minutes=4),
    )

    payload = patrol._ineffective_payload(candidate)

    assert payload["banned_at"] == "2026-12-07T12:00:00Z"
    assert payload["banned_source_label"] == "WAF 阻断"
    assert payload["after_ban_seconds"] == 180
    assert payload["after_ban_minutes"] == 3
    assert payload["first_seen"] == "2026-12-07T12:03:00Z"
    assert payload["reason"].startswith("已由WAF 阻断封禁")   # 不带钟面时间
    assert "12:00" not in payload["reason"]


def test_ineffective_payload_uses_post_ban_window():
    """封后命中数与封后首末时间优先于窗口整体 first/last。"""
    banned = datetime(2026, 12, 7, 12, 0, 0)
    candidate = Candidate(
        ip="45.33.21.15", hits=6, decision="ban_ineffective",
        banned_at=banned, banned_source="WAF",
        first_seen=banned - timedelta(minutes=2),
        last_seen=banned + timedelta(minutes=9),
        after_ban_hits=3,
        after_ban_first_seen=banned + timedelta(minutes=7),
        after_ban_last_seen=banned + timedelta(minutes=9),
    )

    payload = patrol._ineffective_payload(candidate)

    assert payload["hits"] == 3
    assert payload["hits_window"] == 6
    assert payload["first_seen"] == "2026-12-07T12:07:00Z"
    assert payload["last_seen"] == "2026-12-07T12:09:00Z"
    assert payload["after_ban_seconds"] == 420
    assert "封后仍命中 3 次" in payload["reason"]


def test_ban_layers_ineffective_keeps_ban_time_after_expiry(client):
    """封禁到期后，历史「未生效」记录的时间线仍要能显示——复盘不等于现在生效。"""
    now = utcnow()
    ban_at = now - timedelta(days=2)
    with SessionLocal() as db:
        db.add(IocIndicator(
            ioc_type="IP", ioc_value="45.33.21.13",
            normalized_value="45.33.21.13", status="expired",
            source_type="GRAYLOG", created_at=ban_at, updated_at=ban_at,
        ))
        db.add(PatrolCandidate(
            run_id=4, ip_value="45.33.21.13", hits=5,
            decision="ban_ineffective", decision_reason="封禁未生效",
            first_seen=ban_at + timedelta(minutes=30),
            last_seen=ban_at + timedelta(minutes=31), created_at=ban_at + timedelta(minutes=32),
        ))
        db.commit()

        stats = ban_layers.collect(db, 7)
        row = next(r for r in stats["ineffective_ips"] if r["ip"] == "45.33.21.13")

        assert row["ban_at"] == ban_at.isoformat() + "Z"
        assert row["after_ban_minutes"] == 30


def test_ban_layers_api(client, auth_headers):
    with SessionLocal() as db:
        db.add(_ioc("45.33.20.81", "GRAYLOG"))
        db.commit()

    response = client.get("/api/v1/ioc/stats/ban-layers?days=7", headers=auth_headers)

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert data["window_days"] == 7
    assert data["first_layer"]["ips"] == 1


def test_dashboard_reports_ineffective_block(client, auth_headers):
    """首页只做提示：把「已封仍在攻击」的数量和明细带出来，不触发任何下发。"""
    with SessionLocal() as db:
        db.add(PatrolCandidate(run_id=1, ip_value="45.33.20.91", hits=7,
                               decision="ban_ineffective",
                               decision_reason="已由 Graylog 规则（第一层）封禁，但本轮仍命中 7 次"))
        db.commit()

    response = client.get("/api/v1/dashboard", headers=auth_headers)

    assert response.status_code == 200, response.text
    block = response.json()["data"]["ineffective_block"]
    assert block["ips"] == 1
    assert block["records"] == 1
    assert block["items"][0]["ip"] == "45.33.20.91"
    assert block["items"][0]["hits"] == 7
