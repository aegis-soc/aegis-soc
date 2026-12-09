"""三流覆盖的口径：以「日志投递」为准，不是「产生过指标」。

这是被真机误报打出来的一个修复：零信任是访问类日志（按账号研判、从不进
黑名单），旧口径按 ``IocIndicator.source_type`` 统计，于是每天固定报一次
「ZTNA 24 小时无记录」——而它的日志其实一直在进来。

测试锁住四件事：
1. 有日志、没 IOC → 算覆盖（这是本 bug 的核心）；
2. 巡检流禁用 / 未配置 / 取数报错 / 静默无日志，四种缺失要能分开说；
3. 完全没有巡检证据时才退回指标记录，并标 ``basis=ioc``；
4. 文案里出现的是日志条数，不是 IOC 条数。
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import IocIndicator, PatrolRun
from app.services import inspector
from app.services import security_metrics as metrics
from tests.conftest import engine


def _add_run(db: Session, minutes_ago: int, streams: list[dict]) -> None:
    created = utcnow() - timedelta(minutes=minutes_ago)
    db.add(PatrolRun(
        trigger="cron", mode="dry-run", status="ok",
        window_start=created - timedelta(minutes=5), window_end=created,
        fetched=sum(int(s.get("fetched") or 0) for s in streams),
        summary={"streams": streams},
        created_at=created,
    ))


def _stream(code: str, fetched: int = 0, *, skipped: str = "", error: str = "",
            nature: str = "alert", name: str | None = None) -> dict:
    return {
        "name": name or code.upper(), "label": name or code.upper(),
        "source_code": code, "fetched": fetched, "skipped": skipped,
        "error": error, "log_nature": "access" if code == "ztna" else nature,
    }


def _add_ioc(db: Session, source: str, count: int = 1) -> None:
    for i in range(count):
        db.add(IocIndicator(
            ioc_type="IP", ioc_value=f"10.9.9.{i}", normalized_value=f"10.9.9.{i}",
            status="active", source_type=source, source_count=1,
        ))


@pytest.fixture()
def db(client):
    """借 client 建表，再开一个会话供用例直接写数据。"""
    with Session(bind=engine) as session:
        yield session


# ---------------------------------------------------------------- 核心修复

def test_ztna_with_logs_but_no_ioc_counts_as_covered(db):
    """零信任有日志、没有 IOC —— 这就是原来每天误报的那一幕。"""
    _add_ioc(db, "WAF", 58)
    _add_ioc(db, "IPS", 17)
    for i, code in enumerate(("waf", "ips", "ztna")):
        _add_run(db, i * 5, [
            _stream("waf", 1200), _stream("ips", 340), _stream("ztna", 8400),
        ])
    db.commit()

    coverage = metrics.source_coverage(db)
    by_source = {item["source"]: item for item in coverage["items"]}

    assert by_source["ZTNA"]["delivering"] is True
    assert by_source["ZTNA"]["ioc"] == 0
    assert by_source["ZTNA"]["state"] == "ok"
    assert coverage["missing_core"] == []
    assert coverage["core_active"] == 3
    assert coverage["basis"] == "logs"


def test_summary_uses_log_counts_not_ioc_counts(db):
    _add_ioc(db, "WAF", 58)
    _add_run(db, 3, [_stream("waf", 1200), _stream("ips", 340), _stream("ztna", 8400)])
    db.commit()

    check = inspector.check_sources(db)
    assert check["status"] == "ok"
    assert "1,200条日志" in check["summary"]
    assert "58 条指标" not in check["summary"]


# ---------------------------------------------------------------- 四种缺失

def test_disabled_stream_is_named_as_disabled(db):
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300),
        _stream("ztna", 0, skipped="数据源已禁用"),
    ])
    db.commit()

    coverage = metrics.source_coverage(db)
    ztna = next(i for i in coverage["items"] if i["source"] == "ZTNA")
    assert ztna["state"] == "disabled"
    assert ztna["delivering"] is False
    assert coverage["missing_core"] == ["ZTNA"]

    check = inspector.check_sources(db)
    assert check["status"] == "warn"
    assert "巡检流已禁用" in check["summary"]
    assert "重新启用" in check["advice"]


def test_unconfigured_stream_points_at_stream_id(db):
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300),
        _stream("ztna", 0, skipped="未配置 stream_id / query"),
    ])
    db.commit()

    check = inspector.check_sources(db)
    assert "未配置 stream_id" in check["summary"]
    assert "补上该源" in check["advice"]


def test_stream_error_is_reported_with_reason(db):
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300),
        _stream("ztna", 0, error="MCP 502 Bad Gateway"),
    ])
    db.commit()

    coverage = metrics.source_coverage(db)
    ztna = next(i for i in coverage["items"] if i["source"] == "ZTNA")
    assert ztna["state"] == "error"
    check = inspector.check_sources(db)
    assert "取数报错" in check["summary"]


def test_silent_stream_is_not_confused_with_missing_config(db):
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300), _stream("ztna", 0),
    ])
    db.commit()

    coverage = metrics.source_coverage(db)
    ztna = next(i for i in coverage["items"] if i["source"] == "ZTNA")
    assert ztna["state"] == "silent"
    check = inspector.check_sources(db)
    assert "24 小时没取到日志" in check["summary"]


# ---------------------------------------------------------------- 回退口径

def test_without_patrol_evidence_falls_back_to_ioc_and_says_so(db):
    """巡检没跑（未配 MCP / 刚升级）时不能装作看过日志。"""
    _add_ioc(db, "WAF", 58)
    _add_ioc(db, "IPS", 17)
    db.commit()

    coverage = metrics.source_coverage(db)
    by_source = {item["source"]: item for item in coverage["items"]}
    assert coverage["basis"] == "ioc"
    assert by_source["WAF"]["basis"] == "ioc"
    assert by_source["ZTNA"]["state"] == "none"
    assert coverage["missing_core"] == ["ZTNA"]

    check = inspector.check_sources(db)
    assert "条指标" in check["summary"] or "指标记录" in check["summary"]
    assert "条日志" not in check["summary"]


def test_nothing_at_all_warns_about_broken_pipeline(db):
    db.commit()
    check = inspector.check_sources(db)
    assert check["status"] == "warn"
    assert "整体中断" in check["summary"]


# ---------------------------------------------------------------- 归类

@pytest.mark.parametrize("status,expected", [
    ({"source_code": "ztna"}, "ZTNA"),
    ({"name": "ztna"}, "ZTNA"),
    ({"name": "ZTNA-访问日志"}, "ZTNA"),
    ({"name": "ZT", "label": "零信任网关"}, "ZTNA"),
    ({"source_code": "waf", "name": "WAF"}, "WAF"),
    ({"source_code": "nta", "name": "NTA"}, ""),
    # 名字自定义、类型没填：靠关键词认出来（VPN / SASE 都是零信任的常见叫法）
    ({"name": "VPN-接入日志"}, "ZTNA"),
    ({"name": "sase-access", "source_code": ""}, "ZTNA"),
    # 同时像两路时不猜，留给页面提示去改类型
    ({"name": "WAF-零信任边界"}, "WAF"),
])
def test_core_source_mapping(status, expected):
    assert metrics._core_source(status) == expected


def test_latest_run_decides_disabled_state(db):
    """中途从禁用改成启用，不该还标「已禁用」。"""
    _add_run(db, 30, [_stream("ztna", 0, skipped="数据源已禁用")])
    _add_run(db, 5, [_stream("ztna", 6400)])
    db.commit()

    coverage = metrics.source_coverage(db)
    ztna = next(i for i in coverage["items"] if i["source"] == "ZTNA")
    assert ztna["state"] == "ok"
    assert ztna["logs"] == 6400


def test_one_source_split_into_two_streams_counts_as_covered(db):
    """一路源拆成多条流：其中一条禁用，另一条在读——这路就是通的。

    早期实现用「最后一条流的状态」覆盖整路，一条禁用就能把通的另一条盖掉，
    结果日志明明在进，页面却说这一路没有记录。
    """
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300),
        _stream("ztna", 0, skipped="数据源已禁用", name="ZTNA-旧网关"),
        _stream("ztna", 5200, name="ZTNA-新网关"),
    ])
    db.commit()

    coverage = metrics.source_coverage(db)
    ztna = next(i for i in coverage["items"] if i["source"] == "ZTNA")
    assert ztna["state"] == "ok"
    assert ztna["delivering"] is True
    assert ztna["logs"] == 5200
    # 逐条流也要能看见，否则「哪条在跑、哪条没跑」只能靠翻日志
    names = {s["name"] for s in ztna["patrol_streams"]}
    assert names == {"ZTNA-旧网关", "ZTNA-新网关"}
    assert coverage["missing_core"] == []


def test_unknown_stream_with_logs_is_reported_not_silently_dropped(db):
    """有日志在进、但没归到三流：必须说出来，不能只留一句「某路无记录」。"""
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300),
        # 名字里既没有类型码也没有关键词：只能靠「页面上把类型改对」解决
        _stream("", 4200, name="接入日志"),
    ])
    db.commit()

    coverage = metrics.source_coverage(db)
    assert [u["label"] for u in coverage["unmapped"]] == ["接入日志"]
    check = inspector.check_sources(db)
    assert check["status"] == "warn"
    assert "接入日志" in check["summary"]
    assert "没归到三流" in check["summary"]
    assert "类型" in check["advice"]


def test_only_unmapped_streams_never_reads_as_total_outage(db):
    """所有日志都进了一条没识别类型的流：不是断流，是类型没配。"""
    _add_run(db, 2, [_stream("", 8000, name="接入日志")])
    db.commit()

    check = inspector.check_sources(db)
    assert "整体中断" not in check["summary"]
    assert "接入日志" in check["summary"]


def test_nta_is_not_reported_as_unmapped(db):
    """NTA 本来就不属三流，不该被当成「零信任没认出来」。"""
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300), _stream("ztna", 800),
        _stream("nta", 4600),
    ])
    db.commit()

    coverage = metrics.source_coverage(db)
    assert coverage["unmapped"] == []
    assert coverage["missing_core"] == []


def test_report_with_unmapped_stream_saves(db):
    """覆盖数据要能落库：曾因为 unmapped 里留了 datetime，保存报告直接 500。

    这条不是「看起来该有」的测试——它是真机点「立即巡检」时报错才补上的。
    """
    _add_run(db, 2, [
        _stream("waf", 900), _stream("ips", 300),
        _stream("", 4200, name="接入日志"),
    ])
    db.commit()

    report = inspector.run_inspection(db, trigger="manual", created_by="admin")
    db.commit()
    assert report.score >= 0
    assert report.checks  # JSON 列能序列化才存得下
