"""首页大盘统计。

整页结果在 Redis 缓存 30s（``dashboard:overview``）：首页每次打开都会做多次
COUNT、按风险等级分组、汇总 LBA / 边界 / 封禁分层，告警与任务表一大后重复
打开很浪费；短缓存把 30s 内的刷新/多标签页合并为一次统计。熔断开关单独每次
实时读，不跟着缓存走（安全开关必须立刻反映）。
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session, defer

from app.cache import cache
from app.common import ok
from app.database import get_db, utcnow
from app.deps import require_perms
from app.models import (AlertEvent, DeviceTask, IocIndicator, IpWhitelist,
                        PatrolCandidate, PatrolRun, SecurityDevice)
from app.schemas import AlertOut, DashboardOut
from app.services import ban_layers, dashboard_ai, edge_analysis, lba
from app.services.patrol import RULES

logger = logging.getLogger("aegis")

router = APIRouter(prefix="/dashboard", tags=["大盘"])

CACHE_KEY = "dashboard:overview"
CACHE_TTL = 30

# 大盘 AI 总结：按「脱敏指标指纹」缓存 10 分钟——同一份大盘数据只调一次模型，
# 数字变化后自动重新生成；手动「重新生成」传 force=1 跳过缓存。
AI_SUMMARY_CACHE_KEY = "dashboard:ai_summary"
AI_SUMMARY_CACHE_TTL = 600

# 日志巡检态势：与用户行为/边界防护态势一致按近 24h 统计。按小时分 24 个桶，
# 桶起点=当前整点往前推 23h，所有指标（含轮次/候选）都限定在同一窗口内，
# 趋势各柱之和与卡片数字对得上。
PATROL_WINDOW_HOURS = 24
PATROL_RULES_TOP = 5
PATROL_CANDIDATE_CHUNK = 200   # 按 run_id 分批查候选，避开 IN 列表过长


def _count(db: Session, model, *conditions) -> int:
    stmt = db.query(func.count(model.id))
    for condition in conditions:
        stmt = stmt.filter(condition)
    return int(stmt.scalar() or 0)


def _to_int(value: Any) -> int:
    """JSON 提取值/字段值转 int：兼容 MySQL 返回字符串、None 与非法值。"""
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def _json_value(raw: Any) -> Any:
    """把 SQL ``JSON_EXTRACT`` 的返回值解成 Python 结构；失败按 None。"""
    if raw is None or isinstance(raw, (list, dict)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return None
    return None


def _iso_z(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


def _hour_floor(value: datetime) -> datetime:
    return value.replace(minute=0, second=0, microsecond=0)


def _patrol_empty(now: datetime) -> dict[str, Any]:
    """日志巡检态势空态：固定 24 个小时桶全 0，前端据 runs.total 判空。"""
    end = _hour_floor(now)
    hourly: list[dict[str, Any]] = []
    for offset in range(PATROL_WINDOW_HOURS - 1, -1, -1):
        slot = end - timedelta(hours=offset)
        hourly.append({
            "hour": slot.isoformat() + "Z",
            "runs": 0, "candidates": 0, "would_block": 0,
        })
    return {
        "window_hours": PATROL_WINDOW_HOURS,
        "source": "store_empty",
        "runs": {"total": 0, "ok": 0, "degraded": 0, "failed": 0, "skipped": 0},
        "candidate_hits": 0,
        "unique_ips": 0,
        "would_block_ips": 0,
        "would_block_hits": 0,
        "account_findings": 0,
        "rules_top": [],
        "hourly": hourly,
        "latest": None,
    }


def _patrol_overview(db: Session, now: datetime) -> dict[str, Any]:
    """首页「日志巡检态势」：近 24h 巡检轮次、可疑命中、可封禁候选与规则 Top5。

    口径（只读现有 patrol_run / patrol_candidate，不新增表）：
    - 轮次：窗口内 patrol_run 按 status 分类（ok/degraded/failed/skipped）；
    - 可疑命中：各轮 ``candidate_count`` 累计（同一 IP 多轮重复计次），另给去重 IP 数；
    - 可封禁候选：``patrol_candidate.decision='would_block'`` 的去重 IP 与累计判定次数；
    - 异常账号提示：各轮 ``summary.account_total`` 累计（轮次累计，非去重）；
    - 命中规则 Top5：各轮 ``summary.rules[].count`` 按规则求和后取前 5；
    - 趋势：按整点分 24 桶，聚合轮次数 / 候选数 / 可封禁数；
    - 最近一轮：最新一条 patrol_run 的状态、取数、候选与耗时。

    只投影需要的列；summary 用 ``json_extract`` 只取 account_total/rules 两个键，
    不把每轮完整 summary（含 top_ips 证据）整包读回，避免首页慢查询。
    规则级白名单已在 ``run_patrol`` 落库前剔除，summary 与候选均为生效后口径。
    """
    overview = _patrol_empty(now)
    hour_end = _hour_floor(now)
    since = hour_end - timedelta(hours=PATROL_WINDOW_HOURS - 1)
    base_cols = [
        PatrolRun.id, PatrolRun.created_at, PatrolRun.status,
        PatrolRun.trigger, PatrolRun.mode, PatrolRun.fetched,
        PatrolRun.candidate_count, PatrolRun.would_block,
        PatrolRun.duration_ms, PatrolRun.window_start, PatrolRun.window_end,
    ]
    try:
        rows = (
            db.query(
                *base_cols,
                func.json_extract(PatrolRun.summary, "$.account_total").label("account_total"),
                func.json_extract(PatrolRun.summary, "$.rules").label("summary_rules"),
            )
            .filter(PatrolRun.created_at >= since)
            .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
            .all()
        )
    except Exception:
        # 老库/非常规方言不支持 JSON_EXTRACT 时退化为只统计基础列，首页不整体失败
        logger.warning("日志巡检态势 JSON 提取失败，降级为基础统计", exc_info=True)
        try:
            rows = (
                db.query(*base_cols)
                .filter(PatrolRun.created_at >= since)
                .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
                .all()
            )
        except Exception:
            logger.warning("日志巡检态势统计失败", exc_info=True)
            return overview
    if not rows:
        return overview
    # 统一成 dict：主查询（Row）与降级查询（Row）访问口径一致
    rows = [dict(r._mapping if hasattr(r, "_mapping") else r) for r in rows]

    hourly_slots = {slot["hour"]: slot for slot in overview["hourly"]}
    runs_stat = {"total": 0, "ok": 0, "degraded": 0, "failed": 0, "skipped": 0}
    candidate_hits = 0
    account_findings = 0
    rule_totals: dict[str, int] = {}
    rule_names: dict[str, str] = {}

    for row in rows:
        created = row.get("created_at")
        status = str(row.get("status") or "")
        cand_n = _to_int(row.get("candidate_count"))
        block_n = _to_int(row.get("would_block"))

        runs_stat["total"] += 1
        if status in runs_stat:
            runs_stat[status] += 1
        candidate_hits += cand_n
        account_findings += _to_int(row.get("account_total"))

        raw_rules = _json_value(row.get("summary_rules"))
        if isinstance(raw_rules, list):
            for item in raw_rules:
                if not isinstance(item, dict):
                    continue
                key = str(item.get("key") or "").strip()
                count = _to_int(item.get("count"))
                if not key or count <= 0:
                    continue
                rule_totals[key] = rule_totals.get(key, 0) + count
                name = str(item.get("name") or "").strip()
                if name:
                    rule_names.setdefault(key, name)

        if created is not None:
            slot = hourly_slots.get(_hour_floor(created).isoformat() + "Z")
            if slot is not None:
                slot["runs"] += 1
                slot["candidates"] += cand_n
                slot["would_block"] += block_n

    # 候选去重：先按窗口内 run_id 分批取窄列 (ip_value, decision)，
    # 再在内存合并去重；只取两列避免把 rules/samples 等大 JSON 读回来。
    run_ids = [_to_int(r.get("id")) for r in rows if _to_int(r.get("id"))]
    all_ips: set[str] = set()
    wb_ips: set[str] = set()
    wb_hits = 0
    for start in range(0, len(run_ids), PATROL_CANDIDATE_CHUNK):
        chunk = run_ids[start:start + PATROL_CANDIDATE_CHUNK]
        part = (
            db.query(PatrolCandidate.ip_value, PatrolCandidate.decision)
            .filter(PatrolCandidate.run_id.in_(chunk))
            .all()
        )
        for ip_value, decision in part:
            ip = str(ip_value or "").strip()
            if not ip:
                continue
            all_ips.add(ip)
            if str(decision or "") == "would_block":
                wb_ips.add(ip)
                wb_hits += 1

    rules_top: list[dict[str, Any]] = []
    for key, count in sorted(rule_totals.items(),
                             key=lambda kv: (-kv[1], kv[0]))[:PATROL_RULES_TOP]:
        meta = RULES.get(key)
        rules_top.append({
            "key": key,
            "name": meta[0] if meta else rule_names.get(key, key),
            "count": count,
            "desc": meta[2] if meta and len(meta) > 2 else "",
        })

    latest_row = rows[0]
    latest = {
        "id": _to_int(latest_row["id"]),
        "created_at": _iso_z(latest_row["created_at"]),
        "status": str(latest_row["status"] or ""),
        "trigger": str(latest_row["trigger"] or ""),
        "mode": str(latest_row["mode"] or ""),
        "fetched": _to_int(latest_row["fetched"]),
        "candidate_count": _to_int(latest_row["candidate_count"]),
        "would_block": _to_int(latest_row["would_block"]),
        "duration_ms": _to_int(latest_row["duration_ms"]),
        "window_start": _iso_z(latest_row["window_start"]),
        "window_end": _iso_z(latest_row["window_end"]),
    }

    overview.update({
        "source": "store",
        "runs": runs_stat,
        "candidate_hits": candidate_hits,
        "unique_ips": len(all_ips),
        "would_block_ips": len(wb_ips),
        "would_block_hits": wb_hits,
        "account_findings": account_findings,
        "rules_top": rules_top,
        "latest": latest,
    })
    return overview


def _build(db: Session) -> dict[str, Any]:
    today = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)

    risk_rows = (
        db.query(AlertEvent.risk_level, func.count(AlertEvent.id))
        .group_by(AlertEvent.risk_level)
        .all()
    )
    risk_distribution = {str(level or "unknown"): int(count) for level, count in risk_rows}
    # 最近告警列表不返回 raw_payload（前端只展示时间/标题/来源/风险等级）：
    # SQL 层 defer 掉 LONGTEXT，组装时也不访问该属性，避免逐行懒加载。
    recent = (
        db.query(AlertEvent)
        .options(defer(AlertEvent.raw_payload))
        .order_by(AlertEvent.received_at.desc())
        .limit(10)
        .all()
    )
    alert_fields = [name for name in AlertOut.model_fields if name != "raw_payload"]
    recent_alerts = [
        AlertOut.model_validate({name: getattr(r, name) for name in alert_fields})
        .model_dump(mode="json", exclude={"raw_payload"})
        for r in recent
    ]

    # 用户行为态势：复用 lba.login_overview 的 24h 口径（内部已按候选集优化并缓存），
    # 取不到（首次部署/表空/异常）时给 0 + store_empty，不影响运营卡片。
    lba_block = {
        "lba_active_users": 0, "lba_devices": 0, "lba_high_risk_users": 0,
        "lba_pending_anomaly": 0, "lba_source": "store_empty",
    }
    try:
        lba_ov = lba.login_overview(db, range_key="24h")
        lba_block.update({
            "lba_active_users": int(lba_ov.get("active_users") or 0),
            "lba_devices": int(lba_ov.get("devices_total") or 0),
            "lba_high_risk_users": int(lba_ov.get("high_risk_users") or 0),
            "lba_pending_anomaly": int(lba_ov.get("pending_anomaly_users") or 0),
            "lba_source": lba_ov.get("window_desc", {}).get("source", "store_empty"),
        })
    except Exception:  # 分析数据异常不影响大盘主体
        pass

    # 边界防护态势：按已配置且启用的 edge 源动态生成，每源取事件量/攻击 IP 数。
    # 用 edge_analysis.sources 的清单保证与左侧菜单、分析页口径一致。
    edge_protection: list[dict] = []
    try:
        for item in edge_analysis.sources(db).get("items", []):
            if not item.get("configured") or not item.get("enabled"):
                continue
            code = item["source_code"]
            ov = edge_analysis.overview(db, source_code=code, range_key="24h")
            edge_protection.append({
                "source_code": code,
                "label": item.get("label") or code.upper(),
                "requests": int(ov.get("requests_total") or 0),
                "src_ips": int(ov.get("src_ip_count") or 0),
                "source": ov.get("source", "store_empty"),
            })
    except Exception:  # 分析数据异常不影响大盘主体
        edge_protection = []

    # 封禁未生效提示：近 24h 巡检发现「已在生效黑名单但仍在攻击」的 IP。
    # 只做提示，不自动重下发——封禁错设备还是规则没覆盖，必须人看。
    ineffective_block: dict = {"ips": 0, "records": 0, "items": []}
    try:
        layers_24h = ban_layers.collect(db, 1)
        ineffective_block = {
            "ips": int(layers_24h.get("ineffective_ip_count") or 0),
            "records": int(layers_24h.get("ineffective_count") or 0),
            "items": layers_24h.get("ineffective_ips", []),
        }
    except Exception:  # 统计异常不影响大盘主体
        pass

    # 日志巡检态势：数据异常只让本块空态，不影响首页主体
    patrol_overview = _patrol_empty(utcnow())
    try:
        patrol_overview = _patrol_overview(db, utcnow())
    except Exception:
        logger.warning("日志巡检态势统计失败", exc_info=True)

    data = DashboardOut(
        alerts_today=_count(db, AlertEvent, AlertEvent.received_at >= today),
        alerts_total=_count(db, AlertEvent),
        ioc_active=_count(db, IocIndicator, IocIndicator.status == "active"),
        ioc_expired=_count(db, IocIndicator, IocIndicator.status == "expired"),
        ioc_rejected=_count(
            db, IocIndicator, IocIndicator.status.in_(["rejected", "whitelisted"])
        ),
        whitelist_count=_count(db, IpWhitelist, IpWhitelist.status == 1),
        device_online=_count(db, SecurityDevice, SecurityDevice.status == "online"),
        device_total=_count(db, SecurityDevice),
        task_pending=_count(
            db, DeviceTask, DeviceTask.task_status.in_(["PENDING", "APPROVING", "RETRY"])
        ),
        task_success=_count(db, DeviceTask, DeviceTask.task_status == "SUCCESS"),
        task_failed=_count(db, DeviceTask, DeviceTask.task_status == "FAILED"),
        task_total=_count(db, DeviceTask),
        kill_switch=cache.kill_switch,
        risk_distribution=risk_distribution,
        recent_alerts=recent_alerts,
        **lba_block,
        edge_protection=edge_protection,
        ineffective_block=ineffective_block,
        patrol_overview=patrol_overview,
    ).model_dump(mode="json")
    # 嵌套 AlertOut 校验时会把缺省字段补回 raw_payload=None；列表口径要与
    # /alerts 一致（响应里根本没有这个键），这里统一剔除。
    for item in data.get("recent_alerts") or []:
        item.pop("raw_payload", None)
    return data


def _overview(db: Session) -> dict[str, Any]:
    """首页大盘数据（Redis 30s 缓存；熔断开关每次实时读，不随缓存延迟）。"""
    data: dict[str, Any] | None = None
    cached = cache.get(CACHE_KEY)
    if cached:
        try:
            data = json.loads(cached)
        except (ValueError, TypeError):
            cache.delete(CACHE_KEY)
    if data is None:
        data = _build(db)
        try:
            cache.set(CACHE_KEY, json.dumps(data, ensure_ascii=False, default=str),
                      ex=CACHE_TTL)
        except Exception:
            logger.warning("首页大盘缓存写入失败", exc_info=True)
    # 熔断开关必须实时反映，不跟着 30s 缓存延迟
    data["kill_switch"] = cache.kill_switch
    return data


@router.get("")
def dashboard(
    db: Session = Depends(get_db),
    _=Depends(require_perms("dashboard:read")),
):
    return ok(_overview(db))


@router.post("/ai-summary")
def dashboard_ai_summary(
    force: bool = Query(False, description="忽略缓存，强制重新生成"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("dashboard:read")),
):
    """把首页大盘的脱敏聚合指标交给 AI 总结，返回结论/发现/建议。

    外发内容只含聚合计数与固定枚举（不含 IP、账号、域名、URL、告警标题、
    日志原文）；统一经 ``services.ai.guard.send``（purpose=dashboard_summary）
    出口复检并写 ``ai_call_log``。未配置 / 档位 none 返回 status=skipped。
    同一份大盘指标 10 分钟内复用缓存，避免每次刷新都调用模型。
    """
    data = _overview(db)
    fp = dashboard_ai.fingerprint(data)
    if not force:
        cached = cache.get(AI_SUMMARY_CACHE_KEY)
        if cached:
            try:
                saved = json.loads(cached)
            except (ValueError, TypeError):
                saved = None
            if (isinstance(saved, dict) and saved.get("fingerprint") == fp
                    and isinstance(saved.get("result"), dict)):
                result = {**saved["result"], "cached": True}
                return ok({"ai_summary": result})

    result = dashboard_ai.analyze(db, data)
    result["cached"] = False
    # 只缓存真正产出结论的结果；skipped / failed / blocked 不缓存，下次进来还能重试
    if result.get("status") == "ok" and result.get("parsed") is not False:
        try:
            cache.set(
                AI_SUMMARY_CACHE_KEY,
                json.dumps({"fingerprint": fp, "result": result},
                           ensure_ascii=False, default=str),
                ex=AI_SUMMARY_CACHE_TTL,
            )
        except Exception:
            logger.warning("大盘 AI 总结缓存写入失败", exc_info=True)
    return ok({"ai_summary": result})
