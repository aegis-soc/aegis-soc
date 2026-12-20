"""日志源视图：把巡检配置里的 streams 呈现为「数据源」，并带上最近一轮的健康度。

设计取舍：
- **不新建表**。日志源就是巡检配置里的 ``streams``（模型注释里写的"避免两处维护"），
  这里只做读视图与局部更新，不引入第二份配置。
- **健康度不另跑查询**。巡检每轮已经在 ``patrol_run.summary.streams`` 里记了
  每流的条数、错误、字段缺失与 schema 打标，直接复用，避免为了看板再压一遍 Graylog。
- 状态判定集中在 ``_state()``：未配置 / 已禁用 / 未跑过 / 失败 / 降级 / 正常，
  前端只按这个枚举上色，不自己算阈值。
"""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from app.common import BizError
from app.database import utcnow
from app.models import PatrolRun
from app.services import patrol, patrol_settings

logger = logging.getLogger("aegis")

# 契约告警阈值：与 docs/log-source-spec.md §7.2 一致
SCHEMA_BAD_RATIO = 0.01      # 打标不合规占比 > 1% → 降级
MISSING_RATIO = 0.005        # 必填字段缺失率 > 0.5% → 降级


def _ratio(part: int, total: int) -> float:
    if not total:
        return 0.0
    return round(part / total, 4)


def _state(item: dict[str, Any], stat: dict[str, Any] | None) -> str:
    """六态归一：前端只认这六个值。"""
    if item.get("enabled") is False:
        return "disabled"
    if not item.get("stream_id") and not item.get("query"):
        return "unconfigured"
    if not stat:
        return "unknown"
    if stat.get("error"):
        return "failed"
    if stat.get("skipped"):
        return "skipped"
    fetched = int(stat.get("fetched") or 0)
    if fetched == 0:
        return "empty"
    bad = _ratio(int(stat.get("schema_bad") or 0), fetched)
    missing = _ratio(int(stat.get("missing_total") or 0), fetched * max(1, len(stat.get("required_fields") or [])))
    if bad > SCHEMA_BAD_RATIO or missing > MISSING_RATIO:
        return "degraded"
    return "ok"


def _health(stat: dict[str, Any] | None, run: PatrolRun | None) -> dict[str, Any]:
    if not stat:
        return {
            "state": "unknown", "fetched": 0, "missing": {}, "missing_total": 0,
            "missing_ratio": 0.0, "schema_ok": 0, "schema_bad": 0, "schema_bad_ratio": 0.0,
            "ts_fallback": 0, "error": "", "skipped": "", "last_run_at": None,
            "optional_fields": [], "optional_present": {}, "optional_skipped": "",
        }
    fetched = int(stat.get("fetched") or 0)
    missing_total = int(stat.get("missing_total") or 0)
    required_count = max(1, len(stat.get("required_fields") or []))
    return {
        "state": "",
        "fetched": fetched,
        "missing": stat.get("missing") or {},
        "missing_total": missing_total,
        # 分母只数必填：复核字段缺失是查证结论，不是故障（见 patrol_settings.DEFAULT_OPTIONAL）
        "missing_ratio": _ratio(missing_total, fetched * required_count),
        "schema_ok": int(stat.get("schema_ok") or 0),
        "schema_bad": int(stat.get("schema_bad") or 0),
        "schema_bad_ratio": _ratio(int(stat.get("schema_bad") or 0), fetched),
        "ts_fallback": int(stat.get("ts_fallback") or 0),
        "error": stat.get("error") or "",
        "skipped": stat.get("skipped") or "",
        "last_run_at": run.created_at.isoformat() if run is not None else None,
        "optional_fields": list(stat.get("optional_fields") or []),
        "optional_present": dict(stat.get("optional_present") or {}),
        # 本轮是否因服务端拒收而没请求复核字段：这是如实记录，不是故障
        "optional_skipped": stat.get("optional_skipped") or "",
    }


def latest_run(db: Session) -> PatrolRun | None:
    return (
        db.query(PatrolRun)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .first()
    )


def list_sources(db: Session) -> dict[str, Any]:
    """数据源清单 + 最近一轮健康度。只读，不触发任何 Graylog 查询。"""
    cfg = patrol_settings.load(db)
    # 老库只有 ips/waf/ztna 三条：把规范里定义、但配置里还没有的源补成占位行，
    # 页面才能看到「NTA 未接入」而不是干脆不显示。占位行不入库，编辑时才落。
    present = {str(s.get("source_code") or "") for s in cfg.streams}
    for spec in patrol_settings.DEFAULT_STREAMS:
        if spec["source_code"] not in present:
            cfg.streams.append(dict(spec))

    run = latest_run(db)
    stats: dict[str, dict[str, Any]] = {}
    if run is not None and isinstance(run.summary, dict):
        for stat in run.summary.get("streams") or []:
            if isinstance(stat, dict) and stat.get("name"):
                stats[str(stat["name"]).upper()] = stat

    items: list[dict[str, Any]] = []
    for stream in cfg.streams:
        stat = stats.get(str(stream.get("name", "")).upper())
        health = _health(stat, run)
        health["state"] = _state(stream, stat)
        errors, warnings = patrol_settings.validate_stream(stream)
        items.append({
            **stream,
            "field_status": patrol_settings.field_status(stream),
            # errors 是「存下来也一定采不到」的硬伤（非契约字段、缺 ts/src_ip），
            # 停用的源不会被 save 拦，所以列表里要原样带出来，让页面能标红。
            "errors": errors,
            "warnings": warnings,
            "health": health,
            "configured": bool(stream.get("stream_id") or stream.get("query")),
        })

    total_fetched = sum(item["health"]["fetched"] for item in items)
    bad = sum(1 for item in items if item["health"]["state"] in {"failed", "degraded"})
    return {
        "mcp": {
            "configured": cfg.configured,
            "url": patrol_settings.public(cfg)["mcp_url"],
            "enabled": cfg.enabled,
            "source": cfg.source,
            "interval_seconds": cfg.interval,
            "mode": cfg.mode,
        },
        "items": items,
        "summary": {
            "total": len(items),
            "configured": sum(1 for item in items if item["configured"]),
            "abnormal": bad,
            "fetched": total_fetched,
            # 全局单轮上限：页面给「单流上限」数字框当占位说明用（0 = 跟随这个值）
            "max_records": int(getattr(cfg, "max_records", 0) or 0),
            "last_run_at": run.created_at.isoformat() if run is not None else None,
            "run_status": run.status if run is not None else None,
        },
        "spec": {
            "schema_bad_ratio": SCHEMA_BAD_RATIO,
            "missing_ratio": MISSING_RATIO,
            "doc": "docs/log-source-spec.md",
        },
    }


def _match_stream(streams: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    """定位一条流：先按**流名**（大小写不敏感），再按 source_code 兜底。

    同源多流（如 ZTNA 主流 + ZTNA-AUTH 认证前流）后 source_code 不再唯一，
    旧路径参数仍按 source_code 定位到该源的第一条流；新流用流名精确定位。
    """
    text = str(key or "").strip()
    if not text:
        return None
    upper = text.upper()
    for stream in streams:
        if str(stream.get("name") or "").upper() == upper:
            return stream
    code = text.lower()
    for stream in streams:
        if str(stream.get("source_code") or "").lower() == code:
            return stream
    for spec in patrol_settings.DEFAULT_STREAMS:
        if str(spec.get("source_code") or "").lower() == code:
            return dict(spec)
    return None


def probe_source(db: Session, key: str, minutes: int | None = None,
                 limit: int = 20) -> dict[str, Any]:
    """对单个源立即取一次数，返回实际发送的参数与服务端原始返回。

    ``key`` 可以是流名（ZTNA-AUTH）或 source_code（ztna，定位该源第一条流）。
    与巡检的区别：**不受巡检间隔约束、也不落库**，纯粹是排查「为什么显示无数据」。
    """
    cfg = patrol_settings.load(db)
    target = _match_stream([dict(s) for s in cfg.streams], key)
    if target is None:
        raise BizError(f"未找到日志源 {key}", 404, 404)
    if not cfg.configured:
        raise BizError("尚未配置 Graylog MCP 地址", 400, 400)
    result = patrol.probe_stream(
        target, cfg=cfg,
        minutes=minutes or patrol.PROBE_WINDOW_MINUTES, limit=limit,
    )
    result["source_code"] = str(target.get("source_code") or "")
    result["stream_name"] = str(target.get("name") or "")
    result["label"] = target.get("label") or target.get("name")
    logger.info("试取日志源 %s（%s）：fetched=%s error=%s（对照组 %s）",
                result["stream_name"], result["source_code"],
                result.get("fetched"), result.get("error") or "-",
                (result.get("control") or {}).get("fetched"))
    return result


UPDATABLE = {"stream_id", "query", "enabled", "required_fields", "optional_fields",
             "schema_version", "label", "purpose", "field_mapping", "value_mapping",
             "ip_whitelist", "log_nature", "max_records"}
SOURCE_CODES = {"ips", "waf", "ztna", "nta"}


def _save_result(saved: Any, name: str) -> dict[str, Any]:
    """把一次单流保存整理成接口返回：目标流 + 校验提示 + 其他流遗留问题。"""
    target = str(name or "").strip().upper()
    updated = next((s for s in saved.streams
                    if str(s.get("name") or "").upper() == target), None)
    errors, warnings = (patrol_settings.validate_stream(updated)
                        if updated else ([], []))
    # 其他流的同类问题不阻断这次保存，但要说出来——否则用户以为改完就干净了，
    # 列表页的红标也没人解释。
    others: list[dict[str, Any]] = []
    for stream in saved.streams:
        if (str(stream.get("name") or "").upper() == target
                or not stream.get("enabled", True)):
            continue
        other_errors, other_warnings = patrol_settings.validate_stream(stream)
        if not other_errors and not other_warnings:
            continue
        others.append({
            "source_code": stream.get("source_code"),
            "name": stream.get("name"),
            "label": stream.get("label") or stream.get("name"),
            "errors": other_errors,
            "warnings": other_warnings,
        })
    return {
        "source": updated,
        # 保存结果里带上提示：这条流的配置即使能存下来，也可能让采集静默失效
        # （身份列不在请求清单、query 语法不生效）。不阻断保存，但必须当场说出来。
        # errors 只在「停用的源」上可能非空（停用不校验），页面照样标红。
        "errors": errors,
        "warnings": warnings,
        "other_sources": others,
        "updated_at": utcnow().isoformat(),
    }


def update_source(db: Session, key: str, data: dict[str, Any],
                  operator: str = "system") -> dict[str, Any]:
    """局部更新一条流：只改传进来的字段，其余保留。

    ``key`` 可以是流名（ZTNA-AUTH）或 source_code（兼容旧路径 /log-sources/ztna）。
    流配置是数组，改一项要整体回写；这里先基于当前配置改数组，再交给
    ``patrol_settings.save`` 做校验与落库，保证与「巡检配置」页同一条写路径。
    """
    cfg = patrol_settings.load(db)
    current = [dict(s) for s in cfg.streams]
    target = _match_stream(current, key)
    if target is None:
        raise BizError(f"未找到日志源 {key}", 404, 404)
    target_name = str(target.get("name") or "").strip().upper()
    if not any(str(s.get("name") or "").upper() == target_name for s in current):
        # 配置里还没有这个源（如首次接入 NTA）：按规范默认值补一条再更新，
        # 否则「先启用再配 stream_id」这个正常动作会被 404 挡住。
        current.append(dict(target))
    streams: list[dict[str, Any]] = []
    for stream in current:
        item = dict(stream)
        if str(item.get("name") or "").upper() == target_name:
            for k, v in data.items():
                if k in UPDATABLE:
                    item[k] = v
        streams.append(item)

    saved = patrol_settings.save(db, {"streams": streams}, operator=operator,
                                 validate_name=target_name)
    result = _save_result(saved, target_name)
    updated = result.get("source") or {}
    logger.info("日志源 %s 已更新（by %s）：source_code=%s stream_id=%s enabled=%s",
                target_name, operator, updated.get("source_code"),
                updated.get("stream_id"), updated.get("enabled"))
    return result


def create_source(db: Session, data: dict[str, Any],
                  operator: str = "system") -> dict[str, Any]:
    """新增一条数据源流（允许同 source_code 多流，如 ZTNA + ZTNA-AUTH）。

    ``name`` 作为流身份唯一键（大写，≤16 字符）；来源类型 ``source_code`` 决定
    字段契约与默认值。校验只针对新流本身，不会因为历史流的脏配置被挡住。
    """
    cfg = patrol_settings.load(db)
    code = str(data.get("source_code") or "").strip().lower()
    if code not in SOURCE_CODES:
        raise BizError("数据源类型需为 ips / waf / ztna / nta", 400, 400)
    name = str(data.get("name") or "").strip().upper()[:16]
    if not name:
        raise BizError("流名称不能为空", 400, 400)
    if any(str(s.get("name") or "").upper() == name for s in cfg.streams):
        raise BizError(f"已存在同名数据源流 {name}", 409, 409)
    stream: dict[str, Any] = {"name": name, "source_code": code, "enabled": True}
    for k, v in data.items():
        if k in UPDATABLE and v is not None:
            stream[k] = v
    stream["name"] = name
    stream["source_code"] = code
    if not str(stream.get("label") or "").strip():
        stream["label"] = name
    streams = [dict(s) for s in cfg.streams] + [stream]
    saved = patrol_settings.save(db, {"streams": streams}, operator=operator,
                                 validate_name=name)
    result = _save_result(saved, name)
    logger.info("日志源流 %s 已新增（by %s）：source_code=%s", name, operator, code)
    return result
