"""首页大盘统计。

整页结果在 Redis 缓存 30s（``dashboard:overview``）：首页每次打开都会做多次
COUNT、按风险等级分组、汇总 LBA / 边界 / 封禁分层，告警与任务表一大后重复
打开很浪费；短缓存把 30s 内的刷新/多标签页合并为一次统计。熔断开关单独每次
实时读，不跟着缓存走（安全开关必须立刻反映）。
"""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session, defer

from app.cache import cache
from app.common import ok
from app.database import get_db, utcnow
from app.deps import require_perms
from app.models import AlertEvent, DeviceTask, IocIndicator, IpWhitelist, SecurityDevice
from app.schemas import AlertOut, DashboardOut
from app.services import ban_layers, edge_analysis, lba

logger = logging.getLogger("aegis")

router = APIRouter(prefix="/dashboard", tags=["大盘"])

CACHE_KEY = "dashboard:overview"
CACHE_TTL = 30


def _count(db: Session, model, *conditions) -> int:
    stmt = db.query(func.count(model.id))
    for condition in conditions:
        stmt = stmt.filter(condition)
    return int(stmt.scalar() or 0)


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
    ).model_dump(mode="json")
    # 嵌套 AlertOut 校验时会把缺省字段补回 raw_payload=None；列表口径要与
    # /alerts 一致（响应里根本没有这个键），这里统一剔除。
    for item in data.get("recent_alerts") or []:
        item.pop("raw_payload", None)
    return data


@router.get("")
def dashboard(
    db: Session = Depends(get_db),
    _=Depends(require_perms("dashboard:read")),
):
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
    return ok(data)
