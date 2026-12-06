"""首页大盘统计。"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.cache import cache
from app.common import ok
from app.database import get_db, utcnow
from app.deps import require_perms
from app.models import AlertEvent, DeviceTask, IocIndicator, IpWhitelist, SecurityDevice
from app.schemas import AlertOut, DashboardOut
from app.services import ban_layers, edge_analysis, lba

router = APIRouter(prefix="/dashboard", tags=["大盘"])


@router.get("")
def dashboard(
    db: Session = Depends(get_db),
    _=Depends(require_perms("dashboard:read")),
):
    today = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)

    def _count(model, *conditions) -> int:
        stmt = db.query(func.count(model.id))
        for condition in conditions:
            stmt = stmt.filter(condition)
        return int(stmt.scalar() or 0)

    risk_rows = (
        db.query(AlertEvent.risk_level, func.count(AlertEvent.id))
        .group_by(AlertEvent.risk_level)
        .all()
    )
    risk_distribution = {str(level or "unknown"): int(count) for level, count in risk_rows}
    recent = (
        db.query(AlertEvent).order_by(AlertEvent.received_at.desc()).limit(10).all()
    )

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

    return ok(
        DashboardOut(
            alerts_today=_count(AlertEvent, AlertEvent.received_at >= today),
            alerts_total=_count(AlertEvent),
            ioc_active=_count(IocIndicator, IocIndicator.status == "active"),
            ioc_expired=_count(IocIndicator, IocIndicator.status == "expired"),
            ioc_rejected=_count(
                IocIndicator, IocIndicator.status.in_(["rejected", "whitelisted"])
            ),
            whitelist_count=_count(IpWhitelist, IpWhitelist.status == 1),
            device_online=_count(SecurityDevice, SecurityDevice.status == "online"),
            device_total=_count(SecurityDevice),
            task_pending=_count(DeviceTask, DeviceTask.task_status.in_(["PENDING", "APPROVING", "RETRY"])),
            task_success=_count(DeviceTask, DeviceTask.task_status == "SUCCESS"),
            task_failed=_count(DeviceTask, DeviceTask.task_status == "FAILED"),
            task_total=_count(DeviceTask),
            kill_switch=cache.kill_switch,
            risk_distribution=risk_distribution,
            recent_alerts=[AlertOut.model_validate(r) for r in recent],
            **lba_block,
            edge_protection=edge_protection,
            ineffective_block=ineffective_block,
        ).model_dump(mode="json")
    )
