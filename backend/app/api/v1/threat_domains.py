"""恶意域名清单接口：台账查询 / 导出、采集配置与手动采集。

权限沿用巡检（读 ``inspection:read``、手动采集 ``inspection:run``）；改采集配置
（涉及去哪条流取哪几列）需管理员 ``system:*``。**本模块只备查，不建 IOC、不生成任务。**
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.common import client_ip, ok
from app.database import get_db, utcnow
from app.deps import require_perms
from app.models import SystemUser
from app.schemas import ThreatDomainConfigIn
from app.services import threat_domains
from app.services.audit import write_audit

router = APIRouter(prefix="/threat-domains", tags=["恶意域名清单"])


@router.get("")
def list_threat_domains(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    keyword: str | None = None,
    threat: str | None = None,
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """域名台账：按最近命中倒序，支持域名模糊搜索与威胁分类筛选。"""
    return ok(threat_domains.list_domains(
        db, page=page, page_size=page_size, keyword=keyword or "", threat=threat or "",
    ))


@router.get("/overview")
def threat_domain_overview(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """顶部统计：总域名、24h 新增、威胁分类分布与最近一次采集结果。"""
    return ok(threat_domains.overview(db))


@router.get("/export")
def export_threat_domains(
    keyword: str | None = None,
    threat: str | None = None,
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """按当前筛选条件导出 CSV（UTF-8 BOM，Excel 直接打开不乱码）。"""
    text = threat_domains.export_csv(db, keyword=keyword or "", threat=threat or "")
    filename = f"threat-domains-{utcnow().strftime('%Y%m%d%H%M%S')}.csv"
    return Response(
        content=text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/config")
def get_threat_domain_config(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """采集设置 + 采集状态 + 可选数据源（默认复用 IPS 源的 stream_id）。"""
    return ok(threat_domains.public(db))


@router.put("/config")
def update_threat_domain_config(
    payload: ThreatDomainConfigIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    data = payload.model_dump(exclude_unset=True)
    cfg = threat_domains.save(db, data, operator=user.username)
    write_audit(
        db, "THREAT_DOMAIN_CONFIG_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="threat_domain_config", target_id=1,
        content={
            "enabled": cfg["enabled"], "source_code": cfg["source_code"],
            "stream_id": cfg["effective_stream_id"], "query": cfg["query"],
            "domain_field": cfg["domain_field"], "threat_field": cfg["threat_field"],
            "app_field": cfg["app_field"], "interval_seconds": cfg["interval_seconds"],
            "backfill_days": cfg["backfill_days"], "record_src_ip": cfg["record_src_ip"],
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(cfg)


@router.post("/collect")
def collect_threat_domains(
    request: Request,
    backfill_days: int | None = Query(default=None, ge=0, le=90),
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """立即采集：不带参数为增量（首轮按默认天数回填）；带 ``backfill_days`` 强制回填该天数。"""
    result = threat_domains.run_collect(db, trigger="manual", backfill_days=backfill_days,
                                        operator=user.username)
    write_audit(
        db, "THREAT_DOMAIN_COLLECT", operator=user.username, role_code=user.role_code,
        target_type="threat_domain", target_id=0,
        content={
            "status": result.get("status"), "mode": result.get("mode"),
            "fetched": result.get("fetched"), "new": result.get("new"),
            "updated": result.get("updated"), "backfill_days": backfill_days,
            "message": result.get("message"),
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)
