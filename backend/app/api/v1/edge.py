"""边界安全产品分析接口（v1，契约 docs/edge-analysis.md）。

读数接口全部只读本地预聚合（edge_event_hourly），不打 Graylog；
带 Redis 缓存（120s），`refresh=true` 跳过缓存重读本地——「更新」按钮专用。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.common import ok
from app.database import get_db
from app.deps import require_perms
from app.services import edge_analysis

router = APIRouter(prefix="/edge", tags=["边界分析"])


@router.get("/overview")
def overview(source: str = "", range: str = "", refresh: bool = False,
             db: Session = Depends(get_db),
             _=Depends(require_perms("lba:read"))):
    """单源统计报表：source=ips/waf/nta，range=1h/24h/7d/30d，全部只读本地。"""
    return ok(edge_analysis.overview(db, source_code=source, range_key=range,
                                     refresh=refresh))


@router.get("/sources")
def list_sources(db: Session = Depends(get_db),
                 _=Depends(require_perms("lba:read"))):
    """可分析数据源清单（purpose 含 edge），驱动前端动态菜单。"""
    return ok(edge_analysis.sources(db))


@router.get("/collect-status")
def collect_status(db: Session = Depends(get_db),
                   _=Depends(require_perms("lba:read"))):
    """边界采集器状态：逐源水位、最近一轮、覆盖行数（诊断用）。"""
    return ok(edge_analysis.collect_status(db))
