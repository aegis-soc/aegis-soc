"""全局搜索接口（v1）：本地 5 层溯源 + 可选 Graylog 实时任务。

- 搜索为只读接口，权限沿用 ``inspection:read``；改搜索模式需 ``system:*`` 并写审计。
- 只读本地库（黑名单 / 巡检 / IPS-WAF 聚合 / 告警 / 恶意域名台账），不写任何表；
  实时任务的状态与结果放缓存（Redis，TTL 1 小时），不落长期表。
"""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.common import BizError, client_ip, ok
from app.database import get_db
from app.deps import require_perms
from app.models import SystemUser
from app.schemas import TraceConfigIn
from app.services import trace_search
from app.services.audit import write_audit

router = APIRouter(prefix="/trace", tags=["全局搜索"])


@router.get("/config")
def get_trace_config(db: Session = Depends(get_db),
                     _=Depends(require_perms("inspection:read"))):
    """当前模式、可选模式、可用日志流与实时查询上限（页面「搜索设置」用）。"""
    return ok(trace_search.live_config_info(db))


@router.put("/config")
def save_trace_config(body: TraceConfigIn, request: Request,
                      db: Session = Depends(get_db),
                      user: SystemUser = Depends(require_perms("system:*"))):
    """保存默认搜索模式：local（本地搜索）/ full（全量搜索）。"""
    mode = trace_search.set_mode(db, body.mode, operator=user.username)
    write_audit(
        db, "TRACE_SEARCH_CONFIG_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="trace_search_config", target_id=0,
        content={"mode": mode}, client_ip=client_ip(request),
    )
    db.commit()
    return ok({"mode": mode})


@router.get("/search")
def trace_search_api(
    q: str = Query(..., min_length=1, max_length=512, description="IP 或域名（URL 自动取 host）"),
    range_key: str = Query("", alias="range", description="1h/24h/7d/30d/all，或配合 start/end"),
    start: datetime | None = Query(None, description="自定义开始时间（ISO，含时区按 UTC）"),
    end: datetime | None = Query(None, description="自定义结束时间（ISO）"),
    mode: str | None = Query(None, description="本次搜索模式覆盖：local / full"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """本地 5 层同步返回；mode=full 时额外创建 Graylog 实时任务并返回 job。"""
    return ok(trace_search.search(
        db, q=q, range_key=range_key, start=start, end=end, mode=mode,
    ))


@router.get("/jobs/{job_id}")
def get_trace_job(job_id: str, _=Depends(require_perms("inspection:read"))):
    """轮询实时任务：进度（每条流状态/已取条数）与完成后的聚合结果。"""
    job = trace_search.get_job(job_id)
    if job is None:
        raise BizError("搜索任务不存在或已过期（结果保留 1 小时）", 404, 404)
    return ok(job)


@router.post("/jobs/{job_id}/cancel")
def cancel_trace_job(job_id: str, _=Depends(require_perms("inspection:read"))):
    """请求取消实时任务（在下一个分片边界生效，已取到的部分仍会返回）。"""
    job = trace_search.cancel_job(job_id)
    if job is None:
        raise BizError("搜索任务不存在或已过期", 404, 404)
    return ok({
        "id": job.get("id"), "status": job.get("status"),
        "cancel_requested": bool(job.get("cancel_requested")),
    })
