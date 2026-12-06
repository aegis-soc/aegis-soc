"""小时预聚合表保留策略：Beat 每天清理一次，避免长期运行无限增长。

为什么需要：``edge_event_hourly`` / ``lba_user_hourly`` 每 5 分钟增行，
一年下来是几十万到上百万行；页面的最长窗口只有 30 天，更老的数据只占
磁盘和查询扫描成本。默认保留 45 天（覆盖 30 天窗口 + 余量），可用
``EDGE_RETENTION_DAYS`` / ``LBA_RETENTION_DAYS`` 调整，``0`` = 永久保留。

清理按 ``bucket``（小时起点）整行删除，不触碰状态表与水位——删掉的都是
窗口外的历史桶，不会导致重新采集或数据回填。
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.database import utcnow
from app.models import EdgeEventHourly, LbaUserHourly

logger = logging.getLogger("aegis")


def cleanup_hourly(
    db: Session,
    now: datetime | None = None,
    edge_days: int | None = None,
    lba_days: int | None = None,
) -> dict[str, Any]:
    """按保留天数删除过期小时桶；返回各表删除行数（便于任务日志/巡检）。"""
    moment = now or utcnow()
    edge_keep = settings.edge_retention_days if edge_days is None else edge_days
    lba_keep = settings.lba_retention_days if lba_days is None else lba_days

    result: dict[str, Any] = {
        "edge_deleted": 0, "lba_deleted": 0,
        "edge_cutoff": "", "lba_cutoff": "",
    }
    for model, keep_days, key in (
        (EdgeEventHourly, edge_keep, "edge"),
        (LbaUserHourly, lba_keep, "lba"),
    ):
        if keep_days is None or int(keep_days) <= 0:
            continue                      # 0 = 永久保留
        cutoff = moment - timedelta(days=int(keep_days))
        deleted = db.query(model).filter(model.bucket < cutoff).delete(
            synchronize_session=False)
        result[f"{key}_deleted"] = int(deleted or 0)
        result[f"{key}_cutoff"] = cutoff.isoformat()

    db.commit()
    if result["edge_deleted"] or result["lba_deleted"]:
        logger.info(
            "小时桶清理完成：edge=%s 行（早于 %s），lba=%s 行（早于 %s）",
            result["edge_deleted"], result["edge_cutoff"] or "-",
            result["lba_deleted"], result["lba_cutoff"] or "-",
        )
    return result
