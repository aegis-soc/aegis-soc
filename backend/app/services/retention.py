"""小时预聚合表与巡检留痕的保留策略：Beat 每天清理一次，避免长期运行无限增长。

为什么需要：``edge_event_hourly`` / ``lba_user_hourly`` / ``patrol_ip_round`` 每
5 分钟增行，一年下来是几十万到上百万行；页面的最长窗口只有 30 天，更老的数据
只占磁盘和查询扫描成本。前两者默认保留 45 天（覆盖 30 天窗口 + 余量），可用
``EDGE_RETENTION_DAYS`` / ``LBA_RETENTION_DAYS`` 调整，``0`` = 永久保留。

巡检留痕只服务跨窗判定，最大尺度是 24 小时，默认保留 2 天（多一倍用于排查），
用 ``PATROL_ROUND_RETENTION_DAYS`` 调整。

清理按桶起点整行删除，不触碰状态表与水位——删掉的都是窗口外的历史桶，
不会导致重新采集或数据回填。
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.runtime import runtime
from app.database import utcnow
from app.models import EdgeEventHourly, LbaUserHourly, PatrolIpRound

logger = logging.getLogger("aegis")


def cleanup_hourly(
    db: Session,
    now: datetime | None = None,
    edge_days: int | None = None,
    lba_days: int | None = None,
    patrol_days: int | None = None,
) -> dict[str, Any]:
    """按保留天数删除过期桶/快照；返回各表删除行数（便于任务日志/巡检）。"""
    moment = now or utcnow()
    edge_keep = runtime.edge_retention_days if edge_days is None else edge_days
    lba_keep = runtime.lba_retention_days if lba_days is None else lba_days
    patrol_keep = (runtime.patrol_round_retention_days
                   if patrol_days is None else patrol_days)

    result: dict[str, Any] = {
        "edge_deleted": 0, "lba_deleted": 0, "patrol_deleted": 0,
        "edge_cutoff": "", "lba_cutoff": "", "patrol_cutoff": "",
    }
    # 三张表的时间列不同名（小时桶用 bucket，巡检留痕用 agg_end），
    # 用字段名一起传进来，避免为了一列差异写三份循环。
    for model, keep_days, key, time_col in (
        (EdgeEventHourly, edge_keep, "edge", "bucket"),
        (LbaUserHourly, lba_keep, "lba", "bucket"),
        (PatrolIpRound, patrol_keep, "patrol", "agg_end"),
    ):
        if keep_days is None or int(keep_days) <= 0:
            continue                      # 0 = 永久保留
        cutoff = moment - timedelta(days=int(keep_days))
        column = getattr(model, time_col)
        deleted = db.query(model).filter(column < cutoff).delete(
            synchronize_session=False)
        result[f"{key}_deleted"] = int(deleted or 0)
        result[f"{key}_cutoff"] = cutoff.isoformat()

    db.commit()
    # 巡检日报 / 周报 / 月报只留一个月左右历史（日报 30 天、周报 4 份、月报 2 份），
    # 无需长期保存：过期直接删行，避免报告表无限增长。
    from app.services.patrol_report import cleanup_reports
    reports_deleted = cleanup_reports(db, moment)
    result["reports_deleted"] = reports_deleted
    if any(result[f"{k}_deleted"] for k in ("edge", "lba", "patrol")) or any(
            reports_deleted.values()):
        logger.info(
            "保留期清理完成：edge=%s 行（早于 %s），lba=%s 行（早于 %s），patrol=%s 行（早于 %s），"
            "reports=%s",
            result["edge_deleted"], result["edge_cutoff"] or "-",
            result["lba_deleted"], result["lba_cutoff"] or "-",
            result["patrol_deleted"], result["patrol_cutoff"] or "-",
            reports_deleted,
        )
    return result
