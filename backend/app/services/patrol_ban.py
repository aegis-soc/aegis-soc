"""巡检候选 IP 的单条手动封禁。

巡检 P0 为 dry-run：``would_block`` 只标不下发。本模块给人工一个显式确认入口，
把「可封禁」候选按单 IP 接入与黑名单手动新增相同的链路（白名单优先、内网拒绝、
生成 BLOCK 任务并下发、审计留痕）；**不改写巡检历史行**——下一轮巡检会自然把它
判为 ``skipped_existing``（若继续命中且超过阈值则判 ``ban_ineffective``），形成
「封了有没有生效」的闭环。
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy.orm import Session

from app.common import BizError
from app.database import utcnow
from app.engines.policy import create_block_tasks_for_ioc
from app.engines.validation import check_whitelist, validate_ioc
from app.models import IocIndicator, IocIpDetail, PatrolCandidate, SystemUser
from app.schemas import PatrolBanIn
from app.services import geoip
from app.services.audit import write_audit

# 与 patrol.SOURCE_LABELS / decision 文案同口径，仅用于错误提示
DECISION_LABELS: dict[str, str] = {
    "would_block": "可封禁",
    "skipped_whitelist": "白名单豁免",
    "skipped_existing": "已在黑名单",
    "skipped_repeat": "24h 内已标记",
    "ban_ineffective": "已封仍命中",
}


def ban_candidate_ip(
    db: Session,
    body: PatrolBanIn,
    *,
    user: SystemUser,
    ip_address: str | None = None,
) -> dict:
    """人工确认后封禁**单个**巡检候选 IP，返回逐项结果（失败抛 BizError）。

    校验顺序：单 IP 合法性（内网/保留/网段拒绝）→ 候选中存在且判定为
    ``would_block`` / ``skipped_repeat`` → 白名单优先（403）→ 是否已在生效黑名单
    （避免重复流水）。通过后按手动黑名单同一链路创建 IOC、生成并下发 BLOCK 任务、写审计。

    ``skipped_repeat`` 只是自动 dry-run 的 24h 去重（上一轮标过、本轮不重复标记），
    IP 本身通过了全部闸门且**不在黑名单**——人工确认应当能覆盖去重直接封禁。
    """
    raw = (body.ip or "").strip()
    if "/" in raw:
        raise BizError("一键封禁只支持单个 IP，不支持网段", 400, 400)
    check = validate_ioc("IP", raw)
    if not check.ok:
        raise BizError(check.message, 400, 400)
    ip_value = check.normalized

    candidate_query = db.query(PatrolCandidate).filter(PatrolCandidate.ip_value == ip_value)
    if body.run_id is not None:
        candidate_query = candidate_query.filter(PatrolCandidate.run_id == body.run_id)
    candidate = candidate_query.order_by(
        PatrolCandidate.created_at.desc(), PatrolCandidate.id.desc()
    ).first()
    if candidate is None:
        raise BizError("该 IP 不在巡检候选中，无法一键封禁", 400, 400)
    if candidate.decision not in ("would_block", "skipped_repeat"):
        label = DECISION_LABELS.get(candidate.decision, candidate.decision)
        raise BizError(
            f"该 IP 当前判定为「{label}」，只有「可封禁」或「24h 内已标记」候选才能封禁",
            400, 400,
        )

    hit, matched = check_whitelist(db, ip_value)
    if hit:
        raise BizError(f"该 IP 命中白名单 {matched}，禁止封禁", 403, 403)

    now = utcnow()
    active = (
        db.query(IocIndicator)
        .filter(
            IocIndicator.ioc_type == "IP",
            IocIndicator.normalized_value == ip_value,
            IocIndicator.status == "active",
        )
        .order_by(IocIndicator.created_at.desc(), IocIndicator.id.desc())
        .first()
    )
    if active is not None and (active.expire_at is None or active.expire_at > now):
        raise BizError("该 IP 已在生效黑名单中，无需重复封禁", 400, 400)

    duration = body.duration_seconds
    expire_at = now + timedelta(seconds=duration) if duration else None
    remark = (body.remark or "").strip() or f"日志巡检候选封禁（批次 #{candidate.run_id}）"
    row = IocIndicator(
        ioc_type="IP",
        ioc_value=ip_value,
        normalized_value=ip_value,
        status="active",
        confidence=80,
        risk_level="high",
        expire_at=expire_at,
        tags=["patrol"],
        remark=remark[:500],
        source_type="PATROL",
        source_detail=f"patrol:{candidate.run_id}:{user.username}"[:128],
        source_count=1,
        created_by=user.username,
    )
    db.add(row)
    db.flush()
    db.add(
        IocIpDetail(
            ioc_id=row.id,
            ip_bin=check.ip_bin,
            prefix_len=check.prefix_len,
            address_family=check.address_family,
            cidr=check.cidr,
        )
    )
    db.flush()

    write_audit(
        db,
        "PATROL_MANUAL_BAN",
        operator=user.username,
        role_code=user.role_code,
        target_type="IP",
        target_id=row.id,
        content={
            "ip": ip_value,
            "candidate_id": candidate.id,
            "run_id": candidate.run_id,
            "decision": candidate.decision,
            "duration_seconds": duration,
            "expire_at": expire_at.isoformat() if expire_at else None,
        },
        client_ip=ip_address,
    )
    task_ids = create_block_tasks_for_ioc(
        db, row, operator=user.username, client_ip=ip_address
    )
    # 归属地异步回填：入库与下发不等 geo 查询（与手动新增黑名单一致）
    geoip.schedule_fill([row.id])
    return {
        "id": row.id,
        "ip": ip_value,
        "candidate_id": candidate.id,
        "run_id": candidate.run_id,
        "duration_seconds": duration,
        "expire_at": expire_at.isoformat() if expire_at else None,
        "task_count": len(task_ids),
        "remark": remark,
    }
