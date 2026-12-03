"""LBA 登录行为分析接口（v1，契约 docs/lba-api.md）。

三个读数接口全部只读本地预聚合；带 Redis 缓存（overview/列表 120s、
用户详情 60s），缓存键含加白规则指纹——改白名单立即生效。
风险事件引擎落地前：``pending_events`` 恒 0、``risk_history`` 恒空。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.cache import cache
from app.common import BizError, ok
from app.database import get_db
from app.deps import require_perms
from app.models import LbaWhitelistRule
from app.schemas import LbaWhitelistCheckIn, LbaWhitelistIn
from app.services import lba, lba_whitelist

router = APIRouter(prefix="/lba", tags=["行为分析"])


@router.get("/login/overview")
def login_overview(range: str = "", refresh: bool = False, db: Session = Depends(get_db),
                   _=Depends(require_perms("lba:read"))):
    """概览指标。``range=1h/24h/7d/30d`` 全部读本地预聚合（不打 Graylog）；
    ``refresh=true`` 跳过缓存重读本地——前端「更新」按钮专用。"""
    return ok(lba.login_overview(db, range_key=range, refresh=refresh))


@router.get("/login/anomaly-users")
def anomaly_users(risk_level: str = "", page: int = 1, page_size: int = 20,
                  range: str = "", refresh: bool = False, db: Session = Depends(get_db),
                  _=Depends(require_perms("lba:read"))):
    if page < 1 or page_size < 1 or page_size > 100:
        raise BizError("page ≥ 1 且 page_size 在 1~100 之间", 400, 400)
    return ok(lba.anomaly_users(db, risk_level=risk_level.strip().lower(),
                                page=page, page_size=page_size, range_key=range,
                                refresh=refresh))


@router.get("/profile/user/{username}")
def user_profile(username: str, range: str = "", refresh: bool = False,
                 db: Session = Depends(get_db),
                 _=Depends(require_perms("lba:read"))):
    return ok(lba.user_profile(db, username, range_key=range, refresh=refresh))


@router.get("/search")
def search_users(q: str = "", limit: int = 20, db: Session = Depends(get_db),
                 _=Depends(require_perms("lba:read"))):
    """按用户名/展示名或源 IP 搜索用户（只读本地预聚合）。"""
    return ok(lba.search_users(db, q=q, limit=limit))


@router.get("/collect/status")
def collect_status(db: Session = Depends(get_db),
                   _=Depends(require_perms("lba:read"))):
    """采集器状态：水位、最近一轮结果、预聚合行数（诊断用）。"""
    from app.services.lba_collector import collect_status as _status
    return ok(_status(db))


# ---------------------------------------------------------------- 加白规则
def _validate(body: LbaWhitelistIn) -> None:
    if body.field not in lba_whitelist.FIELDS:
        raise BizError(f"field 需为 {'/'.join(lba_whitelist.FIELDS)}", 400, 400)
    if body.operator not in lba_whitelist.OPERATORS:
        raise BizError(f"operator 需为 {'/'.join(lba_whitelist.OPERATORS)}", 400, 400)
    if body.scope not in lba_whitelist.SCOPES:
        raise BizError(f"scope 需为 {'/'.join(lba_whitelist.SCOPES)}", 400, 400)


def _out(row: LbaWhitelistRule) -> dict:
    return {
        "id": row.id, "name": row.name, "field": row.field, "operator": row.operator,
        "value": row.value, "scope": row.scope, "enabled": row.enabled,
        "builtin": row.builtin, "remark": row.remark, "created_by": row.created_by,
        "created_at": row.created_at, "updated_at": row.updated_at,
    }


@router.get("/whitelist")
def list_whitelist(db: Session = Depends(get_db),
                   _=Depends(require_perms("lba:read"))):
    rows = db.query(LbaWhitelistRule).order_by(LbaWhitelistRule.id).all()
    return ok([_out(r) for r in rows])


@router.post("/whitelist/check")
def check_whitelist(body: LbaWhitelistCheckIn, db: Session = Depends(get_db),
                    _=Depends(require_perms("lba:read"))):
    """试匹配：输入一组字段值，返回命中的启用规则（不落库）。"""
    ctx = body.model_dump(exclude_none=True)
    hits = [r for r in lba_whitelist.load_rules(db) if lba_whitelist.match(r, ctx)]
    return ok({"hit": bool(hits), "rules": hits})


@router.post("/whitelist/preset/feishu")
def enable_feishu_preset(db: Session = Depends(get_db),
                         user=Depends(require_perms("lba:write"))):
    """一键加白飞书：启用内置预设（默认关闭，点此才生效）。"""
    row = db.query(LbaWhitelistRule).filter(
        LbaWhitelistRule.name == "飞书全系客户端（预设）",
        LbaWhitelistRule.builtin == 1).first()
    if row is None:
        row = LbaWhitelistRule(
            name="飞书全系客户端（预设）", field="ua_class", operator="in",
            value="feishu,feishu_mobile,feishu_pc", scope="device",
            enabled=1, builtin=1, created_by=user.username,
            remark="飞书客户端全系豁免风险统计（一键启用）")
        db.add(row)
    else:
        row.enabled = 1
    db.commit()
    db.refresh(row)
    cache.delete_prefix("lba:")
    return ok(_out(row))


@router.post("/whitelist")
def create_whitelist(body: LbaWhitelistIn, db: Session = Depends(get_db),
                     user=Depends(require_perms("lba:write"))):
    _validate(body)
    row = LbaWhitelistRule(
        name=body.name.strip(), field=body.field, operator=body.operator,
        value=body.value.strip(), scope=body.scope, enabled=int(body.enabled),
        builtin=0, remark=body.remark, created_by=user.username)
    db.add(row)
    db.commit()
    db.refresh(row)
    cache.delete_prefix("lba:")
    return ok(_out(row))


@router.put("/whitelist/{rule_id}")
def update_whitelist(rule_id: int, body: LbaWhitelistIn, db: Session = Depends(get_db),
                     _=Depends(require_perms("lba:write"))):
    _validate(body)
    row = db.query(LbaWhitelistRule).filter(LbaWhitelistRule.id == rule_id).first()
    if row is None:
        raise BizError("规则不存在", 404, 404)
    if row.builtin:
        # 内置预设只允许启停与改备注，防止预设被改成无法识别的口径
        row.enabled = int(body.enabled)
        row.remark = body.remark
    else:
        row.name = body.name.strip()
        row.field = body.field
        row.operator = body.operator
        row.value = body.value.strip()
        row.scope = body.scope
        row.enabled = int(body.enabled)
        row.remark = body.remark
    db.commit()
    db.refresh(row)
    cache.delete_prefix("lba:")
    return ok(_out(row))


@router.delete("/whitelist/{rule_id}")
def delete_whitelist(rule_id: int, db: Session = Depends(get_db),
                     _=Depends(require_perms("lba:write"))):
    row = db.query(LbaWhitelistRule).filter(LbaWhitelistRule.id == rule_id).first()
    if row is None:
        raise BizError("规则不存在", 404, 404)
    if row.builtin:
        raise BizError("内置预设不可删除，可停用", 400, 400)
    db.delete(row)
    db.commit()
    cache.delete_prefix("lba:")
    return ok({"deleted": rule_id})
