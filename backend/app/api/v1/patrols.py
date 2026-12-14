"""日志巡检（P0）：手动触发、历史批次、候选明细与 MCP 连通性自检。

权限沿用 AI 巡检的 ``inspection:read`` / ``inspection:run``——这本质上是同一类
"看系统有没有漏"的能力，不再新增权限点，避免角色配置变动。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from datetime import timedelta

from app.common import BizError, client_ip, ok, paginate
from app.database import get_db, utcnow
from app.deps import require_perms
from app.engines.validation import check_whitelist
from app.models import IocIndicator, PatrolCandidate, PatrolRun, SystemUser
from app.schemas import (
    PatrolCandidateOut,
    PatrolConfigIn,
    PatrolDetailOut,
    PatrolProbeIn,
    PatrolRunOut,
)
from app.services import patrol_settings
from app.services.audit import write_audit
from app.services.patrol import load_config, mcp_probe, mcp_status, rule_catalog, run_patrol

router = APIRouter(tags=["日志巡检"])


def _detail(db: Session, run: PatrolRun) -> dict:
    rows = (
        db.query(PatrolCandidate)
        .filter(PatrolCandidate.run_id == run.id)
        .order_by(
            PatrolCandidate.severity.desc(),
            PatrolCandidate.hits.desc(),
            PatrolCandidate.id.asc(),
        )
        .all()
    )
    payload = PatrolDetailOut.model_validate(run).model_dump(mode="json")
    payload["candidates"] = [
        PatrolCandidateOut.model_validate(row).model_dump(mode="json") for row in rows
    ]
    return payload


@router.post("/patrols/run")
def run_now(
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """立即跑一轮只读巡检：读 Graylog 日志、出候选，不封禁任何 IP。"""
    run = run_patrol(db, trigger="manual", created_by=user.username)
    write_audit(
        db, "PATROL_RUN", operator=user.username, role_code=user.role_code,
        target_type="patrol", target_id=run.id,
        content={
            "status": run.status, "fetched": run.fetched,
            "candidates": run.candidate_count, "would_block": run.would_block,
            "duration_ms": run.duration_ms,
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(_detail(db, run))


@router.get("/patrols/config")
def get_patrol_config(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """当前生效配置（库优先、env 兜底）；token 只回掩码与尾号。"""
    return ok(patrol_settings.public(load_config(db)))


@router.put("/patrols/config")
def update_patrol_config(
    payload: PatrolConfigIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """保存 Graylog MCP 配置：地址、token、三流映射与巡检节奏。

    仅管理员可改（``system:*``）——token 与日志查询目标都属敏感配置；
    留空的 token 表示不修改，避免改地址顺手把凭证清空。
    """
    data = payload.model_dump(exclude_unset=True)
    cfg = patrol_settings.save(db, data, operator=user.username)
    write_audit(
        db, "PATROL_CONFIG_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="patrol_config", target_id=1,
        content={
            "mcp_url": cfg.url, "auth": cfg.auth, "enabled": cfg.enabled,
            "mode": cfg.mode, "interval_seconds": cfg.interval,
            "streams": cfg.streams,
            # 阈值决定「谁会被判」，放宽也是安全决策，必须留痕
            "thresholds": cfg.thresholds,
            "token_changed": bool(data.get("mcp_token") or data.get("clear_token")),
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(patrol_settings.public(cfg))


@router.post("/patrols/mcp/test")
def probe_mcp(
    payload: PatrolProbeIn,
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """保存前试连：用表单草稿覆盖已保存配置，不落库、不产生巡检记录。"""
    draft = payload.model_dump(exclude_unset=True, exclude_none=True)
    return ok(mcp_probe(draft, db))


@router.post("/patrols/notify/test")
def test_notify(
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """发一条测试卡片：用固定假数据，不读日志、不落库、不影响巡检记录。

    为什么要测：webhook 的失败模式（token 过期、机器人被移出群、签名校验）
    往往只有真正发一次才暴露，等到第一次真告警才发现就晚了。
    """
    from app.services import patrol_notify

    cfg = load_config(db)
    url = str(cfg.notify.get("feishu_url") or "").strip()
    if not url:
        raise BizError("尚未保存飞书 Webhook 地址", 400, 400)
    now = utcnow()
    items = [{
        "ip": "203.0.113.9", "hits": 37, "severity": 4, "streams": ["WAF"],
        "decision": "would_block", "reason": "通过全部闸门（测试数据，不会真的封禁）",
        "rules": [{
            "key": "waf_reject", "name": "WAF 拒绝高频", "count": 12,
            "threshold": "窗口内 ≥5 次 REJECT", "desc": "同一 IP 窗口内被 WAF 多次 REJECT",
            "evidence": ["/admin/login"],
        }],
        "samples": [],
    }]
    ok_sent, detail = patrol_notify.send_feishu(
        url, patrol_notify.build_card(items, 1, 0, now - timedelta(minutes=5), now))
    if not ok_sent:
        raise BizError(f"飞书发送失败：{detail}", 400, 400)
    return ok({"sent": True})


@router.get("/patrols/mcp/status")
def check_mcp(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """MCP 连通性自检：返回服务端信息、协议版本、工具与流清单。"""
    return ok(mcp_status(db))


@router.get("/patrols/rules")
def list_rules(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """全部规则清单（名称/权重/说明/门槛），供页面「规则说明」弹层渲染。

    门槛按当前配置现算：IPS / WAF 的「多点/高频」阈值在页面上可调，弹层里必须
    显示生效值，否则运营把目标 IP 从 3 调到 5 后看到的还是 3。

    放在 ``/patrols/{run_id}`` 之前声明：否则 ``rules`` 会被当成 run_id 解析成
    422，而不是 404——这种顺序错误在联调时很难看出来。
    """
    return ok(rule_catalog(load_config(db).thresholds))


@router.get("/patrols/latest")
def latest_run(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """最近一轮巡检（含候选明细）；从未跑过时返回 null。"""
    run = (
        db.query(PatrolRun)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .first()
    )
    if run is None:
        return ok(None)
    return ok(_detail(db, run))


@router.get("/patrols")
def list_runs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str | None = Query(None, description="ok / degraded / failed / skipped"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    stmt = select(PatrolRun)
    if status:
        # running = 正在跑（页面轮询会看到这一状态），必须能按它筛；
        # 半路失败会被兜底改写成 failed，不会永远停在 running
        if status not in {"ok", "degraded", "failed", "skipped", "running"}:
            raise BizError("status 取值非法", 400, 400)
        stmt = stmt.where(PatrolRun.status == status)
    stmt = stmt.order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
    rows, total = paginate(stmt, db, page, page_size)
    cfg = load_config(db)
    items = []
    for r in rows:
        item = PatrolRunOut.model_validate(r).model_dump(mode="json")
        # 列表页不返回执行流水：一份 30~40 步，20 条就是几百行 JSON，
        # 而列表根本用不到；要看进度/流水走详情或最新一轮接口。
        item.pop("steps", None)
        items.append(item)
    return ok({
        "items": items,
        "total": total, "page": page, "page_size": page_size,
        "mode": cfg.mode,
        "enabled": cfg.enabled,
        "interval_seconds": cfg.interval,
        "config_source": cfg.source,
    })


# 聚合「近 N 小时候选 IP」时最多扫多少条候选行。候选只在命中规则时才落库，
# 24h/288 轮里绝大多数轮次是 0 条，真实规模是几十到几百行；2,000 足够覆盖
# 一周的偶发攻击，同时给跨 720h 的极端回看留一个上限。
CANDIDATE_SCAN_LIMIT = 2000


@router.get("/patrols/candidates/recent")
def recent_candidates(
    hours: int = Query(24, ge=1, le=720, description="回看时长（小时）"),
    limit: int = Query(50, ge=1, le=500, description="聚合后最多返回多少个 IP"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """近 N 小时**命中过规则**的候选 IP——按 IP 聚合，取代「逐轮翻历史批次」。

    为什么要有这个接口：历史批次一轮一行，而绝大多数轮次候选为 0，想知道
    「这两天到底有没有 IP 命中过、被判成什么」得翻好几页才碰上一个非零行。
    候选本来就是每轮独立落库的，这里反向聚合一次：

    - ``rounds``：出现轮数（``hits_total`` 是窗口内累计命中，不是单轮）；
    - ``rules`` / ``decision`` / ``decision_reason``：取**最近一轮**的判定，
      因为处置预判随时间会变（先 skipped_repeat、24h 后再打就是 would_block）；
    - ``last_run_at`` / ``run_id``：这条最近一次出现在哪个批次，可直接跳详情。

    只返回候选（``patrol_candidate``）里的 IP——「留痕但没达标」的 IP 不在这里，
    那是另一张表（``patrol_ip_round``）的语义，混进来会把「0 候选」又变回噪音。
    """
    now = utcnow()
    since = now - timedelta(hours=hours)
    rows = (
        db.query(PatrolCandidate, PatrolRun)
        .join(PatrolRun, PatrolRun.id == PatrolCandidate.run_id)
        .filter(PatrolRun.created_at >= since)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .limit(CANDIDATE_SCAN_LIMIT)
        .all()
    )

    merged: dict[str, dict] = {}
    for cand, run in rows:
        ip_value = cand.ip_value or ""
        if not ip_value:
            continue
        rules = cand.rules if isinstance(cand.rules, list) else []
        item = merged.get(ip_value)
        if item is None:
            # 行是按时间倒序取的，第一次遇到就是该 IP 的**最近一轮**
            merged[ip_value] = {
                "ip_value": ip_value,
                "streams": [s for s in (cand.streams or "").split(",") if s],
                "hits": int(cand.hits or 0),
                "hits_total": int(cand.hits or 0),
                "rounds": 1,
                "severity": int(cand.severity or 0),
                "rules": rules,
                "samples": cand.samples,
                "evidence": cand.evidence,
                "decision": cand.decision,
                "decision_reason": cand.decision_reason,
                "history": cand.history,
                "first_seen": cand.first_seen,
                "last_seen": cand.last_seen,
                "last_run_at": run.created_at,
                "last_run_id": run.id,
                "last_window_start": run.window_start,
                "last_window_end": run.window_end,
                "mode": run.mode,
            }
            continue
        item["hits_total"] += int(cand.hits or 0)
        item["rounds"] += 1
        item["severity"] = max(item["severity"], int(cand.severity or 0))
        for name in (cand.streams or "").split(","):
            if name and name not in item["streams"]:
                item["streams"].append(name)
        # 业务时间取极值：first_seen 更早、last_seen 更晚（跨轮次合并成一条时
        # 「第一次出现 / 最后一次出现」必须覆盖整个窗口，不能只看最近一轮）
        if cand.first_seen and (item["first_seen"] is None
                                or cand.first_seen < item["first_seen"]):
            item["first_seen"] = cand.first_seen
        if cand.last_seen and (item["last_seen"] is None
                               or cand.last_seen > item["last_seen"]):
            item["last_seen"] = cand.last_seen

    items = sorted(merged.values(), key=lambda i: i["last_run_at"], reverse=True)
    return ok({
        "hours": hours,
        "since": since,
        "now": now,
        "total": len(items),
        "returned": min(len(items), limit),
        "scanned": len(rows),
        "truncated": len(rows) >= CANDIDATE_SCAN_LIMIT,
        # 窗口内一共跑了多少轮：候选 0 时要能分清「没命中」和「压根没跑」
        "runs_in_window": int(
            db.query(func.count(PatrolRun.id))
            .filter(PatrolRun.created_at >= since)
            .scalar() or 0
        ),
        "items": items[:limit],
    })


@router.get("/patrols/ip/{ip_value}/history")
def ip_history(
    ip_value: str,
    hours: int = Query(24, ge=1, le=720, description="回看时长（小时）"),
    limit: int = Query(300, ge=1, le=1000, description="最多返回多少轮"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """单个 IP 在回看窗口内**每一轮**的判定——排查「为什么上轮没封」的唯一入口。

    候选是每轮独立落库的（``patrol_candidate.run_id``），同一 IP 在 24h 内会有
    几十到近三百行。逐轮点开历史批次翻太慢，而且看不出「连续 20 轮都是
    skipped_repeat」这种模式，所以这里按 IP 反向聚合一次给全：

    - ``timeline``：每轮的时间、判定、原因、命中数、命中规则（含跨窗补建标记）；
    - ``decisions``：判定分布，直接回答「是被白名单挡住的，还是 24h 内标过，
      还是压根没跑」；
    - ``bans``：黑名单流水（不合并，逐次下发都在这儿），用来判断「封过没有、
      到期没有、封了还在打」；
    - ``runs_in_window``：窗口内一共跑了多少轮。**必须和 ``rounds`` 分开看**：
      跑了 288 轮但只命中 3 轮 = 偶发；一轮没跑 = 系统没工作，两者处置完全不同。
    """
    ip_value = (ip_value or "").strip()
    if not ip_value:
        raise BizError("缺少 IP", 400, 400)
    now = utcnow()
    since = now - timedelta(hours=hours)

    where = (PatrolCandidate.ip_value == ip_value, PatrolRun.created_at >= since)
    total = (
        db.query(func.count(PatrolCandidate.id))
        .join(PatrolRun, PatrolRun.id == PatrolCandidate.run_id)
        .filter(*where)
        .scalar()
    ) or 0
    rows = (
        db.query(PatrolCandidate, PatrolRun)
        .join(PatrolRun, PatrolRun.id == PatrolCandidate.run_id)
        .filter(*where)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .limit(limit)
        .all()
    )

    timeline: list[dict] = []
    decisions: dict[str, int] = {}
    hits_total = 0
    first_seen = None
    last_seen = None
    for cand, run in rows:
        decisions[cand.decision] = decisions.get(cand.decision, 0) + 1
        hits_total += int(cand.hits or 0)
        if cand.first_seen and (first_seen is None or cand.first_seen < first_seen):
            first_seen = cand.first_seen
        if cand.last_seen and (last_seen is None or cand.last_seen > last_seen):
            last_seen = cand.last_seen
        rules = cand.rules if isinstance(cand.rules, list) else []
        hist = cand.history if isinstance(cand.history, dict) else {}
        timeline.append({
            "run_id": run.id,
            "created_at": run.created_at,
            "window_start": run.window_start,
            "window_end": run.window_end,
            "trigger": run.trigger,
            "mode": run.mode,
            "status": run.status,
            "decision": cand.decision,
            "decision_reason": cand.decision_reason,
            "hits": int(cand.hits or 0),
            "severity": int(cand.severity or 0),
            "streams": [s for s in (cand.streams or "").split(",") if s],
            # 规则只留三列：弹层里是「哪条规则、命中几次」，完整证据仍回详情看
            "rules": [
                {"key": r.get("key"), "name": r.get("name"), "count": r.get("count")}
                for r in rules if isinstance(r, dict)
            ],
            "from_history": bool(hist.get("from_history")),
            "first_seen": cand.first_seen,
            "last_seen": cand.last_seen,
        })

    bans = (
        db.query(IocIndicator)
        .filter(
            IocIndicator.ioc_type == "IP",
            IocIndicator.normalized_value == ip_value,
        )
        .order_by(IocIndicator.created_at.desc())
        .limit(50)
        .all()
    )
    ban_rows = [{
        "id": b.id,
        "status": b.status,
        "source_type": b.source_type,
        "source_detail": b.source_detail,
        "created_at": b.created_at,
        "expire_at": b.expire_at,
        "created_by": b.created_by,
        "remark": b.remark,
    } for b in bans]
    # 生效中 = active 且未到期。只看 status 会把「已过期但还没被扫描改状态」
    # 的行当成在封，这正是「为什么没再封」误判的来源。
    currently_blocked = any(
        b["status"] == "active" and (b["expire_at"] is None or b["expire_at"] > now)
        for b in ban_rows
    )
    in_whitelist, matched = check_whitelist(db, ip_value)

    return ok({
        "ip": ip_value,
        "hours": hours,
        "since": since,
        "now": now,
        "rounds": total,
        "rounds_returned": len(timeline),
        "truncated": total > len(timeline),
        "hits_total": hits_total,
        "first_seen": first_seen,
        "last_seen": last_seen,
        # 判定分布按数量倒序：第一眼看「多数轮次是什么结论」
        "decisions": [
            {"decision": k, "count": v}
            for k, v in sorted(decisions.items(), key=lambda kv: -kv[1])
        ],
        "ever_blockable": decisions.get("would_block", 0) > 0,
        # 全部轮次都是 dry-run 时，「判了可封」也不会真的下发——这是 P0 只读的
        # 设计，不是漏封。前端据此把「有可封轮次却没封」的区别讲清楚。
        "dry_run_only": bool(timeline) and all(r["mode"] == "dry-run" for r in timeline),
        "currently_blocked": currently_blocked,
        "whitelisted": in_whitelist,
        "whitelist_match": matched,
        "bans": ban_rows,
        "runs_in_window": int(
            db.query(func.count(PatrolRun.id))
            .filter(PatrolRun.created_at >= since)
            .scalar() or 0
        ),
        "timeline": timeline,
    })


@router.get("/patrols/{run_id}")
def get_run(
    run_id: int,
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    run = db.get(PatrolRun, run_id)
    if run is None:
        raise BizError("巡检记录不存在", 404, 404)
    return ok(_detail(db, run))
