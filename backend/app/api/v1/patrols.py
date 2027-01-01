"""日志巡检（P0）：手动触发、历史批次、候选明细与 MCP 连通性自检。

权限沿用 AI 巡检的 ``inspection:read`` / ``inspection:run``——这本质上是同一类
"看系统有没有漏"的能力，不再新增权限点，避免角色配置变动。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session, defer

from datetime import timedelta

from app.common import BizError, client_ip, ok
from app.database import get_db, utcnow
from app.deps import require_perms
from app.engines.validation import check_whitelist, validate_ioc
from app.models import (IocIndicator, PatrolCandidate, PatrolReport,
                        PatrolRuleWhitelist, PatrolRun, SystemUser)
from app.schemas import (
    PatrolBanIn,
    PatrolCandidateOut,
    PatrolConfigIn,
    PatrolDetailOut,
    PatrolProbeIn,
    PatrolReportGenerateIn,
    PatrolReportOut,
    PatrolRuleWhitelistIn,
    PatrolRunOut,
)
from app.services import patrol_ai, patrol_credential_ai, patrol_report, patrol_settings
from app.services.audit import write_audit
from app.services.patrol import (RULES, load_config, mcp_probe, mcp_status,
                                 rule_catalog, run_patrol)
from app.services.patrol_ban import ban_candidate_ip

router = APIRouter(tags=["日志巡检"])


def _detail(db: Session, run: PatrolRun, include_candidates: bool = True) -> dict:
    """巡检详情；``include_candidates=False`` 时只返回轻量头（不查候选表）。

    首屏先拿头（统计卡、执行日志、状态），候选明细由前端再按 run_id 异步补齐：
    候选行带 rules/samples/evidence/history 多个 JSON，单轮最多 200 条时整包
    可达数 MB，和 5 个接口并发时既慢又堵连接。
    """
    payload = PatrolDetailOut.model_validate(run).model_dump(mode="json")
    if not include_candidates:
        payload["candidates"] = []
        return payload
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


def _rule_whitelist_items(db: Session) -> dict[str, list[str]]:
    """规则级白名单的对外形状：``{规则key: [ip...]}``（按规则、录入顺序）。"""
    rows = (
        db.query(PatrolRuleWhitelist.rule_key, PatrolRuleWhitelist.ip_value)
        .order_by(PatrolRuleWhitelist.rule_key.asc(), PatrolRuleWhitelist.id.asc())
        .all()
    )
    items: dict[str, list[str]] = {}
    for rule_key, ip_value in rows:
        items.setdefault(str(rule_key), []).append(str(ip_value))
    return items


@router.get("/patrols/rule-whitelist")
def list_rule_whitelist(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """巡检规则级 IP 白名单：历史候选行「加白」后，对应规则不再对该 IP 出候选。"""
    return ok({"items": _rule_whitelist_items(db)})


@router.get("/patrols/rule-whitelist/items")
def list_rule_whitelist_items(
    ip: str | None = Query(None, max_length=64, description="按 IP 模糊筛选"),
    rule_key: str | None = Query(None, max_length=64, description="按规则 key 筛选"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """规则白名单明细（全局管理弹窗）：含规则名、IP、备注、加白人与时间。"""
    key = str(rule_key or "").strip()
    if key and key not in RULES:
        raise BizError(f"巡检规则不存在：{key}", 400, 400)
    query = db.query(PatrolRuleWhitelist)
    keyword = str(ip or "").strip()
    if keyword:
        query = query.filter(PatrolRuleWhitelist.ip_value.contains(keyword))
    if key:
        query = query.filter(PatrolRuleWhitelist.rule_key == key)
    rows = (
        query.order_by(PatrolRuleWhitelist.created_at.desc(),
                       PatrolRuleWhitelist.id.desc())
        .all()
    )
    items = []
    for row in rows:
        meta = RULES.get(row.rule_key)
        items.append({
            "id": int(row.id),
            "ip_value": row.ip_value,
            "rule_key": row.rule_key,
            "rule_name": meta[0] if meta else row.rule_key,
            "weight": meta[1] if meta else 0,
            "remark": row.remark or "",
            "created_by": row.created_by or "",
            "created_at": (row.created_at.isoformat() + "Z"
                           if row.created_at else None),
        })
    return ok({"items": items, "total": len(items)})


@router.post("/patrols/rule-whitelist")
def add_rule_whitelist(
    body: PatrolRuleWhitelistIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """把单个 IP 加入指定巡检规则的白名单：后续该规则不再对它产出候选。

    只豁免所选规则（如 ``auth_redirect_scan``），同一 IP 命中的其它规则照常
    判定；不写系统白名单、不下发设备。与候选口径一致只接受公网单 IP（不支持
    网段），重复加白幂等。
    """
    raw_ip = str(body.ip or "").strip()
    if "/" in raw_ip:
        raise BizError("仅支持单个 IP，不支持网段/CIDR", 400, 400)
    check = validate_ioc("IP", raw_ip)
    if not check.ok:
        raise BizError(f"IP 不合法：{check.message or raw_ip}", 400, 400)
    ip = check.normalized or raw_ip

    keys: list[str] = []
    for raw in body.rule_keys or []:
        key = str(raw or "").strip()
        if key not in RULES:
            raise BizError(f"巡检规则不存在：{key or '空'}", 400, 400)
        if key not in keys:
            keys.append(key)
    if not keys:
        raise BizError("请至少选择一条规则", 400, 400)

    remark = str(body.remark or "").strip()[:255] or None
    added: list[str] = []
    for key in keys:
        exists = (
            db.query(PatrolRuleWhitelist.id)
            .filter(PatrolRuleWhitelist.rule_key == key,
                    PatrolRuleWhitelist.ip_value == ip)
            .first()
        )
        if exists:
            continue
        db.add(PatrolRuleWhitelist(rule_key=key, ip_value=ip, remark=remark,
                                   created_by=user.username))
        added.append(key)
    if added:
        write_audit(
            db, "PATROL_RULE_WHITELIST_ADD", operator=user.username,
            role_code=user.role_code, target_type="patrol_rule_whitelist",
            target_id=ip, content={"ip": ip, "rules": added, "remark": remark},
            client_ip=client_ip(request),
        )
    db.commit()
    return ok({"ip": ip, "added": added, "items": _rule_whitelist_items(db)})


@router.delete("/patrols/rule-whitelist")
def remove_rule_whitelist(
    request: Request,
    ip: str = Query(..., min_length=1, max_length=64),
    rule_key: str = Query(..., min_length=1, max_length=64),
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """取消规则级加白：移除后该 IP 在该规则下恢复参与候选。"""
    if rule_key not in RULES:
        raise BizError(f"巡检规则不存在：{rule_key}", 400, 400)
    raw_ip = str(ip or "").strip()
    check = validate_ioc("IP", raw_ip)
    normalized = (check.normalized or raw_ip) if check.ok else raw_ip
    row = (
        db.query(PatrolRuleWhitelist)
        .filter(PatrolRuleWhitelist.rule_key == rule_key,
                PatrolRuleWhitelist.ip_value == normalized)
        .first()
    )
    removed = False
    if row is not None:
        db.delete(row)
        removed = True
        write_audit(
            db, "PATROL_RULE_WHITELIST_REMOVE", operator=user.username,
            role_code=user.role_code, target_type="patrol_rule_whitelist",
            target_id=normalized, content={"ip": normalized, "rule": rule_key},
            client_ip=client_ip(request),
        )
        db.commit()
    return ok({"ip": normalized, "rule_key": rule_key, "removed": removed,
               "items": _rule_whitelist_items(db)})


@router.get("/patrols/latest")
def latest_run(
    candidates: bool = Query(True, description="是否带候选明细；false 只返回轻量头"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """最近一轮巡检；最近一轮包含的候选在 ``candidates=true``（默认）时返回。"""
    run = (
        db.query(PatrolRun)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .first()
    )
    if run is None:
        return ok(None)
    return ok(_detail(db, run, include_candidates=candidates))


@router.get("/patrols")
def list_runs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str | None = Query(None, description="ok / degraded / failed / skipped"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    # 执行流水（steps）是整轮每步流水的大 JSON，列表根本用不到：在 SQL 层就
    # 不取，别为了随后 pop 掉而先把 10 条大 JSON 读出来反序列化一遍
    # （2026-12-15 反馈打开巡检页变慢）。
    #
    # 2026-12-19：计数不能再用 paginate(select(PatrolRun)) —— 它拼的
    # `SELECT count(*) FROM (SELECT 全列含 steps, summary FROM patrol_run)` 在
    # MySQL 上会把整表的大 JSON 物化出来（优化器不保证合并/裁列），历史批次
    # 一打开就 30s 超时。计数单独只数主键，列表仍按已加载列组装。
    conditions = []
    if status:
        # running = 正在跑（页面轮询会看到这一状态），必须能按它筛；
        # 半路失败会被兜底改写成 failed，不会永远停在 running
        if status not in {"ok", "degraded", "failed", "skipped", "running"}:
            raise BizError("status 取值非法", 400, 400)
        conditions.append(PatrolRun.status == status)
    total = int(db.scalar(
        select(func.count(PatrolRun.id)).where(*conditions)
    ) or 0)
    stmt = select(PatrolRun).options(defer(PatrolRun.steps))
    if conditions:
        stmt = stmt.where(*conditions)
    stmt = (
        stmt.order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rows = list(db.scalars(stmt).all())
    cfg = load_config(db)
    items = []
    for r in rows:
        # 不能直接 model_validate(r)：取 r.steps 会触发延迟加载，等于又查一遍；
        # 按已加载的列组装，steps 留空（列表口径不返回执行流水）。
        state = {c.name: getattr(r, c.name) for c in PatrolRun.__table__.columns
                 if c.name != "steps"}
        item = PatrolRunOut.model_validate(state).model_dump(mode="json")
        item.pop("steps", None)      # 列表口径不带执行流水（与老响应的键集合一致）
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
# 分段查候选时每批带多少个 run_id：IN 列表 ≤200，MySQL 稳定走 idx_patrol_run，
# 不会因为窗口内轮次多（7d=2,016 轮 / 30d=8,640 轮）退化成全表扫描。
RECENT_RUN_CHUNK = 200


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
    # 三段取数，全部走索引且执行计划确定：
    #   1) 先取窗口内的轮次（只有 id/created_at，走 idx_patrol_time，数据量极小）；
    #   2) 再按轮次**分批**取候选窄列（走 idx_patrol_run），拿满
    #      CANDIDATE_SCAN_LIMIT 条即停，按轮次时间倒序合并；
    #   3) 只对最终要返回的 ≤ limit 个 IP，按主键捞最近一轮的完整明细。
    #
    # 为什么不直接 JOIN + ORDER BY patrol_run.created_at LIMIT 2000：候选表逐轮
    # 累积到几十万/百万行后（5 分钟一轮、单轮最多 200 条候选），MySQL 优化器可能
    # 选 patrol_candidate 当驱动表做全表扫描 + filesort——页面打开 30s 超时，
    # 2026-12-19 反馈：24h 卡死、点 3d 偶尔能出。拆成「先定轮次、再按 run_id 范围
    # 取候选」后计划恒定走索引，数据量只决定要读几条候选，不再影响 JOIN 计划。
    # 第二段同理：之前按窗口内出现过的全部 IP 捞明细（最多 2,000 行大 JSON），
    # 响应实际只回 limit 条；现在先排序截断，再只捞这 ≤ limit 行的明细。
    run_rows = (
        db.query(PatrolRun.id, PatrolRun.created_at)
        .filter(PatrolRun.created_at >= since)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .all()
    )
    runs_in_window = len(run_rows)
    run_order = [(int(r.id), r.created_at) for r in run_rows]
    created_by_run = {run_id: created for run_id, created in run_order}

    rows = []
    scanned = 0
    for start in range(0, len(run_order), RECENT_RUN_CHUNK):
        if scanned >= CANDIDATE_SCAN_LIMIT:
            break
        chunk_ids = [run_id for run_id, _ in run_order[start:start + RECENT_RUN_CHUNK]]
        part = (
            db.query(
                PatrolCandidate.id,
                PatrolCandidate.run_id,
                PatrolCandidate.ip_value,
                PatrolCandidate.streams,
                PatrolCandidate.hits,
                PatrolCandidate.severity,
                PatrolCandidate.first_seen,
                PatrolCandidate.last_seen,
            )
            .filter(PatrolCandidate.run_id.in_(chunk_ids))
            .order_by(PatrolCandidate.run_id.desc(), PatrolCandidate.id.desc())
            .limit(CANDIDATE_SCAN_LIMIT - scanned)
            .all()
        )
        # run_id 自增与创建时间同序；批内按 run_id 倒序即最近一轮在前
        rows.extend(part)
        scanned += len(part)

    merged: dict[str, dict] = {}
    latest_ids: dict[str, int] = {}
    for row in rows:
        ip_value = row.ip_value or ""
        if not ip_value:
            continue
        item = merged.get(ip_value)
        if item is None:
            # 行是按轮次时间倒序取的，第一次遇到就是该 IP 的**最近一轮**
            latest_ids[ip_value] = row.id
            merged[ip_value] = {
                "ip_value": ip_value,
                "streams": [s for s in (row.streams or "").split(",") if s],
                "hits": int(row.hits or 0),
                "hits_total": int(row.hits or 0),
                "rounds": 1,
                "severity": int(row.severity or 0),
                "rules": [],
                "samples": None,
                "evidence": None,
                "decision": "",
                "decision_reason": None,
                "history": None,
                "first_seen": row.first_seen,
                "last_seen": row.last_seen,
                "last_run_at": created_by_run.get(row.run_id) or now,
                "last_run_id": row.run_id,
                "last_window_start": None,
                "last_window_end": None,
                "mode": "",
            }
            continue
        item["hits_total"] += int(row.hits or 0)
        item["rounds"] += 1
        item["severity"] = max(item["severity"], int(row.severity or 0))
        for name in (row.streams or "").split(","):
            if name and name not in item["streams"]:
                item["streams"].append(name)
        # 业务时间取极值：first_seen 更早、last_seen 更晚（跨轮次合并成一条时
        # 「第一次出现 / 最后一次出现」必须覆盖整个窗口，不能只看最近一轮）
        if row.first_seen and (item["first_seen"] is None
                               or row.first_seen < item["first_seen"]):
            item["first_seen"] = row.first_seen
        if row.last_seen and (item["last_seen"] is None
                              or row.last_seen > item["last_seen"]):
            item["last_seen"] = row.last_seen

    items = sorted(merged.values(), key=lambda i: i["last_run_at"], reverse=True)
    selected = items[:limit]

    if selected:
        # 最近一轮的批次元数据（时间/窗口/模式）只按需要的批次补
        selected_run_ids = list({item["last_run_id"] for item in selected})
        for run_id, created, window_start, window_end, mode in db.query(
            PatrolRun.id,
            PatrolRun.created_at,
            PatrolRun.window_start,
            PatrolRun.window_end,
            PatrolRun.mode,
        ).filter(PatrolRun.id.in_(selected_run_ids)):
            for item in selected:
                if item["last_run_id"] == run_id:
                    item["last_run_at"] = created
                    item["last_window_start"] = window_start
                    item["last_window_end"] = window_end
                    item["mode"] = mode

        # 完整明细只给要返回的 ≤ limit 条：规则、证据样本、跨窗快照、处置判定
        ids = [latest_ids[item["ip_value"]] for item in selected]
        id_to_ip = {latest_ids[item["ip_value"]]: item["ip_value"] for item in selected}
        for row in db.query(
            PatrolCandidate.id,
            PatrolCandidate.rules,
            PatrolCandidate.samples,
            PatrolCandidate.evidence,
            PatrolCandidate.decision,
            PatrolCandidate.decision_reason,
            PatrolCandidate.history,
        ).filter(PatrolCandidate.id.in_(ids)):
            item = merged[id_to_ip[row.id]]
            item["rules"] = row.rules if isinstance(row.rules, list) else []
            item["samples"] = row.samples
            item["evidence"] = row.evidence
            item["decision"] = row.decision
            item["decision_reason"] = row.decision_reason
            item["history"] = row.history

    return ok({
        "hours": hours,
        "since": since,
        "now": now,
        "total": len(items),
        "returned": min(len(items), limit),
        "scanned": scanned,
        "truncated": scanned >= CANDIDATE_SCAN_LIMIT,
        # 窗口内一共跑了多少轮：候选 0 时要能分清「没命中」和「压根没跑」
        "runs_in_window": runs_in_window,
        "items": selected,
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


@router.post("/patrols/candidates/ban")
def ban_candidate(
    body: PatrolBanIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("ioc:*")),
):
    """按单个 IP 封禁巡检候选（仅 ``would_block``）：人工显式确认后的手动补封。

    复用黑名单手动新增链路（白名单优先、内网拒绝、生成 BLOCK 任务并下发、审计），
    属于写黑名单与下发设备的动作，所以要求 ``ioc:*`` 而不是只读的 ``inspection:*``。
    """
    return ok(
        ban_candidate_ip(db, body, user=user, ip_address=client_ip(request))
    )


@router.get("/patrols/reports")
def list_patrol_reports(
    report_type: str = Query("daily", alias="type", description="daily / weekly / monthly"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """巡检日报 / 周报 / 月报列表（按周期倒序，只含保留期内历史）。

    报告数量很少（日报最多 30 份、周报 4 份、月报 2 份），列表直接带聚合统计
    与 AI 总结，前端切换周期无需二次请求。
    """
    if report_type not in patrol_report.REPORT_TYPES:
        raise BizError("报告类型取值非法：daily / weekly / monthly", 400, 400)
    rows = (
        db.query(PatrolReport)
        .filter(PatrolReport.report_type == report_type)
        .order_by(PatrolReport.period_start.desc())
        .limit(patrol_report.REPORT_LIST_LIMIT.get(report_type, 31))
        .all()
    )
    return ok({
        "type": report_type,
        "items": [PatrolReportOut.model_validate(row).model_dump(mode="json") for row in rows],
        "retention": patrol_report.REPORT_RETENTION,
    })


@router.post("/patrols/reports/generate")
def generate_patrol_report(
    body: PatrolReportGenerateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """生成 / 重新生成一份巡检报告（默认昨日 / 上周 / 上月；可指定周期）。

    同步调用 AI 生成总结；未配置 AI 或档位为「不外发」时只落统计，AI 状态记 skipped。
    """
    if body.report_type not in patrol_report.REPORT_TYPES:
        raise BizError("报告类型取值非法：daily / weekly / monthly", 400, 400)
    try:
        row = patrol_report.generate(
            db, body.report_type, body.period_key,
            force=body.force, operator=user.username,
        )
    except ValueError as exc:
        raise BizError(str(exc), 400, 400) from exc
    write_audit(
        db, "PATROL_REPORT_GENERATE", operator=user.username, role_code=user.role_code,
        target_type="patrol_report", target_id=str(row.id),
        content={
            "report_type": row.report_type, "period_key": row.period_key,
            "status": row.status, "force": body.force,
            "ai_status": (row.ai_analysis or {}).get("status"),
            "risk_level": (row.ai_analysis or {}).get("risk_level"),
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok({"report": PatrolReportOut.model_validate(row).model_dump(mode="json")})


@router.post("/patrols/{run_id}/ai-analysis")
def rerun_ai_analysis(
    run_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """对该轮巡检手动重跑一次 AI 异常研判（只读解释，不改变候选/封禁判定）。"""
    run = db.get(PatrolRun, run_id)
    if run is None:
        raise BizError("巡检记录不存在", 404, 404)
    analysis = patrol_ai.analyze_run(db, run, trigger="manual")
    run.ai_analysis = analysis
    db.commit()
    write_audit(
        db, "PATROL_AI_ANALYSIS", operator=user.username, role_code=user.role_code,
        target_type="patrol", target_id=str(run.id),
        content={
            "status": analysis.get("status"), "risk_level": analysis.get("risk_level"),
            "model": analysis.get("model"), "candidates": run.candidate_count,
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok({"ai_analysis": analysis})


@router.post("/patrols/{run_id}/credential-ai")
def rerun_credential_ai(
    run_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:run")),
):
    """对该轮凭据盗用候选手动重跑专属 AI 复核（只标注结论，不改变候选/封禁判定）。

    外发的是采集阶段已脱敏的报文样本（凭据值永不出网）；开关
    ``ai_credential_review`` 未开启时返回 skipped 并提示去 AI 接入页开启。
    """
    run = db.get(PatrolRun, run_id)
    if run is None:
        raise BizError("巡检记录不存在", 404, 404)
    analysis = patrol_credential_ai.review_run(db, run, trigger="manual")
    run.credential_ai = analysis
    db.commit()
    write_audit(
        db, "PATROL_CREDENTIAL_AI", operator=user.username, role_code=user.role_code,
        target_type="patrol", target_id=str(run.id),
        content={
            "status": analysis.get("status"),
            "candidates": analysis.get("candidates_total"),
            "model": analysis.get("model"),
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok({"credential_ai": analysis})


@router.get("/patrols/{run_id}")
def get_run(
    run_id: int,
    candidates: bool = Query(True, description="是否带候选明细；false 只返回轻量头"),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    run = db.get(PatrolRun, run_id)
    if run is None:
        raise BizError("巡检记录不存在", 404, 404)
    return ok(_detail(db, run, include_candidates=candidates))
