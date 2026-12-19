"""边界安全产品采集器（edge-collector）：IPS/WAF/NTA 流 → 源×小时预聚合落库。

设计要点（2026-12-03 用户确认）：
- 复刻 lba_collector 的水位增量模式：Beat 每 5 分钟唤醒，按 source_code 逐源
  拉日志、合并进 ``edge_event_hourly``；页面四个窗口只读本地表，秒开且不打
  Graylog（避免 24h/7d 实时查询 timeout）。
- 只采 ``purpose`` 含 ``edge`` 且已配置 stream_id 的源——「按用途标记」扩展：
  新设备接入后，在数据源页勾选「边界分析」用途即自动出现采集与菜单。
- 聚合维度：``src_ips``（攻击 IP 计数）、``actions``（契约 action 原值汇总）、
  ``ip_detail``（目标 IP / 动作桶 / 攻击分类，只给 Top 200 IP），全部取字段映射后
  的平台契约字段。``severities`` 列保留但不写（老库兼容）：severity 在真机实测
  0/20，页面已取消「严重级别分布」，继续累加只是空转。
- 增量语义同 LBA：水位 = 已合并记录最大 seen_at，每轮 [watermark-OVERLAP, now]，
  重叠窗口靠 ``event_keys`` 去重，迟到记录不丢、边界重复不重计。
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import EdgeCollectState, EdgeEventHourly
from app.services import attack_cat, ip_verdict, patrol

logger = logging.getLogger("aegis")

OVERLAP = timedelta(minutes=2)          # 两轮采集窗口重叠，兜住迟到/边界重复
FETCH_LIMIT = 5000                       # 单次拉取上限（与 LBA/巡检同口径）
FIRST_BACKFILL = timedelta(days=30)      # 首轮无水位回填范围
CATCHUP_ROUNDS = 10                      # 被截断时回溯补拉轮数
KEYS_CAP = 1000                          # 去重键封顶
IP_CAP = 500                             # 单桶 IP 明细封顶（TEXT 64KB 防撑爆）
JSON_SAFE_BYTES = 60000
# Top IP 明细（目标 IP / 动作 / 分类）的容量：只给计数最高的前 N 个 IP 记明细，
# 页面只看 Top 10，留 200 是余量；每个 IP 各维度再各自截断，避免长规则名撑爆 TEXT。
IP_DETAIL_CAP = 200
DST_CAP, CAT_CAP, RULE_CAP, DOMAIN_CAP = 5, 4, 3, 3

# 参与边界分析采集的源（purpose 含 edge）；不在此集合的源即使勾了 edge 也跳过，
# 避免零信任等已由 LBA 采集器负责的流被重复拉取。
EDGE_SOURCES = ("ips", "waf", "nta")


def _load_json(text: str | None, default: Any) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


def _fit_json(payload: Any) -> str:
    """序列化并保证不超过 TEXT 列容量；超限按半数丢明细（宁可丢明细不成非法 JSON）。"""
    def dump(obj: Any) -> str:
        return json.dumps(obj, ensure_ascii=False, default=str)

    text = dump(payload)
    if len(text.encode("utf-8")) <= JSON_SAFE_BYTES:
        return text
    trimmed = payload
    while len(text.encode("utf-8")) > JSON_SAFE_BYTES:
        if isinstance(trimmed, dict):
            trimmed = dict(list(trimmed.items())[:max(1, len(trimmed) // 2)])
        elif isinstance(trimmed, list):
            trimmed = trimmed[:max(1, len(trimmed) // 2)]
        else:
            break
        text = dump(trimmed)
    return text


def _bucket_of(seen_at: datetime) -> datetime:
    return seen_at.replace(minute=0, second=0, microsecond=0)


def _event_key(rec: dict[str, Any]) -> str:
    """事件去重键：时间+源IP+动作+级别+规则名，跨轮重复可识别。

    级别已不再采集（真机 0/20，页面取消该图），这里用 ``rec.get("severity") or
    "unknown"`` 取值——**保持与历史键完全一致的字符串**，否则升级后重叠窗口里的
    老记录会被当成新事件再计一次（2 分钟内条数虚增）。
    """
    raw = "|".join([
        str(int(rec["seen_at"].timestamp() * 1000)),
        rec["src_ip"], rec["action"], str(rec.get("severity") or "unknown"),
        str(rec.get("rule") or ""),
    ])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:32]


def action_map_of(stream: dict[str, Any]) -> dict[str, str]:
    """数据源配置 → 动作值映射（一层：``原始值 → 标准词``）。

    配置结构是 ``value_mapping = {平台字段: {原始值: 标准词}}``，动作只认
    ``action`` 这一组，**必须在这里拆掉外面那层**。整份两层结构直接递给
    ``patrol.normalize_action`` 会让 ``.get("1")`` 永远落空：映射配了也不生效，
    边界页动作三分全落「未知」，而巡检那边因为自己取了 ``.get("action")``
    又是对的——两边表现不一致，最难查的一类错。
    """
    table = (stream or {}).get("value_mapping") or {}
    if not isinstance(table, dict):
        return {}
    values = table.get("action")
    return values if isinstance(values, dict) else {}


def _norm_records(records: list[dict[str, Any]], fallback: datetime,
                  verdict_cfg: ip_verdict.IpVerdictConfig | None = None,
                  action_map: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """原始记录 → 边界分析视图：只保留聚合需要的契约字段，坏行跳过。

    ``_fetch_stream`` 已按 field_mapping 把厂商字段反写回契约字段，这里只读
    ``src_ip`` / ``dst_ip`` / ``dst_domain`` / ``action`` / ``ts`` / ``url`` /
    ``rule`` / ``threat_type``，不关心原始列名。

    IP 口径走 ``ip_verdict.display_ip``（C 方案）：配可信代理网段时用判定
    推导的真实客户端计数；没配时私网代理源标 ``proxy_ip`` 单列，不进攻击榜。

    动作在这里就折算成平台标准词（``normalize_action`` 走数据源级 value_mapping
    + 关键词兜底），因为页面要按「拦截 / 通过 / 封禁」三分；原始值仍原样留在
    ``action`` 里给动作分布图用，两者不互相覆盖。``action_map`` 必须是已经
    拆过层的「原始值 → 标准词」，见 :func:`action_map_of`。
    """
    verdict_cfg = verdict_cfg or ip_verdict.load_config()
    out: list[dict[str, Any]] = []
    for record in records:
        raw_ip = str(patrol._first(record, patrol.FIELD_ALIASES["ip"]) or "").strip()
        if not raw_ip:
            continue
        src_ip, is_proxy = ip_verdict.display_ip(record, verdict_cfg, raw_ip=raw_ip)
        if not src_ip:
            continue
        time_text = str(record.get("ts") or "") or patrol._first(
            record, patrol.FIELD_ALIASES["timestamp"])
        seen_at = patrol._parse_time(time_text, fallback)
        action = str(patrol._first(record, patrol.FIELD_ALIASES["action"]) or "").strip()[:64]
        rule = str(patrol._first(record, patrol.FIELD_ALIASES["rule"]) or "").strip()[:128]
        dst_ip = str(patrol._first(record, patrol.FIELD_ALIASES["dst_ip"]) or "").strip()[:45]
        # 目标域名：只取设备给的契约字段（含别名池），**不从 URL 派生、不猜**；
        # 没给就留空，ip_detail 里也不写这一维（页面显示空）。
        dst_domain = str(patrol._first(record, patrol.FIELD_ALIASES["domain"])
                         or "").strip().lower()[:128]
        url = str(patrol._first(record, patrol.FIELD_ALIASES["url"]) or "").strip()[:512]
        # 走别名池：设备可能叫 attack_type / attack_category / rule_category，
        # 只读 record["threat_type"] 会让这三种叫法的设备全部落「其他」。
        threat_type = str(patrol._first(record, patrol.FIELD_ALIASES["threat_type"])
                          or "").strip()[:32]
        out.append({
            "seen_at": seen_at, "src_ip": src_ip,
            "proxy_ip": src_ip if is_proxy else "",
            "action": action or "unknown",
            "rule": rule,
            "dst_ip": dst_ip,
            "dst_domain": dst_domain,
            "act": _action_bucket(patrol.normalize_action(action, action_map)),
            "cat": attack_cat.categorize(rule, threat_type, url),
        })
    return out


# 标准动作词 → 页面上的三分类（拦截 / 通过 / 封禁）。
# observe/audit 单列「仅记录」：它既不是拦住了，也不是放过去了，
# 混进「通过」会让"放行"看起来比实际更多，处置判断会错。
ACTION_BUCKETS: dict[str, str] = {
    "block": "blocked", "reject": "blocked",
    "ban": "banned",
    "pass": "passed",
    "observe": "monitored", "audit": "monitored",
}


def _action_bucket(verb: str) -> str:
    return ACTION_BUCKETS.get(str(verb or "").strip().lower(), "unknown")


def _merge_group(db: Session, source_code: str, bucket: datetime,
                 group: list[dict[str, Any]]) -> None:
    """把同一 (源, 小时桶) 的记录增量合并进一行。"""
    group.sort(key=lambda r: r["seen_at"])
    row = db.query(EdgeEventHourly).filter_by(
        source_code=source_code, bucket=bucket).first()
    if row is None:
        row = EdgeEventHourly(source_code=source_code, bucket=bucket, last_active=bucket)
        db.add(row)
        db.flush()

    keys = list(_load_json(row.event_keys, []))
    key_set = set(keys)
    src_ips = _load_json(row.src_ips, {})
    proxy_ips = _load_json(getattr(row, "proxy_ips", None), {})
    actions = _load_json(row.actions, {})
    detail = _load_json(getattr(row, "ip_detail", None), {})
    requests_delta = 0
    last_active = row.last_active

    for rec in group:
        key = rec.setdefault("_key", _event_key(rec))
        if key in key_set:
            continue
        key_set.add(key)
        keys.append(key)
        requests_delta += 1
        ip = rec["src_ip"]
        if rec.get("proxy_ip"):
            # 未配可信代理网段：私网代理源单列，绝不混进攻击 Top 榜
            proxy_ips[ip] = proxy_ips.get(ip, 0) + 1
        else:
            src_ips[ip] = src_ips.get(ip, 0) + 1
            _bump_detail(detail, ip, rec)
        actions[rec["action"]] = actions.get(rec["action"], 0) + 1
        if rec["seen_at"] > last_active:
            last_active = rec["seen_at"]

    if requests_delta == 0:
        row.last_active = max(row.last_active, last_active)
        return

    row.requests += requests_delta
    # IP 明细封顶：按计数保留 Top N（Top 攻击 IP 展示用，聚合计数不受影响）
    if len(src_ips) > IP_CAP:
        src_ips = dict(sorted(src_ips.items(), key=lambda kv: -kv[1])[:IP_CAP])
    if len(proxy_ips) > IP_CAP:
        proxy_ips = dict(sorted(proxy_ips.items(), key=lambda kv: -kv[1])[:IP_CAP])
    row.src_ips = _fit_json(src_ips)
    row.proxy_ips = _fit_json(proxy_ips)
    row.actions = _fit_json(actions)
    row.ip_detail = _fit_json(_trim_detail(detail, src_ips))
    row.event_keys = _fit_json(keys[-KEYS_CAP:])
    row.last_active = max(row.last_active, last_active)


def _bump_detail(detail: dict[str, Any], ip: str, rec: dict[str, Any]) -> None:
    """累加单个 IP 的维度计数：打哪（d 目标 IP / h 目标域名）、拦没拦住（a）、
    什么攻击（c/r）。

    只对真实攻击源调用（代理源不进攻击榜，也就不值得占空间）。
    """
    node = detail.setdefault(ip, {})
    if rec.get("dst_ip"):
        bucket = node.setdefault("d", {})
        bucket[rec["dst_ip"]] = bucket.get(rec["dst_ip"], 0) + 1
    if rec.get("dst_domain"):
        hosts = node.setdefault("h", {})
        hosts[rec["dst_domain"]] = hosts.get(rec["dst_domain"], 0) + 1
    bucket = node.setdefault("a", {})
    act = rec.get("act") or "unknown"
    bucket[act] = bucket.get(act, 0) + 1
    cat = rec.get("cat") or "other"
    cats = node.setdefault("c", {})
    cats[cat] = cats.get(cat, 0) + 1
    if rec.get("rule"):
        rules = node.setdefault("r", {})
        rules[rec["rule"]] = rules.get(rec["rule"], 0) + 1


def _trim_detail(detail: dict[str, Any], src_ips: dict[str, int]) -> dict[str, Any]:
    """把明细裁到能塞进一行 TEXT 的大小。

    顺序很重要：先按 ``src_ips``（即已裁过的真实计数）保留前 N 个 IP——保证
    留下的明细一定覆盖页面能看到的 Top 10；再裁每个 IP 的目标 IP / 目标域名 /
    类别 / 规则名，各取计数最高的几条。裁掉的只是长尾，不会让 Top 榜出现"有次数
    没明细"的空洞。
    """
    if not detail:
        return {}
    keep = sorted(src_ips.items(), key=lambda kv: -kv[1])[:IP_DETAIL_CAP]
    keep_set = {ip for ip, _ in keep}
    trimmed: dict[str, Any] = {}
    for ip in keep_set:
        node = detail.get(ip)
        if not node:
            continue
        out: dict[str, Any] = {}
        dst = node.get("d") or {}
        if dst:
            out["d"] = dict(sorted(dst.items(), key=lambda kv: -kv[1])[:DST_CAP])
        hosts = node.get("h") or {}
        if hosts:
            out["h"] = dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:DOMAIN_CAP])
        if node.get("a"):
            out["a"] = node["a"]
        cats = node.get("c") or {}
        if cats:
            out["c"] = dict(sorted(cats.items(), key=lambda kv: -kv[1])[:CAT_CAP])
        rules = node.get("r") or {}
        if rules:
            out["r"] = dict(sorted(rules.items(), key=lambda kv: -kv[1])[:RULE_CAP])
        if out:
            trimmed[ip] = out
    return trimmed


def merge_records(db: Session, source_code: str,
                  records: list[dict[str, Any]]) -> int:
    """归一记录 → 按 (源, 小时桶) 分组合并。返回合并的桶数。"""
    groups: dict[datetime, list[dict[str, Any]]] = {}
    for rec in records:
        groups.setdefault(_bucket_of(rec["seen_at"]), []).append(rec)
    for bucket, group in groups.items():
        _merge_group(db, source_code, bucket, group)
    db.flush()
    return len(groups)


def edge_streams(cfg: Any) -> list[dict[str, Any]]:
    """从巡检配置里挑出参与边界分析的源：purpose 含 edge、在 EDGE_SOURCES 内、已启用。"""
    out: list[dict[str, Any]] = []
    for stream in getattr(cfg, "streams", []) or []:
        code = str(stream.get("source_code") or "").lower()
        purposes = {str(p).lower() for p in (stream.get("purpose") or [])}
        if code in EDGE_SOURCES and "edge" in purposes and stream.get("enabled", True):
            out.append(stream)
    return out


def run_collect_one(db: Session, stream: dict[str, Any], now: datetime,
                    cfg: Any, client: Any) -> dict[str, Any]:
    """单个源的一轮增量采集：拉日志 → 合并 → 推进水位。可安全重复执行。"""
    source_code = str(stream["source_code"]).lower()
    verdict_cfg = ip_verdict.load_config(db=db)   # 一轮只加载一次；页面配置即时生效
    # 动作值映射（厂商枚举 1/3/6/8 → block/observe/ban）按数据源配置折算，
    # 页面「拦截 / 通过 / 封禁」三分全靠它；没配时走关键词兜底。
    action_map = action_map_of(stream)
    state = db.query(EdgeCollectState).filter_by(source_code=source_code).first()
    if state is None:
        state = EdgeCollectState(source_code=source_code)
        db.add(state)
        db.flush()

    start = state.watermark or (now - FIRST_BACKFILL)
    # 空配置（未绑定 stream_id）时 _fetch_stream 会返回 skipped，不推进水位即可
    fetch_start = start - OVERLAP
    end = now
    records, status = patrol._fetch_stream(
        client, stream, fetch_start, end, FETCH_LIMIT, cfg=cfg, verdict_cfg=verdict_cfg)
    if status.get("skipped"):
        _mark(db, now, source_code, "skipped", status["skipped"][:250])
        return {"source": source_code, "skipped": status["skipped"][:250]}
    if status.get("error"):
        _mark(db, now, source_code, "error", f"fetched=0 {status['error']}"[:250])
        return {"source": source_code, "error": status["error"][:250]}

    norm = _norm_records(records, end, verdict_cfg, action_map=action_map)
    buckets = merge_records(db, source_code, norm)

    # 回溯补拉：单次取数达上限被截断时，从本批最旧时间往前分页补，单轮最多 N 次
    total_fetched = len(records)
    batch = norm
    rounds = 0
    while status.get("fetched", 0) >= FETCH_LIMIT and rounds < CATCHUP_ROUNDS:
        oldest = min((r["seen_at"] for r in batch), default=None)
        if oldest is None:
            break
        cursor_end = oldest - timedelta(seconds=1)
        if cursor_end <= fetch_start:
            break
        records, status = patrol._fetch_stream(
            client, stream, fetch_start, cursor_end, FETCH_LIMIT, cfg=cfg,
            verdict_cfg=verdict_cfg)
        if status.get("error"):
            logger.warning("边界采集 %s 回溯补拉失败（第 %s 轮）：%s",
                           source_code, rounds + 1, status["error"])
            break
        batch = _norm_records(records, cursor_end, verdict_cfg, action_map=action_map)
        merge_records(db, source_code, batch)
        total_fetched += len(records)
        rounds += 1

    truncated = total_fetched >= FETCH_LIMIT
    if norm:
        newest = max(r["seen_at"] for r in norm)
        state.watermark = max(state.watermark, newest) if state.watermark else newest
    else:
        state.watermark = max(start, end - OVERLAP)
    state.last_run_at = now
    state.last_status = "ok"
    state.fetched_total += total_fetched
    state.last_message = (
        f"fetched={total_fetched} buckets={buckets} "
        f"window={_fmt(fetch_start)}~{_fmt(end)}"
        + (f" 回溯{rounds}轮" if rounds else "")
        + ("（仍有缺口，下轮继续补）" if truncated else "")
    )[:250]
    return {"source": source_code, "fetched": total_fetched, "buckets": buckets,
            "watermark": _fmt(state.watermark), "truncated": truncated}


def _fmt(value: Any) -> str:
    """展示时间转北京时间串（与 lba._fmt 同口径，避免循环依赖在此轻量实现）。"""
    from datetime import timezone, timedelta as _td
    if not isinstance(value, datetime):
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone(_td(hours=8))).strftime("%Y-%m-%d %H:%M:%S")


def _mark(db: Session, now: datetime, source_code: str, status: str, message: str) -> None:
    state = db.query(EdgeCollectState).filter_by(source_code=source_code).first()
    if state is None:
        state = EdgeCollectState(source_code=source_code)
        db.add(state)
    state.last_run_at = now
    state.last_status = status
    state.last_message = message[:250]
    db.commit()


def run_collect(db: Session, trigger: str = "cron", cfg: Any = None) -> dict[str, Any]:
    """一轮边界采集：遍历所有 edge 源逐个增量采集。可安全重复执行。"""
    now = utcnow()
    try:
        cfg = cfg or patrol.load_config(db)
    except Exception as exc:
        logger.warning("边界采集加载配置失败：%s", exc)
        return {"error": str(exc)[:250]}
    streams = edge_streams(cfg)
    if not streams:
        return {"sources": [], "skipped": "无启用「边界分析」用途的数据源"}
    client = patrol.build_client(cfg, db=db)
    results: list[dict[str, Any]] = []
    for stream in streams:
        try:
            result = run_collect_one(db, stream, now, cfg, client)
        except Exception as exc:
            logger.warning("边界采集源 %s 失败：%s", stream.get("source_code"), exc, exc_info=True)
            try:
                _mark(db, now, str(stream.get("source_code") or "unknown"), "error", str(exc)[:250])
            except Exception:
                db.rollback()
            result = {"source": stream.get("source_code"), "error": str(exc)[:250]}
        results.append(result)
    db.commit()
    return {"sources": results, "trigger": trigger,
            "ok": sum(1 for r in results if "fetched" in r),
            "errors": sum(1 for r in results if "error" in r)}


def collect_status(db: Session) -> dict[str, Any]:
    """采集器状态（诊断用）：逐源水位、最近一轮、覆盖范围。"""
    states = db.query(EdgeCollectState).order_by(EdgeCollectState.source_code).all()
    rows = db.query(EdgeEventHourly).count()
    items = [{
        "source_code": s.source_code,
        "watermark": _fmt(s.watermark),
        "last_run_at": _fmt(s.last_run_at),
        "last_status": s.last_status or "",
        "last_message": s.last_message or "",
        "fetched_total": s.fetched_total,
    } for s in states]
    return {"rows": rows, "items": items}
