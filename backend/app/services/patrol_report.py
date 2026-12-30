"""AI 巡检日报 / 周报 / 月报：按自然周期聚合巡检数据，再由 AI 给出结论与建议。

定位：日志巡检每 5 分钟一轮、候选与封禁明细都在「AI 巡检」页；日报/周报/月报
把一段时间的巡检结果收拢成一份可回看的运营报告：巡检是否正常执行（轮次/失败/
缺口）、候选与待封禁规模、判定分布、规则命中 Top、账号异常与封禁未生效，
再由 AI 从安全运营视角给出总体结论、要点与建议。

周期口径（按北京时间自然日/周/月，库内时间仍是 naive UTC）：
- ``daily``：``YYYY-MM-DD``，当日 00:00 ~ 次日 00:00（Asia/Shanghai）；
- ``weekly``：ISO 周 ``YYYY-Www``（周一 ~ 周日）；
- ``monthly``：``YYYY-MM``（自然月）。

外发边界（沿用 ``docs/ai-data-boundary.md`` 与 ``services.ai.guard``）：

- 只发聚合计数、规则 key/名称/次数与固定枚举（轮次状态、判定名），**不发**
  IP、账号、域名、URL 或日志原文；``full`` 档也不放宽——报告只需聚合数据；
- 统一经 :func:`app.services.ai.guard.send`（``purpose=patrol_report_<type>``）：
  档位闸门（``none`` 跳过、不调用）→ 出口复检 → 审计 ``ai_call_log``；
- AI 调用失败/被拦截/非 JSON 都收敛为 ``status`` 字段落库，不影响统计报告本身。

保留：日报保留最近 30 天、周报 4 份、月报 2 份（见 :func:`cleanup_reports`，
接入每日清理任务）；无需长期保存，过期直接删除。
"""
from __future__ import annotations

import json
import logging
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import PatrolCandidate, PatrolIpRound, PatrolReport, PatrolRun
from app.runtime import runtime
from app.services.ai import client as ai_client
from app.services.ai import guard as ai_guard

logger = logging.getLogger("aegis")

REPORT_TYPES = ("daily", "weekly", "monthly")

# 保留策略（份数 / 天数）：只留一个月左右历史，无需长期保存
DAILY_RETENTION_DAYS = 30
WEEKLY_RETENTION_COUNT = 4
MONTHLY_RETENTION_COUNT = 2
REPORT_RETENTION = {
    "daily": f"{DAILY_RETENTION_DAYS}d",
    "weekly": f"{WEEKLY_RETENTION_COUNT}",
    "monthly": f"{MONTHLY_RETENTION_COUNT}",
}
# 列表接口每类最多回多少份：保留期 + 1 的余量（清理任务 hourly 才跑，
# 刚生成的那份可能还没被裁掉）。统一 limit 60 会把整月日报的聚合 JSON 全带上。
REPORT_LIST_LIMIT = {
    "daily": DAILY_RETENTION_DAYS + 1,
    "weekly": WEEKLY_RETENTION_COUNT + 1,
    "monthly": MONTHLY_RETENTION_COUNT + 1,
}

# 周期按北京时间（UTC+8）切分；与 lba / 边界采集等模块展示口径一致
DISPLAY_TZ = timezone(timedelta(hours=8))

AI_MAX_RULES = 8
AI_MAX_ACCOUNT_RULES = 6
# 重点候选 IP 只给页面看，不进 AI 报文（所以名字不带 AI_ 前缀）
TOP_CANDIDATES_LIMIT = 8

PURPOSE_PREFIX = "patrol_report"

# 发给模型的字段逻辑名（写 ai_call_log.fields；只记名字不记值）
AUDIT_FIELDS = [
    "report_type", "period", "runs", "fetched", "candidates", "would_block",
    "blocked", "unique_ips", "account_findings", "ineffective_ips", "gap_runs",
    "decisions", "rules_top", "account_rules_top",
]

_RUN_STATUS_KEYS = ("total", "ok", "degraded", "failed", "skipped", "running", "other")
# 判定枚举（与 services.patrol 实际写入、patrol_ban.DECISION_LABELS 同口径）。
# AI 报文只发这些固定键，其余归入 other：未知字符串可能夹带明细，不该原样出网。
DECISION_KEYS = ("would_block", "skipped_whitelist", "skipped_existing",
                 "skipped_repeat", "ban_ineffective")
_RISK_ALIASES = {
    "high": "high", "critical": "high", "severe": "high", "高": "high", "高危": "high", "高风险": "high",
    "suspicious": "suspicious", "medium": "suspicious", "warn": "suspicious",
    "warning": "suspicious", "可疑": "suspicious", "中": "suspicious", "中危": "suspicious", "需关注": "suspicious",
    "normal": "normal", "low": "normal", "ok": "normal", "info": "normal",
    "正常": "normal", "低": "normal", "低危": "normal", "平稳": "normal",
}

_DAILY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_WEEKLY_RE = re.compile(r"^(\d{4})-[Ww](\d{1,2})$")
_MONTHLY_RE = re.compile(r"^(\d{4})-(\d{2})$")

_REPORT_LABEL = {
    "daily": "日报（一个自然日）",
    "weekly": "周报（一个自然周）",
    "monthly": "月报（一个自然月）",
}
_REPORT_TASK = {
    "daily": (
        "总结当日日志巡检的整体态势：巡检是否正常执行（轮次/失败/缺口）、候选与"
        "待封禁规模、主要命中规则、账号异常与封禁未生效是否需要优先核查；数据正常"
        "或为空也要如实说明，不要夸大。"
    ),
    "weekly": (
        "总结本周日志巡检的态势与变化线索：巡检轮次与执行情况、候选/待封禁/封禁"
        "未生效的规模、高发规则、账号异常是否持续出现；数据正常或为空也要如实说明。"
    ),
    "monthly": (
        "总结本月日志巡检的整体态势与长期关注点：巡检执行与覆盖情况、候选/封禁"
        "规模、高发规则、账号异常与封禁未生效等是否反复出现；数据正常或为空也要"
        "如实说明。"
    ),
}

_INSTRUCTION = (
    "你是 SOC 安全运营团队的日志巡检分析助手。下面是一份@@LABEL@@的**聚合统计摘要**"
    "（来自 Graylog 日志巡检的 patrol_run / patrol_candidate 汇总）：巡检轮次、"
    "抓取日志条数、候选与待封禁/实际封禁数、判定分布、规则命中 Top、账号异常、"
    "封禁未生效与巡检缺口。数据中没有任何真实 IP、账号、域名、URL 或日志原文。\n"
    "任务：@@TASK@@\n"
    "纪律：只依据给出的数字推断，不要编造数据或具体地址；AI 只解释与建议，不执行"
    "封禁、不改任何配置；不要声称已经处置。\n"
    "严格只输出一个 JSON 对象，不要 markdown 代码块，不要额外解释文字。格式：\n"
    '{"risk_level":"normal|suspicious|high",'
    '"summary":"不超过120字的总体结论",'
    '"highlights":[{"label":"不超过12字的指标名","detail":"不超过60字的解读"}],'
    '"advice":["不超过60字的处置/核查建议，最多3条"]}\n'
    "highlights 最多 4 条；没有可说的可为空数组；若本周期无巡检数据或数据为空，如实说明。"
)


def _iso_now() -> str:
    return utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_z(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else ""


def _as_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(str(value).strip()))
        except (TypeError, ValueError):
            return default


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            loaded = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return loaded if isinstance(loaded, dict) else {}
    return {}


# ---------------------------------------------------------------- 周期口径

def _local_date(moment: datetime) -> date:
    """UTC naive 时刻对应的北京时间日期。"""
    aware = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment
    return aware.astimezone(DISPLAY_TZ).date()


def _local_midnight_utc(day: date) -> datetime:
    """北京时间某日 00:00 对应的 naive UTC 时刻（库内时间口径）。"""
    local = datetime(day.year, day.month, day.day, tzinfo=DISPLAY_TZ)
    return local.astimezone(timezone.utc).replace(tzinfo=None)


def _month_start(day: date) -> date:
    return date(day.year, day.month, 1)


def _next_month_start(day: date) -> date:
    return date(day.year + 1, 1, 1) if day.month == 12 else date(day.year, day.month + 1, 1)


def _week_monday(day: date) -> date:
    return day - timedelta(days=day.weekday())


def _week_key(day: date) -> str:
    iso = day.isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def _period_result(report_type: str, key: str, start_day: date, end_day: date) -> dict[str, Any]:
    return {
        "key": key,
        "start": _local_midnight_utc(start_day),
        "end": _local_midnight_utc(end_day),
        "start_day": start_day,
        "end_day": end_day,
    }


def resolve_period(report_type: str, period_key: str) -> dict[str, Any]:
    """把周期 key 解析为北京时间自然周期的 UTC 起止（左闭右开）。

    非法 key 抛 ``ValueError``（接口转 400），不猜测。
    """
    if report_type not in REPORT_TYPES:
        raise ValueError("report_type 取值非法：daily / weekly / monthly")
    text = str(period_key or "").strip()
    if report_type == "daily":
        match = _DAILY_RE.match(text)
        if not match:
            raise ValueError("日报 period_key 格式应为 YYYY-MM-DD")
        try:
            start_day = date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError as exc:
            raise ValueError("日报 period_key 不是合法日期") from exc
        return _period_result("daily", start_day.isoformat(), start_day, start_day + timedelta(days=1))

    if report_type == "weekly":
        match = _WEEKLY_RE.match(text)
        if not match:
            raise ValueError("周报 period_key 格式应为 YYYY-Www（例如 2026-W52）")
        year, week = int(match.group(1)), int(match.group(2))
        try:
            monday = date.fromisocalendar(year, week, 1)
        except ValueError as exc:
            raise ValueError("周报 period_key 不是合法的 ISO 周") from exc
        got = monday.isocalendar()
        if got.year != year or got.week != week:
            raise ValueError("周报 period_key 不是合法的 ISO 周")
        return _period_result("weekly", f"{year}-W{week:02d}", monday, monday + timedelta(days=7))

    match = _MONTHLY_RE.match(text)
    if not match:
        raise ValueError("月报 period_key 格式应为 YYYY-MM")
    year, month = int(match.group(1)), int(match.group(2))
    if month < 1 or month > 12:
        raise ValueError("月报 period_key 月份非法")
    start_day = date(year, month, 1)
    end_day = _next_month_start(start_day)
    return _period_result("monthly", f"{year}-{month:02d}", start_day, end_day)


def previous_period(report_type: str, now: datetime | None = None) -> dict[str, Any]:
    """最近一个**已结束**的周期：昨日 / 上周 / 上月（默认报告口径）。"""
    if report_type not in REPORT_TYPES:
        raise ValueError("report_type 取值非法：daily / weekly / monthly")
    local_today = _local_date(now or utcnow())
    if report_type == "daily":
        day = local_today - timedelta(days=1)
        return resolve_period("daily", day.isoformat())
    if report_type == "weekly":
        monday = _week_monday(local_today) - timedelta(days=7)
        return resolve_period("weekly", _week_key(monday))
    last_day = _month_start(local_today) - timedelta(days=1)
    return resolve_period("monthly", f"{last_day.year}-{last_day.month:02d}")


# ---------------------------------------------------------------- 聚合统计

def _accumulate_rules(bucket: dict[str, dict[str, Any]], items: Any) -> None:
    """把每轮 summary.rules 累加到规则计数桶：key → {key, name, count}。"""
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or item.get("rule") or "").strip()[:64]
        if not key:
            continue
        count = _as_int(item.get("count"))
        if count <= 0:
            continue
        name = str(item.get("name") or key).strip()[:64]
        current = bucket.get(key)
        if current is None:
            bucket[key] = {"key": key, "name": name, "count": count}
        else:
            current["count"] += count
            if not current.get("name") or current["name"] == key:
                current["name"] = name


def _top_rules(bucket: dict[str, dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    rows = sorted(bucket.values(), key=lambda item: (-item["count"], item["key"]))
    return [dict(item) for item in rows[:limit]]


def build_stats(db: Session, start: datetime, end: datetime) -> dict[str, Any]:
    """聚合 ``[start, end)`` 内的巡检轮次与候选，返回页面与 AI 摘要共用的统计。"""
    runs = {
        "total": 0, "ok": 0, "degraded": 0, "failed": 0,
        "skipped": 0, "running": 0, "other": 0,
    }
    fetched = candidates = would_block = blocked = 0
    account_findings = gap_runs = 0
    rule_counts: dict[str, dict[str, Any]] = {}
    account_rule_counts: dict[str, dict[str, Any]] = {}

    in_period = (PatrolRun.created_at >= start, PatrolRun.created_at < end)

    # 数值与状态计数交给 SQL 聚合：月报要覆盖近 9000 轮（5 分钟一轮），
    # 逐行搬 5 个数值列既慢又占内存，这里只回几行分组结果。
    agg = (
        db.query(
            PatrolRun.status,
            func.count(PatrolRun.id),
            func.coalesce(func.sum(PatrolRun.fetched), 0),
            func.coalesce(func.sum(PatrolRun.candidate_count), 0),
            func.coalesce(func.sum(PatrolRun.would_block), 0),
            func.coalesce(func.sum(PatrolRun.blocked), 0),
        )
        .filter(*in_period)
        .group_by(PatrolRun.status)
        .all()
    )
    for status_raw, count, fetched_sum, candidate_sum, would_block_sum, blocked_sum in agg:
        status = str(status_raw or "").strip().lower() or "unknown"
        total = _as_int(count)
        runs["total"] += total
        if status in runs and status != "total":
            runs[status] += total
        else:
            runs["other"] += total
        fetched += _as_int(fetched_sum)
        candidates += _as_int(candidate_sum)
        would_block += _as_int(would_block_sum)
        blocked += _as_int(blocked_sum)

    # summary 是 JSON 大字段，只取这一列流式读：规则 Top / 账号异常 / 缺口都在里面
    stmt = select(PatrolRun.summary).where(*in_period).order_by(PatrolRun.id.asc())
    for (raw_summary,) in db.execute(stmt).yield_per(500):
        summary = _as_dict(raw_summary)
        account_findings += _as_int(summary.get("account_total"))
        coverage = summary.get("coverage")
        if isinstance(coverage, dict) and str(coverage.get("status") or "").lower() == "partial":
            gap_runs += 1
        _accumulate_rules(rule_counts, summary.get("rules"))
        _accumulate_rules(account_rule_counts, summary.get("account_rules"))

    # 候选侧：按「轮次落在周期内」关联，避免跨零点轮次的候选日期漂移。
    # 统一用 join（而不是 run_id IN 子查询）：MySQL 对 IN 子查询常退化成
    # 逐行依赖子查询，几十万候选行时明显更慢。
    joined = (
        db.query(PatrolCandidate)
        .join(PatrolRun, PatrolCandidate.run_id == PatrolRun.id)
        .filter(*in_period)
    )

    decisions: dict[str, int] = {}
    for decision, count in (
        joined.with_entities(PatrolCandidate.decision, func.count(PatrolCandidate.id))
        .group_by(PatrolCandidate.decision)
        .all()
    ):
        key = str(decision or "").strip().lower()[:24] or "unknown"
        # 原始判定经小写/截断后可能撞成同一个 key，累加而不是覆盖
        decisions[key] = decisions.get(key, 0) + _as_int(count)

    unique_ips = int(
        joined.with_entities(func.count(func.distinct(PatrolCandidate.ip_value)))
        .scalar() or 0
    )
    ineffective_ips = int(
        joined.with_entities(func.count(func.distinct(PatrolCandidate.ip_value)))
        .filter(PatrolCandidate.decision == "ban_ineffective")
        .scalar() or 0
    )

    # 重点候选 IP 的「命中数」口径（修复跨轮重复求和导致的虚增）：
    # 候选行的 hits 有两种含义——
    #   · 单窗候选（history.from_history 非 true）：本轮新增区间计数，可跨轮相加；
    #   · 跨窗补建候选（from_history=true）：存的是「近 1h 滚动累计」，只要达标每轮
    #     都补建一次，直接 SUM 会把同一条日志按轮重复累加（曾出现 391 → 4692）。
    # 因此优先用留痕表 patrol_ip_round 的「新增区间」计数（相邻轮首尾相接、不重叠，
    # 正是为跨窗 SUM 设计的口径）；留痕只保留约 2 天，覆盖不了周报/月报整段时，
    # 退回「只累加单窗候选 hits」——宁可少算慢速 IP 的低于阈值轮，也不重复计数。
    span_days = max(1, int((end - start).total_seconds() // 86400))
    keep_days = int(runtime.patrol_round_retention_days or 0)
    ledger_covers = keep_days == 0 or keep_days >= span_days
    ledger_hits: dict[str, int] = {}
    if ledger_covers:
        ledger_hits = {
            str(ip): int(total or 0)
            for ip, total in (
                db.query(PatrolIpRound.ip_value, func.sum(PatrolIpRound.hits))
                .join(PatrolRun, PatrolIpRound.run_id == PatrolRun.id)
                .filter(*in_period)
                .group_by(PatrolIpRound.ip_value)
                .all()
            )
        }

    # 单窗候选 hits 之和（排除补建候选的滚动累计）：留痕缺席时的兜底口径，
    # 也用于留痕未覆盖到的 IP（如仅有低于 LEDGER_MIN_HITS 的单窗高危机）。
    is_rebuilt = PatrolCandidate.history["from_history"].as_boolean().is_(True)
    top_rows = (
        joined.with_entities(
            PatrolCandidate.ip_value,
            func.sum(case((is_rebuilt, 0), else_=PatrolCandidate.hits)).label("hits"),
            func.max(PatrolCandidate.severity).label("severity"),
            func.count(PatrolCandidate.id).label("rounds"),
        )
        .group_by(PatrolCandidate.ip_value)
        .all()
    )
    ranked = []
    for row in top_rows:
        ip = str(row.ip_value or "")[:64]
        if not ip:
            continue
        genuine = _as_int(row.hits)
        # 留痕覆盖该 IP 就用留痕的真实新增计数；否则用单窗候选之和兜底
        hits = (ledger_hits.get(ip) or genuine) if ledger_covers else genuine
        ranked.append({
            "ip": ip,
            "hits": int(hits),
            "severity": _as_int(row.severity),
            "rounds": _as_int(row.rounds),
        })
    ranked.sort(key=lambda x: (-x["severity"], -x["hits"], x["ip"]))
    top_candidates = ranked[:TOP_CANDIDATES_LIMIT]

    return {
        "runs": runs,
        "fetched": int(fetched),
        "candidates": int(candidates),
        "would_block": int(would_block),
        "blocked": int(blocked),
        "unique_ips": unique_ips,
        "account_findings": int(account_findings),
        "ineffective_ips": ineffective_ips,
        "gap_runs": int(gap_runs),
        "decisions": decisions,
        "rules": _top_rules(rule_counts, 10),
        "account_rules": _top_rules(account_rule_counts, 10),
        "top_candidates": top_candidates,
    }


# ---------------------------------------------------------------- AI 总结

def _rule_list(items: Any, limit: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return out
    for item in items[:limit]:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or item.get("rule") or "").strip()[:64]
        name = str(item.get("name") or key).strip()[:64]
        if not key and not name:
            continue
        out.append({"rule": key, "name": name, "count": _as_int(item.get("count"))})
    return out


def build_payload(report_type: str, period_key: str,
                  stats: dict[str, Any]) -> dict[str, Any]:
    """构造待发给模型的脱敏聚合摘要（公开给测试只读使用）。

    只发聚合计数与固定枚举；不含 IP（包括 top_candidates）、账号、规则白名单、
    错误原文或任何明细。``full`` 档也不放宽。
    """
    data = stats if isinstance(stats, dict) else {}
    runs_raw = data.get("runs") if isinstance(data.get("runs"), dict) else {}
    runs = {key: _as_int(runs_raw.get(key)) for key in _RUN_STATUS_KEYS}

    decisions: dict[str, int] = {}
    raw_decisions = data.get("decisions")
    if isinstance(raw_decisions, dict):
        for key, value in sorted(raw_decisions.items()):
            name = str(key or "").strip().lower()[:24]
            count = _as_int(value)
            if not name or count <= 0:
                continue
            # 只发已知判定枚举；未知键归入 other——脏值可能夹带明细，不该原样出网
            bucket = name if name in DECISION_KEYS else "other"
            decisions[bucket] = decisions.get(bucket, 0) + count

    return {
        "report_type": report_type,
        "period": period_key,
        "runs": runs,
        "fetched": _as_int(data.get("fetched")),
        "candidates": _as_int(data.get("candidates")),
        "would_block": _as_int(data.get("would_block")),
        "blocked": _as_int(data.get("blocked")),
        "unique_ips": _as_int(data.get("unique_ips")),
        "account_findings": _as_int(data.get("account_findings")),
        "ineffective_ips": _as_int(data.get("ineffective_ips")),
        "gap_runs": _as_int(data.get("gap_runs")),
        "decisions": decisions,
        "rules_top": _rule_list(data.get("rules"), AI_MAX_RULES),
        "account_rules_top": _rule_list(data.get("account_rules"), AI_MAX_ACCOUNT_RULES),
    }


def instruction_for(report_type: str) -> str:
    # 不能用 str.format：指令里的 JSON 示例自带花括号，会当成占位符报 KeyError
    return _INSTRUCTION.replace(
        "@@LABEL@@", _REPORT_LABEL.get(report_type, "报告")
    ).replace("@@TASK@@", _REPORT_TASK.get(report_type, ""))


def _parse_ai_reply(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        raise ValueError("模型返回为空")
    body = raw
    fenced = re.search(r"```(?:json)?\s*(.*?)```", body, re.S | re.I)
    if fenced:
        body = fenced.group(1).strip()
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("回复里没有 JSON 对象")
    obj = json.loads(body[start:end + 1])
    if not isinstance(obj, dict):
        raise ValueError("回复不是 JSON 对象")

    risk = str(obj.get("risk_level") or obj.get("risk") or "").strip().lower()
    risk_level = _RISK_ALIASES.get(risk, "unknown")
    summary = str(obj.get("summary") or obj.get("conclusion") or "").strip()[:400]

    highlights: list[dict[str, str]] = []
    raw_highlights = obj.get("highlights") or obj.get("findings") or []
    if isinstance(raw_highlights, list):
        for item in raw_highlights[:4]:
            if isinstance(item, dict):
                label = str(item.get("label") or item.get("name") or "").strip()[:40]
                detail = str(item.get("detail") or item.get("reason")
                             or item.get("desc") or "").strip()[:200]
                if label or detail:
                    highlights.append({"label": label, "detail": detail})
            elif str(item or "").strip():
                highlights.append({"label": "", "detail": str(item).strip()[:200]})

    advice_raw = obj.get("advice") or obj.get("suggestions") or []
    if isinstance(advice_raw, str):
        advice_raw = [advice_raw]
    advice: list[str] = []
    if isinstance(advice_raw, list):
        for item in advice_raw[:4]:
            text_item = str(item or "").strip()[:200]
            if text_item:
                advice.append(text_item)

    if not (summary or highlights or advice):
        raise ValueError("JSON 缺少 summary / highlights / advice")
    return {"risk_level": risk_level, "summary": summary,
            "highlights": highlights, "advice": advice}


def _base_analysis(purpose: str, level: str, model: str) -> dict[str, Any]:
    return {
        "level": level, "model": model, "purpose": purpose,
        "created_at": _iso_now(),
    }


def _skipped(reason: str, purpose: str, level: str, model: str) -> dict[str, Any]:
    return {
        "status": "skipped", "reason": reason, "error": reason,
        **_base_analysis(purpose, level, model),
    }


def analyze(db: Session, report_type: str, period_key: str,
            stats: dict[str, Any]) -> dict[str, Any]:
    """对一份报告统计做一次 AI 总结；不抛业务异常，失败/跳过都落成 status。"""
    purpose = f"{PURPOSE_PREFIX}_{report_type}"
    level = ai_guard.current_level()
    model = ai_client.model_name() if ai_client.configured() else ""
    if not ai_client.configured():
        return _skipped("未配置 AI 接入：到「AI 接入」页填写接口地址与 API Key",
                        purpose, level, model)
    if level == "none":
        return _skipped("AI 外发档位为「不外发」：到「AI 接入」页调整档位后再试",
                        purpose, level, model)

    payload = build_payload(report_type, period_key, stats)
    try:
        reply = ai_guard.send(
            db=db, purpose=purpose, instruction=instruction_for(report_type),
            payload=payload, fields=list(AUDIT_FIELDS), redactions=0, timeout=30,
        )
    except Exception as exc:  # noqa: BLE001 - AI 总结不能反噬报告本身
        logger.warning("巡检报告 AI 总结调用异常（%s %s）：%s", report_type, period_key, exc)
        return {
            "status": "failed", "error": f"AI 调用异常：{exc}"[:300],
            **_base_analysis(purpose, level, model),
        }

    if not reply.ok:
        logger.info("巡检报告 AI 总结未产出（%s %s）：status=%s reason=%s",
                    report_type, period_key, reply.status, reply.reason)
        return {
            "status": reply.status, "error": (reply.reason or "")[:300],
            **_base_analysis(purpose, level, model),
        }

    base = {"status": "ok", **_base_analysis(purpose, level, model)}
    try:
        parsed = _parse_ai_reply(reply.text or "")
    except Exception as exc:  # noqa: BLE001 - 保留原文供人工判读
        logger.info("巡检报告 AI 总结解析失败（%s %s）：%s", report_type, period_key, exc)
        return {
            **base, "parsed": False,
            "error": f"模型回复不是约定的 JSON：{exc}"[:200],
            "text": (reply.text or "")[:4000],
        }
    parsed.update(base, parsed=True)
    return parsed


# ---------------------------------------------------------------- 生成与保留

def _empty_analysis(report_type: str) -> dict[str, Any]:
    reason = "本周期没有巡检数据，未调用 AI"
    return {
        "status": "skipped", "reason": reason, "error": reason,
        "level": ai_guard.current_level(), "model": "",
        "purpose": f"{PURPOSE_PREFIX}_{report_type}", "created_at": _iso_now(),
    }


def _apply_report(row: PatrolReport, period: dict[str, Any], stats: dict[str, Any],
                  analysis: dict[str, Any], operator: str) -> None:
    row.period_start = period["start"]
    row.period_end = period["end"]
    row.status = "ok" if stats["runs"]["total"] > 0 else "empty"
    row.stats = stats
    row.ai_analysis = analysis
    row.generated_by = operator
    row.generated_at = utcnow()


def _ai_completed(analysis: Any) -> bool:
    """AI 是否真给出了结论。skipped / failed / blocked 都不算——那时报告只有
    统计没有研判，下次定时（或补跑）应该再试一次，而不是被幂等挡在门外。"""
    return isinstance(analysis, dict) and analysis.get("status") == "ok"


def generate(db: Session, report_type: str = "daily", period_key: str | None = None,
             *, force: bool = True, operator: str = "system",
             now: datetime | None = None) -> PatrolReport:
    """生成或刷新一份报告。

    - ``period_key`` 缺省 → 最近一个已结束周期（昨日/上周/上月，以 ``now`` 为准）；
    - 已存在且 ``force=False`` 且 AI 已出结论 → 原样返回（定时任务幂等，不重复调模型）；
      AI 当时被跳过/失败/拦截的报告不算完成，下次定时会补算；
    - 无巡检数据时仍落库空报告，但不调用 AI（省 token）；
    - 未结束（含未来）的周期直接拒绝：半截周报落库带上 AI 结果后，定时任务
      在周期结束后会按「已有结果不重复调模型」跳过，最终周报永远停在三天的数。
    """
    if report_type not in REPORT_TYPES:
        raise ValueError("report_type 取值非法：daily / weekly / monthly")
    moment = now or utcnow()
    period = (resolve_period(report_type, period_key) if period_key
              else previous_period(report_type, moment))
    if period["end"] > moment:
        raise ValueError("该周期尚未结束，只能生成已结束周期的报告")
    key = period["key"]
    existing = (
        db.query(PatrolReport)
        .filter(PatrolReport.report_type == report_type,
                PatrolReport.period_key == key)
        .first()
    )
    if existing is not None and not force and _ai_completed(existing.ai_analysis):
        return existing

    stats = build_stats(db, period["start"], period["end"])
    stats["period"] = {
        "key": key,
        "start": _iso_z(period["start"]),
        "end": _iso_z(period["end"]),
        "start_day": period["start_day"].isoformat(),
        "end_day": (period["end_day"] - timedelta(days=1)).isoformat(),
    }
    if stats["runs"]["total"] == 0 and stats["candidates"] == 0:
        analysis = _empty_analysis(report_type)
    else:
        analysis = analyze(db, report_type, key, stats)

    created = existing is None
    row = existing or PatrolReport(report_type=report_type, period_key=key)
    if created:
        db.add(row)
    _apply_report(row, period, stats, analysis, operator)
    try:
        db.flush()
    except IntegrityError:
        # 并发（页面连点 / 与定时任务撞车）下另一请求刚插了同一周期：改为更新那一行。
        # 用 first 而不是 one：对方若随后回滚，这里查不到行，重新插一份即可，
        # 不该让 NoResultFound 冒到接口层变成 500。
        if not created:
            raise
        db.rollback()
        row = (
            db.query(PatrolReport)
            .filter(PatrolReport.report_type == report_type,
                    PatrolReport.period_key == key)
            .first()
        )
        if row is None:
            row = PatrolReport(report_type=report_type, period_key=key)
            db.add(row)
        _apply_report(row, period, stats, analysis, operator)
        db.flush()
    return row


def cleanup_reports(db: Session, now: datetime | None = None) -> dict[str, int]:
    """按保留策略清理过期报告：日报 30 天、周报 4 份、月报 2 份。"""
    moment = now or utcnow()
    deleted = {"daily": 0, "weekly": 0, "monthly": 0}

    cutoff = moment - timedelta(days=DAILY_RETENTION_DAYS)
    deleted["daily"] = int(
        db.query(PatrolReport)
        .filter(PatrolReport.report_type == "daily", PatrolReport.period_end < cutoff)
        .delete(synchronize_session=False) or 0
    )
    for report_type, keep in (("weekly", WEEKLY_RETENTION_COUNT),
                              ("monthly", MONTHLY_RETENTION_COUNT)):
        stale_ids = [
            row[0]
            for row in db.query(PatrolReport.id)
            .filter(PatrolReport.report_type == report_type)
            .order_by(PatrolReport.period_start.desc())
            .offset(keep)
            .all()
        ]
        if stale_ids:
            deleted[report_type] = int(
                db.query(PatrolReport)
                .filter(PatrolReport.id.in_(stale_ids))
                .delete(synchronize_session=False) or 0
            )
    db.commit()
    if any(deleted.values()):
        logger.info("巡检报告清理完成：daily=%s weekly=%s monthly=%s",
                    deleted["daily"], deleted["weekly"], deleted["monthly"])
    return deleted


def generate_due(db: Session, now: datetime | None = None,
                 operator: str = "celery") -> dict[str, Any]:
    """每日定时入口：生成昨日日报；昨日为周日/月末时补上周报/月报；清理过期报告。

    每份报告单独提交、单独兜底：某一份失败只记 ``failed``，不会回滚已生成的
    其它报告，也不会让整次定时任务失败重跑。
    """
    moment = now or utcnow()
    generated: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    def _run_one(report_type: str) -> None:
        try:
            row = generate(db, report_type, force=False, operator=operator, now=moment)
            db.commit()
            generated.append({"report_type": report_type, "period_key": row.period_key,
                              "status": row.status})
        except Exception as exc:  # noqa: BLE001 - 一份失败不拖累其它报告
            db.rollback()
            failed.append({"report_type": report_type, "error": str(exc)[:200]})
            logger.warning("巡检报告生成失败（%s）：%s", report_type, exc)

    _run_one("daily")
    yesterday = _local_date(moment) - timedelta(days=1)
    if yesterday.weekday() == 6:          # 周日 → 上周周报
        _run_one("weekly")
    if (yesterday + timedelta(days=1)).month != yesterday.month:  # 月末 → 上月月报
        _run_one("monthly")

    deleted: dict[str, int] = {"daily": 0, "weekly": 0, "monthly": 0}
    try:
        deleted = cleanup_reports(db, moment)
    except Exception as exc:  # noqa: BLE001 - 清理失败不影响已生成的报告
        db.rollback()
        failed.append({"report_type": "cleanup", "error": str(exc)[:200]})
        logger.warning("巡检报告清理失败：%s", exc)
    return {"generated": generated, "failed": failed, "deleted": deleted}
