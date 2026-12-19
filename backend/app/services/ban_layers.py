"""封禁分层账本：第一层 Graylog 告警自动封禁 vs 第二层 AI 巡检补封。

平台的封禁来自两条完全不同的通道，账必须分开算，否则「巡检到底有没有用」永远
说不清：

* **第一层**（实时）：IPS / WAF / 态势感知等日志进 Graylog，alert 规则命中特征
  明显的黑名单 IP 后推送到本系统，立即入库并下发。它的来源分类会是具体设备类型
  （``IPS`` / ``WAF`` / ``ZTNA`` / ``NTA`` ...），只有拿不到设备信息时才落到
  ``GRAYLOG``，所以第一层要按"来源集合"归集，不能只看 ``GRAYLOG``。
* **第二层**（窗口批量）：AI 巡检读同一批日志，过滤掉第一层已封的，再按规则
  组合与 IP 真伪研判找出还值得封的，来源记为 ``PATROL``。

两个关键指标：

- ``second_layer_unique_ips``：第一层没封、由巡检补上的 IP 数——这就是第二层的
  净增量，也是检测率从 70% 往上抬的那部分；
- ``ineffective_count``：已封但**封禁下发后**窗口内仍在命中的 IP 数——封禁没落到
  真正产生日志的设备（封错设备 / 规则未覆盖 / 设备侧仍是观察模式），属于比"漏封"
  更隐蔽的缺口。封前记录（告警先到、封禁后到）不算。
"""
from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.cache import cache
from app.database import utcnow
from app.models import IocIndicator, PatrolCandidate
from app.services.patrol import SOURCE_LABELS

logger = logging.getLogger("aegis")

# 分层账本是只读聚合：巡检页、首页、分层接口会重复调用（间隔几秒内）。
# 结果在 Redis 缓存 30s，避免同一窗口的一次性全量统计反复压 MySQL；
# 新封禁/新巡检最多晚 30s 反映到账本上（页面有手动刷新/重进页面自然更新）。
CACHE_TTL = 30
CACHE_PREFIX = "ban_layers:collect:"


def invalidate() -> None:
    """清掉分层账本缓存（写黑名单后可调用立即失效，不删也无妨：30s TTL）。"""
    cache.delete_prefix("ban_layers:")


def _iso(value: Any) -> str | None:
    return value.isoformat() + "Z" if value else None


# 第一层：Graylog 告警通道自动封禁的全部来源分类（与 alert_parser.SOURCE_PATTERNS 对齐）
FIRST_LAYER_SOURCES: tuple[str, ...] = (
    "GRAYLOG", "IPS", "WAF", "ZTNA", "TI", "AV", "NTA", "FW",
)
# 第二层：AI 巡检补封
SECOND_LAYER_SOURCES: tuple[str, ...] = ("PATROL",)


def _pct(part: int, whole: int) -> float:
    return round(part / whole, 3) if whole else 0.0


def _union(ips_by_source: dict[str, set[str]], sources: list[str]) -> set[str]:
    total: set[str] = set()
    for source in sources:
        total |= ips_by_source.get(source, set())
    return total


def collect(db: Session, days: int = 7, *, refresh: bool = False) -> dict[str, Any]:
    """统计窗口内（默认 7 天）两层的封禁 IP、重合与净增量。

    结果缓存 30s（``refresh=True`` 跳过缓存重算）；测试/诊断可显式刷新。
    """
    days = max(1, min(int(days or 7), 90))
    # 注意别叫 key：下面聚合循环里的局部变量 key 会把它覆盖掉（缓存写到错键）
    cache_key = f"{CACHE_PREFIX}{days}"
    if not refresh:
        cached = cache.get(cache_key)
        if cached:
            try:
                return json.loads(cached)
            except (ValueError, TypeError):
                cache.delete(cache_key)
    since = utcnow() - timedelta(days=days)

    rows = db.execute(
        select(IocIndicator.normalized_value, IocIndicator.source_type, IocIndicator.status)
        .where(IocIndicator.ioc_type == "IP", IocIndicator.created_at >= since)
    ).all()

    buckets: dict[str, dict[str, Any]] = {}
    ips_by_source: dict[str, set[str]] = {}
    for value, source, status in rows:
        key = (source or "UNKNOWN").upper()
        item = buckets.setdefault(key, {"source": key, "records": 0, "active": 0, "ips": 0})
        item["records"] += 1
        if status == "active":
            item["active"] += 1
        ips_by_source.setdefault(key, set()).add(value)
    for key, ips in ips_by_source.items():
        buckets[key]["ips"] = len(ips)

    first_sources = [s for s in FIRST_LAYER_SOURCES if s in ips_by_source]
    second_sources = [s for s in SECOND_LAYER_SOURCES if s in ips_by_source]
    first_ips = _union(ips_by_source, first_sources)
    second_ips = _union(ips_by_source, second_sources)
    overlap = first_ips & second_ips
    second_unique = second_ips - first_ips
    union = first_ips | second_ips

    def layer_payload(sources: list[str], ips: set[str]) -> dict[str, Any]:
        return {
            "sources": sources,
            "records": sum(buckets[s]["records"] for s in sources),
            "active": sum(buckets[s]["active"] for s in sources),
            "ips": len(ips),
        }

    decision_rows = db.execute(
        select(PatrolCandidate.decision, func.count())
        .where(PatrolCandidate.created_at >= since)
        .group_by(PatrolCandidate.decision)
    ).all()
    decisions = {str(key): int(count) for key, count in decision_rows}

    ineffective: list[dict[str, Any]] = []
    by_ip: dict[str, dict[str, Any]] = {}
    for (ip_value, hits, reason, created, first_seen, last_seen,
         cand_banned_at, cand_banned_source, after_ban_hits,
         after_ban_first, after_ban_last) in db.execute(
        select(PatrolCandidate.ip_value, PatrolCandidate.hits,
               PatrolCandidate.decision_reason, PatrolCandidate.created_at,
               PatrolCandidate.first_seen, PatrolCandidate.last_seen,
               PatrolCandidate.banned_at, PatrolCandidate.banned_source,
               PatrolCandidate.after_ban_hits,
               PatrolCandidate.after_ban_first_seen,
               PatrolCandidate.after_ban_last_seen)
        .where(
            PatrolCandidate.decision == "ban_ineffective",
            PatrolCandidate.created_at >= since,
        )
        .order_by(PatrolCandidate.created_at.desc(), PatrolCandidate.id.desc())
        .limit(2000)
    ).all():
        # 新逻辑落库的行带封后命中数/封后首末时间（按 banned_at 切分过）；
        # 旧行这些列为空，只能按整轮 first/last 兜底，后面再过滤不可证实的。
        is_new = after_ban_hits is not None or cand_banned_at is not None
        eff_hits = int(after_ban_hits) if after_ban_hits is not None else int(hits or 0)
        eff_first = after_ban_first if after_ban_first is not None else first_seen
        eff_last = after_ban_last if after_ban_last is not None else last_seen
        item = by_ip.get(ip_value)
        if item is None:
            # 同一 IP 可能连续多轮被判「已封仍命中」：首行为最新一轮（desc 排序），
            # 明细按 IP 去重，但轮数/累计命中要累加——只报最后一次会低估持续性。
            item = {
                "ip": ip_value,
                "hits": eff_hits,                # 最新一轮的封后命中数
                "hits_total": 0,                 # 窗口期内累计封后命中
                "rounds": 0,                     # 被判「未生效」的轮数
                "reason": reason,
                "round_at": _iso(created),       # 最近一次判定时间
                "first_seen": None,              # 封禁后最早再出现
                "last_seen": None,               # 最近一次再出现
                "_first": None,
                "_last": None,
                "_ban_at": cand_banned_at,
                "_ban_source": (str(cand_banned_source).upper()
                                if cand_banned_source else None),
                "_legacy": not is_new,
            }
            by_ip[ip_value] = item
            ineffective.append(item)
        if is_new:
            item["_legacy"] = False
        if cand_banned_at is not None and item["_ban_at"] is None:
            item["_ban_at"] = cand_banned_at
        if cand_banned_source and not item["_ban_source"]:
            item["_ban_source"] = str(cand_banned_source).upper()
        item["rounds"] += 1
        item["hits_total"] += eff_hits
        if eff_first is not None and (item["_first"] is None or eff_first < item["_first"]):
            item["_first"] = eff_first
        if eff_last is not None and (item["_last"] is None or eff_last > item["_last"]):
            item["_last"] = eff_last

    # 封禁提交时间：同值不合并的流水表里取最近一条，说明「最后一次是什么时候
    # 下发的」；展示上界用于和 first_seen 对比，判断到底是不是封了还在打。
    # 不限定 active：7/30 天窗口里封禁可能已到期，复盘仍需要看到当时的提交时间
    # （排序把 active 排前面，有生效记录时优先用它）。
    #
    # 同时统计每个 IP 在黑名单里的**记录条数**：巡检的 hits 是「日志命中条数」，
    # 与黑名单列表的「记录条数」不是一个维度，不一起给出来，用户会拿 3 次命中
    # 去对 1 条记录，以为系统算错了。
    ban_map: dict[str, tuple[str | None, Any]] = {}
    ban_records: dict[str, int] = {}
    ban_active_records: dict[str, int] = {}
    if by_ip:
        for value, source, created, status in db.execute(
            select(IocIndicator.normalized_value, IocIndicator.source_type,
                   IocIndicator.created_at, IocIndicator.status)
            .where(
                IocIndicator.ioc_type == "IP",
                IocIndicator.normalized_value.in_(list(by_ip)),
            )
            .order_by(
                case((IocIndicator.status == "active", 0), else_=1),
                IocIndicator.created_at.desc(), IocIndicator.id.desc(),
            )
        ).all():
            ban_map.setdefault(value, (source, created))
            ban_records[value] = ban_records.get(value, 0) + 1
            if status == "active":
                ban_active_records[value] = ban_active_records.get(value, 0) + 1

    visible: list[dict[str, Any]] = []
    for item in ineffective:
        ban_source, fallback_ban_at = ban_map.get(item["ip"], (None, None))
        ban_at = item.pop("_ban_at") or fallback_ban_at
        stored_source = item.pop("_ban_source")
        legacy = item.pop("_legacy", True)
        # 旧口径落库的行没有逐条时间，无法复核「封后命中 ≥ 阈值」；只有整轮
        # 日志都晚于封禁时间（first_seen > ban_at）才能确定是封后再次命中。
        # 封前记录或封前/封后混合的旧行不再报未生效（新行已按 banned_at 切分）。
        if legacy and ban_at is not None:
            if item["_first"] is not None and item["_first"] <= ban_at:
                continue
            if item["_last"] is not None and item["_last"] <= ban_at:
                continue
        ban_source = stored_source or ((str(ban_source).upper()) if ban_source else None)
        item["first_seen"] = _iso(item["_first"])
        item["last_seen"] = _iso(item["_last"])
        item["ban_at"] = _iso(ban_at)
        item["ban_source"] = ban_source
        item["ban_source_label"] = (
            SOURCE_LABELS.get(ban_source, ban_source) if ban_source else None
        )
        # 黑名单记录条数（含已到期/被拦截），与黑名单列表逐条对得上
        item["ban_records"] = ban_records.get(item["ip"], 0)
        item["ban_active_records"] = ban_active_records.get(item["ip"], 0)
        # 差值用秒：5 分钟一轮的窗口里，"封后 40 秒又出现"和"封前 8 秒"都真实
        # 存在，只给分钟会被四舍五入成 0，看起来像同一时刻。
        seconds = (
            int((item["_first"] - ban_at).total_seconds())
            if item["_first"] is not None and ban_at is not None else None
        )
        item["after_ban_seconds"] = seconds
        item["after_ban_minutes"] = round(seconds / 60) if seconds is not None else None
        # 展示文本重建，不用库里存的旧 reason：旧文本里是 UTC 钟面（如 22:25），
        # 与独立列（前端转本地后 06:25）并排出现会被当成数据错误。时间交给列。
        if item["ban_source_label"]:
            item["reason"] = (
                f"已由{item['ban_source_label']}封禁，"
                f"封后仍命中 {item['hits']} 次：封禁未生效"
            )
        item.pop("_first", None)
        item.pop("_last", None)
        visible.append(item)
    ineffective = visible

    others = [b for k, b in buckets.items()
              if k not in FIRST_LAYER_SOURCES and k not in SECOND_LAYER_SOURCES]

    payload = {
        "window_days": days,
        "since": since.isoformat() + "Z",
        "first_layer": layer_payload(first_sources, first_ips),
        "second_layer": layer_payload(second_sources, second_ips),
        "first_layer_only_ips": len(first_ips - second_ips),
        "overlap_ips": len(overlap),
        "second_layer_unique_ips": len(second_unique),
        "union_ips": len(union),
        "second_layer_share": _pct(len(second_ips), len(union)),
        "second_layer_increment_share": _pct(len(second_unique), len(union)),
        "other_sources": sorted(others, key=lambda b: -b["records"]),
        "decisions": decisions,
        # 只统计实际展示的「封后仍命中」记录（旧口径混入的封前记录不再计入）
        "ineffective_count": sum(item["rounds"] for item in ineffective),
        "ineffective_ip_count": len(ineffective),
        "ineffective_ips": ineffective[:50],
        "note": "第一层=Graylog 告警通道自动封禁（IPS/WAF/ZTNA/NTA 等来源）；"
                "第二层=AI 巡检补封（PATROL）；占比以两层去重 IP 并集为分母",
    }
    try:
        cache.set(cache_key, json.dumps(payload, ensure_ascii=False, default=str),
                  ex=CACHE_TTL)
    except Exception:
        logger.warning("分层账本缓存写入失败", exc_info=True)
    return payload
