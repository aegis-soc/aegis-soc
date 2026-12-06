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
- ``ineffective_count``：已封但窗口内仍在命中的 IP 数——封禁没落到真正产生日志
  的设备（封错设备 / 规则未覆盖 / 设备侧仍是观察模式），属于比"漏封"更隐蔽的缺口。
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import IocIndicator, PatrolCandidate

logger = logging.getLogger("aegis")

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


def collect(db: Session, days: int = 7) -> dict[str, Any]:
    """统计窗口内（默认 7 天）两层的封禁 IP、重合与净增量。"""
    days = max(1, min(int(days or 7), 90))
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
    seen: set[str] = set()
    for ip_value, hits, reason, created in db.execute(
        select(PatrolCandidate.ip_value, PatrolCandidate.hits,
               PatrolCandidate.decision_reason, PatrolCandidate.created_at)
        .where(
            PatrolCandidate.decision == "ban_ineffective",
            PatrolCandidate.created_at >= since,
        )
        .order_by(PatrolCandidate.created_at.desc(), PatrolCandidate.id.desc())
        .limit(2000)
    ).all():
        if ip_value in seen:
            continue
        seen.add(ip_value)
        ineffective.append({
            "ip": ip_value,
            "hits": int(hits or 0),
            "reason": reason,
            "last_seen_at": created.isoformat() + "Z" if created else None,
        })

    others = [b for k, b in buckets.items()
              if k not in FIRST_LAYER_SOURCES and k not in SECOND_LAYER_SOURCES]

    return {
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
        "ineffective_count": decisions.get("ban_ineffective", 0),
        "ineffective_ip_count": len(ineffective),
        "ineffective_ips": ineffective[:10],
        "note": "第一层=Graylog 告警通道自动封禁（IPS/WAF/ZTNA/NTA 等来源）；"
                "第二层=AI 巡检补封（PATROL）；占比以两层去重 IP 并集为分母",
    }
