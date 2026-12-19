"""边界安全产品分析（IPS/WAF/NTA）：只读 edge_event_hourly 的统计报表。

口径（2026-12-03 用户确认）：
- 四个窗口 1h/24h/7d/30d 全部只读本地预聚合，不打 Graylog（秒开、不 timeout）；
- 表空/采集器未跑 → source=store_empty，前端提示「数据生成中」；
- 统计维度：攻击源 IP 数、action 原值分类汇总、请求总量、按小时趋势、
  Top 攻击 IP（带目标 IP / 目标域名 / 动作三分 / 攻击分类，可一键加黑）。
- 不出「严重级别分布」：severity 在 IPS/WAF 真机实测 0/20（占位符 ``-``），
  字段本身不是契约必填，画出来的图永远是空的或全是 unknown，只会误导。
  级别该由设备自己表达，平台不猜（2026-12-12 用户决定）。
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.common import BizError
from app.database import utcnow
from app.models import EdgeCollectState, EdgeEventHourly
from app.services import lba

logger = logging.getLogger("aegis")

# 与 LBA 共用窗口定义与缓存工具，保证四个窗口口径一致
RANGE_WINDOWS = lba.RANGE_WINDOWS
CACHE_TTL = lba.CACHE_TTL_OVERVIEW
TOP_IP_LIMIT = 10
TREND_MAX = 60                      # 趋势最多 60 个小时点（30d 下采样）


def _load_json(text: str | None, default: Any) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


def _range_of(range_key: str | None) -> str:
    key = (range_key or "24h").strip().lower()
    if key not in RANGE_WINDOWS:
        raise BizError(f"range 需为 {'/'.join(RANGE_WINDOWS)}", 400, 400)
    return key


# 动作桶的固定展示顺序：先「已处置」，再「未处置」，最后「判不出来」。
# 这个顺序本身就是提示——运营扫一眼就知道该看哪一行。
ACTION_ORDER: tuple[str, ...] = ("banned", "blocked", "monitored", "passed", "unknown")


def _attach_detail(items: list[dict[str, Any]], rows: list[Any]) -> None:
    """给 Top IP 补上「打哪（目标 IP / 目标域名）/ 拦没拦住 / 什么攻击」三个维度。

    只为榜单里的 IP 合并明细，其余整片丢掉——30 天窗口下每个小时桶最多几百个
    IP，全量合并会把一次读数拖成秒级。明细是采集时按桶裁过的（见
    ``edge_collector._trim_detail``），留着的一定包含 Top 10。

    缺明细（老数据、采集未升级、该 IP 只在代理桶里）时字段为空列表，
    页面显示「—」，**不用次数冒充**：次数是总量，明细是可见部分，混着写会
    让人以为「300 次里只有 40 次打 10.0.0.5」是事实。
    """
    if not items or not rows:
        return
    wanted = [item["ip"] for item in items]
    acc: dict[str, dict[str, dict[str, int]]] = {
        ip: {"d": {}, "h": {}, "a": {}, "c": {}, "r": {}} for ip in wanted}
    for row in rows:
        detail = _load_json(getattr(row, "ip_detail", None), {})
        if not detail:
            continue
        for ip in wanted:
            node = detail.get(ip)
            if not node:
                continue
            for key in ("d", "h", "a", "c", "r"):
                for name, cnt in (node.get(key) or {}).items():
                    bucket = acc[ip][key]
                    bucket[str(name)] = bucket.get(str(name), 0) + int(cnt)

    for item in items:
        node = acc[item["ip"]]
        item["dst_ips"] = [
            {"ip": k, "count": v}
            for k, v in sorted(node["d"].items(), key=lambda kv: -kv[1])[:3]]
        # 目标域名与目标 IP 同口径：设备没给就空列表（老数据同理），不拿 URL 或次数冒充
        item["dst_domains"] = [
            {"domain": k, "count": v}
            for k, v in sorted(node["h"].items(), key=lambda kv: -kv[1])[:3]]
        item["actions"] = {k: node["a"][k] for k in ACTION_ORDER if node["a"].get(k)}
        item["categories"] = [
            {"key": k, "count": v}
            for k, v in sorted(node["c"].items(), key=lambda kv: -kv[1])]
        item["rules"] = [
            {"name": k, "count": v}
            for k, v in sorted(node["r"].items(), key=lambda kv: -kv[1])[:2]]


def _source_of(db: Session, source_code: str) -> dict[str, Any]:
    """数据源状态：逐源一行，无记录视为未采集。"""
    state = db.query(EdgeCollectState).filter_by(source_code=source_code).first()
    return {
        "source_code": source_code,
        "watermark": lba._fmt(state.watermark) if state and state.watermark else "",
        "last_run_at": lba._fmt(state.last_run_at) if state and state.last_run_at else "",
        "last_status": (state.last_status or "") if state else "",
        "last_message": (state.last_message or "") if state else "",
        "fetched_total": state.fetched_total if state else 0,
    }


def collect_status(db: Session) -> dict[str, Any]:
    """边界采集器状态（诊断/页面用）。"""
    from app.services import edge_collector
    return edge_collector.collect_status(db)


def overview(db: Session | None = None, source_code: str = "", range_key: str = "",
             refresh: bool = False) -> dict[str, Any]:
    """单源统计报表：只读本地预聚合，返回攻击IP/动作/级别/趋势/Top IP。

    Top IP 只含真实攻击源；未配可信代理网段时无法还原的私网代理源走
    ``proxy_ips`` 单列，不混进攻击榜（C 方案降级分支）。
    """
    code = (source_code or "").strip().lower()
    # 兼容历史静态菜单用过的 /analysis/situ（态感），统一到规范的 nta
    if code == "situ":
        code = "nta"
    if code not in ("ips", "waf", "nta"):
        raise BizError(f"source 需为 ips/waf/nta，收到 {code or '空'}", 400, 400)
    key_range = _range_of(range_key)
    window = RANGE_WINDOWS[key_range]

    def produce() -> dict[str, Any]:
        now = utcnow()
        start = now - window
        # 只读聚合需要的窄列：主查询不碰 ip_detail / event_keys（大 TEXT），
        # 否则 7d/30d 会把每个小时桶的明细 JSON 全量读进内存再逐行丢弃。
        rows = (
            db.query(
                EdgeEventHourly.id,
                EdgeEventHourly.bucket,
                EdgeEventHourly.requests,
                EdgeEventHourly.src_ips,
                EdgeEventHourly.proxy_ips,
                EdgeEventHourly.actions,
                EdgeEventHourly.last_active,
            )
            .filter(
                EdgeEventHourly.source_code == code,
                EdgeEventHourly.bucket >= start - timedelta(hours=1),
                EdgeEventHourly.bucket <= now,
            )
            .all()
        )

        src_ips: dict[str, int] = {}
        proxy_ips: dict[str, int] = {}
        actions: dict[str, int] = {}
        trend: dict[str, int] = {}
        requests = 0
        for row in rows:
            ips = _load_json(row.src_ips, {})
            proxies = _load_json(getattr(row, "proxy_ips", None), {})
            acts = _load_json(row.actions, {})
            # 小时桶整体纳入（含边界桶）。明细存在桶级，无法按事件时间精确裁剪；
            # 宁可多算一小时也不漏攻击 IP，与页面「保守不放过」口径一致。
            delta = row.requests
            requests += delta
            for ip, cnt in ips.items():
                src_ips[ip] = src_ips.get(ip, 0) + int(cnt)
            for ip, cnt in proxies.items():
                proxy_ips[ip] = proxy_ips.get(ip, 0) + int(cnt)
            for act, cnt in acts.items():
                actions[act] = actions.get(act, 0) + int(cnt)
            bucket_key = row.bucket.strftime("%Y-%m-%d %H:00")
            trend[bucket_key] = trend.get(bucket_key, 0) + delta

        top_ips = [{"ip": ip, "count": cnt} for ip, cnt in
                   sorted(src_ips.items(), key=lambda kv: -kv[1])[:TOP_IP_LIMIT]]
        # 明细只对 Top IP 需要：主查询已经不读 ip_detail，这里按主键只补取
        # 这一列（仍只查一次、不再带 event_keys 等大列）。
        if top_ips and rows:
            detail_rows = (
                db.query(EdgeEventHourly.id, EdgeEventHourly.ip_detail)
                .filter(EdgeEventHourly.id.in_([r.id for r in rows]))
                .all()
            )
            _attach_detail(top_ips, detail_rows)
        top_proxy_ips = [{"ip": ip, "count": cnt} for ip, cnt in
                         sorted(proxy_ips.items(), key=lambda kv: -kv[1])[:TOP_IP_LIMIT]]
        trend_items = [{"hour": h, "count": trend[h]} for h in sorted(trend)]
        if len(trend_items) > TREND_MAX:
            step = len(trend_items) / TREND_MAX
            trend_items = [trend_items[int(i * step)] for i in range(TREND_MAX)]

        source = "store" if rows else "store_empty"
        return {
            "source_code": code,
            "range": key_range,
            "source": source,
            "requests_total": requests,
            "src_ip_count": len(src_ips),
            "action_breakdown": dict(sorted(actions.items(), key=lambda kv: -kv[1])),
            "top_ips": top_ips,
            "proxy_ips": top_proxy_ips,        # 待还原代理源，单列展示不进攻击榜
            "proxy_ip_count": len(proxy_ips),
            "trend": trend_items,
            "window_desc": {
                "window": key_range,
                "window_start": lba._fmt(start), "window_end": lba._fmt(now),
                "rows": len(rows),
                "data_first_seen": lba._fmt(min((r.bucket for r in rows), default=None)) if rows else "",
                "data_last_seen": lba._fmt(max((r.last_active for r in rows), default=None)) if rows else "",
            },
            "collect": _source_of(db, code),
        }

    return lba._cached(f"edge:overview:{code}:{key_range}", CACHE_TTL, produce, force=refresh)


def sources(db: Session | None = None) -> dict[str, Any]:
    """可分析数据源清单：purpose 含 edge 且已配置的源，驱动前端动态菜单。

    即使未配置也返回占位（configured=false），前端可提示「待接入」但不给入口。
    """
    from app.services import patrol, patrol_settings
    cfg = patrol.load_config(db)
    streams = cfg.streams
    items: list[dict[str, Any]] = []
    for stream in streams:
        code = str(stream.get("source_code") or "").lower()
        purposes = {str(p).lower() for p in (stream.get("purpose") or [])}
        if code not in ("ips", "waf", "nta") or "edge" not in purposes:
            continue
        configured = bool(stream.get("stream_id") or stream.get("query"))
        items.append({
            "source_code": code,
            "label": stream.get("label") or code.upper(),
            "configured": configured,
            "enabled": bool(stream.get("enabled", True)),
            "health": {
                "state": "active" if configured and stream.get("enabled", True) else "pending",
            },
        })
    # 去重（同 source_code 只保留一条）并按固定顺序展示
    seen: set[str] = set()
    ordered: list[dict[str, Any]] = []
    for code in ("ips", "waf", "nta"):
        for item in items:
            if item["source_code"] == code and code not in seen:
                seen.add(code)
                ordered.append(item)
    return {"items": ordered, "total": len(ordered)}
