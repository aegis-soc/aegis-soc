"""全局搜索（v1）：本地优先的 IP / 域名溯源，本地查不到再用 MCP 查 Graylog。

设计边界（2026-12-19 用户确认）：

- **本地 5 层优先**：黑名单（IOC / 白名单 / 封禁任务）、日志巡检历史
  （候选逐轮判定 + 48h 逐轮留痕）、IPS/WAF/NTA 小时聚合（``edge_event_hourly``）、
  告警记录（``alert_event``）、恶意域名台账（``threat_domain``）。全部只读本地库，
  不改任何表结构、不新增落库。
- **两种搜索模式**（配置项 ``trace_search_mode``，落 ``system_setting``）：
  ``local`` 只查本地；``full`` 在本地结果之外，再异步向每条已配日志流查询 Graylog
  实时日志（指标过滤，不是拉全量日志）。
- **本地缺口如实标注**：IPS/WAF 聚合层按 IP 查询（目标域名随攻击源明细展示），
  不支持按域名反查；目的 IP 明细只覆盖每桶 Top 攻击源；巡检历史只有 IP；
  ``patrol_ip_round`` 只留 48 小时。
- **Graylog 实时查询**：按指标拼 Lucene 查询、单次 5000 条/片、按时间从新到旧
  切片取，单片打满再二分，单流上限 20000 条；结果放缓存（Redis，TTL 1 小时），
  不落长期表；某条流失败只标记该流。
- **关联关系**：以搜索对象为中心构建星形关系（IP ↔ IP / 域名 / 用户 / 告警共现），
  时间线是把各层事件与实时聚合按时间倒序合并。
"""
from __future__ import annotations

import heapq
import ipaddress
import json
import logging
import re
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, Callable
from urllib.parse import urlsplit

from sqlalchemy import String, and_, cast, func, or_
from sqlalchemy.orm import Session

from app.cache import cache
from app.common import BizError
from app.database import utcnow
from app.engines import validation
from app.models import (
    AlertEvent,
    DeviceTask,
    EdgeEventHourly,
    IocDomainDetail,
    IocIndicator,
    IocIpDetail,
    IpWhitelist,
    PatrolCandidate,
    PatrolIpRound,
    PatrolRun,
    SecurityDevice,
    SystemSetting,
    ThreatDomain,
)
from app.services import patrol
from app.services.mcp_client import McpError, McpTransportError

logger = logging.getLogger("aegis")

# ---------------------------------------------------------------- 常量
MODE_LOCAL = "local"
MODE_FULL = "full"
MODES = (MODE_LOCAL, MODE_FULL)
MODE_KEY = "trace_search_mode"

RANGE_SECONDS: dict[str, int] = {
    "1h": 3600,
    "24h": 86400,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
}
RANGE_KEYS = tuple(RANGE_SECONDS) + ("all",)
DEFAULT_RANGE = "7d"
MAX_CUSTOM_DAYS = 30

# 实时查询参数（与巡检 / 边界 / LBA 单次 5000 条同口径）
LIVE_SLICE_LIMIT = 5000
LIVE_MAX_PER_STREAM = 20000
LIVE_MAX_DAYS = 30
LIVE_MIN_SLICE_SECONDS = 60
LIVE_MAX_CALLS = 80
LIVE_MAX_SPAN_SECONDS = 30 * 86400

JOB_TTL = 3600
JOB_PREFIX = "trace:job:"
CANCEL_PREFIX = "trace:cancel:"

MAX_BLACKLIST_ITEMS = 200
MAX_PATROL_ROWS = 200
MAX_EDGE_ITEMS = 500
MAX_ALERT_ROWS = 120
MAX_THREAT_ROWS = 50
MAX_LOCAL_TIMELINE = 800
ALERT_ALL_CAP_DAYS = 30
LIVE_TIMELINE_MAX = 600
LIVE_RECORD_SAMPLES = 1000
LIVE_SAMPLES_PER_STREAM = 250

TARGET_LABELS: dict[str, str] = {
    "active": "生效中",
    "expired": "已过期",
    "disabled": "已解封",
    "rejected": "校验拦截",
    "whitelisted": "白名单豁免",
}
DECISION_LABELS: dict[str, str] = {
    "would_block": "可封禁",
    "skipped_whitelist": "白名单豁免",
    "skipped_existing": "已在黑名单",
    "skipped_repeat": "24h 内已标记",
    "ban_ineffective": "已封仍命中",
}
EDGE_SOURCE_CODES = ("ips", "waf", "nta")
EDGE_ROLE_LABELS = {"src": "攻击源", "proxy": "代理源", "dst": "目的地址"}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.@-]{0,63}$")
_TS_KEYS = ("ts", "timestamp", "time", "@timestamp", "event_time")
_BLANK_TEXT = {"", "-", "null", "none", "n/a", "nan", "undefined"}
_JOB_LOCK = threading.Lock()


# ---------------------------------------------------------------- 模式配置
def get_mode(db: Session) -> str:
    row = db.query(SystemSetting).filter(SystemSetting.skey == MODE_KEY).first()
    value = (row.svalue if row is not None else "").strip().lower()
    return value if value in MODES else MODE_LOCAL


def set_mode(db: Session, mode: str, operator: str = "system") -> str:
    value = (mode or "").strip().lower()
    if value not in MODES:
        raise BizError("搜索模式需为 local（本地搜索）或 full（全量搜索）", 400, 400)
    row = db.query(SystemSetting).filter(SystemSetting.skey == MODE_KEY).first()
    if row is None:
        db.add(SystemSetting(skey=MODE_KEY, svalue=value, updated_by=operator))
    else:
        row.svalue = value
        row.updated_by = operator
    db.commit()
    return value


def _resolve_mode(db: Session, mode: str | None) -> str:
    if mode is not None and str(mode).strip():
        value = str(mode).strip().lower()
        if value not in MODES:
            raise BizError("mode 需为 local（本地搜索）或 full（全量搜索）", 400, 400)
        return value
    return get_mode(db)


# ---------------------------------------------------------------- 输入归一
def normalize_query(raw: str) -> dict[str, Any]:
    """把用户输入收敛成「IP 或域名」；非法内容直接 400。

    支持：纯 IP（v4/v6）、IP:端口、``[IPv6]:端口``、纯域名、URL（自动取 host）、
    ``域名/路径``。不做模糊猜测：识别不了就明确报错，避免拼出危险查询串。
    """
    text = str(raw or "").strip().strip("\"'`")
    if not text:
        raise BizError("请输入要搜索的 IP 或域名", 400, 400)
    if len(text) > 512:
        raise BizError("搜索内容过长（最多 512 字符）", 400, 400)
    if any(ord(ch) < 32 for ch in text):
        raise BizError("搜索内容包含非法控制字符", 400, 400)

    candidate = text
    if "://" in candidate:
        try:
            candidate = urlsplit(candidate).hostname or ""
        except ValueError:
            candidate = ""
    elif "/" in candidate:
        candidate = candidate.split("/", 1)[0]
    candidate = candidate.strip()
    if not candidate:
        raise BizError("无法从输入中识别 IP 或域名", 400, 400)

    # [IPv6]:port / [IPv6]
    if candidate.startswith("[") and "]" in candidate:
        inner = candidate[1:candidate.index("]")]
        rest = candidate[candidate.index("]") + 1:]
        if not rest or (rest.startswith(":") and rest[1:].isdigit()):
            candidate = inner
    # IPv4:port（仅单个冒号且冒号后是端口）
    if candidate.count(":") == 1 and "." in candidate:
        host, port = candidate.rsplit(":", 1)
        if port.isdigit():
            candidate = host

    ip_text = candidate.strip()
    try:
        addr = ipaddress.ip_address(ip_text)
        return {"raw": text, "value": str(addr), "kind": "ip"}
    except ValueError:
        pass

    domain = candidate.strip().lower().rstrip(".")
    try:
        if any(ord(ch) > 127 for ch in domain):
            domain = domain.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        domain = ""
    if domain and len(domain) <= 253 and _DOMAIN_RE.match(domain):
        return {"raw": text, "value": domain, "kind": "domain"}
    raise BizError("只支持 IP 或域名（粘贴 URL 会自动取 host）", 400, 400)


def _root2(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def _naive_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    text = str(value or "").strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise BizError("时间格式不合法（需 ISO 时间）", 400, 400)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def resolve_window(range_key: str = "", start: Any = None, end: Any = None,
                   now: datetime | None = None) -> dict[str, Any]:
    """解析时间窗：range=1h/24h/7d/30d/all 或自定义 start/end。

    本地层：``all`` 不限时间；其余按窗口过滤（黑名单/域名台账始终全量）。
    实时层（Graylog）：最大 30 天；``all`` / 自定义超长时只查最近 30 天并标注截断。
    """
    moment = now or utcnow()
    if start is not None or end is not None:
        if start is None or end is None:
            raise BizError("自定义时间范围需同时提供起止时间", 400, 400)
        s = _naive_utc(start)
        e = _naive_utc(end)
        if e <= s:
            raise BizError("结束时间需晚于开始时间", 400, 400)
        if (e - s).total_seconds() > MAX_CUSTOM_DAYS * 86400:
            raise BizError(f"时间范围最多 {MAX_CUSTOM_DAYS} 天", 400, 400)
        return {
            "key": "custom", "start": s, "end": e,
            "live_start": s, "live_end": e, "live_capped": False,
        }

    key = (range_key or "").strip().lower() or DEFAULT_RANGE
    if key not in RANGE_KEYS:
        raise BizError(f"range 需为 {'/'.join(RANGE_KEYS)}", 400, 400)
    if key == "all":
        live_start = moment - timedelta(days=LIVE_MAX_DAYS)
        return {
            "key": "all", "start": None, "end": moment,
            "live_start": live_start, "live_end": moment, "live_capped": True,
        }
    start_dt = moment - timedelta(seconds=RANGE_SECONDS[key])
    return {
        "key": key, "start": start_dt, "end": moment,
        "live_start": start_dt, "live_end": moment, "live_capped": False,
    }


def _window_public(win: dict[str, Any]) -> dict[str, Any]:
    span = (win["live_end"] - win["live_start"]).total_seconds()
    return {
        "key": win["key"],
        "start": _iso(win.get("start")),
        "end": _iso(win.get("end")),
        "live_start": _iso(win.get("live_start")),
        "live_end": _iso(win.get("live_end")),
        "live_capped": bool(win.get("live_capped")),
        "live_span_seconds": int(max(0, span)),
    }


# ---------------------------------------------------------------- 小工具
def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _loads(value: Any, default: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_ts(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    text = str(value).strip()
    if not text or text.lower() in _BLANK_TEXT:
        return None
    if re.fullmatch(r"\d{10}(?:\.\d+)?", text) or re.fullmatch(r"\d{13}", text):
        try:
            num = float(text)
            if num > 1e12:
                num /= 1000.0
            return datetime.fromtimestamp(num, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    candidate = text
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    elif " " in candidate and "T" not in candidate:
        candidate = candidate.replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


@lru_cache(maxsize=256)
def _value_regex(kind: str, value: str) -> re.Pattern[str]:
    esc = re.escape(value.lower())
    if kind == "domain":
        # 允许子域（前一个字符可以是点）与 URL 路径（后一个字符可以是 / ? 等）；
        # 拒绝 not-evil.com / evil.com.cn 这类不同域名
        return re.compile(rf"(?<![a-z0-9\-]){esc}(?![a-z0-9.\-])", re.IGNORECASE)
    if ":" in value:
        return re.compile(rf"(?<![0-9a-f:]){esc}(?![0-9a-f:])", re.IGNORECASE)
    return re.compile(rf"(?<![\d.]){esc}(?![\d.])")


def _contains_value(text: Any, info: dict[str, Any]) -> bool:
    if text is None:
        return False
    return bool(_value_regex(info["kind"], info["value"]).search(str(text)))


def _valid_ip(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and "." in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def _clean_domain(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text or len(text) > 253 or "://" in text or "/" in text or " " in text:
        return ""
    try:
        ipaddress.ip_address(text)
        return ""
    except ValueError:
        pass
    return text if _DOMAIN_RE.match(text) else ""


def _host_from_url(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    candidate = text
    if "://" in candidate:
        try:
            return _clean_domain(urlsplit(candidate).hostname or "")
        except ValueError:
            return ""
    if candidate.startswith("//"):
        try:
            return _clean_domain(urlsplit("http:" + candidate).hostname or "")
        except ValueError:
            return ""
    first = candidate.split("/", 1)[0].split("?", 1)[0]
    if first.count(":") == 1:
        host, port = first.rsplit(":", 1)
        if port.isdigit():
            first = host
    return _clean_domain(first)


def _host_part(value: str) -> str:
    """从 ``ip`` / ``ip:port`` / ``[v6]:port`` 里取 host 部分。"""
    text = str(value or "").strip()
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")]
    if text.count(":") == 1 and "." in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host
    return text


def _domain_matches(stored: str, query: str) -> bool:
    """黑名单里的域名条目与查询域名的匹配（双向后缀：父域 / 子域都算）。"""
    value = str(stored or "").strip().lower()
    if value.startswith("*."):
        value = value[2:]
    query = str(query or "").strip().lower()
    if not value or not query:
        return False
    return query == value or query.endswith("." + value) or value.endswith("." + query)


def _text_of(value: Any, limit: int = 200) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    if isinstance(value, dict):
        return ""
    text = str(value).strip()
    return "" if text.lower() in _BLANK_TEXT else text[:limit]


# ---------------------------------------------------------------- 本地层 1：黑名单
def _cidr_match_ids(db: Session, ip: str) -> set[int]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return set()
    family = addr.version
    prefixes = [
        int(p) for (p,) in db.query(IocIpDetail.prefix_len)
        .filter(IocIpDetail.address_family == family).distinct().all()
    ]
    conds = []
    for prefix in prefixes:
        try:
            network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        except ValueError:
            continue
        packed = network.network_address.packed.ljust(16, b"\x00")
        conds.append(and_(
            IocIpDetail.address_family == family,
            IocIpDetail.prefix_len == prefix,
            IocIpDetail.ip_bin == packed,
        ))
    if not conds:
        return set()
    return {int(i) for (i,) in db.query(IocIpDetail.ioc_id).filter(or_(*conds)).all()}


def _indicator_dict(row: IocIndicator, now: datetime) -> dict[str, Any]:
    expire_at = row.expire_at
    active_now = bool(row.status == "active" and (expire_at is None or expire_at > now))
    geo = " ".join(x for x in (row.geo_country, row.geo_province, row.geo_city, row.geo_isp) if x)
    return {
        "id": row.id,
        "ioc_type": row.ioc_type,
        "ioc_value": row.ioc_value,
        "status": row.status,
        "status_label": TARGET_LABELS.get(row.status or "", row.status or ""),
        "active_now": active_now,
        "confidence": row.confidence,
        "risk_level": row.risk_level,
        "expire_at": _iso(expire_at),
        "remark": row.remark,
        "source_type": row.source_type,
        "source_label": patrol.SOURCE_LABELS.get(row.source_type or "", row.source_type or ""),
        "source_detail": row.source_detail,
        "alert_id": row.alert_id,
        "geo": geo or None,
        "created_by": row.created_by,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def _layer_blacklist(db: Session, info: dict[str, Any], now: datetime) -> dict[str, Any]:
    kind, value = info["kind"], info["value"]
    ids: set[int] = set()
    if kind == "ip":
        for (iid,) in db.query(IocIndicator.id).filter(
                IocIndicator.ioc_type == "IP", IocIndicator.normalized_value == value).all():
            ids.add(int(iid))
        ids |= _cidr_match_ids(db, value)
    else:
        root = _root2(value)
        rows = (
            db.query(IocIndicator)
            .join(IocDomainDetail, IocDomainDetail.ioc_id == IocIndicator.id)
            .filter(IocIndicator.ioc_type == "DOMAIN", IocDomainDetail.root_domain == root)
            .all()
        )
        for row in rows:
            if _domain_matches(row.normalized_value, value):
                ids.add(int(row.id))
        for (iid,) in db.query(IocIndicator.id).filter(
                IocIndicator.ioc_type == "DOMAIN", IocIndicator.normalized_value == value).all():
            ids.add(int(iid))

    ordered = sorted(ids)
    total = len(ordered)
    indicator_rows: list[IocIndicator] = []
    if ordered:
        indicator_rows = (
            db.query(IocIndicator)
            .filter(IocIndicator.id.in_(ordered[:2000]))
            .order_by(IocIndicator.created_at.desc(), IocIndicator.id.desc())
            .limit(MAX_BLACKLIST_ITEMS)
            .all()
        )
    items = [_indicator_dict(row, now) for row in indicator_rows]
    status_counter = Counter(str(row.status or "") for row in indicator_rows)

    whitelist = {"hit": False, "match": None, "entries": []}
    if kind == "ip":
        hit, matched = validation.check_whitelist(db, value)
        entries: list[dict[str, Any]] = []
        try:
            addr = ipaddress.ip_address(value)
            for row in db.query(IpWhitelist).filter(IpWhitelist.status == 1).all():
                try:
                    network = ipaddress.ip_network(f"{row.ip_value}/{row.prefix_len}", strict=False)
                except ValueError:
                    continue
                if network.version == addr.version and addr in network:
                    entries.append({
                        "ip_value": row.ip_value,
                        "cidr": row.cidr or f"{row.ip_value}/{row.prefix_len}",
                        "remark": row.remark,
                        "created_at": _iso(row.created_at),
                    })
        except ValueError:
            entries = []
        whitelist = {"hit": bool(hit), "match": matched, "entries": entries[:20]}

    tasks: list[dict[str, Any]] = []
    try:
        conds = [DeviceTask.ioc_value == value]
        if ordered:
            conds.append(DeviceTask.ioc_id.in_(ordered[:500]))
        task_rows = (
            db.query(DeviceTask).filter(or_(*conds))
            .order_by(DeviceTask.created_at.desc(), DeviceTask.id.desc()).limit(80).all()
        )
        device_ids = {t.device_id for t in task_rows}
        names: dict[int, str] = {}
        if device_ids:
            names = {
                d.id: d.name for d in
                db.query(SecurityDevice).filter(SecurityDevice.id.in_(list(device_ids))).all()
            }
        for row in task_rows:
            tasks.append({
                "id": row.id,
                "task_no": row.task_no,
                "ioc_value": row.ioc_value,
                "operation": row.operation,
                "task_status": row.task_status,
                "device_id": row.device_id,
                "device_name": names.get(row.device_id) or f"#{row.device_id}",
                "plugin_code": row.plugin_code,
                "result_msg": (row.result_msg or "")[:200] or None,
                "created_at": _iso(row.created_at),
                "finished_at": _iso(row.finished_at),
            })
    except Exception as exc:  # noqa: BLE001 - 任务查询失败不影响黑名单主体
        logger.warning("全局搜索：封禁任务查询失败：%s", exc)
        db.rollback()

    return {
        "supported": True,
        "count": len(items),
        "total": total,
        "truncated": total > len(items),
        "items": items,
        "whitelist": whitelist,
        "tasks": tasks,
        "summary": {
            "statuses": dict(status_counter),
            "active_now": sum(1 for it in items if it["active_now"]),
            "tasks": len(tasks),
        },
    }


# ---------------------------------------------------------------- 本地层 2：巡检历史
def _patrol_stream_labels(db: Session) -> dict[str, str]:
    """巡检命中流名 → 可读标签；配置里取不到或与流名相同的流，前端原样展示流名。"""
    labels: dict[str, str] = {}
    try:
        for stream in patrol.load_streams(db=db):
            name = str(stream.get("name") or "").strip().upper()
            label = str(stream.get("label") or "").strip()
            if name and label and label.upper() != name:
                labels[name] = label
    except Exception:  # noqa: BLE001 - 读配置失败只少标签，不影响查询
        pass
    return labels


def _layer_patrol(db: Session, info: dict[str, Any], win: dict[str, Any]) -> dict[str, Any]:
    if info["kind"] != "ip":
        return {"supported": False, "reason": "patrol_ip_only", "count": 0, "items": [],
                "rounds": [], "summary": {}}
    ip = info["value"]
    since = win.get("start")
    now = win["end"]

    stmt = (
        db.query(PatrolCandidate, PatrolRun)
        .join(PatrolRun, PatrolRun.id == PatrolCandidate.run_id)
        .filter(PatrolCandidate.ip_value == ip)
    )
    if since is not None:
        stmt = stmt.filter(PatrolRun.created_at >= since)
    total = stmt.count()
    rows = stmt.order_by(PatrolRun.created_at.desc(), PatrolCandidate.id.desc()).limit(MAX_PATROL_ROWS).all()

    items: list[dict[str, Any]] = []
    decisions: Counter[str] = Counter()
    hits_total = 0
    first_seen = None
    last_seen = None
    for cand, run in rows:
        decisions[str(cand.decision or "")] += 1
        hits_total += _safe_int(cand.hits)
        if cand.first_seen and (first_seen is None or cand.first_seen < first_seen):
            first_seen = cand.first_seen
        if cand.last_seen and (last_seen is None or cand.last_seen > last_seen):
            last_seen = cand.last_seen
        rules = cand.rules if isinstance(cand.rules, list) else []
        # 证据跟着候选一起返回：全局搜索页不用再跳回巡检页才能回答「凭什么命中」
        rules_payload: list[dict[str, Any]] = []
        for r in rules:
            if not isinstance(r, dict):
                continue
            evidence = r.get("evidence")
            rules_payload.append({
                "key": r.get("key"),
                "name": r.get("name"),
                "count": _safe_int(r.get("count")),
                "threshold": r.get("threshold"),
                "desc": r.get("desc"),
                "evidence": ([str(x)[:160] for x in evidence if str(x).strip()][:5]
                             if isinstance(evidence, list) else []),
            })
            if len(rules_payload) >= 10:
                break
        raw_samples = cand.samples if isinstance(cand.samples, list) else []
        items.append({
            "run_id": run.id,
            "ts": _iso(run.created_at),
            "window_start": _iso(run.window_start),
            "window_end": _iso(run.window_end),
            "trigger": run.trigger,
            "mode": run.mode,
            "run_status": run.status,
            "decision": cand.decision,
            "decision_label": DECISION_LABELS.get(cand.decision or "", cand.decision or ""),
            "decision_reason": cand.decision_reason,
            "hits": _safe_int(cand.hits),
            "severity": _safe_int(cand.severity),
            "streams": [s for s in (cand.streams or "").split(",") if s],
            "rules": rules_payload,
            "samples": [str(s)[:120] for s in raw_samples if str(s).strip()][:5],
            "first_seen": _iso(cand.first_seen),
            "last_seen": _iso(cand.last_seen),
            "banned_at": _iso(cand.banned_at),
            "banned_source": cand.banned_source,
            "after_ban_hits": cand.after_ban_hits,
            "after_ban_first_seen": _iso(cand.after_ban_first_seen),
            "after_ban_last_seen": _iso(cand.after_ban_last_seen),
        })

    round_stmt = db.query(PatrolIpRound).filter(
        PatrolIpRound.ip_value == ip, PatrolIpRound.agg_end <= now)
    if since is not None:
        round_stmt = round_stmt.filter(PatrolIpRound.agg_end >= since)
    round_rows = round_stmt.order_by(PatrolIpRound.agg_end.asc()).limit(500).all()
    rounds = [{
        "ts": _iso(r.agg_end),
        "hits": _safe_int(r.hits),
        "waf_rejects": _safe_int(r.waf_rejects),
        "brute_logins": _safe_int(r.brute_logins),
        "streams": [s for s in (r.streams or "").split(",") if s],
    } for r in round_rows]

    run_stmt = db.query(func.count(PatrolRun.id))
    if since is not None:
        run_stmt = run_stmt.filter(PatrolRun.created_at >= since)
    runs_in_window = int(run_stmt.scalar() or 0)

    return {
        "supported": True,
        "count": len(items),
        "total": total,
        "truncated": total > len(items),
        "items": items,
        "rounds": rounds,
        "stream_labels": _patrol_stream_labels(db),
        "summary": {
            "decisions": dict(decisions),
            "hits_total": hits_total,
            "first_seen": _iso(first_seen),
            "last_seen": _iso(last_seen),
            "runs_in_window": runs_in_window,
            "rounds_48h": len(rounds),
            "rounds_hits": sum(r["hits"] for r in rounds),
        },
    }


# ---------------------------------------------------------------- 本地层 3：IPS/WAF/NTA 历史
def _source_labels(db: Session) -> dict[str, str]:
    labels = {"ips": "IPS 入侵防御", "waf": "WAF 应用防火墙", "nta": "态势感知 / 全流量"}
    try:
        for stream in patrol.load_streams(db=db):
            code = str(stream.get("source_code") or "")
            if code and stream.get("label"):
                labels[code] = str(stream["label"])
    except Exception:  # noqa: BLE001 - 读配置失败不影响查询
        pass
    return labels


def _layer_edge(db: Session, info: dict[str, Any], win: dict[str, Any]) -> dict[str, Any]:
    if info["kind"] != "ip":
        return {"supported": False, "reason": "edge_no_domain_dimension", "count": 0,
                "items": [], "summary": {}}
    ip = info["value"]
    labels = _source_labels(db)
    since = win.get("start")
    stmt = db.query(EdgeEventHourly).filter(EdgeEventHourly.source_code.in_(EDGE_SOURCE_CODES))
    if since is not None:
        stmt = stmt.filter(EdgeEventHourly.bucket >= since)
    rows = stmt.order_by(EdgeEventHourly.bucket.asc()).all()

    all_items: list[dict[str, Any]] = []
    source_counts: Counter[str] = Counter()
    action_totals: Counter[str] = Counter()
    hits_total = 0
    first_bucket = None
    last_bucket = None
    for row in rows:
        src_ips = _loads(row.src_ips, {})
        proxy_ips = _loads(getattr(row, "proxy_ips", None), {})
        detail = _loads(getattr(row, "ip_detail", None), {})
        src_hits = _safe_int((src_ips or {}).get(ip)) if isinstance(src_ips, dict) else 0
        proxy_hits = _safe_int((proxy_ips or {}).get(ip)) if isinstance(proxy_ips, dict) else 0
        node = detail.get(ip) if isinstance(detail, dict) else None
        if not isinstance(node, dict):
            node = {}
        dst_map = node.get("d") if isinstance(node.get("d"), dict) else {}
        domain_map = node.get("h") if isinstance(node.get("h"), dict) else {}
        # 以该 IP 为目的地址时，明细在「其他攻击源」的节点里：要跨 ip_detail 反查，
        # 不能只看 detail[ip]（那只是它作为攻击源时的目标）
        srcs: list[dict[str, Any]] = []
        dst_hits = 0
        if isinstance(detail, dict):
            for other, other_node in detail.items():
                if str(other) == ip or not isinstance(other_node, dict):
                    continue
                od = other_node.get("d") if isinstance(other_node.get("d"), dict) else {}
                cnt = sum(_safe_int(v) for k, v in od.items() if _valid_ip(_host_part(k)) == ip)
                if cnt:
                    srcs.append({"ip": str(other), "count": cnt})
            srcs.sort(key=lambda x: -x["count"])
            dst_hits = sum(s["count"] for s in srcs)
        if not (src_hits or proxy_hits or dst_hits):
            continue
        roles = []
        if src_hits:
            roles.append("src")
        if proxy_hits:
            roles.append("proxy")
        if dst_hits:
            roles.append("dst")
        hits = (src_hits + proxy_hits) if (src_hits or proxy_hits) else dst_hits

        code = str(row.source_code or "")
        acts = {str(k): _safe_int(v) for k, v in (node.get("a") or {}).items()} if isinstance(node.get("a"), dict) else {}
        cats = {str(k): _safe_int(v) for k, v in (node.get("c") or {}).items()} if isinstance(node.get("c"), dict) else {}
        rules = {str(k): _safe_int(v) for k, v in (node.get("r") or {}).items()} if isinstance(node.get("r"), dict) else {}
        dsts = {str(k): _safe_int(v) for k, v in dst_map.items()}
        domains = {str(k): _safe_int(v) for k, v in domain_map.items()}
        for a, c in acts.items():
            action_totals[a] += c
        hits_total += hits
        source_counts[code] += hits
        if first_bucket is None or row.bucket < first_bucket:
            first_bucket = row.bucket
        if last_bucket is None or row.bucket > last_bucket:
            last_bucket = row.bucket
        all_items.append({
            "bucket": _iso(row.bucket),
            "source_code": code,
            "source_label": labels.get(code, code),
            "hits": hits,
            "src_hits": src_hits,
            "proxy_hits": proxy_hits,
            "dst_hits": dst_hits,
            "roles": roles,
            "actions": acts,
            "cats": cats,
            "rules": rules,
            "dst_ips": dsts if (src_hits or proxy_hits) else {},
            "dst_domains": domains if (src_hits or proxy_hits) else {},
            "srcs": srcs[:5],
        })

    total_items = len(all_items)
    items = all_items[-MAX_EDGE_ITEMS:]
    return {
        "supported": True,
        "count": total_items,
        "total": total_items,
        "truncated": total_items > len(items),
        "items": items,
        "summary": {
            "hits_total": hits_total,
            "sources": dict(source_counts),
            "actions": dict(action_totals),
            "first_bucket": _iso(first_bucket),
            "last_bucket": _iso(last_bucket),
        },
    }


# ---------------------------------------------------------------- 本地层 4：告警记录
def _candidate_entities(candidates: Any) -> list[tuple[str, str]]:
    """从告警候选里抽 (kind, value)；结构容错（dict / str）。"""
    out: list[tuple[str, str]] = []
    if not isinstance(candidates, list):
        return out
    for item in candidates:
        if isinstance(item, str):
            kind = "ip" if _valid_ip(item) else ("domain" if _clean_domain(item) else "")
            value = _valid_ip(item) or _clean_domain(item)
        elif isinstance(item, dict):
            raw_kind = str(item.get("ioc_type") or item.get("type") or item.get("kind") or "").upper()
            raw_value = str(item.get("value") or item.get("ioc_value") or "").strip()
            if not raw_value:
                continue
            value = _valid_ip(raw_value) or _clean_domain(raw_value)
            kind = "ip" if (raw_kind == "IP" or (not raw_kind and _valid_ip(raw_value))) else "domain"
        else:
            continue
        if value:
            out.append((kind, value))
    return out


def _layer_alerts(db: Session, info: dict[str, Any], win: dict[str, Any]) -> dict[str, Any]:
    value = info["value"]
    since = win.get("start")
    capped = False
    if since is None:
        since = win["end"] - timedelta(days=ALERT_ALL_CAP_DAYS)
        capped = True
    like = f"%{value}%"
    conds = [
        AlertEvent.title.like(like),
        AlertEvent.raw_payload.like(like),
        AlertEvent.alert_id == value,
        cast(AlertEvent.src_ips, String).like(like),
        cast(AlertEvent.ioc_candidates, String).like(like),
    ]
    base = db.query(AlertEvent).filter(AlertEvent.received_at >= since, or_(*conds))
    rows = base.order_by(AlertEvent.received_at.desc(), AlertEvent.id.desc()).limit(MAX_ALERT_ROWS).all()

    items: list[dict[str, Any]] = []
    for row in rows:
        matched: list[str] = []
        if _contains_value(row.title, info):
            matched.append("title")
        if _contains_value(json.dumps(row.src_ips, ensure_ascii=False, default=str), info):
            matched.append("src_ips")
        if _contains_value(json.dumps(row.ioc_candidates, ensure_ascii=False, default=str), info):
            matched.append("ioc_candidates")
        if _contains_value(row.raw_payload, info):
            matched.append("raw_payload")
        if _contains_value(row.alert_id, info):
            matched.append("alert_id")
        if not matched:
            continue
        items.append({
            "id": row.id,
            "alert_id": row.alert_id,
            "title": row.title,
            "severity": row.severity,
            "risk_level": row.risk_level,
            "confidence": row.confidence,
            "status": row.status,
            "source_system": row.source_system,
            "src_ips": row.src_ips if isinstance(row.src_ips, list) else [],
            "ioc_candidates": (row.ioc_candidates if isinstance(row.ioc_candidates, list) else [])[:10],
            "received_at": _iso(row.received_at),
            "created_at": _iso(row.created_at),
            "process_msg": (row.process_msg or "")[:200] or None,
            "matched_fields": matched,
        })
    return {
        "supported": True,
        "count": len(items),
        "total": len(items),
        "truncated": len(rows) >= MAX_ALERT_ROWS,
        "items": items,
        "summary": {
            "statuses": dict(Counter(str(it["status"] or "") for it in items)),
            "capped_to": ALERT_ALL_CAP_DAYS if capped else None,
        },
    }


# ---------------------------------------------------------------- 本地层 5：恶意域名台账
def _layer_threat_domain(db: Session, info: dict[str, Any]) -> dict[str, Any]:
    if info["kind"] != "domain":
        return {"supported": False, "reason": "domain_only", "count": 0, "items": [],
                "summary": {}}
    domain = info["value"]
    suffixes = []
    parts = domain.split(".")
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if "." in suffix:
            suffixes.append(suffix)
    conds = [ThreatDomain.domain == domain, ThreatDomain.domain.like(f"%.{domain}")]
    if suffixes:
        conds.append(ThreatDomain.domain.in_(suffixes))
    rows = (
        db.query(ThreatDomain).filter(or_(*conds))
        .order_by(ThreatDomain.last_seen.desc(), ThreatDomain.id.desc())
        .limit(MAX_THREAT_ROWS).all()
    )
    items = [{
        "id": row.id,
        "domain": row.domain,
        "threat_names": row.threat_names,
        "app_name": row.app_name,
        "hit_count": _safe_int(row.hit_count),
        "first_seen": _iso(row.first_seen),
        "last_seen": _iso(row.last_seen),
        "last_src_ip": row.last_src_ip,
        "source_label": row.source_label,
        "sample": row.sample if isinstance(row.sample, (dict, list)) else None,
    } for row in rows]
    return {
        "supported": True,
        "count": len(items),
        "total": len(items),
        "truncated": False,
        "items": items,
        "summary": {
            "hits": sum(it["hit_count"] for it in items),
            "last_seen": _iso(max((r.last_seen for r in rows if r.last_seen), default=None)),
        },
    }


# ---------------------------------------------------------------- 关联关系
class RelationStore:
    """以搜索对象为中心的星形关系；本地与实时结果共用同一结构。"""

    def __init__(self, center_value: str, center_kind: str) -> None:
        self.center_value = center_value
        self.center_kind = center_kind
        self.targets: dict[str, dict[str, Any]] = {}

    def add(self, value: str, kind: str, rel: str, ts: Any = None,
            count: int = 1, action: str = "") -> None:
        if kind == "ip":
            value = _valid_ip(value)
        elif kind == "domain":
            value = _clean_domain(value)
        else:
            value = str(value or "").strip()[:64]
        if not value or (kind == self.center_kind and value == self.center_value):
            return
        key = f"{kind}:{value}"
        dt = _parse_ts(ts)
        item = self.targets.get(key)
        if item is None:
            item = {"value": value, "kind": kind, "rel": rel, "count": 0,
                    "first_seen": None, "last_seen": None, "actions": Counter()}
            self.targets[key] = item
        item["count"] += max(1, _safe_int(count, 1))
        if dt is not None:
            if item["first_seen"] is None or dt < item["first_seen"]:
                item["first_seen"] = dt
            if item["last_seen"] is None or dt > item["last_seen"]:
                item["last_seen"] = dt
        if action:
            item["actions"][action] += max(1, _safe_int(count, 1))

    def merge_targets(self, targets: dict[str, dict[str, Any]]) -> None:
        for key, raw in (targets or {}).items():
            item = self.targets.get(key)
            if item is None:
                item = {"value": raw.get("value"), "kind": raw.get("kind"),
                        "rel": raw.get("rel") or raw.get("type"),
                        "count": 0, "first_seen": None, "last_seen": None,
                        "actions": Counter()}
                self.targets[key] = item
            item["count"] += _safe_int(raw.get("count"))
            first = _parse_ts(raw.get("first_seen"))
            last = _parse_ts(raw.get("last_seen"))
            if first is not None and (item["first_seen"] is None or first < item["first_seen"]):
                item["first_seen"] = first
            if last is not None and (item["last_seen"] is None or last > item["last_seen"]):
                item["last_seen"] = last
            for act, cnt in (raw.get("actions") or {}).items():
                item["actions"][str(act)] += _safe_int(cnt)

    @staticmethod
    def export(targets: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """可 JSON 序列化的 targets（放进实时任务结果）。"""
        out: dict[str, Any] = {}
        for key, item in targets.items():
            out[key] = {
                "value": item["value"], "kind": item["kind"], "rel": item["rel"],
                "count": item["count"],
                "first_seen": _iso(item["first_seen"]),
                "last_seen": _iso(item["last_seen"]),
                "actions": dict(item["actions"]),
            }
        return out

    def payload(self, max_nodes: int = 50, max_edges: int = 120) -> dict[str, Any]:
        center_id = f"{self.center_kind}:{self.center_value}"
        ordered = sorted(self.targets.items(), key=lambda kv: -kv[1]["count"])
        shown = ordered[:max_nodes]
        nodes = [{
            "id": center_id, "value": self.center_value, "kind": self.center_kind,
            "is_center": True, "count": sum(it["count"] for _, it in ordered),
            "first_seen": _iso(min((it["first_seen"] for _, it in ordered if it["first_seen"]), default=None)),
            "last_seen": _iso(max((it["last_seen"] for _, it in ordered if it["last_seen"]), default=None)),
        }]
        edges = []
        for key, item in shown:
            nodes.append({
                "id": key, "value": item["value"], "kind": item["kind"],
                "is_center": False, "count": item["count"],
                "first_seen": _iso(item["first_seen"]), "last_seen": _iso(item["last_seen"]),
            })
            edges.append({
                "source": center_id, "target": key, "type": item["rel"],
                "count": item["count"],
                "first_seen": _iso(item["first_seen"]), "last_seen": _iso(item["last_seen"]),
                "actions": dict(item["actions"].most_common(6)),
            })
        return {"center": center_id, "nodes": nodes, "edges": edges[:max_edges],
                "truncated": len(ordered) > len(shown)}


def _local_relations(info: dict[str, Any], layers: dict[str, dict[str, Any]]) -> dict[str, Any]:
    store = RelationStore(info["value"], info["kind"])
    edge_layer = layers.get("edge") or {}
    for item in edge_layer.get("items") or []:
        roles = item.get("roles") or []
        if "src" in roles or "proxy" in roles:
            for dst_key, cnt in (item.get("dst_ips") or {}).items():
                host = _host_part(str(dst_key))
                if _valid_ip(host):
                    store.add(host, "ip", "connect", ts=item.get("bucket"), count=_safe_int(cnt, 1))
            # 目标域名（edge_collector 写入 ip_detail 的 h 维）：设备没给就是空，不入图
            for domain, cnt in (item.get("dst_domains") or {}).items():
                if _clean_domain(str(domain)):
                    store.add(str(domain), "domain", "domain", ts=item.get("bucket"),
                              count=_safe_int(cnt, 1))
        if "dst" in roles and not ("src" in roles or "proxy" in roles):
            for src in item.get("srcs") or []:
                if isinstance(src, dict) and _valid_ip(src.get("ip")):
                    store.add(src["ip"], "ip", "connect", ts=item.get("bucket"),
                              count=_safe_int(src.get("count"), 1))

    for alert in (layers.get("alerts") or {}).get("items") or []:
        ts = alert.get("received_at")
        for ip in alert.get("src_ips") or []:
            store.add(str(ip), "ip", "alert", ts=ts)
        for kind, value in _candidate_entities(alert.get("ioc_candidates")):
            store.add(value, kind, "alert", ts=ts)

    for row in (layers.get("threat_domain") or {}).get("items") or []:
        src = row.get("last_src_ip")
        if src:
            store.add(str(src), "ip", "threat", ts=row.get("last_seen"),
                      count=_safe_int(row.get("hit_count"), 1))
        if row.get("domain"):
            store.add(str(row.get("domain")), "domain", "threat", ts=row.get("last_seen"),
                      count=_safe_int(row.get("hit_count"), 1))

    return store.payload()


# ---------------------------------------------------------------- 时间线合并
def _level_of(kind: str, data: dict[str, Any]) -> str:
    if kind == "blacklist":
        return {"active": "danger", "rejected": "warning"}.get(
            str(data.get("status") or ""), "info")
    if kind == "patrol":
        decision = str(data.get("decision") or "")
        if decision == "would_block":
            return "danger"
        return "warning" if decision == "ban_ineffective" else "info"
    if kind == "edge":
        return "danger" if ("src" in (data.get("roles") or []) or "proxy" in (data.get("roles") or [])) else "warning"
    if kind == "alerts":
        lvl = str(data.get("risk_level") or data.get("severity") or "").lower()
        return {"high": "danger", "critical": "danger",
                "medium": "warning", "low": "info"}.get(lvl, "warning")
    if kind == "threat_domain":
        return "warning"
    return "info"


def _local_timeline(layers: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def add(ts: Any, kind: str, title: str, detail: str, data: dict[str, Any],
            level: str | None = None) -> None:
        dt = _parse_ts(ts)
        if dt is None:
            return
        events.append({
            "ts": _iso(dt), "kind": kind, "title": title, "detail": detail,
            "level": level or _level_of(kind, data), "data": data,
        })

    for item in (layers.get("blacklist") or {}).get("items") or []:
        status = str(item.get("status") or "")
        add(item.get("created_at"), "blacklist",
            f"黑名单记录 · {item.get('ioc_value')}（{TARGET_LABELS.get(status, status)}）",
            f"{item.get('source_label') or item.get('source_type') or '-'}"
            + (f" · {item['remark']}" if item.get("remark") else ""),
            {"id": item.get("id"), "ioc_value": item.get("ioc_value"), "status": status,
             "ioc_type": item.get("ioc_type")})
    for task in (layers.get("blacklist") or {}).get("tasks") or []:
        task_status = str(task.get("task_status") or "")
        task_level = {"SUCCESS": "success", "FAILED": "danger"}.get(task_status, "warning")
        add(task.get("created_at"), "blacklist",
            f"封禁任务 · {task.get('operation')} {task_status or '-'}",
            f"{task.get('device_name') or '-'} · {task.get('ioc_value')}"
            + (f" · {task['result_msg']}" if task.get("result_msg") else ""),
            {"task_no": task.get("task_no"), "ioc_value": task.get("ioc_value"),
             "task_status": task_status}, level=task_level)

    for item in (layers.get("patrol") or {}).get("items") or []:
        decision = str(item.get("decision") or "")
        streams = "/".join(item.get("streams") or []) or "-"
        add(item.get("ts"), "patrol",
            f"巡检判定 · {DECISION_LABELS.get(decision, decision)}",
            f"命中 {item.get('hits', 0)} 次（{streams}）"
            + (f" · {item['decision_reason']}" if item.get("decision_reason") else ""),
            {"run_id": item.get("run_id"), "decision": decision,
             "hits": item.get("hits"), "streams": item.get("streams")})

    for item in (layers.get("edge") or {}).get("items") or []:
        roles = "/".join(EDGE_ROLE_LABELS.get(r, r) for r in (item.get("roles") or [])) or "-"
        acts = "，".join(f"{k}×{v}" for k, v in list((item.get("actions") or {}).items())[:3]) or "-"
        targets = "，".join(f"{k}×{v}" for k, v in list((item.get("dst_ips") or {}).items())[:3])
        domains = "，".join(f"{k}×{v}" for k, v in list((item.get("dst_domains") or {}).items())[:3])
        add(item.get("bucket"), "edge",
            f"{item.get('source_label') or item.get('source_code')} · {roles}",
            f"命中 {item.get('hits', 0)} 次 · 动作 {acts}" + (f" · 目标 {targets}" if targets else "")
            + (f" · 域名 {domains}" if domains else ""),
            {"source_code": item.get("source_code"), "roles": item.get("roles"),
             "hits": item.get("hits")})

    for item in (layers.get("alerts") or {}).get("items") or []:
        add(item.get("received_at"), "alerts",
            f"告警 · {item.get('title') or item.get('alert_id')}",
            f"{item.get('risk_level') or item.get('severity') or '-'} · {item.get('status') or '-'}"
            + (f" · {item.get('process_msg')}" if item.get("process_msg") else ""),
            {"alert_id": item.get("alert_id"), "status": item.get("status"),
             "risk_level": item.get("risk_level"), "severity": item.get("severity")})

    for item in (layers.get("threat_domain") or {}).get("items") or []:
        add(item.get("last_seen") or item.get("first_seen"), "threat_domain",
            f"恶意域名台账 · {item.get('domain')}",
            f"{item.get('threat_names') or '-'} · 命中 {item.get('hit_count', 0)} 次",
            {"domain": item.get("domain"), "threat_names": item.get("threat_names")})

    events.sort(key=lambda ev: ev["ts"] or "", reverse=True)
    return events


# ---------------------------------------------------------------- 本地搜索入口
def local_search(db: Session, info: dict[str, Any], win: dict[str, Any]) -> dict[str, Any]:
    """本地 5 层并行查询（单连接顺序执行，各层独立兜底），返回汇总结果。"""
    now = win["end"]
    started = time.monotonic()
    layers: dict[str, dict[str, Any]] = {}
    queries: list[tuple[str, Callable[[], dict[str, Any]]]] = [
        ("blacklist", lambda: _layer_blacklist(db, info, now)),
        ("patrol", lambda: _layer_patrol(db, info, win)),
        ("edge", lambda: _layer_edge(db, info, win)),
        ("alerts", lambda: _layer_alerts(db, info, win)),
        ("threat_domain", lambda: _layer_threat_domain(db, info)),
    ]
    for key, fn in queries:
        try:
            layers[key] = fn()
        except Exception as exc:  # noqa: BLE001 - 某一层失败不拖垮整次搜索
            logger.exception("全局搜索：本地层 %s 查询失败", key)
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
            layers[key] = {"supported": True, "count": 0, "error": f"{exc.__class__.__name__}: {exc}"[:200],
                           "items": [], "summary": {}}

    counts = {key: _safe_int((layers.get(key) or {}).get("count")) for key in
              ("blacklist", "patrol", "edge", "alerts", "threat_domain")}
    counts["total"] = sum(counts.values())
    timeline = _local_timeline(layers)
    timeline_truncated = len(timeline) > MAX_LOCAL_TIMELINE
    timeline = timeline[:MAX_LOCAL_TIMELINE]
    relations = _local_relations(info, layers)
    return {
        "counts": counts,
        "layers": layers,
        "timeline": timeline,
        "timeline_truncated": timeline_truncated,
        "relations": relations,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


# ---------------------------------------------------------------- Graylog 实时查询拼装
def graylog_fields_for(stream: dict[str, Any], kind: str) -> list[str]:
    """该流按指标类型应该查询哪些 Graylog 列名（映射后的真实列名优先）。"""
    mapping = stream.get("field_mapping") or {}
    if kind == "ip":
        platform = ("src_ip", "dst_ip", "source_ip", "dest_ip", "client_ip",
                    "remote_addr", "src", "dst", "attacker_ip")
        base = ["src_ip", "dst_ip", "source_ip", "dest_ip", "destination_ip",
                "client_ip", "remote_addr", "sip", "dip", "srcip", "dstip",
                "attacker_ip", "ip", "src", "dst"]
    else:
        platform = ("dst_domain", "url", "domain", "host", "hostname", "query",
                    "request_uri", "http_host", "uri", "fqdn")
        base = ["dst_domain", "url", "request_uri", "domain", "host", "hostname",
                "query", "http_host", "fqdn", "dns_query", "http_url", "uri"]
    out: list[str] = []
    for key in platform:
        value = str(mapping.get(key) or "").strip().lower()
        if value and _FIELD_RE.match(value) and value not in out:
            out.append(value)
    for name in base:
        if name not in out:
            out.append(name)
    return out[:12]


def _escape_lucene(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_live_query(kind: str, value: str, stream: dict[str, Any]) -> str:
    """按流拼查询：字段等值 OR 全文；域名额外加列通配（子域 / URL 包含）。

    流配置自带的 ``query``（如 ZTNA-AUTH 的 ``l7_app_request_type:redirect_auth``）
    是这条数据源的 Graylog 取数范围：拼查询时必须一起带上，否则检索的是共用
    stream_id 的整条 Graylog 流，会把认证前流的子集之外日志也算进该流。
    同 stream_id 的通配流另带运行期注入的 ``exclude_queries``（子流 query 列表），
    追加 ``AND NOT (...)`` 排除子流子集：通配流与子流各自独立统计、互斥不重复。
    """
    fields = [f for f in graylog_fields_for(stream, kind) if f != "message"][:8]
    text = _escape_lucene(value.lower() if kind == "domain" else value)
    parts = [f'{f}:"{text}"' for f in fields]
    if kind == "domain":
        wildcard_fields = [f for f in fields
                           if any(tag in f for tag in ("url", "domain", "host", "uri", "query"))]
        for f in wildcard_fields[:5]:
            parts.append(f"{f}:*{text}*")
        parts.append(f"message:*{text}*")
    else:
        parts.append(f'"{text}"')
    query = parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
    base = str(stream.get("query") or "").strip()
    combined = f"({base}) AND {query}" if base else query
    for extra in stream.get("exclude_queries") or []:
        extra = str(extra or "").strip()
        if extra:
            combined = f"{combined} AND NOT ({extra})"
    return combined


def build_live_query_display(stream: dict[str, Any], kind: str, value: str) -> str:
    """给诊断/文档展示用（等同 build_live_query）。"""
    return build_live_query(kind, value, stream)


def _live_request_fields(stream: dict[str, Any]) -> list[str]:
    fields = patrol._request_fields(stream)
    # 检索字段与展示字段（src/dst/url/domain）必须出现在请求列里，否则指定列后
    # 结果里没有这些键，命中判定与关联关系会全空。按 32 列预算补充。
    mapping = stream.get("field_mapping") or {}
    for platform_key, fallback in (
        ("src_ip", "src_ip"), ("dst_ip", "dst_ip"), ("url", "url"),
        ("dst_domain", "dst_domain"), ("action", "action"),
        ("username", "username"), ("rule", "rule_name"),
    ):
        col = str(mapping.get(platform_key) or fallback).strip()
        if col and col not in fields and len(fields) < 32:
            fields.append(col)
    return fields


def _tool_error_text(result: Any) -> str:
    """MCP ``tools/call`` 工具级错误（``isError=true``）的文本；正常返回空串。

    不能把 isError 当普通空结果：真机参数越界（limit / range_seconds）或列名被拒时
    返回的是 isError 文本而不是 JSON-RPC error；旧实现解析后抽不出 records，所有流
    静默显示「取回 0」，看不到任何原因。
    """
    if not isinstance(result, dict) or not result.get("isError"):
        return ""
    parts: list[str] = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            text = str(block.get("text") or "").strip()
            if text:
                parts.append(text)
    text = " ".join(parts).strip()
    if not text:
        text = json.dumps(result, ensure_ascii=False, default=str)
    return text[:500]


def _mcp_search(client: Any, cfg: Any, schema: Any, stream: dict[str, Any], query: str,
                start: datetime, end: datetime, limit: int,
                fields: list[str]) -> list[dict[str, Any]]:
    """调一次检索工具；带 fields 被拒（含 isError 文本拒绝）时自动退回不指定列重试一次。"""
    stream_id = str(stream.get("stream_id") or "")
    args = patrol.map_arguments(schema, stream_id=stream_id, query=query,
                                start=start, end=end, limit=limit, fields=fields)
    if args is None:
        args = {
            "stream_id": stream_id, "query": query,
            "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": limit,
        }

    def call(arguments: dict[str, Any]) -> list[dict[str, Any]]:
        result = client.call_tool(cfg.tool, arguments)
        err = _tool_error_text(result)
        if err:
            raise McpError(f"MCP 工具返回错误：{err}")
        return patrol.extract_records(patrol.parse_tool_result(result))

    try:
        return call(args)
    except McpTransportError:
        raise
    except McpError:
        if not fields:
            raise
        fallback = patrol.map_arguments(schema, stream_id=stream_id, query=query,
                                        start=start, end=end, limit=limit, fields=[])
        if fallback is None:
            fallback = {
                "stream_id": stream_id, "query": query,
                "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": limit,
            }
        return call(fallback)


# ---------------------------------------------------------------- 分片取数（纯函数，便于测试）
def _initial_slices(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    span = (end - start).total_seconds()
    if span <= 0:
        return []
    if span <= 4 * 3600:
        parts = 1
    elif span <= 24 * 3600:
        parts = int(span // (4 * 3600)) + (1 if span % (4 * 3600) else 0)
    elif span <= 7 * 86400:
        parts = int(span // 86400) + (1 if span % 86400 else 0)
    else:
        parts = int(span // (3 * 86400)) + (1 if span % (3 * 86400) else 0)
    step = span / max(1, parts)
    slices: list[tuple[datetime, datetime]] = []
    for i in range(parts):
        s = end - timedelta(seconds=step * (i + 1))
        e = end - timedelta(seconds=step * i)
        s = max(s, start)
        e = min(e, end)
        if e > s:
            slices.append((s, e))
    return slices


def collect_stream_records(
    fetch_fn: Callable[[datetime, datetime, int], list[dict[str, Any]]],
    start: datetime, end: datetime, *,
    slice_limit: int = LIVE_SLICE_LIMIT,
    max_total: int = LIVE_MAX_PER_STREAM,
    min_slice_seconds: int = LIVE_MIN_SLICE_SECONDS,
    max_calls: int = LIVE_MAX_CALLS,
    cancel_check: Callable[[], bool] | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """从新到旧切片取数：单片打满就二分该时间片；达单流上限/调用上限即停并标记截断。"""
    pending = list(_initial_slices(start, end))
    records: list[dict[str, Any]] = []
    calls = 0
    truncated = False
    error = ""
    cancelled = False
    while pending:
        if cancel_check is not None and cancel_check():
            cancelled = True
            break
        if len(records) >= max_total or calls >= max_calls:
            truncated = True
            break
        s, e = pending.pop(0)
        calls += 1
        try:
            got = list(fetch_fn(s, e, slice_limit) or [])
        except Exception as exc:  # noqa: BLE001 - 记录错误，保留已取到的
            error = str(exc)[:300] or exc.__class__.__name__
            break
        if len(got) >= slice_limit and (e - s).total_seconds() > min_slice_seconds:
            mid = s + (e - s) / 2
            # 新的在前：先拉较新一半，保证上限内拿到的是最新日志
            pending.insert(0, (s, mid))
            pending.insert(0, (mid, e))
            if on_progress:
                on_progress({"calls": calls, "fetched": len(records)})
            continue
        if len(got) >= slice_limit:
            truncated = True
        records.extend(got)
        if len(records) > max_total:
            records = records[:max_total]
            truncated = True
        if on_progress:
            on_progress({"calls": calls, "fetched": len(records)})
        if len(records) >= max_total:
            truncated = True
            break
    return {
        "records": records, "fetched": len(records), "truncated": truncated,
        "calls": calls, "error": error, "cancelled": cancelled,
    }


# ---------------------------------------------------------------- 实时记录归一与聚合
def _record_platform_fields(record: dict[str, Any]) -> dict[str, str]:
    return {
        "src_ip": patrol._first(record, ("src_ip", "source_ip", "client_ip", "remote_addr", "src", "ip", "attacker_ip")),
        "dst_ip": patrol._first(record, ("dst_ip", "dest_ip", "destination_ip", "dst", "target_ip")),
        "src_port": patrol._first(record, ("src_port", "source_port")),
        "dst_port": patrol._first(record, ("dst_port", "dest_port", "destination_port")),
        "action": patrol._first(record, ("action", "act", "verdict", "result", "waf_action", "ips_action")),
        "severity": patrol._first(record, ("severity", "level", "risk_level", "priority")),
        "url": patrol._first(record, ("url", "request_uri", "uri", "http_url")),
        "domain": patrol._first(record, ("dst_domain", "domain", "hostname", "host")),
        "username": patrol._first(record, ("username", "user_name", "account", "employee_id", "user")),
        "rule": patrol._first(record, patrol.FIELD_ALIASES["rule"]),
        "message": patrol._first(record, ("message", "msg")),
    }


def _matched_fields(record: dict[str, Any], info: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key, value in record.items():
        if str(key).startswith("_") or str(key).lower() in _TS_KEYS:
            continue
        texts: list[str] = []
        if isinstance(value, (list, tuple)):
            texts = [str(x) for x in value if isinstance(x, (str, int, float))]
        elif isinstance(value, (str, int, float)):
            texts = [str(value)]
        if any(_contains_value(text, info) for text in texts):
            found.append(str(key).lower())
            if len(found) >= 8:
                break
    return found


def _compact_live_record(record: dict[str, Any], info: dict[str, Any], stream: dict[str, Any],
                         fallback_ts: datetime) -> tuple[dict[str, Any], datetime] | None:
    """把匹配的原始记录压成展示/聚合用小字典；不匹配返回 None。"""
    matched = _matched_fields(record, info)
    if not matched:
        return None
    f = _record_platform_fields(record)
    ts_text = patrol._first(record, _TS_KEYS)
    ts = _parse_ts(ts_text) or fallback_ts
    src_ip = _valid_ip(f["src_ip"]) or f["src_ip"].strip()[:64]
    dst_ip = _valid_ip(_host_part(f["dst_ip"])) or f["dst_ip"].strip()[:64]
    src_port = f["src_port"] if f["src_port"].isdigit() else ""
    dst_port = f["dst_port"] if f["dst_port"].isdigit() else ""
    if not src_port and f["src_ip"].count(":") == 1 and "." in f["src_ip"]:
        host, port = f["src_ip"].rsplit(":", 1)
        if port.isdigit() and _valid_ip(host):
            src_ip, src_port = host, port
    if not dst_port and f["dst_ip"].count(":") == 1 and "." in f["dst_ip"]:
        host, port = f["dst_ip"].rsplit(":", 1)
        if port.isdigit() and _valid_ip(host):
            dst_ip, dst_port = host, port
    url = f["url"].strip()[:300]
    domain = _clean_domain(f["domain"]) or _host_from_url(url)
    action = f["action"].strip()[:32]
    try:
        action_norm = patrol.normalize_action(action) if action else "unknown"
    except Exception:  # noqa: BLE001
        action_norm = action or "unknown"
    compact: dict[str, Any] = {
        "ts": _iso(ts),
        "stream": str(stream.get("label") or stream.get("name") or stream.get("source_code") or ""),
        "source_code": str(stream.get("source_code") or ""),
        "action": action or "unknown",
        "action_norm": action_norm or "unknown",
        "matched_fields": matched,
    }
    if src_ip:
        compact["src_ip"] = src_ip
    if dst_ip:
        compact["dst_ip"] = dst_ip
    if src_port:
        compact["src_port"] = src_port
    if dst_port:
        compact["dst_port"] = dst_port
    if f["severity"]:
        compact["severity"] = f["severity"][:16]
    if url:
        compact["url"] = url
    if domain:
        compact["domain"] = domain
    if f["username"]:
        compact["username"] = f["username"][:64]
    if f["rule"]:
        compact["rule"] = f["rule"][:120]
    return compact, ts


def _bucket_dt(ts: datetime, span_seconds: float) -> datetime:
    if span_seconds <= 6 * 3600:
        return ts.replace(second=0, microsecond=0)
    if span_seconds <= 48 * 3600:
        minute = (ts.minute // 15) * 15
        return ts.replace(minute=minute, second=0, microsecond=0)
    return ts.replace(minute=0, second=0, microsecond=0)


def _record_entities(compact: dict[str, Any], info: dict[str, Any]) -> list[tuple[str, str, str]]:
    """一条匹配记录里与中心对象相关的实体（去重）。"""
    entities: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def push(kind: str, value: str, rel: str) -> None:
        if not value:
            return
        if kind == info["kind"] and value == info["value"]:
            return
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        entities.append((kind, value, rel))

    ip_values = [_valid_ip(compact.get("src_ip")), _valid_ip(compact.get("dst_ip"))]
    for ip in ip_values:
        if ip:
            push("ip", ip, "connect" if info["kind"] == "ip" else "domain")
    domain = _clean_domain(compact.get("domain")) or _host_from_url(compact.get("url"))
    if domain:
        push("domain", domain, "domain")
    user = str(compact.get("username") or "").strip()
    if user:
        push("user", user[:64], "user")
    return entities


def aggregate_live_records(
    records: list[dict[str, Any]], info: dict[str, Any], stream: dict[str, Any],
    live_start: datetime, live_end: datetime,
) -> dict[str, Any]:
    """单流部分聚合：匹配过滤 + 时间线分组 + Top 实体 + 关系累计 + 样例。

    返回结构可 JSON 序列化，可直接放入线程返回值（不携带全部原始记录）。
    """
    span = (live_end - live_start).total_seconds()
    store = RelationStore(info["value"], info["kind"])
    action_counts: Counter[str] = Counter()
    top_src: Counter[str] = Counter()
    top_dst: Counter[str] = Counter()
    top_domain: Counter[str] = Counter()
    top_url: Counter[str] = Counter()
    top_user: Counter[str] = Counter()
    timeline: dict[tuple[str, str], dict[str, Any]] = {}
    heap: list[tuple[float, int, dict[str, Any]]] = []
    seq = 0
    matched = 0
    first_ts: datetime | None = None
    last_ts: datetime | None = None

    for rec in records:
        if not isinstance(rec, dict):
            continue
        got = _compact_live_record(rec, info, stream, fallback_ts=live_end)
        if got is None:
            continue
        compact, ts = got
        matched += 1
        seq += 1
        if first_ts is None or ts < first_ts:
            first_ts = ts
        if last_ts is None or ts > last_ts:
            last_ts = ts
        action_key = compact.get("action_norm") or compact.get("action") or "unknown"
        action_counts[action_key] += 1
        if compact.get("src_ip"):
            top_src[compact["src_ip"]] += 1
        if compact.get("dst_ip"):
            top_dst[compact["dst_ip"]] += 1
        if compact.get("domain"):
            top_domain[compact["domain"]] += 1
        if compact.get("url"):
            top_url[compact["url"]] += 1
        if compact.get("username"):
            top_user[compact["username"]] += 1
        # 时间线分组：(时间桶, 流名, 动作)
        bucket = _bucket_dt(ts, span)
        bkey = (bucket.isoformat(), compact["stream"])
        group = timeline.get((bkey[0], bkey[1], action_key))
        if group is None:
            group = {"ts": bucket.isoformat(), "kind": "live", "stream": compact["stream"],
                     "source_code": compact["source_code"], "action": action_key,
                     "count": 0, "sample": compact, "rules": Counter(), "sample_ts": ts}
            timeline[(bkey[0], bkey[1], action_key)] = group
        group["count"] += 1
        if compact.get("rule"):
            group["rules"][compact["rule"]] += 1
        if ts >= group["sample_ts"]:
            group["sample"] = compact
            group["sample_ts"] = ts
        # 最近样例（小顶堆保留最新 N 条）
        if len(heap) < LIVE_SAMPLES_PER_STREAM:
            heapq.heappush(heap, (ts.timestamp(), seq, compact))
        elif heap and ts.timestamp() > heap[0][0]:
            heapq.heapreplace(heap, (ts.timestamp(), seq, compact))
        # 关系累计
        for kind, value, rel in _record_entities(compact, info):
            store.add(value, kind, rel, ts=ts, count=1, action=action_key)

    timeline_items = []
    for group in timeline.values():
        rules = [{"name": name, "count": cnt} for name, cnt in group["rules"].most_common(4)]
        group.pop("sample_ts", None)
        group["rules"] = rules
        timeline_items.append(group)

    return {
        "matched": matched,
        "action_counts": dict(action_counts),
        "top_src": [{"value": k, "count": v} for k, v in top_src.most_common(15)],
        "top_dst": [{"value": k, "count": v} for k, v in top_dst.most_common(15)],
        "top_domain": [{"value": k, "count": v} for k, v in top_domain.most_common(15)],
        "top_url": [{"value": k, "count": v} for k, v in top_url.most_common(15)],
        "top_user": [{"value": k, "count": v} for k, v in top_user.most_common(15)],
        "timeline": timeline_items,
        "samples": [item[2] for item in sorted(heap, key=lambda x: (-x[0], -x[1]))],
        "relation_targets": RelationStore.export(store.targets),
        "first_ts": _iso(first_ts),
        "last_ts": _iso(last_ts),
    }


# ---------------------------------------------------------------- 实时任务（异步）
def _cache_get_json(key: str) -> dict[str, Any] | None:
    raw = cache.get(key)
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _job_key(job_id: str) -> str:
    return f"{JOB_PREFIX}{job_id}"


def _save_job(job: dict[str, Any]) -> None:
    job["updated_at"] = _iso(utcnow())
    cache.set(_job_key(job["id"]), json.dumps(job, ensure_ascii=False, default=str), ex=JOB_TTL)


def _mutate_job(job_id: str, fn: Callable[[dict[str, Any]], None]) -> dict[str, Any] | None:
    with _JOB_LOCK:
        job = _cache_get_json(_job_key(job_id))
        if job is None:
            return None
        fn(job)
        _save_job(job)
        return job


def _cancel_flag(job_id: str) -> bool:
    return bool(cache.get(f"{CANCEL_PREFIX}{job_id}"))


def get_job(job_id: str) -> dict[str, Any] | None:
    return _cache_get_json(_job_key(str(job_id or "").strip()))


def cancel_job(job_id: str) -> dict[str, Any] | None:
    job = get_job(job_id)
    if job is None:
        return None
    if job.get("status") in {"queued", "running"}:
        cache.set(f"{CANCEL_PREFIX}{job_id}", "1", ex=600)

        def mark(j: dict[str, Any]) -> None:
            j["cancel_requested"] = True

        job = _mutate_job(job["id"], mark)
    return job


def _stream_meta(stream: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(stream.get("label") or stream.get("name") or stream.get("source_code") or ""),
        "source_code": str(stream.get("source_code") or ""),
        "stream_id": str(stream.get("stream_id") or ""),
    }


def _live_streams(cfg: Any) -> list[dict[str, Any]]:
    return [dict(s) for s in (cfg.streams or [])
            if s.get("enabled") is not False and str(s.get("stream_id") or "").strip()]


def _unique_live_streams(streams: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """同一 Graylog ``stream_id`` 的多条流都保留，用查询排除避免同一日志重复计入。

    同源多流（如零信任主流 + 共用 stream_id 的 ``ZTNA-AUTH``）在配置里是两条数据源：
    两条都要各自查、各自显示统计——不能因主流是通配就跳过子流（那样页面上
    ``ZTNA-AUTH`` 整条流消失），也不能两条都按通配查（同一批日志按两个标签重复计入）。
    因此：
    - 完全相同的 ``(stream_id, query)`` 只查一次；
    - 同一 stream_id 存在带附加 ``query`` 的子流时，给无附加 query 的通配流注入
      ``exclude_queries``，查询追加 ``AND NOT (子流 query)``，与子流互斥。
    """
    picked: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for s in streams:
        sid = str(s.get("stream_id") or "").strip()
        base = str(s.get("query") or "").strip()
        if not sid or (sid, base) in seen:
            continue
        seen.add((sid, base))
        picked.append(dict(s))
    children: dict[str, list[str]] = {}
    for s in picked:
        base = str(s.get("query") or "").strip()
        if base:
            children.setdefault(str(s.get("stream_id") or "").strip(), []).append(base)
    for s in picked:
        sid = str(s.get("stream_id") or "").strip()
        if not str(s.get("query") or "").strip() and children.get(sid):
            s["exclude_queries"] = list(children[sid])
    return picked


def create_live_job(info: dict[str, Any], win: dict[str, Any], cfg: Any) -> dict[str, Any]:
    """创建全量搜索的 Graylog 实时任务（异步线程执行，状态放缓存）。"""
    now = utcnow()
    job_id = uuid.uuid4().hex[:16]
    streams = _unique_live_streams(_live_streams(cfg))
    live_start = win.get("live_start") or (win["end"] - timedelta(days=LIVE_MAX_DAYS))
    live_end = win.get("live_end") or win["end"]
    job: dict[str, Any] = {
        "id": job_id,
        "status": "queued",
        "query": info["value"],
        "kind": info["kind"],
        "range_key": win.get("key"),
        "start": _iso(live_start),
        "end": _iso(live_end),
        "capped": bool(win.get("live_capped")),
        "progress": {
            "total": len(streams),
            "done": 0,
            "streams": [dict(_stream_meta(s), state="pending", fetched=0, matched=0, calls=0)
                        for s in streams],
        },
        "result": None,
        "error": "",
        "created_at": _iso(now),
        "updated_at": _iso(now),
        "cancel_requested": False,
    }
    if not streams:
        job["status"] = "failed"
        job["error"] = "没有已启用的日志流（请先在「日志巡检 → 数据源」配置 stream_id）"
        _save_job(job)
        return job
    _save_job(job)
    thread = threading.Thread(
        target=_job_entry,
        args=(job_id, info, streams, cfg, live_start, live_end, bool(win.get("live_capped"))),
        name=f"trace-{job_id}", daemon=True,
    )
    thread.start()
    return job


def _job_entry(job_id: str, info: dict[str, Any], streams: list[dict[str, Any]],
               cfg: Any, live_start: datetime, live_end: datetime,
               capped: bool = False) -> None:
    try:
        _run_job(job_id, info, streams, cfg, live_start, live_end, capped=capped)
    except Exception as exc:  # noqa: BLE001 - 后台线程兜底，必须把失败写回任务
        logger.exception("全局搜索：实时任务 %s 异常", job_id)

        def fail(job: dict[str, Any]) -> None:
            job["status"] = "failed"
            job["error"] = f"{exc.__class__.__name__}: {exc}"[:300]

        _mutate_job(job_id, fail)


def _update_progress(job_id: str, idx: int, **fields: Any) -> None:
    def mutate(job: dict[str, Any]) -> None:
        progress = job.setdefault("progress", {})
        items = progress.setdefault("streams", [])
        if 0 <= idx < len(items):
            items[idx].update(fields)
            progress["done"] = sum(1 for s in items
                                   if s.get("state") in {"ok", "empty", "error", "skipped"})
            job["status"] = "running"

    _mutate_job(job_id, mutate)


def _schema_time_mode(schema: dict[str, Any] | None) -> str:
    """MCP 检索工具支持的时间参数形态。

    - ``absolute``：声明了 from/to（含别名），可以按历史时间片二分取数；
    - ``relative``：只声明 range_seconds / range 之类的「过去 N 秒」，每次调用都相对
      当前时间、无法定位历史窗口——只能整窗查一次（再切片时每片时长都变成「最近
      N 秒」，7d 切成 7 片会把最近 24h 的命中重复 7 次，而更早日志永远取不到）；
    - ``unknown``：没拿到 schema，沿用旧的切片 + from/to 兜底。
    """
    props = (schema or {}).get("properties")
    if not isinstance(props, dict) or not props:
        return "unknown"
    if (any(name in props for name in patrol.ARG_ALIASES["from"])
            and any(name in props for name in patrol.ARG_ALIASES["to"])):
        return "absolute"
    if any(name in props for name in patrol.ARG_ALIASES["range"]):
        return "relative"
    return "unknown"


def _schema_limit_cap(schema: dict[str, Any] | None, default: int) -> int:
    """schema 对 limit 声明的 maximum（没声明就按 default）。"""
    props = (schema or {}).get("properties")
    if not isinstance(props, dict):
        return default
    name = next((n for n in patrol.ARG_ALIASES["limit"] if n in props), None)
    declared = props.get(name) if name else None
    if isinstance(declared, dict):
        maximum = declared.get("maximum")
        if isinstance(maximum, (int, float)) and maximum >= 1:
            return max(1, min(int(default), int(maximum)))
    return default


def _schema_range_cap(schema: dict[str, Any] | None, default: int) -> int:
    """schema 对 range_seconds 声明的 maximum（没声明就按 default）。"""
    props = (schema or {}).get("properties")
    if not isinstance(props, dict):
        return default
    name = next((n for n in patrol.ARG_ALIASES["range"] if n in props), None)
    declared = props.get(name) if name else None
    if isinstance(declared, dict):
        maximum = declared.get("maximum")
        if isinstance(maximum, (int, float)) and maximum >= 1:
            return max(1, min(int(default), int(maximum)))
    return default


# 相对时间窗（只有 range_seconds）参数被服务端拒绝时的降级阶梯：
# limit 逐级降到 1000；窗口逐级缩到 24h / 6h / 1h。真机 schema 未必声明 maximum，
# 只能靠工具级错误识别越界，再按阶梯重试，避免所有流静默取回 0。
_REL_LIMIT_FALLBACKS = (1000,)
_REL_WINDOW_FALLBACKS = (86400, 21600, 3600)


def _relative_attempts(span: int, limit: int, range_cap: int) -> list[tuple[int, int]]:
    """生成 (窗口秒数, limit) 尝试序列：首项为理想请求（整窗 + 默认 limit），去重保序。"""
    span = max(1, min(int(span), max(1, int(range_cap))))
    base_limit = max(1, int(limit))
    plans: list[tuple[int, int]] = [(span, base_limit)]
    for smaller in _REL_LIMIT_FALLBACKS:
        if smaller < base_limit:
            plans.append((span, smaller))
    for cap in _REL_WINDOW_FALLBACKS:
        if cap < span:
            plans.append((cap, min(base_limit, 1000)))
    seen: set[tuple[int, int]] = set()
    out: list[tuple[int, int]] = []
    for item in plans:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _collect_relative(fetch_fn: Callable[[datetime, datetime, int], list[dict[str, Any]]],
                      live_end: datetime, attempts: list[tuple[int, int]], *,
                      cancel_check: Callable[[], bool] | None = None,
                      on_progress: Callable[[int, int], None] | None = None) -> dict[str, Any]:
    """按尝试序列取数（只认「过去 N 秒」的工具）。

    成功返回后 ``window_seconds`` 为实际生效窗口；若因参数被拒缩短了窗口或返回打满，
    ``truncated`` 置真。传输层失败（网络/超时）不再继续重试；工具级参数错误逐级降级。
    """
    ideal_span = attempts[0][0] if attempts else 1
    collected: dict[str, Any] = {
        "records": [], "fetched": 0, "truncated": False, "calls": 0,
        "error": "", "cancelled": False, "window_seconds": ideal_span,
    }
    last_error = ""
    ok = False
    for win_sec, lim in attempts:
        if cancel_check is not None and cancel_check():
            collected["cancelled"] = True
            break
        collected["calls"] += 1
        if on_progress is not None:
            on_progress(collected["calls"], collected["fetched"])
        try:
            got = list(fetch_fn(live_end - timedelta(seconds=win_sec), live_end, lim) or [])
        except McpTransportError as exc:
            last_error = str(exc)[:300] or exc.__class__.__name__
            break
        except Exception as exc:  # noqa: BLE001 - 工具级错误（参数越界等）按阶梯继续尝试
            last_error = str(exc)[:300] or exc.__class__.__name__
            continue
        records = got[:LIVE_MAX_PER_STREAM]
        collected["records"] = records
        collected["fetched"] = len(records)
        collected["window_seconds"] = win_sec
        collected["truncated"] = (win_sec < ideal_span) or (
            bool(got) and (len(got) >= lim or len(got) > len(records)))
        last_error = ""
        ok = True
        break
    if not ok:
        collected["error"] = last_error or "实时查询失败"
    if on_progress is not None:
        on_progress(collected["calls"], collected["fetched"])
    return collected


# 只认 Graylog 全局唯一的消息主键；不要用裸 ``id``（可能是业务列，重复会误删真日志）
_GRAYLOG_ID_FIELDS = ("_id", "gl2_message_id", "graylog_msg_id")


def _dedupe_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """按 Graylog 消息 ID 去重；无 ID 的记录原样保留。"""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rec in records:
        if isinstance(rec, dict):
            mid = patrol._first(rec, _GRAYLOG_ID_FIELDS)
            if mid:
                if mid in seen:
                    continue
                seen.add(mid)
        out.append(rec)
    return out


def _stream_partial(info: dict[str, Any], stream: dict[str, Any], cfg: Any,
                    live_start: datetime, live_end: datetime,
                    job_id: str = "", idx: int = -1) -> dict[str, Any]:
    name = str(stream.get("label") or stream.get("name") or stream.get("source_code") or "")
    base: dict[str, Any] = {
        "name": name, "source_code": str(stream.get("source_code") or ""),
        "stream_id": str(stream.get("stream_id") or ""),
        "status": "ok", "fetched": 0, "matched": 0, "truncated": False,
        "error": "", "duration_ms": 0, "partial": None, "window_seconds": None,
    }
    started = time.monotonic()
    if not str(stream.get("stream_id") or "").strip():
        base["status"] = "skipped"
        base["error"] = "未配置 stream_id"
        return base
    try:
        client = patrol.build_client(cfg)
        schema = patrol._tool_schema(client, cfg.tool)
        query = build_live_query(info["kind"], info["value"], stream)
        fields = _live_request_fields(stream)

        def fetch_fn(s: datetime, e: datetime, limit: int) -> list[dict[str, Any]]:
            return _mcp_search(client, cfg, schema, stream, query, s, e, limit, fields)

        def on_progress(p: dict[str, Any]) -> None:
            if job_id and idx >= 0:
                _update_progress(job_id, idx, calls=_safe_int(p.get("calls")),
                                 fetched=_safe_int(p.get("fetched")))

        cancel = (lambda: _cancel_flag(job_id)) if job_id else None
        if _schema_time_mode(schema) == "relative":
            # 真机 Graylog 7.1 MCP search_messages 只声明 range_seconds：切片拿不到
            # 历史窗口，只会把最近的命中按片数重复并漏掉更早日志，改为整窗单次查询。
            # limit 默认用 LIVE_SLICE_LIMIT（5000，旧切片每次调用的安全值），不用
            # 20000；服务端未见得接受，被拒（工具级 isError）时按阶梯降 limit / 缩窗口。
            span = max(1, int((live_end - live_start).total_seconds()))
            limit = _schema_limit_cap(schema, LIVE_SLICE_LIMIT)
            range_cap = _schema_range_cap(schema, LIVE_MAX_DAYS * 86400)
            attempts = _relative_attempts(span, limit, range_cap)

            def rel_progress(calls: int, fetched: int) -> None:
                if job_id and idx >= 0:
                    _update_progress(job_id, idx, calls=calls, fetched=fetched)

            collected = _collect_relative(
                fetch_fn, live_end, attempts, cancel_check=cancel, on_progress=rel_progress,
            )
            base["window_seconds"] = collected.get("window_seconds")
        else:
            collected = collect_stream_records(
                fetch_fn, live_start, live_end, cancel_check=cancel, on_progress=on_progress,
            )
        raw = _dedupe_records(collected["records"])
        base["fetched"] = len(raw)
        base["truncated"] = bool(collected["truncated"])
        if collected["error"]:
            base["error"] = collected["error"]
            base["status"] = "error"
            if not raw:
                base["duration_ms"] = int((time.monotonic() - started) * 1000)
                return base
        if raw:
            patrol._apply_field_mapping(raw, stream)
            try:
                patrol._split_src_ip_port(raw)
            except Exception:  # noqa: BLE001 - 拆端口失败不影响命中判定
                pass
        partial = aggregate_live_records(raw, info, stream, live_start, live_end)
        partial["calls"] = collected["calls"]
        partial["cancelled"] = bool(collected["cancelled"])
        base["partial"] = partial
        base["matched"] = partial["matched"]
        if base["status"] == "ok" and not partial["matched"] and not collected["error"]:
            base["status"] = "empty"
    except Exception as exc:  # noqa: BLE001 - 单流错误隔离
        base["status"] = "error"
        base["error"] = f"{exc.__class__.__name__}: {exc}"[:300]
    base["duration_ms"] = int((time.monotonic() - started) * 1000)
    return base


def _merge_tops(parts: list[list[dict[str, Any]]], limit: int = 15) -> list[dict[str, Any]]:
    counter: Counter[str] = Counter()
    for rows in parts:
        for row in rows or []:
            if isinstance(row, dict):
                counter[str(row.get("value") or "")] += _safe_int(row.get("count"))
    return [{"value": k, "count": v} for k, v in counter.most_common(limit) if k]


def _finish_live(info: dict[str, Any], win: dict[str, Any], results: list[dict[str, Any]],
                 live_start: datetime, live_end: datetime, *, capped: bool,
                 cancelled: bool) -> dict[str, Any]:
    streams: list[dict[str, Any]] = []
    action_counts: Counter[str] = Counter()
    top_src: list[list[dict[str, Any]]] = []
    top_dst: list[list[dict[str, Any]]] = []
    top_domain: list[list[dict[str, Any]]] = []
    top_url: list[list[dict[str, Any]]] = []
    top_user: list[list[dict[str, Any]]] = []
    timeline_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    sample_pool: list[dict[str, Any]] = []
    store = RelationStore(info["value"], info["kind"])
    matched_total = 0
    fetched_total = 0
    first_ts: str | None = None
    last_ts: str | None = None

    for res in results:
        partial = res.get("partial") or {}
        streams.append({
            "name": res.get("name"), "source_code": res.get("source_code"),
            "stream_id": res.get("stream_id"), "status": res.get("status"),
            "fetched": _safe_int(res.get("fetched")),
            "matched": _safe_int(res.get("matched")),
            "truncated": bool(res.get("truncated")), "error": res.get("error") or "",
            "window_seconds": res.get("window_seconds"),
            "duration_ms": _safe_int(res.get("duration_ms")),
        })
        if not partial:
            continue
        matched_total += _safe_int(partial.get("matched"))
        fetched_total += _safe_int(res.get("fetched"))
        for key, value in (partial.get("action_counts") or {}).items():
            action_counts[str(key)] += _safe_int(value)
        top_src.append(partial.get("top_src") or [])
        top_dst.append(partial.get("top_dst") or [])
        top_domain.append(partial.get("top_domain") or [])
        top_url.append(partial.get("top_url") or [])
        top_user.append(partial.get("top_user") or [])
        for item in partial.get("timeline") or []:
            key = (str(item.get("ts")), str(item.get("stream")), str(item.get("action")))
            cur = timeline_map.get(key)
            if cur is None:
                cur = dict(item)
                cur["rules"] = list(item.get("rules") or [])
                timeline_map[key] = cur
            else:
                cur["count"] = _safe_int(cur.get("count")) + _safe_int(item.get("count"))
                names = {r.get("name") for r in cur.get("rules") or [] if isinstance(r, dict)}
                for r in item.get("rules") or []:
                    if isinstance(r, dict) and r.get("name") not in names:
                        cur.setdefault("rules", []).append(r)
                # 样例取较新的那条
                if str(item.get("ts")) >= str(cur.get("ts")):
                    cur["sample"] = item.get("sample") or cur.get("sample")
        sample_pool.extend(partial.get("samples") or [])
        store.merge_targets(partial.get("relation_targets") or {})
        p_first, p_last = partial.get("first_ts"), partial.get("last_ts")
        if p_first and (first_ts is None or p_first < first_ts):
            first_ts = p_first
        if p_last and (last_ts is None or p_last > last_ts):
            last_ts = p_last

    timeline = sorted(timeline_map.values(), key=lambda x: str(x.get("ts")), reverse=True)
    if len(timeline) > LIVE_TIMELINE_MAX:
        timeline = timeline[:LIVE_TIMELINE_MAX]
        timeline_capped = True
    else:
        timeline_capped = False
    sample_pool.sort(key=lambda x: str(x.get("ts") or ""), reverse=True)
    samples = sample_pool[:LIVE_RECORD_SAMPLES]

    statuses = [s["status"] for s in streams if s["status"] not in {"skipped"}]
    if cancelled:
        status = "cancelled"
    elif not statuses:
        status = "failed"
    elif all(s in {"error"} for s in statuses):
        status = "failed"
    elif any(s == "error" for s in statuses):
        status = "partial"
    else:
        status = "ok"

    return {
        "status": status,
        "cancelled": bool(cancelled),
        "matched": matched_total,
        "fetched": fetched_total,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "streams": streams,
        "stats": {
            "actions": dict(action_counts.most_common(10)),
            "top_src": _merge_tops(top_src),
            "top_dst": _merge_tops(top_dst),
            "top_domain": _merge_tops(top_domain),
            "top_url": _merge_tops(top_url),
            "top_user": _merge_tops(top_user),
        },
        "timeline": timeline,
        "timeline_truncated": timeline_capped,
        "samples": samples,
        "relations": store.payload(),
        "window": {
            "start": _iso(live_start), "end": _iso(live_end),
            "capped": bool(capped),
        },
    }


def _run_job(job_id: str, info: dict[str, Any], streams: list[dict[str, Any]],
             cfg: Any, live_start: datetime, live_end: datetime,
             capped: bool = False) -> None:
    def start(job: dict[str, Any]) -> None:
        job["status"] = "running"

    _mutate_job(job_id, start)
    win = {"key": "live", "start": live_start, "end": live_end,
           "live_start": live_start, "live_end": live_end}
    results: list[dict[str, Any]] = [None] * len(streams)  # type: ignore[list-item]

    def work(idx: int, stream: dict[str, Any]) -> None:
        if _cancel_flag(job_id):
            results[idx] = {"name": _stream_meta(stream)["name"],
                            "source_code": str(stream.get("source_code") or ""),
                            "stream_id": str(stream.get("stream_id") or ""),
                            "status": "skipped", "fetched": 0, "matched": 0,
                            "truncated": False, "error": "已取消", "duration_ms": 0,
                            "partial": None}
            _update_progress(job_id, idx, state="skipped")
            return
        res = _stream_partial(info, stream, cfg, live_start, live_end, job_id=job_id, idx=idx)
        results[idx] = res
        _update_progress(job_id, idx, state=res["status"], fetched=_safe_int(res.get("fetched")),
                         matched=_safe_int(res.get("matched")), error=res.get("error") or "",
                         truncated=bool(res.get("truncated")))

    with ThreadPoolExecutor(max_workers=max(1, min(4, len(streams)))) as pool:
        futures = [pool.submit(work, i, s) for i, s in enumerate(streams)]
        for fut in futures:
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001
                logger.warning("全局搜索：流任务异常：%s", exc)

    cancelled = _cancel_flag(job_id)
    payload = _finish_live(info, win, results, live_start, live_end,
                           capped=capped, cancelled=cancelled)

    def done(job: dict[str, Any]) -> None:
        job["result"] = payload
        job["status"] = "cancelled" if cancelled else "done"
        if cancelled:
            job["error"] = "已取消（以下为已取到的部分结果）"
        elif payload["status"] == "failed" and not job.get("error"):
            job["error"] = "所有日志流均查询失败"

    _mutate_job(job_id, done)


# ---------------------------------------------------------------- 搜索入口
def search(db: Session, *, q: str, range_key: str = "", start: Any = None,
           end: Any = None, mode: str | None = None) -> dict[str, Any]:
    """全局搜索：本地 5 层同步返回；全量模式另起 Graylog 实时任务（返回 job）。"""
    started = time.monotonic()
    info = normalize_query(q)
    win = resolve_window(range_key, start, end)
    local = local_search(db, info, win)
    effective_mode = _resolve_mode(db, mode)
    payload: dict[str, Any] = {
        "query": {"raw": info["raw"], "value": info["value"], "kind": info["kind"]},
        "mode": effective_mode,
        "window": _window_public(win),
        "server_time": _iso(utcnow()),
        "local": local,
        "job": None,
    }
    if effective_mode == MODE_FULL:
        if win.get("live_end") <= win.get("live_start"):
            raise BizError("实时查询时间窗为空", 400, 400)
        try:
            cfg = patrol.load_config(db)
        except Exception as exc:  # noqa: BLE001 - 配置读失败给明确错误而不是 500
            raise BizError(f"读取 Graylog 配置失败：{exc}", 500, 500) from None
        payload["job"] = create_live_job(info, win, cfg)
    payload["duration_ms"] = int((time.monotonic() - started) * 1000)
    return payload


# 实时调试/诊断辅助：按流展示可查询字段
def live_config_info(db: Session) -> dict[str, Any]:
    cfg = patrol.load_config(db)
    streams = _live_streams(cfg)
    return {
        "mode": get_mode(db),
        "modes": list(MODES),
        "streams": [_stream_meta(s) for s in streams],
        "limits": {
            "live_slice_limit": LIVE_SLICE_LIMIT,
            "live_max_per_stream": LIVE_MAX_PER_STREAM,
            "live_max_days": LIVE_MAX_DAYS,
            "job_ttl_seconds": JOB_TTL,
        },
        "range_keys": list(RANGE_KEYS),
        "default_range": DEFAULT_RANGE,
    }
