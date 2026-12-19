"""恶意域名台账：从 Graylog 拉取微步 IPS 出向 DNS 威胁域名，只备查、不封禁。

设计边界（2026-12-18 确认）：

- **只读台账**：不建 IOC、不生成设备任务、不写黑名单表；域名按主键去重累计
  首次/最近出现时间、命中次数、威胁分类、最近来源 IP 与最近一条原始字段摘录。
- **不新增数据源**：复用日志巡检已配好的 Graylog MCP 连接（地址 / token / 工具），
  只借用 ``ips`` 数据源的 ``stream_id``；查询条件与字段名在本模块自己的设置里配
  （默认 ``onesig_app_name:dns`` → ``onesig_object`` / ``onesig_threat_name`` /
  ``onesig_app_name``），不改巡检数据源的 query 与字段契约。
- **直接读设备原始列名**：不需要在 Graylog 里做 Pipeline 字段归一；平台按配置的列名
  取回后自己归一（域名小写去尾点、过滤 IP/非法值）。取数带 fields 被服务端拒时
  自动退回「不指定列」重试一次。
- **增量窗口**：首次 / 手动采集按天切片回填（默认 7 天），之后按 ``cursor_end``
  增量取数；窗口内按域名聚合后一次性 upsert，避免同批重复命中刷多次 SQL。
  遇到 MCP 失败不推进水位，下一轮自动重试同段，不会漏。
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.common import BizError
from app.database import utcnow
from app.models import ThreatDomain, ThreatDomainSetting
from app.services import patrol
from app.services.mcp_client import McpError

logger = logging.getLogger("aegis")

# 单次向 Graylog 请求的记录数上限：与巡检默认一致，足够覆盖 5 分钟增量；
# 回填/首轮按天切片，不会一次打满
SLICE_LIMIT = 2000
SLICE_SECONDS = 86400
INTERVAL_MIN, INTERVAL_MAX = 60, 86400
BACKFILL_MIN, BACKFILL_MAX = 0, 90
EXPORT_MAX = 50000

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "source_code": "ips",
    "stream_id": "",
    "query": "onesig_app_name:dns",
    "domain_field": "onesig_object",
    "threat_field": "onesig_threat_name",
    "app_field": "onesig_app_name",
    "src_ip_field": "",
    "source_label": "",
    "interval_seconds": 300,
    "backfill_days": 7,
    "record_src_ip": True,
}

# Graylog 字段名：允许字母数字下划线，以及个别设备用的点/中划线列名
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.@-]{0,63}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.IGNORECASE,
)
_BLANK = {"", "-", "null", "none", "n/a", "nan", "undefined"}
# 出向日志里来源 IP 列的常见候选名（未显式配置 src_ip_field 时按顺序尝试）
_SRC_IP_FIELDS: tuple[str, ...] = ("src_ip", "source_ip", "client_ip", "srcip", "sip")


# ---------------------------------------------------------------- 配置 / 状态
def _setting_row(db: Session) -> ThreatDomainSetting | None:
    return db.get(ThreatDomainSetting, 1)


def _ensure_row(db: Session) -> ThreatDomainSetting:
    row = _setting_row(db)
    if row is None:
        row = ThreatDomainSetting(
            id=1,
            enabled=1,
            source_code=DEFAULTS["source_code"],
            stream_id="",
            query=DEFAULTS["query"],
            domain_field=DEFAULTS["domain_field"],
            threat_field=DEFAULTS["threat_field"],
            app_field=DEFAULTS["app_field"],
            src_ip_field="",
            source_label="",
            interval_seconds=DEFAULTS["interval_seconds"],
            backfill_days=DEFAULTS["backfill_days"],
            record_src_ip=1 if DEFAULTS["record_src_ip"] else 0,
            last_fetched=0,
            last_new=0,
            last_changed=0,
        )
        db.add(row)
        db.flush()
    return row


def load(db: Session) -> dict[str, Any]:
    """有效配置 + 采集状态（缺行回默认，不写库）。"""
    cfg: dict[str, Any] = dict(DEFAULTS)
    cfg.update({
        "cursor_end": None, "last_run_at": None, "last_status": None,
        "last_message": None, "last_fetched": 0, "last_new": 0, "last_changed": 0,
    })
    row = _setting_row(db)
    if row is None:
        return cfg
    for key in DEFAULTS:
        value = getattr(row, key, None)
        if value is not None:
            cfg[key] = value
    cfg["enabled"] = bool(row.enabled)
    cfg["record_src_ip"] = bool(row.record_src_ip)
    cfg.update({
        "cursor_end": row.cursor_end,
        "last_run_at": row.last_run_at,
        "last_status": row.last_status,
        "last_message": row.last_message,
        "last_fetched": int(row.last_fetched or 0),
        "last_new": int(row.last_new or 0),
        "last_changed": int(row.last_changed or 0),
    })
    return cfg


def _stream_map(db: Session) -> list[dict[str, Any]]:
    """已有数据源清单（巡检配置里的 streams，四类固定源）。"""
    streams: list[dict[str, Any]] = []
    try:
        pcfg = patrol.load_config(db)
        streams = list(pcfg.streams or [])
    except Exception:  # noqa: BLE001 - 配置读失败时页面仍要能打开
        streams = []
    out: list[dict[str, Any]] = []
    for item in streams:
        out.append({
            "source_code": str(item.get("source_code") or ""),
            "label": str(item.get("label") or item.get("name") or ""),
            "stream_id": str(item.get("stream_id") or ""),
            "enabled": bool(item.get("enabled", True)),
        })
    return out


def _resolve_stream(db: Session, cfg: dict[str, Any]) -> tuple[str, str]:
    """返回 (实际使用的 stream_id, 展示用来源名)。"""
    streams = _stream_map(db)
    matched = next(
        (s for s in streams if s["source_code"] == str(cfg.get("source_code") or "")),
        None,
    )
    stream_id = str(cfg.get("stream_id") or "").strip() or (matched or {}).get("stream_id", "")
    label = (
        str(cfg.get("source_label") or "").strip()
        or (matched or {}).get("label")
        or str(cfg.get("source_code") or "IPS")
    )
    return stream_id.strip(), label[:128]


def public(db: Session) -> dict[str, Any]:
    """给页面的配置视图：含可选数据源、最终生效的 stream_id 与来源名。"""
    cfg = load(db)
    cfg["enabled"] = bool(cfg["enabled"])
    cfg["record_src_ip"] = bool(cfg["record_src_ip"])
    streams = _stream_map(db)
    stream_id, label = _resolve_stream(db, cfg)
    cfg["streams"] = streams
    cfg["effective_stream_id"] = stream_id
    cfg["effective_source_label"] = label
    cfg["stream_ready"] = bool(stream_id)
    cfg["cursor_end"] = _iso(cfg.get("cursor_end"))
    cfg["last_run_at"] = _iso(cfg.get("last_run_at"))
    return cfg


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _clean_field(value: Any, name: str, *, required: bool = False) -> str:
    text = str(value if value is not None else "").strip()
    if not text:
        if required:
            raise BizError(f"{name}不能为空", 400, 400)
        return ""
    if not _FIELD_RE.match(text):
        raise BizError(f"{name}「{text}」不是合法的 Graylog 字段名", 400, 400)
    return text


def save(db: Session, data: dict[str, Any], operator: str = "system") -> dict[str, Any]:
    """保存采集设置（单行 upsert）；切换数据源 / stream / 查询时重置增量水位。"""
    current = load(db)
    row = _ensure_row(db)

    def _pick(key: str) -> Any:
        return data[key] if key in data and data[key] is not None else current.get(key)

    streams = _stream_map(db)
    codes = {s["source_code"] for s in streams}
    source_code = str(_pick("source_code") or "ips").strip().lower()[:16]
    if codes and source_code not in codes:
        raise BizError(f"数据源需为 {'/'.join(sorted(codes))} 之一", 400, 400)

    stream_id = str(_pick("stream_id") or "").strip()
    if len(stream_id) > 64:
        raise BizError("stream_id 过长（最多 64 字符）", 400, 400)

    query = str(_pick("query") or "").strip()
    if not query:
        raise BizError("查询条件不能为空（如 onesig_app_name:dns）", 400, 400)
    if len(query) > 255:
        raise BizError("查询条件过长（最多 255 字符）", 400, 400)

    domain_field = _clean_field(_pick("domain_field"), "域名列名", required=True)
    threat_field = _clean_field(_pick("threat_field"), "威胁分类列名")
    app_field = _clean_field(_pick("app_field"), "威胁类型列名")
    src_ip_field = _clean_field(_pick("src_ip_field"), "来源 IP 列名")
    source_label = str(_pick("source_label") or "").strip()[:128]

    interval = int(_pick("interval_seconds") or DEFAULTS["interval_seconds"])
    if not INTERVAL_MIN <= interval <= INTERVAL_MAX:
        raise BizError(f"采集间隔需在 {INTERVAL_MIN}–{INTERVAL_MAX} 秒之间", 400, 400)
    backfill = int(_pick("backfill_days") or 0)
    if not BACKFILL_MIN <= backfill <= BACKFILL_MAX:
        raise BizError(f"回填天数需在 {BACKFILL_MIN}–{BACKFILL_MAX} 天之间", 400, 400)

    # 换了取数目标后旧水位不再成立，置空避免按旧位置跳过新流日志
    target_changed = (
        source_code != str(current.get("source_code") or "")
        or stream_id != str(current.get("stream_id") or "")
        or query != str(current.get("query") or "")
    )

    row.enabled = 1 if bool(_pick("enabled")) else 0
    row.source_code = source_code
    row.stream_id = stream_id
    row.query = query
    row.domain_field = domain_field
    row.threat_field = threat_field
    row.app_field = app_field
    row.src_ip_field = src_ip_field
    row.source_label = source_label
    row.interval_seconds = interval
    row.backfill_days = backfill
    row.record_src_ip = 1 if bool(_pick("record_src_ip")) else 0
    if target_changed:
        row.cursor_end = None
    row.updated_by = operator
    row.updated_at = utcnow()
    db.commit()
    logger.info("恶意域名采集配置已更新（by %s）：source=%s stream=%s enabled=%s",
                operator, source_code, stream_id, bool(row.enabled))
    return public(db)


# ---------------------------------------------------------------- 取数 / 归一
def _parse_ts(value: Any) -> datetime | None:
    """把 Graylog 时间戳解析成 naive UTC；解析不了返回 None（只影响时间列）。"""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    text = str(value).strip()
    if not text or text.lower() in _BLANK:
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


def _text(value: Any) -> str:
    """取标量文本：list 取首元素、dict 跳过、占位符当空。"""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    if isinstance(value, dict) or value is None:
        return ""
    text = str(value).strip()
    return "" if text.lower() in _BLANK else text


def _clean_domain(value: Any) -> str:
    text = _text(value).lower().strip().rstrip(".")
    if not text or len(text) > 253 or text.startswith("*."):
        return ""
    if "://" in text or "/" in text or " " in text:
        return ""
    try:
        ipaddress.ip_address(text)
        return ""
    except ValueError:
        pass
    return text if _DOMAIN_RE.match(text) else ""


def _clean_ip(value: Any) -> str:
    text = _text(value)
    if not text:
        return ""
    if text.startswith("[") and "]" in text:          # [2001:db8::1]:443
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and "." in text:       # 10.0.0.1:41234
        host, port = text.split(":", 1)
        if port.isdigit():
            text = host
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return ""
    return text[:64]


def _merge_entry(target: dict[str, Any], item: dict[str, Any]) -> None:
    target["hits"] += item["hits"]
    if item["first"] and (target["first"] is None or item["first"] < target["first"]):
        target["first"] = item["first"]
    if item["last"] and (target["last"] is None or item["last"] > target["last"]):
        target["last"] = item["last"]
    for name in item["threats"]:
        if name not in target["threats"]:
            target["threats"].append(name)
    if item["app"] and not target["app"]:
        target["app"] = item["app"]
    if item["src_ip"]:
        target["src_ip"] = item["src_ip"]
    if item["sample"] and (target["last"] is None or item["last"] is None
                           or item["last"] >= target["last"]):
        target["sample"] = item["sample"]


def _parse_records(records: list[dict[str, Any]], cfg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """把一批原始记录按域名聚合成 {domain: {hits, first, last, threats, app, src_ip, sample}}。"""
    dfield = str(cfg.get("domain_field") or "").lower()
    tfield = str(cfg.get("threat_field") or "").lower()
    afield = str(cfg.get("app_field") or "").lower()
    if cfg.get("record_src_ip", True):
        custom = str(cfg.get("src_ip_field") or "").strip().lower()
        src_fields = [custom] if custom else list(_SRC_IP_FIELDS)
    else:
        src_fields = []
    out: dict[str, dict[str, Any]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        domain = _clean_domain(rec.get(dfield))
        if not domain:
            continue
        ts = _parse_ts(rec.get("timestamp"))
        threat = _text(rec.get(tfield))[:120] if tfield else ""
        app = _text(rec.get(afield))[:32] if afield else ""
        src_ip = ""
        for col in src_fields:
            src_ip = _clean_ip(rec.get(col))
            if src_ip:
                break
        sample: dict[str, Any] = {}
        for raw_col in (cfg.get("domain_field"), cfg.get("threat_field"), cfg.get("app_field")):
            col = str(raw_col or "").strip()
            if not col:
                continue
            value = _text(rec.get(col.lower()))
            if value:
                sample[col] = value[:160]
        if ts is not None:
            sample["timestamp"] = ts.isoformat() + "Z"

        item = out.get(domain)
        if item is None:
            item = {
                "domain": domain, "hits": 0, "first": None, "last": None,
                "threats": [], "app": "", "src_ip": "", "sample": None,
            }
            out[domain] = item
        item["hits"] += 1
        if ts is not None:
            if item["first"] is None or ts < item["first"]:
                item["first"] = ts
            if item["last"] is None or ts > item["last"]:
                item["last"] = ts
        if threat and threat not in item["threats"]:
            item["threats"].append(threat)
        if app and not item["app"]:
            item["app"] = app
        if src_ip:
            item["src_ip"] = src_ip
        if sample and (item["sample"] is None or item["last"] is None
                       or ts is None or ts >= item["last"]):
            item["sample"] = sample
    return out


def _slice_windows(start: datetime, end: datetime,
                   seconds: int = SLICE_SECONDS) -> list[tuple[datetime, datetime]]:
    """把 [start, end] 切成不超过 seconds 的连续窗口，回填/首轮按天分片。"""
    if end <= start:
        return []
    out: list[tuple[datetime, datetime]] = []
    cursor = start
    step = timedelta(seconds=max(60, seconds))
    while cursor < end:
        nxt = min(cursor + step, end)
        out.append((cursor, nxt))
        cursor = nxt
    return out


def _fetch_slice(cfg: dict[str, Any], stream_id: str, start: datetime, end: datetime,
                 db: Session, limit: int = SLICE_LIMIT) -> list[dict[str, Any]]:
    """向 Graylog MCP 取一段日志（只读，指定列，被拒时退回不指定列重试一次）。"""
    pcfg = patrol.load_config(db)
    client = patrol.build_client(pcfg, db)
    fields: list[str] = []
    for col in (cfg.get("domain_field"), cfg.get("threat_field"), cfg.get("app_field"),
                cfg.get("src_ip_field") or "src_ip", "source_ip", "timestamp"):
        col = str(col or "").strip()
        if col and col not in fields:
            fields.append(col)
    query = str(cfg.get("query") or "*")
    schema = patrol._tool_schema(client, pcfg.tool)
    args = patrol.map_arguments(
        schema, stream_id=stream_id, query=query, start=start, end=end,
        limit=limit, fields=fields,
    ) or {
        "stream_id": stream_id, "query": query,
        "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limit": limit, "fields": fields,
    }
    try:
        result = client.call_tool(pcfg.tool, args)
    except McpError:
        if not fields:
            raise
        fallback = patrol.map_arguments(
            schema, stream_id=stream_id, query=query, start=start, end=end,
            limit=limit, fields=[],
        ) or {
            "stream_id": stream_id, "query": query,
            "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "limit": limit,
        }
        result = client.call_tool(pcfg.tool, fallback)
    return patrol.extract_records(patrol.parse_tool_result(result))


# ---------------------------------------------------------------- 入库
def _upsert(db: Session, parsed: dict[str, dict[str, Any]], source_label: str,
            now: datetime) -> tuple[int, int]:
    """按域名 upsert；返回 (新增域名数, 已有域名更新数)。"""
    if not parsed:
        return 0, 0
    domains = list(parsed.keys())
    existing: dict[str, ThreatDomain] = {}
    for i in range(0, len(domains), 500):        # 分块避开 SQLite 参数上限
        chunk = domains[i:i + 500]
        for row in db.query(ThreatDomain).filter(ThreatDomain.domain.in_(chunk)).all():
            existing[row.domain] = row
    created = updated = 0
    for domain, item in parsed.items():
        row = existing.get(domain)
        if row is None:
            row = ThreatDomain(
                domain=domain, threat_names=None, app_name=None, hit_count=0,
                first_seen=None, last_seen=None, last_src_ip=None,
                source_label=source_label or None, sample=None,
            )
            db.add(row)
            created += 1
        else:
            updated += 1
        row.hit_count = int(row.hit_count or 0) + int(item["hits"])
        if item["first"] and (row.first_seen is None or item["first"] < row.first_seen):
            row.first_seen = item["first"]
        if item["last"] and (row.last_seen is None or item["last"] > row.last_seen):
            row.last_seen = item["last"]
        names = [n for n in (row.threat_names or "").split(",") if n]
        for name in item["threats"]:
            if name not in names:
                names.append(name)
        row.threat_names = ",".join(names)[:255] or None
        if item["app"]:
            row.app_name = str(item["app"])[:32]
        if item["src_ip"]:
            row.last_src_ip = str(item["src_ip"])[:64]
        if source_label:
            row.source_label = source_label[:128]
        if item["sample"]:
            row.sample = item["sample"]
        row.updated_at = now
    db.flush()
    return created, updated


def run_collect(db: Session, trigger: str = "cron", backfill_days: int | None = None,
                operator: str = "system") -> dict[str, Any]:
    """执行一轮采集：增量（cron/manual）或按天切片回填；失败不推进水位。"""
    cfg = load(db)
    now = utcnow()
    if trigger == "cron":
        if not cfg["enabled"]:
            return {"status": "skipped", "message": "恶意域名采集未启用"}
        last = cfg.get("last_run_at")
        if last is not None:
            elapsed = (now - last).total_seconds()
            if elapsed < max(int(cfg["interval_seconds"]) - 5, 30):
                return {"status": "skipped",
                        "message": f"距上轮 {int(elapsed)}s，未到间隔 {cfg['interval_seconds']}s"}

    row = _ensure_row(db)
    stream_id, source_label = _resolve_stream(db, cfg)
    if not stream_id:
        msg = (f"未找到数据源「{cfg['source_code']}」的 stream_id：请先在「数据源」绑定 "
               f"stream_id，或在采集设置里直接填写")
        _mark(db, row, now, "skipped", msg, 0, 0, 0, keep_cursor=True)
        return {"status": "skipped", "message": msg}

    if backfill_days is not None:
        # 显式回填：按用户指定天数重扫窗口（重复执行会重复累加命中次数，页面有提示）
        days = max(BACKFILL_MIN, min(int(backfill_days), BACKFILL_MAX))
        start = now - timedelta(days=days) if days > 0 else now - timedelta(hours=1)
        windows = _slice_windows(start, now)
        mode = "backfill"
    elif cfg.get("cursor_end") is None:
        # 首轮（cron 或第一次手动）：按默认回填天数把历史补进来
        days = max(BACKFILL_MIN, min(int(cfg["backfill_days"]), BACKFILL_MAX))
        start = now - timedelta(days=days) if days > 0 else now - timedelta(hours=1)
        windows = _slice_windows(start, now)
        mode = "backfill"
    else:
        # 增量：从上次水位到当前时刻（cron 与无参手动采集共用，不重复计数）
        start = cfg["cursor_end"]
        windows = [(start, now)] if now > start else []
        mode = "incremental"

    total_records = 0
    truncated = False
    merged: dict[str, dict[str, Any]] = {}
    try:
        for (win_start, win_end) in windows:
            records = _fetch_slice(cfg, stream_id, win_start, win_end, db)
            if len(records) >= SLICE_LIMIT:
                truncated = True
            total_records += len(records)
            parsed = _parse_records(records, cfg)
            for domain, item in parsed.items():
                current = merged.get(domain)
                if current is None:
                    merged[domain] = item
                else:
                    _merge_entry(current, item)
            if trigger == "manual":
                # 手动采集视为用户主动操作：进度实时落库，页面刷新能看到中间结果
                db.commit()
    except Exception as exc:  # noqa: BLE001 - 采集失败不能把定时任务打挂
        logger.warning("恶意域名采集失败（trigger=%s）：%s", trigger, exc)
        db.rollback()
        row = _ensure_row(db)
        msg = f"{type(exc).__name__}: {exc}"[:255]
        _mark(db, row, now, "error", msg, 0, 0, 0, keep_cursor=True)
        return {"status": "error", "message": msg}

    created, updated = _upsert(db, merged, source_label, now)
    msg = (f"{'回填' if mode == 'backfill' else '增量'}：拉取 {total_records} 条，"
           f"域名 {len(merged)} 个（新增 {created} / 已有 {updated}）")
    if truncated:
        msg += f"；有窗口达到单次上限 {SLICE_LIMIT} 条，建议缩小回填天数或采集间隔"
    _mark(db, row, now, "ok", msg[:255], total_records, created, updated)
    logger.info("恶意域名采集完成（%s）：%s", trigger, msg)
    return {
        "status": "ok", "mode": mode, "fetched": total_records,
        "domains": len(merged), "new": created, "updated": updated, "message": msg,
    }


def _mark(db: Session, row: ThreatDomainSetting, now: datetime, status: str,
          message: str, fetched: int, new: int, changed: int,
          keep_cursor: bool = False) -> None:
    row.last_run_at = now
    row.last_status = status
    row.last_message = message[:255]
    row.last_fetched = int(fetched)
    row.last_new = int(new)
    row.last_changed = int(changed)
    if not keep_cursor:
        row.cursor_end = now
    db.commit()


# ---------------------------------------------------------------- 查询 / 导出
def _filtered(db: Session, keyword: str = "", threat: str = ""):
    q = db.query(ThreatDomain)
    kw = (keyword or "").strip().lower()
    if kw:
        q = q.filter(ThreatDomain.domain.like(f"%{kw}%"))
    th = (threat or "").strip()
    if th:
        q = q.filter(ThreatDomain.threat_names.like(f"%{th}%"))
    return q


def _domain_out(row: ThreatDomain) -> dict[str, Any]:
    return {
        "id": row.id,
        "domain": row.domain,
        "threat_names": [n for n in (row.threat_names or "").split(",") if n],
        "app_name": row.app_name or "",
        "hit_count": int(row.hit_count or 0),
        "first_seen": _iso(row.first_seen),
        "last_seen": _iso(row.last_seen),
        "last_src_ip": row.last_src_ip or "",
        "source_label": row.source_label or "",
        "sample": row.sample,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def list_domains(db: Session, *, page: int = 1, page_size: int = 20,
                 keyword: str = "", threat: str = "") -> dict[str, Any]:
    page = max(1, int(page or 1))
    page_size = max(1, min(int(page_size or 20), 200))
    query = _filtered(db, keyword, threat)
    # Query.count() 会把整行（含 sample JSON）包进派生表；计数只数主键。
    total = int(query.with_entities(func.count(ThreatDomain.id)).scalar() or 0)
    rows = (
        query.order_by(ThreatDomain.last_seen.desc(), ThreatDomain.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "items": [_domain_out(r) for r in rows],
        "total": total, "page": page, "page_size": page_size,
    }


def overview(db: Session) -> dict[str, Any]:
    """顶部统计：总域名数、24h 新增、威胁分类分布、最近采集结果。"""
    cfg = load(db)
    total = db.query(func.count(ThreatDomain.id)).scalar() or 0
    since = utcnow() - timedelta(hours=24)
    new_24h = (
        db.query(func.count(ThreatDomain.id))
        .filter(ThreatDomain.first_seen >= since)
        .scalar()
        or 0
    )
    rows = (
        db.query(ThreatDomain.threat_names, func.count(ThreatDomain.id))
        .group_by(ThreatDomain.threat_names)
        .all()
    )
    counts: dict[str, int] = {}
    for names, cnt in rows:
        for name in (names or "").split(","):
            name = name.strip()
            if name:
                counts[name] = counts.get(name, 0) + int(cnt or 0)
    threats = [
        {"name": name, "count": count}
        for name, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    ]
    return {
        "total": int(total),
        "new_24h": int(new_24h),
        "threats": threats,
        "enabled": bool(cfg["enabled"]),
        "last_run_at": _iso(cfg.get("last_run_at")),
        "last_status": cfg.get("last_status"),
        "last_message": cfg.get("last_message"),
        "last_fetched": int(cfg.get("last_fetched") or 0),
        "last_new": int(cfg.get("last_new") or 0),
        "last_changed": int(cfg.get("last_changed") or 0),
        "cursor_end": _iso(cfg.get("cursor_end")),
    }


def export_csv(db: Session, keyword: str = "", threat: str = "") -> str:
    """导出 CSV 文本（UTF-8 BOM，Excel 直接打开不乱码）。"""
    rows = (
        _filtered(db, keyword, threat)
        .order_by(ThreatDomain.last_seen.desc(), ThreatDomain.id.desc())
        .limit(EXPORT_MAX)
        .all()
    )
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(["域名", "威胁分类", "类型", "命中次数", "首次发现", "最近命中",
                     "最近来源IP", "来源", "最近样本"])
    for r in rows:
        writer.writerow([
            r.domain,
            (r.threat_names or "").replace(",", " / "),
            r.app_name or "",
            int(r.hit_count or 0),
            _iso(r.first_seen) or "",
            _iso(r.last_seen) or "",
            r.last_src_ip or "",
            r.source_label or "",
            _sample_text(r.sample),
        ])
    return buf.getvalue()


def _sample_text(sample: Any) -> str:
    if not sample:
        return ""
    if isinstance(sample, str):
        return sample[:300]
    try:
        return json.dumps(sample, ensure_ascii=False)[:300]
    except (TypeError, ValueError):
        return str(sample)[:300]
