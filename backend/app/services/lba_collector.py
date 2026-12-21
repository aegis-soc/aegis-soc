"""LBA 采集器（lba-collector）：零信任流 → 用户×小时预聚合落库。

与页面实时聚合（``lba._aggregate``）的关系：
- 采集器由 Beat 每 5 分钟唤醒，按水位增量拉日志、按小时桶合并进
  ``lba_user_hourly``，之后页面读本地表，秒开且不受单次 5000 条截断；
- 页面在采集器未运行/未覆盖时自动回落实时聚合（见 ``lba._collect_users``），
  两条路径产出同构的用户统计，风险口径共用 ``lba._classify_risk``。

增量语义：水位 ``watermark`` = 已合并记录的最大 ``seen_at``；每轮取
``[watermark - OVERLAP, now]``，重叠 2 分钟兜住 Graylog 迟到记录，重叠窗口
内的重复靠 ``event_keys`` 去重（请求计数不会因重叠而虚增）。
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import LbaCollectState, LbaDeviceRegistry, LbaUserHourly
from app.services import lba, patrol

logger = logging.getLogger("aegis")

OVERLAP = timedelta(minutes=2)     # 两轮采集窗口重叠，兜住迟到/边界重复
EVENTS_CAP = 200                   # 每小时桶时间线事件封顶（超出丢最旧）
KEYS_CAP = 1000                    # 每小时桶去重键封顶
IPS_CAP = 500                      # 每小时桶 IP 明细封顶（TEXT 列 64KB，防撑爆）
DEVICES_CAP = 100                  # 每小时桶设备明细封顶
DEVICE_IPS_CAP = 50                # 单设备 IP 明细封顶
DOMAINS_CAP = 200                  # 每小时桶域名计数封顶
FETCH_LIMIT = lba.FETCH_LIMIT      # 单次拉取上限（与页面实时聚合同口径）
FIRST_BACKFILL = timedelta(days=30)  # 首轮无水位时回填范围（2026-12-02 扩到 30 天）
CATCHUP_ROUNDS = 10                # 单轮采集的回溯补拉轮数（被截断时向更早分页）
# 匿名主体占位名：身份字段拿不到时用它承载流量（2026-12-13 现场断流修复）。
# 用固定占位而不是按 src_ip 拆，是为了不把「一个出口 NAT 几十人」虚增成几十个
# 假用户；具体是哪些 IP 在匿名访问，仍由每行的 ``ips`` 明细承载。
ANON_USER = "(anonymous)"


def _rev() -> str:
    """本进程的代码版本，写进 ``last_message``。

    为什么采集器要自报版本：只升一半时（api/前端换了、worker 还在跑旧容器），
    页面上的 commit 戳来自 api，采集结果来自 worker，两者不一致却没有任何一处
    会显示出来。2026-12-13 现场第三次踩到这里——前端显示 ``f469b00``，而
    「匿名不入表」的行为证明 worker 还是旧代码。``last_message`` 带 ``rev=``
    后，一眼就能对上。
    """
    try:
        from app.services.version_info import get_version_info
        return get_version_info().get("commit") or "unknown"
    except Exception:       # 版本模块异常绝不能影响采集主流程
        return "unknown"


def _event_key(rec: dict[str, Any]) -> str:
    """事件去重键：时间+身份+动作+目标，同一事件跨轮重复可识别。"""
    raw = "|".join([
        str(int(rec["seen_at"].timestamp() * 1000)), str(rec["username"] or ""),
        rec["method"], rec["url"], rec["src_ip"], str(rec["status_code"]),
    ])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:32]


def _load_json(text: str | None, default: Any) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


JSON_SAFE_BYTES = 60000   # events/keys/ips/devices/domains 均为 TEXT 列（上限 64KB），留余量


def _fit_json(payload: Any) -> str:
    """序列化并保证不超过 TEXT 列容量。

    真机事故（2026-11-29）：重度用户单小时 200 条事件（url/domain 各最长 255
    字符，多设备×50IP）JSON 超 64KB 被 MySQL 静默截断 → 非法 JSON →
    _load_json 解析失败返回空 → requests 计数正常但**时间线一片空白**。
    超限时按半数逐级丢内容（list 丢尾部=最旧，dict 丢排序靠后的），
    宁可丢明细也不能让列变成非法 JSON（去重键丢了还会导致重复计数）。
    """
    def dump(obj: Any) -> str:
        return json.dumps(obj, ensure_ascii=False, default=str)

    text = dump(payload)
    if len(text.encode("utf-8")) <= JSON_SAFE_BYTES:
        return text
    trimmed = payload
    while len(text.encode("utf-8")) > JSON_SAFE_BYTES:
        if isinstance(trimmed, list):
            trimmed = trimmed[:max(1, len(trimmed) // 2)]
        elif isinstance(trimmed, dict):
            trimmed = dict(list(trimmed.items())[:max(1, len(trimmed) // 2)])
        else:
            break
        text = dump(trimmed)
    return text


def _bucket_of(seen_at: datetime) -> datetime:
    return seen_at.replace(minute=0, second=0, microsecond=0)


def _ts_str(value: datetime) -> str:
    """JSON 里存的时间统一成 %Y-%m-%d %H:%M:%S 字符串：格式固定，字典序即时间序，
    第二轮合并从 JSON 读回后可直接 min/max 比较（datetime 与 str 混比会崩）。"""
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _cap_by(mapping: dict[str, Any], cap: int) -> dict[str, Any]:
    """dict 明细按「最后活跃时间」倒序保留前 cap 条（ips/devices 用 last，domains 用计数）。"""
    if len(mapping) <= cap:
        return mapping

    def sort_key(item: tuple[str, Any]) -> Any:
        value = item[1]
        if isinstance(value, dict):
            return value.get("last") or value.get("last_active") or ""
        return value          # domains 的 value 是计数

    kept = sorted(mapping.items(), key=sort_key, reverse=True)[:cap]
    return dict(kept)


def _merge_group(db: Session, username: str, bucket: datetime,
                 group: list[dict[str, Any]]) -> None:
    """把同一 (用户, 小时桶) 的记录增量合并进一行。"""
    group.sort(key=lambda r: r["seen_at"])
    row = db.query(LbaUserHourly).filter_by(username=username, bucket=bucket).first()
    if row is None:
        row = LbaUserHourly(username=username, bucket=bucket, last_active=bucket)
        db.add(row)
        db.flush()

    keys = list(_load_json(row.event_keys, []))
    key_set = set(keys)
    events = list(_load_json(row.events, []))
    ips = _load_json(row.ips, {})
    devices = _load_json(row.devices, {})
    domains = _load_json(row.domains, {})

    requests_delta = 0
    fails_delta = 0
    last_active = row.last_active
    for rec in group:
        key = rec.setdefault("_key", _event_key(rec))
        if key in key_set:
            continue                    # 重叠窗口里的重复事件：不计数不重复入库
        key_set.add(key)
        keys.append(key)
        requests_delta += 1
        if rec["status_code"] in (401, 403):
            fails_delta += 1
        events.append({
            "k": key, "ts": lba._ts_ms(rec["seen_at"]), "url": rec["url"],
            "domain": rec["domain"], "method": rec["method"],
            "status_code": rec["status_code"], "src_ip": rec["src_ip"],
            "app_id": rec["app_id"],
        })
        if rec["seen_at"] > last_active:
            last_active = rec["seen_at"]
        if rec["src_ip"]:
            seen = _ts_str(rec["seen_at"])
            entry = ips.setdefault(rec["src_ip"], {
                "first": seen, "last": seen,
                "internal": rec["internal"], "country": rec["country"],
                "city": rec["city"], "isp": rec["isp"], "clients": []})
            entry["first"] = min(entry["first"], seen)
            entry["last"] = max(entry["last"], seen)
            if not entry.get("country") and rec["country"]:
                entry["country"] = rec["country"]
            # 记录该 IP 的客户端类型（协同客户端豁免判定的素材；list 保 JSON 兼容）
            ua_c = rec.get("ua_class") or ""
            if ua_c and ua_c not in entry["clients"]:
                entry["clients"].append(ua_c)
        # 物理终端指纹（2026-12-06）：用户 × 平台；平台未知时回退终端类型
        platform = lba.platform_of(rec)
        terminal = lba.terminal_of_platform(platform) or lba.terminal_class_of(
            rec["ua_class"])
        dkey = lba.device_key_of(username, terminal, platform)
        device = devices.setdefault(dkey, {
            "ua_class": rec["ua_class"],
            "terminal_class": terminal,
            "platform": platform,
            "channel": lba.channel_of(rec["browser"] or ""),
            "browser": rec["browser"], "browser_ver": rec["browser_ver"],
            "ua_raw": rec["ua_raw"], "managed": "unknown", "ips": {},
            "browsers": [], "last_active": _ts_str(rec["seen_at"])})
        device["last_active"] = max(device["last_active"], _ts_str(rec["seen_at"]))
        # 物理终端口径：一台机器用过的浏览器都记在这台设备上（2026-12-06）
        label = f'{rec["browser"] or ""} {rec["browser_ver"] or ""}'.strip()
        if label:
            browsers = device.setdefault("browsers", [])
            if label not in browsers:
                browsers.append(label)
        # 设备级 IP 明细：与实时聚合 device["ips"] 同键名（first_seen/last_seen），
        # 用户详情页设备卡片直接复用 _device_payload 渲染
        if rec["src_ip"]:
            seen = _ts_str(rec["seen_at"])
            dip = device["ips"].setdefault(rec["src_ip"], {
                "first_seen": seen, "last_seen": seen,
                "internal": rec["internal"], "country": rec["country"],
                "city": rec["city"], "isp": rec["isp"]})
            dip["first_seen"] = min(dip["first_seen"], seen)
            dip["last_seen"] = max(dip["last_seen"], seen)
            if len(device["ips"]) > DEVICE_IPS_CAP:
                device["ips"] = dict(sorted(
                    device["ips"].items(),
                    key=lambda kv: kv[1]["last_seen"], reverse=True)[:DEVICE_IPS_CAP])
        if rec["domain"]:
            domains[rec["domain"]] = domains.get(rec["domain"], 0) + 1

    if requests_delta == 0:             # 全是重叠重复，只可能推进 last_active
        row.last_active = max(row.last_active, last_active)
        return

    row.requests += requests_delta
    row.fails += fails_delta
    row.events = _fit_json(sorted(events, key=lambda e: e["ts"], reverse=True)[:EVENTS_CAP])
    row.event_keys = _fit_json(keys[-KEYS_CAP:])
    # 明细列有封顶：TEXT 上限 64KB，重度用户（NAT 出口等）一小时也可能出几百 IP，
    # 超限写入会让整轮采集失败——按最近活跃保留 N 条，聚合层 union 不受影响
    row.ips = _fit_json(_cap_by(ips, IPS_CAP))
    row.devices = _fit_json(_cap_by(devices, DEVICES_CAP))
    row.domains = _fit_json(_cap_by(domains, DOMAINS_CAP))
    row.last_active = max(row.last_active, last_active)
    if not row.display_name:
        for rec in group:
            if rec["display_name"]:
                row.display_name = rec["display_name"]
                break


def _sync_devices(db: Session, records: list[dict[str, Any]]) -> int:
    """把本轮记录里的设备同步进台账（``lba_device_registry``），返回设备台数。

    为什么在写入时维护（2026-12-06）：概览的设备台数原先从 hourly 的 devices
    JSON 现算，只能覆盖候选集 300 人。设备是低基数慢变化数据，写入时按
    (用户, 物理终端) upsert，读取时一条 COUNT —— 统计不该解析明细。

    ``device_key = sha1(username|platform)``（2026-12-06 二次修订）：一台
    Windows 笔记本 + 一台 Linux 服务器是两台终端；同一台机器换浏览器、
    升级版本都不产生新设备；``browsers`` 记这台机器用过的浏览器集合。
    ``platform`` 不可识别时指纹回退终端类型，与升级前口径一致。
    """
    pending: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in records:
        name = rec.get("username")
        if not name:
            continue
        platform = lba.platform_of(rec)
        terminal = lba.terminal_of_platform(platform) or lba.terminal_class_of(
            rec.get("ua_class"))
        key = (name, lba.device_key_of(name, terminal, platform))
        item = pending.setdefault(key, {
            "terminal": terminal, "platform": platform,
            "channel": lba.channel_of(rec.get("browser") or ""),
            "first": rec["seen_at"], "last": rec["seen_at"],
            "ua_class": rec.get("ua_class"), "browser": rec.get("browser"),
            "browser_ver": rec.get("browser_ver"), "ua_raw": rec.get("ua_raw"),
            "browsers": [],
        })
        item["first"] = min(item["first"], rec["seen_at"])
        if rec["seen_at"] >= item["last"]:
            item["last"] = rec["seen_at"]
            item["channel"] = lba.channel_of(rec.get("browser") or "")
            for field in ("ua_class", "browser", "browser_ver", "ua_raw"):
                if rec.get(field):
                    item[field] = rec[field]
        label = f'{rec.get("browser") or ""} {rec.get("browser_ver") or ""}'.strip()
        if label and label not in item["browsers"]:
            item["browsers"].append(label)
    if not pending:
        return 0

    usernames = {name for name, _ in pending}
    existing: dict[tuple[str, str], LbaDeviceRegistry] = {}
    names = list(usernames)
    for i in range(0, len(names), 500):      # 分批 IN，避免单条 SQL 参数过多
        chunk = names[i:i + 500]
        for row in db.query(LbaDeviceRegistry).filter(
                LbaDeviceRegistry.username.in_(chunk)).all():
            existing[(row.username, row.device_key)] = row

    for (name, dkey), item in pending.items():
        browsers = sorted(item["browsers"], key=lambda s: s, reverse=True)[:16]
        row = existing.get((name, dkey))
        if row is None:
            db.add(LbaDeviceRegistry(
                username=name, device_key=dkey, terminal_class=item["terminal"],
                platform=item["platform"], channel=item["channel"],
                ua_class=item["ua_class"], browser=item["browser"],
                browser_ver=item["browser_ver"], ua_raw=item["ua_raw"],
                browsers=_fit_json(browsers), managed="unknown",
                first_seen=item["first"], last_seen=item["last"]))
            continue
        row.terminal_class = item["terminal"]
        row.platform = item["platform"]
        row.first_seen = min(row.first_seen, item["first"])
        if item["last"] >= row.last_seen:
            row.last_seen = item["last"]
            row.channel = item["channel"] or row.channel
            row.ua_class = item["ua_class"] or row.ua_class
            row.ua_raw = item["ua_raw"] or row.ua_raw
            row.browser = item["browser"] or row.browser
            row.browser_ver = item["browser_ver"] or row.browser_ver
        merged = list(_load_json(row.browsers, []))
        for label in browsers:
            if label not in merged:
                merged.append(label)
        row.browsers = _fit_json(merged[:16])
    db.flush()
    return len(pending)


def merge_records(db: Session, records: list[dict[str, Any]]) -> int:
    """归一记录 → 按 (用户, 小时桶) 分组合并；身份缺失归入 ``(anonymous)``。

    2026-12-13 现场修复：原先 ``username is None`` 直接 ``continue``，一条身份
    字段缺失的记录会被**整条丢弃**。零信任的 ``employee_id`` 只有部分消息携带，
    一旦映射没覆盖，单轮 4000+ 条全部消失，预聚合表从某个时刻起再也不涨，
    而页面把「表不涨」如实呈现为「该时段没有登录行为」——一次运维事故被显示成
    一条正常结论，排查了两轮才定位。

    所以匿名不再是「不进表」，而是进一个固定占位主体：流量、IP、域名、时段都
    保留，只是不计入用户维度（``users`` 返回值排除它，用户数不虚高）。这样
    「拿不到身份」和「没人访问」在页面上从此长得不一样。
    """
    groups: dict[tuple[str, datetime], list[dict[str, Any]]] = {}
    for rec in records:
        name = rec["username"] or ANON_USER
        groups.setdefault((name, _bucket_of(rec["seen_at"])), []).append(rec)
    for (username, bucket), group in groups.items():
        _merge_group(db, username, bucket, group)
    # 同一批记录顺带维护设备台账（低基数、幂等），页面设备数读台账不再扫 JSON。
    # 匿名记录不建设备台账：没有身份的设备指纹无法归属到人，建了也无法使用。
    _sync_devices(db, records)
    db.flush()
    return len({username for username, _ in groups if username != ANON_USER})


def run_collect(db: Session, trigger: str = "cron",
                cfg: Any = None) -> dict[str, Any]:
    """一轮增量采集：拉日志 → 合并落库 → 推进水位。可安全重复执行。"""
    now = utcnow()
    try:
        cfg = cfg or patrol.load_config(db)
        stream = lba._ztna_stream(cfg)
    except Exception as exc:            # 数据源未配置/停用：记状态即可，不算失败
        _mark(db, now, "skipped", str(exc)[:250])
        return {"skipped": str(exc)[:250]}

    client = patrol.build_client(cfg)
    state = db.query(LbaCollectState).filter_by(source_code="ztna").first()
    if state is None:
        state = LbaCollectState(source_code="ztna")
        db.add(state)
        db.flush()
    start = state.watermark or (now - FIRST_BACKFILL)
    fetch_start = start - OVERLAP      # 回退重叠窗口，兜住迟到/边界重复（靠事件键去重）
    end = now

    records, status = patrol._fetch_stream(client, stream, fetch_start, end, FETCH_LIMIT, cfg=cfg)
    if status.get("error"):
        _mark(db, now, "error", f"fetched=0 {status['error']}"[:250])
        return {"error": status["error"][:250]}

    norm = lba._norm_records(records, end)
    users = merge_records(db, norm)
    # 匿名条数单独计数：没有身份字段的记录被 merge_records 直接跳过（不入表），
    # 于是「 fetched 几千条 / users=0 」有两种完全不同的成因——全匿名（身份列
    # 没映射出来）与解析失败（时间戳/表结构）。只记 users 时两者同形，页面只能
    # 猜；而它们的处置一个是改 field_mapping、一个是查解析，差别很大。
    anonymous = sum(1 for rec in norm if not rec.get("username"))

    # 回溯补拉：单次取数达上限即被截断（Graylog 回的是最新一批），老数据出现
    # 「水位缺口」且增量永远不补——预聚合表只覆盖最近几小时，页面 1h/24h/7d
    # 三个窗口一模一样（2026-11-28 真机确认）。被截断时从本批最旧时间往前
    # 分页补拉，单轮最多 CATCHUP_ROUNDS 次，剩余缺口由后续采集轮继续补。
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
            client, stream, fetch_start, cursor_end, FETCH_LIMIT, cfg=cfg)
        if status.get("error"):
            logger.warning("LBA 回溯补拉失败（第 %s 轮）：%s", rounds + 1, status["error"])
            break
        batch = lba._norm_records(records, cursor_end)
        merge_records(db, batch)
        anonymous += sum(1 for rec in batch if not rec.get("username"))
        total_fetched += len(records)
        rounds += 1

    truncated = total_fetched >= FETCH_LIMIT
    if norm:
        newest = max(r["seen_at"] for r in norm)
        state.watermark = max(state.watermark, newest) if state.watermark else newest
    else:
        # 空轮也推进水位，避免源长时间无日志时扫描窗口越滚越大；
        # 回退 OVERLAP 保证下轮仍覆盖迟到记录
        state.watermark = max(start, end - OVERLAP)
    state.last_run_at = now
    state.last_status = "ok"
    state.fetched_total += total_fetched
    # 结构化落库：页面要能区分「上游真没日志（fetched=0）」与「拉到了但一条都没
    # 入表（fetched>0 而 users=0）」。只存 last_message 字符串时这两种在页面上
    # 完全同形，1h 空到底是没人登录还是采集异常只能靠人念日志。
    state.last_fetched = total_fetched
    state.last_users = users
    state.last_anonymous = anonymous
    # 域名可见性自证：dst_domain 没进请求清单时整列静默为空，url 又是纯路径，
    # 页面只剩「-」而看不出是「没请求」还是「设备不给」。把这轮带域名的条数
    # 写进状态行，采集器到底收到没有一眼可分（分母为归一后记录数）。
    with_domain = sum(1 for rec in norm if rec.get("domain"))
    state.last_message = (
        f"rev={_rev()} fetched={total_fetched} users={users} anon={anonymous} "
        f"domain={with_domain}/{len(norm)} "
        f"window={lba._fmt(fetch_start)}~{lba._fmt(end)}"
        + (f" 回溯{rounds}轮" if rounds else "")
        + ("（仍有缺口，下轮继续补）" if truncated else ""))[:250]
    db.commit()
    return {"fetched": total_fetched, "users": users, "anonymous": anonymous,
            "watermark": lba._fmt(state.watermark),
            "truncated": truncated, "trigger": trigger}


def _mark(db: Session, now: datetime, status: str, message: str) -> None:
    state = db.query(LbaCollectState).filter_by(source_code="ztna").first()
    if state is None:
        state = LbaCollectState(source_code="ztna")
        db.add(state)
    state.last_run_at = now
    state.last_status = status
    state.last_message = (f"rev={_rev()} {message}")[:250]
    # 失败/跳过轮没有可用的条数结论，归零避免页面沿用上一轮的数字
    state.last_fetched = 0
    state.last_users = 0
    state.last_anonymous = 0
    db.commit()


def collect_status(db: Session, light: bool = False) -> dict[str, Any]:
    """采集器状态（页面 / 诊断用）：水位、最近一轮、覆盖范围。

    ``light=True`` 跳过 ``COUNT(*)``（首屏每次请求都数全表没有意义），
    其余字段照旧——概览接口用它给「数据新鲜度」提示。

    ``verdict`` 是给页面用的**机器码**，专门回答「窗口里 0 条」到底是哪种：
    ``unconfigured`` 从没跑过 / ``stale`` 超 15 分钟没跑 / ``error`` /
    ``skipped`` 源被停用 / ``upstream_empty`` 上游真没日志 /
    ``anonymous_only`` 拉到了但**全部没有身份字段**（username 映射坏了）/
    ``parse_lost`` 拉到了但入表 0 用户且没有匿名计数（解析/表结构）/
    ``ok`` 正常。只有 ``upstream_empty`` 是「没人登录」，其余都不是。

    ``anonymous_only`` 与 ``parse_lost`` 必须分开：前者改 ``field_mapping``
    就能修（真机 2026-12-13：4,033 条全匿名，表停在 19 小时前），后者要查
    时间戳解析与表结构。两者在「fetched>0 且 users=0」上完全同形。
    """
    now = utcnow()
    state = db.query(LbaCollectState).filter_by(source_code="ztna").first()
    rows = -1 if light else int(db.query(func.count(LbaUserHourly.id)).scalar() or 0)
    # 2026-12-21 真机慢 SQL：MAX(bucket) 与 MAX(last_active) 分属两个索引，
    # 写进同一条 SQL 时 MySQL 无法各用各的索引，只能扫完整张 lba_user_hourly
    # （6.8GB 大表，单次 8.5s）；首页 /dashboard 每 120s 冷缓存都会内嵌调用本函数，
    # 叠加其它聚合后直接顶到前端 15s 超时。改成两条各自 ORDER BY ... LIMIT 1，
    # 分别走 idx_lba_user_hour_bucket / idx_lba_user_hour_last_active，O(log n)。
    last_bucket = (db.query(LbaUserHourly.bucket)
                   .order_by(LbaUserHourly.bucket.desc()).limit(1).scalar())
    data_last_seen = (db.query(LbaUserHourly.last_active)
                      .order_by(LbaUserHourly.last_active.desc()).limit(1).scalar())

    if state is None:
        return {"configured": False, "source": "ztna", "rows": rows,
                "watermark": "", "last_run_at": "", "last_status": "",
                "last_message": "", "fetched_total": 0,
                "last_fetched": 0, "last_users": 0, "last_anonymous": 0,
                "lag_minutes": None, "fresh": False,
                "data_last_bucket": lba._fmt(last_bucket) if last_bucket else "",
                "data_last_seen": lba._fmt(data_last_seen) if data_last_seen else "",
                "verdict": "unconfigured"}

    lag = (now - state.last_run_at) if state.last_run_at else None
    fresh = bool(lag is not None and lag <= lba.STORE_FRESH_AFTER)
    status = (state.last_status or "").lower()
    fetched = int(state.last_fetched or 0)
    users = int(state.last_users or 0)
    anonymous = int(getattr(state, "last_anonymous", 0) or 0)
    if not fresh:
        verdict = "stale"
    elif status in ("error", "skipped"):
        verdict = status
    elif fetched <= 0:
        verdict = "upstream_empty"
    elif users <= 0 and anonymous > 0:
        verdict = "anonymous_only"
    elif users <= 0:
        verdict = "parse_lost"
    else:
        verdict = "ok"

    return {
        "configured": True, "source": state.source_code, "rows": rows,
        "watermark": lba._fmt(state.watermark) if state.watermark else "",
        "last_run_at": lba._fmt(state.last_run_at) if state.last_run_at else "",
        "last_status": state.last_status or "",
        "last_message": state.last_message or "",
        "fetched_total": state.fetched_total,
        "last_fetched": fetched, "last_users": users, "last_anonymous": anonymous,
        "lag_minutes": int(lag.total_seconds() // 60) if lag else None,
        "fresh": fresh,
        "data_last_bucket": lba._fmt(last_bucket) if last_bucket else "",
        "data_last_seen": lba._fmt(data_last_seen) if data_last_seen else "",
        "verdict": verdict,
    }
