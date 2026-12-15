"""回补 LBA 已经入库事件里缺失的 ``domain``（只补空值，不改其它列）。

背景（2026-12-14/15）：采集器过去若干轮请求列里没有 ``dst_domain``，而
``request_uri`` 是 ``/aaa/aaa`` 纯路径派生不出域名，于是 ``lba_user_hourly.events``
里老事件的 ``domain`` 全是空串。修好采集器后**新事件**有域名，但老事件不会自愈：
``_merge_group`` 按 ``_event_key`` 去重，重复拉到也会被跳过。本脚本按小时回看
Graylog，用「同一事件键 → 域名」把老事件里的空域名补上。

用法（先用默认只读模式看命中量，再加 --apply 真正写库）：

    docker compose exec -T api python scripts/repair_lba_domain.py --hours 24
    docker compose exec -T api python scripts/repair_lba_domain.py --hours 24 --apply

说明：
- 默认只读（dry-run），不写库；加 ``--apply`` 才提交。
- 按整点小时桶处理：每个小时从「当前时刻」往更早翻页取数（``_fetch_stream`` 被
  截断时用最旧时间回退一页），与采集器回溯补拉同一策略。
- 只更新 ``events`` 里 ``domain`` 为空且 ``k`` 能匹配上的事件，并给 ``domains``
  计数补上；不动请求数、去重键、其它字段。
- 流量大（零信任约 3~5k 条/2 分钟）时单小时就要翻好几页，24h 回补耗时长，
  建议先 ``--hours 6`` 试跑，或只跑值班关心的小时范围。脚本按小时打印进度。
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 同时适配容器（脚本在 /app/scripts、包在 /app/app）与宿主机（脚本在
# <repo>/scripts、包在 <repo>/backend/app）：谁能直接看到 app 包就加谁。
# 容器里没有 /backend，只认 parent.parent/"backend" 会 import 失败。
_ROOT = Path(__file__).resolve().parent.parent
for _cand in (_ROOT / "backend", _ROOT):
    if (_cand / "app").is_dir():
        sys.path.insert(0, str(_cand))
        break

from app.database import SessionLocal, utcnow          # noqa: E402
from app.models import LbaCollectState, LbaUserHourly  # noqa: E402
from app.services import lba, lba_collector, patrol    # noqa: E402
from app.services import patrol_settings               # noqa: E402

PAGE_LIMIT = lba.FETCH_LIMIT


def _loads(text, default):
    if isinstance(text, (list, dict)):
        return text
    try:
        return json.loads(text or "")
    except (ValueError, TypeError):
        return default


def _key_of_event(row_username: str, ev: dict) -> str:
    """老事件没存 ``k`` 时按 ``_event_key`` 同口径补算。

    ``_event_key`` 里的 ``seen_at.timestamp()`` 对 naive 时间按进程本地时区解释，
    而 ``ev["ts"]`` 是 UTC 毫秒——这里还原成**同样的 naive UTC** 再交回原函数，
    保证与采集时算出的 key 一致（容器时区是不是 UTC 都对得上）。
    """
    if ev.get("k"):
        return str(ev["k"])
    return lba_collector._event_key({
        "seen_at": datetime.utcfromtimestamp(int(ev.get("ts") or 0) / 1000),
        "username": row_username,
        "method": ev.get("method") or "",
        "url": ev.get("url") or "",
        "src_ip": ev.get("src_ip") or "",
        "status_code": int(ev.get("status_code") or 0),
    })


def _fetch_hour(client, cfg, stream, hour_start: datetime, hour_end: datetime,
                limit: int, max_pages: int) -> tuple[dict[str, str], str, int]:
    """取一个小时窗口内所有「事件键 → 域名」，返回 (映射, 错误信息, 页数)。"""
    found: dict[str, str] = {}
    cursor_end = hour_end
    pages = 0
    while cursor_end > hour_start and pages < max_pages:
        records, status = patrol._fetch_stream(
            client, stream, hour_start, cursor_end, limit, cfg=cfg)
        pages += 1
        if status.get("error"):
            return found, f"第 {pages} 页取数失败：{status['error']}", pages
        if not records:
            break
        norm = lba._norm_records(records, cursor_end)
        for rec in norm:
            domain = rec.get("domain") or ""
            if domain:
                found[lba_collector._event_key(rec)] = domain
        if len(records) < limit:
            break
        oldest = min((r["seen_at"] for r in norm), default=None)
        if oldest is None:
            break
        next_end = oldest - timedelta(seconds=1)
        if next_end >= cursor_end:
            break
        cursor_end = next_end
    return found, "", pages


def repair_hour(db, found: dict[str, str], hour_start: datetime,
                apply: bool, username: str | None) -> tuple[int, int, int, int]:
    """把一个小时桶里缺失的域名补上；返回 (行数, 事件数, 缺域名数, 补上数)。"""
    query = db.query(LbaUserHourly).filter(LbaUserHourly.bucket == hour_start)
    if username:
        query = query.filter(LbaUserHourly.username == username)
    rows = query.all()
    rows_n = 0
    events_n = 0
    missing_n = 0
    fixed_n = 0
    for row in rows:
        events = _loads(row.events, [])
        if not isinstance(events, list) or not events:
            continue
        rows_n += 1
        changed = False
        domains = _loads(row.domains, {})
        if not isinstance(domains, dict):
            domains = {}
        for ev in events:
            if not isinstance(ev, dict):
                continue
            events_n += 1
            if str(ev.get("domain") or "").strip():
                continue
            missing_n += 1
            key = _key_of_event(row.username or "", ev)
            domain = found.get(key)
            if not domain:
                continue
            fixed_n += 1
            changed = True
            if apply:
                ev["domain"] = domain
                domains[domain] = int(domains.get(domain) or 0) + 1
        if apply and changed:
            row.events = lba_collector._fit_json(events)
            row.domains = lba_collector._fit_json(domains)
    if apply and rows_n:
        db.commit()
    return rows_n, events_n, missing_n, fixed_n


def main() -> int:
    parser = argparse.ArgumentParser(
        description="回补 LBA 老事件的 domain（默认只读，加 --apply 写库）")
    parser.add_argument("--hours", type=int, default=24,
                        help="向前回看多少小时（默认 24，按整点小时桶）")
    parser.add_argument("--apply", action="store_true", help="真正写库（默认只读）")
    parser.add_argument("--username", default=None, help="只处理某个用户")
    parser.add_argument("--limit", type=int, default=PAGE_LIMIT,
                        help=f"单页取数上限（默认 {PAGE_LIMIT}）")
    parser.add_argument("--max-pages", type=int, default=60,
                        help="每小时最多翻多少页（防失控，默认 60）")
    args = parser.parse_args()

    hours = max(1, min(int(args.hours), 24 * 7))
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
        state = db.query(LbaCollectState).filter_by(source_code="ztna").first()
        streams = [s for s in cfg.streams
                   if s.get("source_code") == "ztna" and s.get("enabled", True)]
        if not streams:
            print("!! 配置里没有启用的零信任流")
            return 1
        stream = streams[0]

        now = utcnow()
        start = (now - timedelta(hours=hours)).replace(
            minute=0, second=0, microsecond=0)
        end_limit = now
        print(f"模式：{'写库 --apply' if args.apply else '只读 dry-run（加 --apply 才写）'}")
        if state is not None:
            print(f"采集器状态：{state.last_message!r}  watermark={state.watermark}")
        print(f"回看范围：{start} → {end_limit}（{hours}h）  "
              f"流={stream.get('name')}  query={(stream.get('query') or '(空)')}")

        try:
            client = patrol.build_client(cfg)
        except Exception as exc:                 # noqa: BLE001
            print(f"!! 创建 MCP 客户端失败：{type(exc).__name__}: {exc}")
            return 1

        total_rows = total_events = total_missing = total_fixed = 0
        hour = start
        hour_index = 0
        while hour < end_limit:
            hour_end = min(hour + timedelta(hours=1), end_limit)
            started = datetime.now(timezone.utc)
            found, err, pages = _fetch_hour(
                client, cfg, stream, hour, hour_end,
                max(1, min(int(args.limit), 10000)), max(1, int(args.max_pages)))
            if err:
                print(f"  {hour} ✗ {err}（本小时跳过，已取到 {len(found)} 条域名）")
            rows_n, events_n, missing_n, fixed_n = repair_hour(
                db, found, hour, args.apply, args.username)
            total_rows += rows_n
            total_events += events_n
            total_missing += missing_n
            total_fixed += fixed_n
            cost = (datetime.now(timezone.utc) - started).total_seconds()
            cap = "  ⚠ 翻页到上限，本小时可能未取全" if pages >= int(args.max_pages) else ""
            print(f"  [{hour_index + 1}] {hour}~{hour_end}  页={pages}  "
                  f"取到域名键={len(found)}  行={rows_n}  事件={events_n}  "
                  f"缺域名={missing_n}  补上={fixed_n}  {cost:.0f}s{cap}", flush=True)
            if not err and missing_n and not found:
                print("      提示：该小时一条域名都没取到 —— 先跑 "
                      "scripts/diag_lba_domain.py 看第 5 段（worker 版本 / 请求列）",
                      flush=True)
            hour += timedelta(hours=1)
            hour_index += 1

        print("\n汇总：" + f"小时={hour_index}  命中行={total_rows}  事件={total_events}  "
              f"缺域名={total_missing}  可补/已补={total_fixed}")
        if not args.apply and total_fixed:
            print("以上为只读统计，未写库；确认数字合理后加 --apply 再跑一次即可。")
        elif args.apply and total_fixed:
            print("已写库。前端「更新」按钮刷新（或等缓存 60s）后再看用户详情。")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
