#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读诊断：巡检报告 / 历史候选里某 IP 的「命中数」为何远大于 Graylog 实际日志。

背景（2026-12-30 反馈）：29 日日报「重点候选 IP（按严重程度）」里 92.23.3.84
命中数 4692，但 Graylog 里该 IP 实际只有 10 多条日志。命中数是「各轮候选 hits
的跨轮求和」，可能被两类机制放大：

A. **跨窗补建候选的滚动累计被重复求和**：slow_scan / slow_bruteforce /
   persistent_source 补建的候选（history.from_history=true），其 hits 存的是
   「近 1h 滚动累计」（hits_1h），不是本轮新增。只要达标，每 5 分钟补建一次，
   日报把 288 轮的滚动累计加起来，同一条日志最多被算 12 次/小时。
B. **同一批日志每轮都被计入**：MCP 查询的时间窗未被服务端执行（schema 不含
   时间参数 / 参数名不匹配），或日志时间戳解析失败按窗口终点兜底保留，
   导致每轮取回并统计同一批旧日志。特征是每轮 hits 几乎恒定、summary.window
   .clipped≈0、流状态 ts_fallback>0。

本脚本把该 IP 在指定日期（北京时间）的逐轮候选、留痕快照、取数/裁剪流水、
生效阈值与数据源配置全部打出来，并给出判读提示，定位属于哪一类。

在部署目录执行（只读，不触发巡检、不写库）：

    docker compose exec -T api python scripts/diag_patrol_hits.py 92.23.3.84 --date 2026-12-29
    # 不指定日期默认看昨天；也可以按小时回看：
    docker compose exec -T api python scripts/diag_patrol_hits.py 92.23.3.84 --hours 48

本机直跑（SQLite 开发库）同样可用：
    cd backend && .venv/Scripts/python.exe ../scripts/diag_patrol_hits.py 1.2.3.4
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone

# 兼容两种运行位置：
#   本机仓库：scripts/ 与 backend/ 平级，app 包在 backend/app；
#   api 容器：scripts 挂载在 /app/scripts，app 包就在 /app/app（没有 backend 层）。
_HERE = os.path.dirname(os.path.abspath(__file__))
for _cand in (os.path.join(_HERE, "..", "backend"), os.path.join(_HERE, "..")):
    _cand = os.path.abspath(_cand)
    if os.path.isdir(os.path.join(_cand, "app")) and _cand not in sys.path:
        sys.path.insert(0, _cand)

from app.database import SessionLocal, utcnow  # noqa: E402
from app.models import PatrolCandidate, PatrolIpRound, PatrolRun  # noqa: E402
from app.services import patrol  # noqa: E402

BJT = timezone(timedelta(hours=8))


def _bj(d: datetime | None) -> str:
    if d is None:
        return "-"
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(BJT).strftime("%m-%d %H:%M:%S")


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="巡检候选命中数口径诊断（只读）")
    ap.add_argument("ip", help="要诊断的候选 IP")
    ap.add_argument("--date", help="北京时间日期 YYYY-MM-DD（默认昨天）")
    ap.add_argument("--hours", type=int, help="改为回看最近 N 小时（与 --date 二选一）")
    ap.add_argument("--rows", type=int, default=30, help="逐轮明细最多打印多少行")
    args = ap.parse_args()
    ip = args.ip.strip()

    now = utcnow()
    if args.hours:
        start, end = now - timedelta(hours=args.hours), now
        label = f"最近 {args.hours} 小时"
    else:
        day = (datetime.now(BJT) - timedelta(days=1)).date()
        if args.date:
            day = datetime.strptime(args.date, "%Y-%m-%d").date()
        start = datetime(day.year, day.month, day.day, tzinfo=BJT).astimezone(timezone.utc).replace(tzinfo=None)
        end = start + timedelta(days=1)
        label = f"{day}（北京时间全天）"

    print("=" * 78)
    print(f"IP: {ip}    窗口: {label}    UTC: {start} → {end}")
    print("=" * 78)

    with SessionLocal() as db:
        cfg = patrol.load_config(db)
        print("\n[1] 生效配置")
        print(f"  巡检间隔 {cfg.interval}s · 回看重叠 {cfg.overlap}s · 单流上限 {cfg.max_records}")
        th = cfg.thresholds or {}
        for key in ("slow_scan", "slow_bruteforce", "persistent_source"):
            print(f"  跨窗规则 {key}: {th.get(key)}")
        for s in cfg.streams:
            print(f"  数据源 {s.get('name')}: stream_id={s.get('stream_id') or '-'} "
                  f"nature={s.get('log_nature') or 'alert'} enabled={s.get('enabled', True)} "
                  f"query={str(s.get('query') or '-')[:60]}")

        runs = (
            db.query(PatrolRun)
            .filter(PatrolRun.created_at >= start, PatrolRun.created_at < end)
            .order_by(PatrolRun.id.asc())
            .all()
        )
        status_count: dict[str, int] = {}
        fetched_total = 0
        for r in runs:
            status_count[r.status] = status_count.get(r.status, 0) + 1
            fetched_total += _int(r.fetched)
        print(f"\n[2] 窗口内轮次：{len(runs)} 轮，状态 {status_count}，抓取合计 {fetched_total:,} 条")

        cands = (
            db.query(PatrolCandidate, PatrolRun)
            .join(PatrolRun, PatrolRun.id == PatrolCandidate.run_id)
            .filter(PatrolCandidate.ip_value == ip,
                    PatrolRun.created_at >= start, PatrolRun.created_at < end)
            .order_by(PatrolRun.id.desc())
            .all()
        )
        total_hits = sum(_int(c.hits) for c, _ in cands)
        fh = [(c, r) for c, r in cands if isinstance(c.history, dict) and c.history.get("from_history")]
        fh_hits = sum(_int(c.hits) for c, _ in fh)
        hits_list = sorted(_int(c.hits) for c, _ in cands)
        print(f"\n[3] 该 IP 候选行：{len(cands)} 轮出现，SUM(hits)={total_hits:,}"
              f"（这就是报告里的「命中数」）")
        if cands:
            print(f"  其中跨窗补建（from_history）{len(fh)} 轮，贡献 hits {fh_hits:,}"
                  f"（占 {fh_hits * 100 // max(1, total_hits)}%）")
            print(f"  单轮 hits：min={hits_list[0]} 中位={hits_list[len(hits_list) // 2]} max={hits_list[-1]}")
        print(f"\n  逐轮明细（最近 {args.rows} 行；hits=候选落库值，1h/24h=留痕滚动累计）：")
        print(f"  {'轮次':>7} {'时间(北京)':>15} {'轮抓取':>7} {'hits':>6} {'判定':<18} {'补建':<4} {'1h':>6} {'24h':>7} {'24h轮':>6}")
        for c, r in cands[:args.rows]:
            h = c.history if isinstance(c.history, dict) else {}
            print(f"  {r.id:>7} {_bj(r.created_at):>15} {_int(r.fetched):>7} {_int(c.hits):>6} "
                  f"{(c.decision or '-'):<18} {'是' if h.get('from_history') else '否':<4} "
                  f"{_int(h.get('hits_1h')):>6} {_int(h.get('hits_24h')):>7} {_int(h.get('rounds_24h')):>6}")

        ledger = (
            db.query(PatrolIpRound)
            .filter(PatrolIpRound.ip_value == ip,
                    PatrolIpRound.agg_end >= start, PatrolIpRound.agg_end < end)
            .order_by(PatrolIpRound.id.desc())
            .all()
        )
        led_sum = sum(_int(x.hits) for x in ledger)
        print(f"\n[4] 留痕快照（patrol_ip_round，默认只保留 2 天，可能已清理）：")
        print(f"  {len(ledger)} 行，SUM(hits)={led_sum:,} —— 这是「每轮新增区间」的真实告警计数")
        for x in ledger[:10]:
            print(f"    run={x.run_id} {_bj(x.agg_start)}→{_bj(x.agg_end)} hits={x.hits} waf={x.waf_rejects}")

        print(f"\n[5] 最近 3 个含该 IP 的轮次：取数 / 裁剪 / 时间戳兜底")
        for c, r in cands[:3]:
            s = r.summary if isinstance(r.summary, dict) else {}
            w = s.get("window") or {}
            print(f"  run={r.id} {_bj(r.created_at)} raw_fetched={w.get('raw_fetched')} "
                  f"clipped={w.get('clipped')} agg_start={w.get('agg_start')}")
            for st in (s.get("streams") or []):
                print(f"    流 {st.get('name')}: fetched={st.get('fetched')} "
                      f"ts_fallback={st.get('ts_fallback', 0)} error={str(st.get('error') or '-')[:80]}")
            for step in (r.steps or []):
                text = str(step.get("msg") or "")
                if "裁剪" in text or "取回" in text:
                    print(f"    流水: {text[:120]}")

        print("\n[6] 判读提示")
        if not cands:
            print("  窗口内没有该 IP 的候选行：确认日期/时区，或该 IP 只在留痕表（未达规则阈值）。")
        else:
            if fh and fh_hits * 2 >= total_hits:
                print("  ★ 命中数主要来自跨窗补建候选：其 hits 是「近 1h 滚动累计」，被 288 轮重复求和。")
                print("    这是报告聚合口径问题（同一条日志每小时最多被算 12 次），不是 Graylog 日志变多。")
            stable = len(hits_list) >= 10 and hits_list[-1] <= max(2, hits_list[0] * 2)
            if stable and not fh:
                print("  ★ 每轮 hits 几乎恒定：疑似同一批日志每轮都被计入（时间窗未生效或时间戳兜底）。")
                print("    看 [5]：clipped≈0 且 ts_fallback>0 即坐实；需检查 MCP 工具 schema 的时间参数。")
            if ledger and led_sum and abs(led_sum - total_hits) <= max(2, led_sum // 5):
                print("  留痕真实计数与候选 SUM 接近：每轮计入的确实是「新增」日志——")
                print("  若仍远大于 Graylog 手工检索，请核对数据源 query/流路由是否比手工检索宽（多流重复路由同一事件）。")
            if not fh and not stable:
                print("  未命中上述两种典型模式：把本报告整段发回进一步分析。")
    print("\n（只读诊断结束，未修改任何数据）")


if __name__ == "__main__":
    main()