"""只读诊断：全局搜索的 Graylog 实时查询（MCP）语法与耗时实测。

在 API 容器里跑（不写任何数据）：

    docker compose exec -T api python scripts/diag_trace_search.py
    docker compose exec -T api python scripts/diag_trace_search.py --ip 1.2.3.4 --domain evil.com
    docker compose exec -T api python scripts/diag_trace_search.py --hours 24

全局搜索默认「本地优先」；切到全量搜索时会对每条已配日志流执行 MCP 查询。
不同 Graylog / MCP 实现对查询语法与字段名的容忍度不同，上线前必须确认：

1. 字段等值 ``field:"value"`` 能不能用；
2. 多字段 ``OR`` 与括号能不能用；
3. 域名通配 ``field:*evil.com*``（前导通配）能不能用、耗时多少；
4. 指定列里有该流不存在的字段时，是报错还是静默为空；
5. 单次返回条数上限与排序（是否按时间倒序）。

脚本对每条流、每种查询各调一次，打印：耗时、返回条数、前几条里的关键值。
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 兼容容器（/app/app）与宿主机（<repo>/backend/app）
_ROOT = Path(__file__).resolve().parent.parent
for _cand in (_ROOT / "backend", _ROOT):
    if (_cand / "app").is_dir():
        sys.path.insert(0, str(_cand))
        break

from app.database import SessionLocal          # noqa: E402
from app.services import patrol                # noqa: E402
from app.services import trace_search          # noqa: E402
from app.services.mcp_client import mask_url   # noqa: E402


def _fmt(value) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def _probe(client, cfg, schema, stream: dict, label: str, query: str,
           start: datetime, end: datetime, fields: list[str]) -> None:
    args = patrol.map_arguments(
        schema, stream_id=str(stream.get("stream_id") or ""), query=query,
        start=start, end=end, limit=100, fields=fields,
    )
    if args is None:
        args = {
            "stream_id": str(stream.get("stream_id") or ""), "query": query,
            "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": 100, "fields": fields,
        }
    t0 = time.monotonic()
    try:
        result = client.call_tool(cfg.tool, args)
        records = patrol.extract_records(patrol.parse_tool_result(result))
    except Exception as exc:                    # noqa: BLE001 - 诊断脚本只打印
        print(f"  [{label}] ✗ 失败（{int((time.monotonic() - t0) * 1000)}ms）：{exc}")
        return
    cost = int((time.monotonic() - t0) * 1000)
    print(f"  [{label}] {len(records)} 条 · {cost}ms · query={query[:140]}")
    for rec in records[:2]:
        keys = sorted(k for k in rec.keys() if k not in {"timestamp"})[:8]
        brief = "，".join(f"{k}={str(rec.get(k))[:40]}" for k in keys)
        print(f"      · {_fmt(rec.get('timestamp') or rec.get('ts'))} {brief}")


def main() -> int:
    parser = argparse.ArgumentParser(description="全局搜索 Graylog 实时查询诊断（只读）")
    parser.add_argument("--ip", default="", help="样例 IP（留空跳过 IP 查询测试）")
    parser.add_argument("--domain", default="", help="样例域名（留空跳过域名查询测试）")
    parser.add_argument("--hours", type=int, default=24, help="回看小时数（默认 24）")
    parser.add_argument("--limit-fields", action="store_true",
                        help="只发最小列（时间/来源）测试服务端是否接受 fields")
    args = parser.parse_args()

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    start = now - timedelta(hours=max(1, args.hours))

    with SessionLocal() as db:
        cfg = patrol.load_config(db)
        streams = [s for s in cfg.streams
                   if s.get("enabled") is not False and str(s.get("stream_id") or "").strip()]
    print(f"Graylog 配置：{mask_url(cfg.url)} · tool={cfg.tool} · 可用流={len(streams)}")
    print(f"时间窗：{start:%Y-%m-%d %H:%M:%S} ~ {now:%Y-%m-%d %H:%M:%S}（UTC，近 {args.hours}h）")
    if not streams:
        print("!! 没有已启用且配置了 stream_id 的日志流，先在「数据源」页配置")
        return 1

    client = patrol.build_client(cfg)
    schema = patrol._tool_schema(client, cfg.tool)
    print(f"tool inputSchema：{'已取到' if schema else '未取到（走兜底参数）'}")

    for stream in streams:
        name = stream.get("label") or stream.get("name")
        print("=" * 78)
        print(f"流：{name}（{stream.get('source_code')}）stream_id={stream.get('stream_id')}")
        fields = patrol._request_fields(stream)[:12]
        if args.limit_fields:
            fields = ["timestamp", "source"]

        if args.ip:
            q_fields = trace_search.graylog_fields_for(stream, "ip")
            first = q_fields[0] if q_fields else "message"
            _probe(client, cfg, schema, stream, "IP·单字段等值", f'{first}:"{args.ip}"',
                   start, now, fields)
            _probe(client, cfg, schema, stream, "IP·多字段OR",
                   trace_search.build_live_query("ip", args.ip, stream), start, now, fields)
            _probe(client, cfg, schema, stream, "IP·全文", f'"{args.ip}"', start, now, fields)

        if args.domain:
            q_fields = trace_search.graylog_fields_for(stream, "domain")
            first = q_fields[0] if q_fields else "message"
            _probe(client, cfg, schema, stream, "域名·单字段等值", f'{first}:"{args.domain}"',
                   start, now, fields)
            _probe(client, cfg, schema, stream, "域名·OR+通配",
                   trace_search.build_live_query("domain", args.domain, stream), start, now, fields)
            _probe(client, cfg, schema, stream, "域名·通配全文",
                   f'message:*{args.domain}*', start, now, fields)

    print("=" * 78)
    print("诊断完成。把输出贴回来即可据此调整查询拼法；无数据的流返回 0 条不一定是失败，")
    print("请用该时间窗里确实出现过的 IP / 域名再跑一次。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
