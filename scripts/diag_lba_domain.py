"""只读诊断：用户详情的「访问路径图」为什么没有目标域名。

用法（在 api 容器里跑，不写任何数据）：

    docker compose exec -T api python scripts/diag_lba_domain.py
    docker compose exec -T api python scripts/diag_lba_domain.py --username 张三

判据链（三层，缺一层就画不出点）：

1. 前端 ``pathPoints`` 只收 ``ev.domain`` 非空的事件；
2. 后端 ``user_profile`` 的 domain = ``_clean_domain(ev["domain"])``，空则
   ``_domain_from_url(ev["url"])``——**纯路径派生不出域名**；
3. 采集时 ``_norm_records`` 的 domain = ``FIELD_ALIASES["domain"]``
   （``dst_domain`` / ``domain`` / ``hostname`` / ``host``），空则同样从 URL 派生。

于是只有两种现实：

- **A. 请求清单里没有 dst_domain**（设备列名不同又没配映射）→ 设备给了也取不回来；
- **B. dst_domain 请求了但值为空**，且 ``url`` 是 ``/api/x`` 这种纯路径 → 无从派生。

本脚本把两者分开：看「实际请求的列」和「最近小时桶里 domain 的填充率」。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 同时适配容器（/app/scripts）与宿主机：把仓库根（backend 的父级）放进 import 路径
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.database import SessionLocal          # noqa: E402
from app.models import LbaUserHourly           # noqa: E402
from app.services import patrol                # noqa: E402
from app.services import patrol_settings       # noqa: E402


def _loads(text):
    if isinstance(text, (list, dict)):
        return text
    try:
        return json.loads(text or "[]")
    except (ValueError, TypeError):
        return []


def _report_streams() -> None:
    print("=" * 78)
    print("1) 零信任流的字段契约与**实际请求列**")
    print("=" * 78)
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
    streams = [s for s in cfg.streams if s.get("source_code") == "ztna"]
    if not streams:
        print("!! 配置里没有零信任流（source_code=ztna）")
        return
    for stream in streams:
        required = stream.get("required_fields") or []
        optional = stream.get("optional_fields") or []
        mapping = stream.get("field_mapping") or {}
        requested = patrol._request_fields(stream)
        target = mapping.get("dst_domain") or "dst_domain"
        print(f"\n流：{stream.get('label') or stream.get('name')}  "
              f"enabled={stream.get('enabled', True)}  stream_id={stream.get('stream_id') or '-'}")
        print(f"  必填({len(required)})：{', '.join(required) or '-'}")
        print(f"  复核({len(optional)})：{', '.join(optional) or '-'}")
        print(f"  dst_domain 映射目标：{target}")
        print(f"  实际请求列({len(requested)})：{', '.join(requested)}")
        in_required = "dst_domain" in required
        in_optional = "dst_domain" in optional
        print(f"  → dst_domain 在必填：{'是' if in_required else '否'}；"
              f"在复核：{'是' if in_optional else '否'}；"
              f"请求列里：{'是' if target in requested else '否'}")
        if not (in_required or in_optional):
            print("  ✗ A 类：清单里没有 dst_domain —— 设备给了也取不回来，"
                  "把它加进必填/复核即可（映射右侧填设备真实列名）")
        elif target not in requested:
            print("  ✗ 映射到了未请求的列（映射左侧名字写错？）")
        else:
            print("  ✓ 请求了：域名若仍为空，看下面第 2 段的填充率")


def _report_events(username: str | None) -> None:
    print()
    print("=" * 78)
    print("2) 最近 6 个小时桶里 domain / url 的实际填充情况")
    print("=" * 78)
    with SessionLocal() as db:
        query = db.query(LbaUserHourly)
        if username:
            query = query.filter(LbaUserHourly.username == username)
        rows = query.order_by(LbaUserHourly.bucket.desc()).limit(6).all()
    if not rows:
        print("（表里没有行：采集器还没跑过，或 username 过滤没命中）")
        return
    for row in rows:
        events = _loads(row.events)
        total = len(events)
        with_domain = sum(1 for ev in events if str(ev.get("domain") or "").strip())
        with_url = sum(1 for ev in events if str(ev.get("url") or "").strip())
        print(f"\n{row.username}  bucket={row.bucket}  事件={total}  "
              f"有域名={with_domain}  有URL={with_url}")
        for ev in events[:3]:
            print(f"    url={str(ev.get('url') or '-')[:70]!r}  "
                  f"domain={str(ev.get('domain') or '-')[:40]!r}")
        if total and not with_domain:
            print("  ✗ 这些事件全都没有域名：结合第 1 段判断是 A（没请求）还是 B（值为空且 URL 是纯路径）")


# 主机名候选：至少一个点、只含字母数字连字符、不像 IP、不像文件路径。
_HOST_RE = re.compile(r"^(?=.{4,253}$)(?!\d{1,3}(\.\d{1,3}){3}$)"
                      r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
# 列名里带这些词的，优先当域名候选看（设备各家叫法不同）
_DOMAINISH = ("domain", "host", "vhost", "fqdn", "server_name", "sni",
              "site", "app_name", "dest_name", "target")


def _report_raw_record() -> None:
    """现场取 1 条**不指定列**的原始记录，把设备真实列名与值摆出来。

    这一段是判 A/B 的唯一硬证据：``fields`` 为空时 Graylog 回整条消息的全部列，
    才看得见设备到底把域名写在哪个字段、``dst_domain`` 是空串还是 ``-``。
    （「试取」页面看到的是映射后的契约名，设备真实列名被抹掉了，这正是最难查的地方。）
    """
    print()
    print("=" * 78)
    print("3) 现场原始记录：域名到底在哪个列（不指定列，取 1 条）")
    print("=" * 78)
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
    streams = [s for s in cfg.streams
               if s.get("source_code") == "ztna" and s.get("enabled", True)]
    if not streams:
        print("!! 没有启用的零信任流")
        return
    stream = streams[0]
    print(f"流：{stream.get('label') or stream.get('name')}  "
          f"tool={cfg.tool}  args模板={'有' if (cfg.args or '').strip() else '无'}")
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=1)
    try:
        client = patrol.build_client(cfg)
        args = patrol.build_search_arguments(client, stream, start, end, 1,
                                            cfg=cfg, with_fields=False)
        print("发送参数：" + json.dumps(args, ensure_ascii=False)[:600])
        result = client.call_tool(cfg.tool, args)
        records = patrol.extract_records(patrol.parse_tool_result(result))
    except Exception as exc:                     # noqa: BLE001 - 诊断脚本要看得见错
        # MCP 地址/凭据没配时在这里就断，不该整段堆栈把前两段结论盖掉
        print(f"!! 取数失败（MCP 地址或凭据？）：{type(exc).__name__}: {exc}")
        return
    if not records:
        print("!! 这一小时取回 0 条：先确认流/query，再看设备是否真有数据")
        return
    record = records[0]
    print(f"\n本条记录共 {len(record)} 列：")
    for key in sorted(record):
        value = str(record.get(key) if record.get(key) is not None else "")
        print(f"  {key:<26} = {value[:90]!r}")

    hits = []
    for key, value in record.items():
        text = str(value or "").strip().lower()
        if not text or text == "-":
            continue
        cand = text
        md = re.search(r"\[([^\]]*)\]\(\s*(?:https?://)?([^)\s]+)", text)
        if md:
            cand = (md.group(1) or md.group(2)).strip()
        elif "://" in text:
            cand = text.split("://", 1)[1].split("/")[0]
        cand = cand.split("/")[0].split(":")[0].rstrip(".")
        if _HOST_RE.match(cand) and not cand.replace(".", "").isdigit():
            hits.append((key, cand, "列名像域名" if any(
                w in key for w in _DOMAINISH) else ""))
    print("\n疑似域名（可直接当 dst_domain 的映射目标）：")
    if not hits:
        print("  （没找到像域名/主机的值：设备这条记录没给域名，"
              "只能靠 url 是完整地址派生）")
    for key, cand, note in hits:
        print(f"  {key:<26} → {cand}  {note}")
    print("\n判读：若 dst_domain 的值为空/'-'，而上面有别的列是域名 → "
          "把那个**设备列名**填到字段映射右侧（左侧固定 dst_domain），"
          "不要动必填清单。")


def _present(value: object) -> bool:
    """设备值是否算「有值」：空串与网关占位符 ``-`` 都不算。"""
    text = str(value if value is not None else "").strip()
    return bool(text) and text.lower() not in {"-", "none", "null", "n/a"}


def _is_abs_url(value: object) -> bool:
    return str(value or "").strip().lower().startswith(("http://", "https://"))


def _probe(client, cfg, stream: dict, start, end, limit: int, *,
           with_fields: bool, query: str | None = None) -> list[dict]:
    """按指定/不指定列各取一次，返回归一记录（不做映射反写，看 Graylog 原样）。"""
    target = dict(stream)
    if query is not None:
        target["query"] = query
    arguments = patrol.build_search_arguments(client, target, start, end, limit,
                                              cfg=cfg, with_fields=with_fields)
    result = client.call_tool(cfg.tool, arguments)
    return patrol.extract_records(patrol.parse_tool_result(result))


def _report_domain_existence() -> None:
    """第 4 段：同一小时里「指定列」与「不指定列」两次取数，比较 dst_domain 填充率。

    这是把「我们没要」和「设备没给」彻底分开的唯一办法：
    - 不指定列时有值、指定列时没有 → 请求清单里根本没 dst_domain（映射配得再全也没用）；
    - 两次都没有 → 设备这条流不给该列（Graylog 里搜到的是别的流的消息）；
    - 两次都有、页面仍为 ``-`` → 反写/清洗这一段的问题，不在取数。
    """
    print()
    print("=" * 78)
    print("4) dst_domain 到底在不在：指定列 vs 不指定列（同一小时对比）")
    print("=" * 78)
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
    streams = [s for s in cfg.streams
               if s.get("source_code") == "ztna" and s.get("enabled", True)]
    if not streams:
        print("!! 没有启用的零信任流")
        return
    stream = streams[0]
    requested = patrol._request_fields(stream)
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=1)
    print(f"流：{stream.get('label') or stream.get('name')}  "
          f"stream_id={stream.get('stream_id') or '-'}  "
          f"query={(stream.get('query') or '(空)')}")
    print(f"请求列({len(requested)})含 dst_domain："
          f"{'是' if 'dst_domain' in requested else '否 ← 清单里没有它，设备给了也取不回来'}")
    try:
        client = patrol.build_client(cfg)
        limit = 100
        rows_a = _probe(client, cfg, stream, start, end, limit, with_fields=True)
        rows_b = _probe(client, cfg, stream, start, end, limit, with_fields=False)
    except Exception as exc:                     # noqa: BLE001 - 诊断要看得见错
        print(f"!! 取数失败（MCP 地址或凭据？）：{type(exc).__name__}: {exc}")
        return

    def _rate(rows: list[dict], key: str) -> tuple[int, int]:
        return sum(1 for r in rows if _present(r.get(key))), len(rows)

    a_dom, a_all = _rate(rows_a, "dst_domain")
    b_dom, b_all = _rate(rows_b, "dst_domain")
    a_url, _ = _rate(rows_a, "request_uri")
    b_url, _ = _rate(rows_b, "request_uri")
    print(f"\n  A. 只取请求列 {a_all} 条：dst_domain 有值 {a_dom} 条，"
          f"request_uri 有值 {a_url} 条")
    print(f"  B. 不指定列  {b_all} 条：dst_domain 有值 {b_dom} 条，"
          f"request_uri 有值 {b_url} 条")
    if rows_b:
        sample = [r for r in rows_b if _present(r.get("dst_domain"))][:3]
        print("  B 段 dst_domain 样本："
              + ("；".join(repr(str(r.get("dst_domain"))[:60]) for r in sample)
                 if sample else "（无一条有值）"))
    if a_url:
        print(f"  绝对地址 form 的 request_uri："
              f"{sum(1 for r in rows_a if _is_abs_url(r.get('request_uri')))}"
              f"/{a_url}（纯路径派生不出域名）")

    print("\n判读：")
    if b_dom and not a_dom:
        print("  ✗ A 类（我们没要）：不指定列有 dst_domain，指定列没有 → "
              "把 dst_domain 加回必填/复核清单即可，映射不用动。")
    elif not b_dom and not a_dom:
        print("  ✗ 设备这条流不给 dst_domain：Graylog 里搜到的 dst_domain 属于别的流；"
              "该流只能靠 url 是绝对地址派生域名。")
    elif a_dom:
        print("  ✓ 取数正常带回了 dst_domain：页面仍为 '-' 就是反写/清洗段的问题，"
              "把上面的样本值贴出来即可定位。")
    else:
        print("  ？ 两次都没有 dst_domain，且请求列里也不含它 —— 先按 A 类处理。")


def main() -> int:
    parser = argparse.ArgumentParser(description="LBA 访问路径图域名诊断（只读）")
    parser.add_argument("--username", default=None, help="只看某个用户的小时桶")
    args = parser.parse_args()
    _report_streams()
    _report_events(args.username)
    _report_raw_record()
    _report_domain_existence()
    print()
    print("判读：A 类改清单（加 dst_domain）或补映射（dst_domain → 设备列名）；"
          "B 类要设备确实给该列，否则 URL 也必须是完整地址才派生得出。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
