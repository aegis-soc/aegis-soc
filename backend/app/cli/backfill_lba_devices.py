"""回填 LBA 设备台账（``lba_device_registry``）。

2026-12-06 起「识别设备数量」改读台账（用户 × 物理终端），采集器每轮增量
维护。老库的历史数据都在 ``lba_user_hourly.devices`` 里，跑一次本命令即可
补齐，之后由采集轮继续增量更新。

幂等：按 (username, device_key) 合并，重复执行结果一致。
默认增量补齐；``--rebuild`` 先清空台账再全量重建（换口径后使用）。

用法（容器内，推荐——镜像里没有 scripts/）：

    docker compose exec api python -m app.cli.backfill_lba_devices
    docker compose exec api python -m app.cli.backfill_lba_devices --rebuild

本地开发也可用 ``python scripts/backfill_lba_devices.py``（薄壳，同一实现）。
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime

from app.database import SessionLocal, init_db
from app.models import LbaDeviceRegistry, LbaUserHourly
from app.services import lba

TIME_FMT = "%Y-%m-%d %H:%M:%S"


def _parse_time(value: object) -> datetime | None:
    if not value:
        return None
    text = str(value)[:19].replace("T", " ")
    try:
        return datetime.strptime(text, TIME_FMT)
    except ValueError:
        return None


def _device_times(device: dict, bucket: datetime) -> tuple[datetime, datetime]:
    """取该设备在历史行里的首末活跃时间。

    优先用设备条目里的 ``last_active`` 与各 IP 的 first/last_seen（精确到事件），
    缺失时退回小时桶起点——宁可粗一点，也不能算出 last < first。
    """
    times = [bucket]
    last_active = _parse_time(device.get("last_active"))
    if last_active:
        times.append(last_active)
    for meta in (device.get("ips") or {}).values():
        for key in ("first_seen", "last_seen"):
            parsed = _parse_time(meta.get(key))
            if parsed:
                times.append(parsed)
    return min(times), max(times)


def _merge(merged: dict[tuple[str, str], dict], username: str, bucket: datetime,
           meta: dict) -> None:
    """把历史行里的一个设备条目并进内存台账。"""
    ua_raw = str(meta.get("ua_raw") or "")
    platform = lba.platform_of(meta)
    cls = lba.classify_ua_raw(ua_raw) if ua_raw else str(meta.get("ua_class") or "")
    terminal = lba.terminal_of_platform(platform) or lba.terminal_class_of(cls)
    key = (username, lba.device_key_of(username, terminal, platform))
    first, last = _device_times(meta, bucket)
    item = merged.setdefault(key, {
        "terminal": terminal, "platform": platform,
        "channel": lba.channel_of(meta.get("browser") or ""),
        "first": first, "last": last,
        "ua_class": meta.get("ua_class"), "browser": meta.get("browser"),
        "browser_ver": meta.get("browser_ver"), "ua_raw": meta.get("ua_raw"),
        "browsers": [],
    })
    item["first"] = min(item["first"], first)
    if last >= item["last"]:
        item["last"] = last
        item["channel"] = lba.channel_of(meta.get("browser") or "")
        for field in ("ua_class", "browser", "browser_ver", "ua_raw"):
            if meta.get(field):
                item[field] = meta[field]
    label = f'{meta.get("browser") or ""} {meta.get("browser_ver") or ""}'.strip()
    if label and label not in item["browsers"]:
        item["browsers"].append(label)
    for label in (meta.get("browsers") or []):
        if label not in item["browsers"]:
            item["browsers"].append(label)


def run(rebuild: bool = False, dry_run: bool = False, batch: int = 2000,
        db=None) -> dict:
    """执行回填，返回统计（供 CLI 打印 / 测试断言）。

    ``db`` 传入时复用调用方会话（测试与脚本内复用），不传则自建并负责关闭。
    """
    init_db()   # 老库补建 lba_device_registry
    own = db is None
    session = db or SessionLocal()
    try:
        if rebuild and not dry_run:
            removed = session.query(LbaDeviceRegistry).delete()
            session.commit()
            print(f"已清空台账 {removed} 行，开始全量重建")

        merged: dict[tuple[str, str], dict] = {}
        last_id = 0
        scanned = 0
        while True:
            rows = (session.query(LbaUserHourly.id, LbaUserHourly.username,
                                  LbaUserHourly.bucket, LbaUserHourly.devices)
                    .filter(LbaUserHourly.id > last_id)
                    .order_by(LbaUserHourly.id).limit(batch).all())
            if not rows:
                break
            for row_id, username, bucket, devices_json in rows:
                last_id = row_id
                scanned += 1
                if not username or not devices_json:
                    continue
                devices = lba._loads_json(devices_json) or {}
                for meta in devices.values():
                    if isinstance(meta, dict):
                        _merge(merged, username, bucket, meta)
            if scanned % 20000 == 0:
                print(f"  已扫描 {scanned} 行，累计终端 {len(merged)} 台")

        print(f"扫描 {scanned} 行，归并出 {len(merged)} 台物理终端")
        result = {"scanned": scanned, "devices": len(merged),
                  "inserted": 0, "updated": 0}
        if not merged:
            print("没有可回填的数据（lba_user_hourly 为空？）")
            return result

        users = {name for name, _ in merged}
        print(f"涉及用户 {len(users)} 人，平均 {len(merged) / max(len(users), 1):.2f} 台/人")
        if dry_run:
            print("dry-run：不写库")
            return result

        existing: dict[tuple[str, str], LbaDeviceRegistry] = {}
        names = list(users)
        for i in range(0, len(names), 500):
            for row in session.query(LbaDeviceRegistry).filter(
                    LbaDeviceRegistry.username.in_(names[i:i + 500])).all():
                existing[(row.username, row.device_key)] = row

        inserted = updated = 0
        for (name, dkey), item in merged.items():
            browsers = sorted(item["browsers"], reverse=True)[:16]
            row = existing.get((name, dkey))
            if row is None:
                session.add(LbaDeviceRegistry(
                    username=name, device_key=dkey, terminal_class=item["terminal"],
                    platform=item["platform"], channel=item["channel"],
                    ua_class=item["ua_class"], browser=item["browser"],
                    browser_ver=item["browser_ver"], ua_raw=item["ua_raw"],
                    browsers=json.dumps(browsers, ensure_ascii=False),
                    managed="unknown", first_seen=item["first"], last_seen=item["last"]))
                inserted += 1
                continue
            row.terminal_class = item["terminal"]
            row.platform = item["platform"]
            row.first_seen = min(row.first_seen, item["first"])
            if item["last"] >= row.last_seen:
                row.last_seen = item["last"]
                row.channel = item["channel"] or row.channel
                for field in ("ua_class", "browser", "browser_ver", "ua_raw"):
                    if item.get(field):
                        setattr(row, field, item[field])
            merged_browsers = list(lba._loads_json(row.browsers, []) or [])
            for label in browsers:
                if label not in merged_browsers:
                    merged_browsers.append(label)
            row.browsers = json.dumps(merged_browsers[:16], ensure_ascii=False)
            updated += 1
        session.commit()
        print(f"完成：新增 {inserted} 台，更新 {updated} 台")
        result.update({"inserted": inserted, "updated": updated})
        return result
    finally:
        if own:
            session.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="回填 LBA 设备台账")
    parser.add_argument("--rebuild", action="store_true", help="先清空台账再全量重建")
    parser.add_argument("--dry-run", action="store_true", help="只统计不写库")
    parser.add_argument("--batch", type=int, default=2000, help="每批读取行数")
    args = parser.parse_args(argv)
    run(rebuild=args.rebuild, dry_run=args.dry_run, batch=args.batch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
