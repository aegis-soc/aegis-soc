"""LBA 加白规则：读时匹配，命中的设备/IP/事件不参与风险统计。

设计要点（2026-12-02 用户确认）：
- 规则默认关闭（含内置飞书预设）——保留既有 coop_only 行为，只有用户主动
  启用才生效；启用后飞书在任何 IP/国家都算正常。
- **读时匹配，不改采集**：规则存库，读数时对预聚合快照做匹配；缓存键带
  规则指纹，改规则立即生效，历史数据自愈，无需重跑 30 天回填。
- **只改风险信号，不改事实展示**：device_count / ip_count / 时间线 /
  客户端分布图保持全量，白名单只影响 risk_* 字段。用户明确要求白设备
  不从客户端分布图隐藏。
- 事件快照没有 ua_class/ua_raw，因此事件级只按 IP / 域名 / app / URL
  匹配；失败数减免是保守近似（events 封顶 200，宁可少减免不多放行）。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from typing import Any

from sqlalchemy.orm import Session

from app.models import LbaWhitelistRule

logger = logging.getLogger("aegis")

FIELDS = ("ua_class", "ua_raw", "browser", "browser_ver", "username", "managed",
          "src_ip", "country", "city", "isp", "clients", "dst_domain", "domain",
          "app_id", "url")
OPERATORS = ("eq", "in", "contains", "prefix", "regex", "cidr")
SCOPES = ("device", "ip", "event")


# ---------------------------------------------------------------- 规则读取
def load_rules(db: Session | None) -> list[dict[str, Any]]:
    """启用的规则列表（按 id 升序，保证指纹稳定）。db 为空时返回空。"""
    if db is None:
        return []
    rows = db.query(LbaWhitelistRule).filter(
        LbaWhitelistRule.enabled == 1).order_by(LbaWhitelistRule.id).all()
    return [{
        "id": r.id, "name": r.name, "field": r.field, "operator": r.operator,
        "value": r.value, "scope": r.scope, "builtin": bool(r.builtin),
    } for r in rows]


def fingerprint_of(db: Session | None) -> str:
    """启用规则指纹（8 位）——拼进 LBA 缓存键，规则一改缓存自动换键。"""
    rules = load_rules(db)
    if not rules:
        return "none"
    payload = json.dumps(rules, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()[:8]


# ---------------------------------------------------------------- 单条匹配
def match(rule: dict[str, Any], ctx: dict[str, Any]) -> bool:
    """字段值按 operator 与规则值比对，大小写不敏感；字段缺失返回 False。"""
    field = str(rule.get("field") or "")
    value = str(ctx.get(field) or "").strip()
    if not value:
        return False
    target = str(rule.get("value") or "").strip()
    op = str(rule.get("operator") or "eq").lower()
    low, low_target = value.lower(), target.lower()
    if op == "eq":
        return low == low_target
    if op == "in":
        return low in {t.strip().lower() for t in target.split(",") if t.strip()}
    if op == "contains":
        return low_target in low
    if op == "prefix":
        return low.startswith(low_target)
    if op == "regex":
        try:
            return bool(re.search(target, value, re.IGNORECASE))
        except re.error:
            logger.warning("加白规则正则无效 id=%s value=%s", rule.get("id"), target)
            return False
    if op == "cidr":
        try:
            return ipaddress.ip_address(value) in ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False
    return False


def _hit_rules(rules: list[dict[str, Any]], scope: str,
               ctx: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in rules if r.get("scope") == scope and match(r, ctx)]


def _device_ctx(username: str, device: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": username,
        "ua_class": device.get("ua_class"), "ua_raw": device.get("ua_raw"),
        "browser": device.get("browser"), "browser_ver": device.get("browser_ver"),
        "managed": device.get("managed"),
    }


def _ip_ctx(ip: str, meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "src_ip": ip, "country": meta.get("country"), "city": meta.get("city"),
        "isp": meta.get("isp"),
        "clients": ",".join(str(c) for c in (meta.get("clients") or ())),
    }


def _event_ctx(ev: dict[str, Any]) -> dict[str, Any]:
    return {
        "src_ip": ev.get("src_ip"), "domain": ev.get("domain"),
        "dst_domain": ev.get("domain"), "app_id": ev.get("app_id"),
        "url": ev.get("url"),
    }


# ---------------------------------------------------------------- 应用
def apply(db: Session | None, users: list[dict[str, Any]],
          rules: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """对聚合结果应用白名单，写回 ``risk_*`` 字段（不修改展示字段）。

    - 白设备：设备上下文字段命中任一 scope=device 规则；
    - 白 IP：IP 上下文命中 scope=ip 规则，或该 IP 只被白设备使用过；
    - 白事件：事件上下文命中 scope=event 规则，或来源 IP 已判白；
    - 全白（所有设备均白）→ 失败数归零、风险直接 low；
    - 部分白 → 失败数扣除白事件中的失败（保守近似）。
    """
    if rules is None:
        rules = load_rules(db)
    if not rules:
        # 没有启用任何规则：risk_* 直接用原统计值回填，不重新从明细推导。
        # 否则空 ip_7d + ip_count_7d>0 的历史/测试数据会被改写成
        # risk_ip_count=0，被误判为「全内网」而放行。
        from app.services.lba import _public_device_count  # 局部导入避免循环
        for user in users:
            user.setdefault("whitelisted", False)
            user.setdefault("white_device_keys", [])
            user.setdefault("white_ips", [])
            user.setdefault("white_rules", [])
            user.setdefault("risk_fails", user.get("fails_window", 0))
            user.setdefault("risk_ip_count", user.get("ip_count_7d", 0))
            user.setdefault("risk_country_count", user.get("country_count_7d", 0))
            user.setdefault("risk_public_devices", _public_device_count(user))
        return users
    for user in users:
        user["whitelisted"] = False
        user["white_device_keys"] = []
        user["white_ips"] = []
        user["white_rules"] = []
        devices = user.get("devices") or {}
        ip_7d = user.get("ip_7d") or {}
        hit_names: set[str] = set()

        white_devices: set[str] = set()
        for dkey, device in devices.items():
            hits = _hit_rules(rules, "device", _device_ctx(user["username"], device))
            if hits:
                white_devices.add(dkey)
                hit_names |= {h["name"] for h in hits}

        # IP → 使用该 IP 的设备集合（设备 JSON 的 ips 键），用于「IP 只被白设备使用」
        ip_devices: dict[str, set[str]] = {}
        for dkey, device in devices.items():
            for ip in (device.get("ips") or {}):
                ip_devices.setdefault(ip, set()).add(dkey)

        white_ips: set[str] = set()
        for ip, meta in ip_7d.items():
            hits = _hit_rules(rules, "ip", _ip_ctx(ip, meta))
            used = ip_devices.get(ip) or set()
            if hits or (used and used <= white_devices):
                white_ips.add(ip)
                hit_names |= {h["name"] for h in hits}

        white_event_count = 0
        for ev in (user.get("timeline") or []):
            hits = _hit_rules(rules, "event", _event_ctx(ev))
            if hits or ev.get("src_ip") in white_ips:
                white_event_count += 1
                hit_names |= {h["name"] for h in hits}

        risk_ips = {ip: meta for ip, meta in ip_7d.items()
                    if not meta.get("internal", True) and ip not in white_ips}
        risk_public_devices = 0
        for dkey, device in devices.items():
            if dkey in white_devices:
                continue
            dips = device.get("ips") or {}
            if not dips or any(not (m or {}).get("internal", True) for m in dips.values()):
                risk_public_devices += 1

        all_devices_white = bool(devices) and white_devices == set(devices)
        all_ips_white = bool(ip_7d) and white_ips == set(ip_7d)
        fully_white = all_devices_white or (not devices and all_ips_white)
        fails = int(user.get("fails_window") or 0)
        if fully_white:
            fails = 0
        else:
            fails = max(0, fails - white_event_count)

        user.update({
            "risk_fails": fails,
            "risk_ip_count": len(risk_ips),
            "risk_country_count": len({m.get("country") for m in risk_ips.values()
                                       if m.get("country")}),
            "risk_public_devices": risk_public_devices,
            "whitelisted": fully_white,
            "white_device_keys": sorted(white_devices),
            "white_ips": sorted(white_ips),
            "white_rules": sorted(hit_names),
        })
    return users
