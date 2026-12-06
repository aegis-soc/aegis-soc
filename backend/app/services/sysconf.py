"""系统级运行配置：落库的 key/value，页面保存即生效。

目前两组：①「告警接口来源 IP 限制」；②「IP 真伪研判（可信代理 / 取链策略）」。
接口按通用 key/value 设计，后续要加新开关不用再建表。

关于「可信代理」的语义（容易误解，单独强调）：**它不是白名单，不放行任何报文**。
配置的网段只表示「这台设备会转发真实客户端，它的 X-Forwarded-For 可以采信」；
来自可信代理的攻击报文照常判定、照常进候选、照常封禁，只是把攻击源 IP 从
代理地址替换成 XFF 里的真实客户端。

一个刻意的取舍：**空列表 = 关闭限制**。默认就是空的，所以升级后行为不变；
反过来如果只看开关不看列表，误把开关打开而列表为空就会把所有告警挡在门外，
因此在 :func:`save` 里直接拒绝这种组合。
"""
from __future__ import annotations

import ipaddress
from typing import Iterable

from sqlalchemy.orm import Session

from app.models import SystemSetting

# 允许出现在 system_setting 里的 key（白名单，避免前端塞任意键）
KEY_ALERT_IP_ENFORCE = "alert_ip_enforce"
KEY_ALERT_IP_ALLOWLIST = "alert_ip_allowlist"

# IP 真伪研判：页面配置；.env 只在首次升级时作为导入来源（见 seed_ip_verdict）
KEY_IP_VERDICT_ENABLED = "ip_verdict_enabled"
KEY_IP_VERDICT_TRUSTED = "ip_verdict_trusted_proxies"
KEY_IP_VERDICT_SPOOFED = "ip_verdict_spoofed_ranges"
KEY_IP_VERDICT_CHAIN_POLICY = "ip_verdict_xff_chain_policy"
KEY_IP_VERDICT_ON_UNRESOLVED = "ip_verdict_on_unresolved"

IP_VERDICT_KEYS = (
    KEY_IP_VERDICT_ENABLED, KEY_IP_VERDICT_TRUSTED, KEY_IP_VERDICT_SPOOFED,
    KEY_IP_VERDICT_CHAIN_POLICY, KEY_IP_VERDICT_ON_UNRESOLVED,
)

CHAIN_POLICIES = ("skip_trusted", "rightmost", "leftmost")
ON_UNRESOLVED_CHOICES = ("observe_only", "mark_suspicious")

DEFAULTS: dict[str, str] = {
    KEY_ALERT_IP_ENFORCE: "0",
    KEY_ALERT_IP_ALLOWLIST: "",
    # 默认启用研判、但可信代理留空：没网段就不采信 XFF，行为与旧版一致
    KEY_IP_VERDICT_ENABLED: "1",
    KEY_IP_VERDICT_TRUSTED: "",
    KEY_IP_VERDICT_SPOOFED: "",
    KEY_IP_VERDICT_CHAIN_POLICY: "skip_trusted",
    KEY_IP_VERDICT_ON_UNRESOLVED: "observe_only",
}

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_ENTRIES = 200


def load(db: Session) -> dict[str, str]:
    """读取全部已知配置，缺的用默认值补齐（老库没这行也能跑）。"""
    data = dict(DEFAULTS)
    rows = db.query(SystemSetting).filter(SystemSetting.skey.in_(list(DEFAULTS))).all()
    for row in rows:
        if row.skey in data:
            data[row.skey] = row.svalue or ""
    return data


def parse_allowlist(raw: str | None) -> list[Network]:
    """把「每行一个 IP/网段」的文本解析成网络列表。

    逗号、分号、空白都当分隔符——用户从表格里粘出来的多半是制表符或换行。
    非法条目直接抛 ``ValueError``，让保存失败而不是静默丢一项：
    少一项目标可能就是把真告警挡在门外。
    """
    entries: list[Network] = []
    seen: set[str] = set()
    # 先按行剥掉行内注释，再处理分隔符：否则 "# 注释" 会被空格拆成 "#" + "注释"，
    # 后者当成非法网段报错，用户只是想写行注释。
    for line in (raw or "").splitlines():
        line = line.split("#", 1)[0]
        for token in line.replace(";", ",").replace("\t", ",").replace(" ", ",").split(","):
            text = token.strip()
            if not text:
                continue
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise ValueError(f"不是合法的 IP 或网段：{text}") from None
            key = str(network)
            if key in seen:
                continue
            seen.add(key)
            entries.append(network)
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"条目过多（{len(entries)} 条），上限 {MAX_ENTRIES} 条")
    return entries


def parse_cidrs(raw: str | None) -> list[Network]:
    """解析 CIDR 文本，兼容两种历史格式：JSON 数组（.env）与每行一个（页面）。

    页面上是「每行一个网段」，而 `.env` 里 `IP_VERDICT_TRUSTED_PROXIES` 是
    JSON 数组。升级时要把后者导入前者，所以这里两种都认。
    """
    text = (raw or "").strip()
    if text.startswith("["):
        import json

        try:
            items = json.loads(text)
        except (ValueError, TypeError):
            items = []
        if isinstance(items, list):
            text = "\n".join(str(x) for x in items)
    return parse_allowlist(text)


def ip_allowed(ip_text: str, networks: Iterable[Network]) -> bool:
    """来源 IP 是否落在名单内；来源不是合法 IP 一律不放行。"""
    try:
        address = ipaddress.ip_address((ip_text or "").strip())
    except ValueError:
        return False
    return any(address in network for network in networks)


def enabled(data: dict[str, str]) -> bool:
    """开关打开且名单非空才真正生效。"""
    if data.get(KEY_ALERT_IP_ENFORCE) != "1":
        return False
    try:
        return bool(parse_allowlist(data.get(KEY_ALERT_IP_ALLOWLIST)))
    except ValueError:
        # 库里存了脏数据（比如手工 UPDATE 改了表）：宁可放行并留日志，
        # 也不能让告警接入整体不可用。
        return False


def public(db: Session) -> dict:
    data = load(db)
    try:
        entries = [str(item) for item in parse_allowlist(data.get(KEY_ALERT_IP_ALLOWLIST))]
    except ValueError:
        entries = []
    return {
        "alert_ip_enforce": data.get(KEY_ALERT_IP_ENFORCE) == "1",
        "alert_ip_allowlist": data.get(KEY_ALERT_IP_ALLOWLIST, ""),
        "alert_ip_entries": entries,
        "alert_ip_count": len(entries),
    }


def _upsert(db: Session, values: dict[str, str], operator: str) -> None:
    """按 key 写入/更新，不 commit（由调用方控制事务边界）。"""
    existing = {row.skey: row for row in
                db.query(SystemSetting).filter(SystemSetting.skey.in_(list(values))).all()}
    for key, value in values.items():
        row = existing.get(key)
        if row is None:
            db.add(SystemSetting(skey=key, svalue=value, updated_by=operator))
        else:
            row.svalue = value
            row.updated_by = operator


def save(db: Session, *, enforce: bool, allowlist: str, operator: str) -> dict:
    """保存两项配置，返回 :func:`public` 同结构。非法输入抛 ``ValueError``。"""
    entries = parse_allowlist(allowlist)
    if enforce and not entries:
        raise ValueError("启用来源限制时必须至少填写一个 IP 或网段")
    normalized = "\n".join(str(item) for item in entries)
    _upsert(db, {
        KEY_ALERT_IP_ENFORCE: "1" if enforce else "0",
        KEY_ALERT_IP_ALLOWLIST: normalized,
    }, operator)
    db.flush()
    return public(db)


def allowlist_networks(db: Session) -> list[Network]:
    """告警接入用：返回生效的网段列表；未启用时返回空列表（= 不限制）。"""
    data = load(db)
    if not enabled(data):
        return []
    return parse_allowlist(data.get(KEY_ALERT_IP_ALLOWLIST))


# ---------------- IP 真伪研判（可信代理 / 取链策略） ----------------
#
# 再强调一次语义：这里的网段是「可以采信其 XFF」的来源，不是放行名单。
# 报文照常判定，攻击源换成 XFF 客户端。

def ip_verdict_values(db: Session) -> dict:
    """读库里的判定配置（原始文本），供 ``ip_verdict.load_config(db=db)`` 覆盖。"""
    data = load(db)
    return {
        "enabled": data.get(KEY_IP_VERDICT_ENABLED, "1") == "1",
        "trusted_proxies": data.get(KEY_IP_VERDICT_TRUSTED, ""),
        "spoofed_ranges": data.get(KEY_IP_VERDICT_SPOOFED, ""),
        "xff_chain_policy": data.get(KEY_IP_VERDICT_CHAIN_POLICY, "skip_trusted"),
        "on_unresolved": data.get(KEY_IP_VERDICT_ON_UNRESOLVED, "observe_only"),
    }


def _entries_text(raw: str, label: str) -> tuple[str, list[Network]]:
    entries = parse_cidrs(raw)
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"{label}条目过多（{len(entries)} 条），上限 {MAX_ENTRIES} 条")
    return "\n".join(str(item) for item in entries), entries


def ip_verdict_public(db: Session) -> dict:
    """页面读取结构：同时给原始文本（回填输入框）和归一后的条目（展示）。"""
    data = load(db)
    try:
        trusted_text, trusted = _entries_text(data.get(KEY_IP_VERDICT_TRUSTED, ""), "可信代理")
    except ValueError:
        trusted_text, trusted = data.get(KEY_IP_VERDICT_TRUSTED, ""), []
    try:
        spoofed_text, spoofed = _entries_text(data.get(KEY_IP_VERDICT_SPOOFED, ""), "伪造地址段")
    except ValueError:
        spoofed_text, spoofed = data.get(KEY_IP_VERDICT_SPOOFED, ""), []
    policy = data.get(KEY_IP_VERDICT_CHAIN_POLICY, "skip_trusted")
    unresolved = data.get(KEY_IP_VERDICT_ON_UNRESOLVED, "observe_only")
    return {
        "enabled": data.get(KEY_IP_VERDICT_ENABLED, "1") == "1",
        "trusted_proxies": trusted_text,
        "trusted_entries": [str(item) for item in trusted],
        "trusted_count": len(trusted),
        "spoofed_ranges": spoofed_text,
        "spoofed_entries": [str(item) for item in spoofed],
        "spoofed_count": len(spoofed),
        # 伪造段留空表示使用内置 RFC 标准段（不受页面配置影响）
        "spoofed_builtin": len(spoofed) == 0,
        "xff_chain_policy": policy if policy in CHAIN_POLICIES else "skip_trusted",
        "on_unresolved": unresolved if unresolved in ON_UNRESOLVED_CHOICES else "observe_only",
    }


def ip_verdict_save(db: Session, *, enabled: bool, trusted_proxies: str,
                    spoofed_ranges: str, xff_chain_policy: str,
                    on_unresolved: str, operator: str) -> dict:
    """保存判定配置。非法 CIDR / 未知枚举抛 ``ValueError``，不做静默丢弃。

    静默丢一项的后果是「以为配了、实际没生效」，比保存失败更难排查。
    """
    if xff_chain_policy not in CHAIN_POLICIES:
        raise ValueError(f"未知的取链策略：{xff_chain_policy}")
    if on_unresolved not in ON_UNRESOLVED_CHOICES:
        raise ValueError(f"未知的未判定处置：{on_unresolved}")
    trusted_text, _ = _entries_text(trusted_proxies, "可信代理")
    spoofed_text, _ = _entries_text(spoofed_ranges, "伪造地址段")
    _upsert(db, {
        KEY_IP_VERDICT_ENABLED: "1" if enabled else "0",
        KEY_IP_VERDICT_TRUSTED: trusted_text,
        KEY_IP_VERDICT_SPOOFED: spoofed_text,
        KEY_IP_VERDICT_CHAIN_POLICY: xff_chain_policy,
        KEY_IP_VERDICT_ON_UNRESOLVED: on_unresolved,
    }, operator)
    db.flush()
    return ip_verdict_public(db)


def seed_ip_verdict(db: Session, *, trusted_proxies: str = "", spoofed_ranges: str = "",
                    enabled: bool | None = None, xff_chain_policy: str = "",
                    on_unresolved: str = "", operator: str = "system") -> int:
    """升级过渡：把 ``.env`` 里的旧值导入 DB，**只补库里还没有的 key**。

    之后配置以页面为准，`.env` 不再参与。返回写入的 key 数量。
    解析失败（`.env` 写错）时跳过并返回 0，不阻断启动——页面里改正即可。
    """
    existing = {row.skey for row in db.query(SystemSetting).filter(
        SystemSetting.skey.in_(IP_VERDICT_KEYS)).all()}
    values: dict[str, str] = {}
    if KEY_IP_VERDICT_ENABLED not in existing and enabled is not None:
        values[KEY_IP_VERDICT_ENABLED] = "1" if enabled else "0"
    if KEY_IP_VERDICT_CHAIN_POLICY not in existing and xff_chain_policy in CHAIN_POLICIES:
        values[KEY_IP_VERDICT_CHAIN_POLICY] = xff_chain_policy
    if KEY_IP_VERDICT_ON_UNRESOLVED not in existing and on_unresolved in ON_UNRESOLVED_CHOICES:
        values[KEY_IP_VERDICT_ON_UNRESOLVED] = on_unresolved
    for key, raw, label in ((KEY_IP_VERDICT_TRUSTED, trusted_proxies, "可信代理"),
                            (KEY_IP_VERDICT_SPOOFED, spoofed_ranges, "伪造地址段")):
        if key in existing or not (raw or "").strip():
            continue
        try:
            text, _ = _entries_text(raw, label)
        except ValueError:
            continue
        if text:
            values[key] = text
    if not values:
        return 0
    _upsert(db, values, operator)
    return len(values)
