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


# ---------------- 运行期配置注册表（页面「运行配置」页签） ----------------
#
# 上面两组（告警来源限制、IP 研判）是历史包袱：各自一套读写函数。这里换成
# 一张 SPECS 表驱动——页面渲染、类型校验、加密、热生效都从这张表出来，
# 加新配置项的姿势是「SPECS 加一行 + runtime 加个同名属性」，不再写一套接口。
#
# 为什么不用 DEFAULTS 扩全量：``load()`` 会把结果整体返回，里面一旦掺进
# 凭据明文，任何一个 ``return load(db)`` 的接口都会变成泄露点。所以两组老
# 配置原样保留，新配置走独立的 ``read_raw`` / ``describe`` / ``write``。

from dataclasses import dataclass  # noqa: E402  （放在此处以免影响上方旧代码阅读）

from app.services import crypto  # noqa: E402

# 页面回填 secret 时的占位：收到它表示「不修改」
MASK = "********"
# 显式清空（区别于「不修改」：空字符串一律当作不修改）
CLEAR = "__clear__"


@dataclass(frozen=True)
class Spec:
    """一项可页面配置的运行时配置。

    ``restart`` 表示保存后要重启后端才生效——这类值的读取点在进程启动时
    装配（Celery 重试策略、CORS 中间件），不是我们不想热更，而是热更没有
    生效路径，标出来比假装生效诚实。
    """

    key: str
    group: str
    kind: str                       # bool / int / float / str / select / secret
    default: str
    min: float | None = None
    max: float | None = None
    choices: tuple[str, ...] = ()
    restart: bool = False
    max_length: int = 255


SPECS: tuple[Spec, ...] = (
    # ---- 接入凭据（AI 外发 / Graylog 回调） ----
    Spec("ai_llm_base_url", "ai", "str", ""),
    Spec("ai_llm_api_key", "ai", "secret", ""),
    Spec("ai_llm_model", "ai", "str", "gpt-4o-mini"),
    Spec("ai_external_level", "ai", "select", "summary",
         choices=("none", "summary", "feature", "full")),
    # 凭据盗用专属 AI 复核：把**脱敏后的原始报文**发给模型逐候选判误报。
    # 外发内容比摘要档多（报文上下文），默认关，管理员显式开启；凭据值仍永不出网。
    Spec("ai_credential_review", "ai", "bool", "0"),
    Spec("ai_redact_salt", "ai", "secret", ""),
    Spec("graylog_webhook_secret", "ai", "secret", ""),
    Spec("graylog_bearer_token", "ai", "secret", ""),
    # ---- 封禁口径 ----
    Spec("default_block_duration", "ban", "int", "7200", min=60, max=31536000),
    # ---- 告警去重 / 重放 ----
    Spec("alert_dedupe_ttl", "alert", "int", "3600", min=0, max=86400),
    Spec("alert_replay_tolerance", "alert", "int", "300", min=0, max=3600),
    # ---- 数据保留（0 = 永久） ----
    Spec("edge_retention_days", "retention", "int", "45", min=0, max=3650),
    Spec("lba_retention_days", "retention", "int", "45", min=0, max=3650),
    Spec("patrol_round_retention_days", "retention", "int", "2", min=1, max=90),
    # ---- 版本更新 ----
    Spec("update_check_enabled", "update", "bool", "1"),
    Spec("github_repo", "update", "str", "aegis-soc/aegis-soc"),
    Spec("github_api_base", "update", "str", "https://api.github.com"),
    Spec("update_branch", "update", "str", "main", max_length=120),
    Spec("update_check_timeout", "update", "float", "5", min=1, max=60),
    Spec("update_cache_ttl", "update", "int", "600", min=60, max=86400),
    # ---- 需重启才生效 ----
    Spec("task_max_retry", "advanced", "int", "3", min=0, max=10, restart=True),
    Spec("task_retry_backoff", "advanced", "int", "60", min=1, max=3600, restart=True),
    Spec("frontend_origin", "advanced", "str", "", restart=True, max_length=500),
)

BY_KEY: dict[str, Spec] = {spec.key: spec for spec in SPECS}
GROUPS: tuple[str, ...] = ("ai", "ban", "alert", "retention", "update", "advanced")


def _stored(db: Session) -> dict[str, str]:
    rows = db.query(SystemSetting).filter(SystemSetting.skey.in_(list(BY_KEY))).all()
    return {row.skey: (row.svalue or "") for row in rows}


def _coerce(spec: Spec, raw: Any) -> str:
    """把页面传来的值归一成待存字符串；非法值抛 ``ValueError``（不做静默纠正）。"""
    if spec.kind == "bool":
        if isinstance(raw, bool):
            return "1" if raw else "0"
        return "1" if str(raw).strip().lower() in {"1", "true", "yes", "on"} else "0"
    if spec.kind == "int":
        try:
            value = int(str(raw).strip())
        except (TypeError, ValueError):
            raise ValueError(f"{spec.key} 需要整数") from None
        if spec.min is not None and value < spec.min:
            raise ValueError(f"{spec.key} 不能小于 {int(spec.min)}")
        if spec.max is not None and value > spec.max:
            raise ValueError(f"{spec.key} 不能大于 {int(spec.max)}")
        return str(value)
    if spec.kind == "float":
        try:
            value = float(str(raw).strip())
        except (TypeError, ValueError):
            raise ValueError(f"{spec.key} 需要数字") from None
        if spec.min is not None and value < spec.min:
            raise ValueError(f"{spec.key} 不能小于 {spec.min}")
        if spec.max is not None and value > spec.max:
            raise ValueError(f"{spec.key} 不能大于 {spec.max}")
        return str(value)
    text = "" if raw is None else str(raw).strip()
    if spec.kind == "select":
        if text not in spec.choices:
            raise ValueError(f"{spec.key} 只接受：{' / '.join(spec.choices)}")
        return text
    if len(text) > spec.max_length:
        raise ValueError(f"{spec.key} 超长（上限 {spec.max_length} 字符）")
    return text


def _text_of(spec: Spec, value: Any) -> str:
    """把 ``.env``/``settings``/Spec 默认值归一成存储字符串。

    布尔要落 ``1/0`` 而不是 ``True/False``：``_cast`` 只认 ``"1"``，若把
    ``True`` 直接 ``str()`` 成 ``"True"``，读回来会变成 False——功能开关会
    在升级后静默翻转，这类 bug 最难查。

    ``value`` 可能是 Spec 的字符串默认值（如 ``"0"`` / ``"false"``）：直接按
    真值判断会把字符串 ``"0"`` 误当开启（``ai_credential_review`` 默认关却
    被判成开），所以字符串按同 ``_coerce`` 的布尔口径解析。
    """
    if spec.kind == "bool":
        if isinstance(value, str):
            return "1" if value.strip().lower() in {"1", "true", "yes", "on"} else "0"
        return "1" if value else "0"
    return "" if value is None else str(value)


def cast_value(spec: Spec, text: str) -> Any:
    """字符串 → 业务要的类型（runtime 用）。"""
    if spec.kind == "bool":
        return text == "1"
    if spec.kind == "int":
        try:
            return int(text)
        except (TypeError, ValueError):
            return int(spec.default or 0)
    if spec.kind == "float":
        try:
            return float(text)
        except (TypeError, ValueError):
            return float(spec.default or 0)
    return text


def values_from_env(base: Any) -> dict[str, Any]:
    """从启动快照（``settings``）取一份类型化的初始值，供 runtime 打底。

    库里的值会在这之上覆盖；这里只保证「库里还没写过的项」与升级前完全一致。
    """
    return {
        spec.key: cast_value(spec, _text_of(spec, getattr(base, spec.key, spec.default)))
        for spec in SPECS
    }


def read_raw(db: Session) -> dict[str, Any]:
    """读出全部运行期配置的**真实值**（secret 已解密），供 runtime 覆盖。

    库里没有的 key 回落到 ``.env``（``settings``）——这样「未配主密钥」的
    老部署升级后行为不变，不会因为迁移没做完就把 AI 连接断掉。
    解密失败按「未配置」处理并保留库里的密文，避免一次主密钥错误把库刷空。
    """
    from app.config import settings

    stored = _stored(db)
    values: dict[str, Any] = {}
    for spec in SPECS:
        raw = stored.get(spec.key)
        if raw is None:
            fallback = getattr(settings, spec.key, spec.default)
            values[spec.key] = (str(fallback) if spec.kind == "secret"
                                else _text_of(spec, fallback))
            continue
        if spec.kind == "secret":
            try:
                values[spec.key] = crypto.decrypt(raw)
            except crypto.DecryptError:
                values[spec.key] = ""
            except crypto.MasterKeyMissing:
                # 主密钥没了：密文还在，只能当未配置；页面会显式提示
                values[spec.key] = ""
            continue
        values[spec.key] = raw
    return values


def describe(db: Session) -> dict:
    """页面读取结构：值 + 元信息 + 掩码。

    secret 三类状态要能区分开，否则运维会反复猜：
    - ``set=true, source=db``：库里已有密文，改的话直接填新值；
    - ``set=true, source=env``：库里没有、用的是 .env 值（迁移未完成）；
    - ``broken=true``：库里有密文但解不开（主密钥不对）。
    """
    from app.config import settings

    stored = _stored(db)
    items: list[dict] = []
    for spec in SPECS:
        item: dict[str, Any] = {
            "key": spec.key, "group": spec.group, "kind": spec.kind,
            "restart": spec.restart, "min": spec.min, "max": spec.max,
            "choices": list(spec.choices), "max_length": spec.max_length,
        }
        raw = stored.get(spec.key)
        if spec.kind == "secret":
            if raw is None:
                env_value = str(getattr(settings, spec.key, "") or "")
                item.update({
                    "set": bool(env_value), "source": "env" if env_value else "",
                    "tail": env_value[-4:] if len(env_value) >= 4 else env_value,
                    "value": MASK if env_value else "", "broken": False,
                })
            elif not raw:
                # 库里明确是空（用户点过「清除」）：不能再回落 .env，
                # 否则清完看起来没生效，用户会反复点
                item.update({"set": False, "source": "", "tail": "",
                             "value": "", "broken": False})
            else:
                tail = crypto.tail(raw)
                item.update({
                    "set": True, "source": "db", "tail": tail,
                    "value": MASK if raw else "",
                    "encrypted": crypto.is_encrypted(raw),
                    # 有值却取不到尾号 = 密文解不开（主密钥换了或丢了）
                    "broken": bool(raw) and not tail,
                })
        else:
            text = raw if raw is not None else _text_of(
                spec, getattr(settings, spec.key, spec.default))
            # 类型化后再给前端：开关给 bool、数字给 number，省掉一屏字符串转换
            item["value"] = cast_value(spec, text)
        items.append(item)
    return {
        "items": items,
        "groups": list(GROUPS),
        "master_key": crypto.configured(),
        # 来源决定页面该给什么动作：env 只能改 .env，file 才能在页面里换
        "master_key_source": crypto.source(),
        "master_key_file": crypto.key_file() if crypto.source() == "file" else "",
        # 页面在「更换」时要先说清代价：已有几条凭据会作废
        "encrypted_count": encrypted_secret_count(db),
        "mask": MASK,
    }


def encrypted_secret_count(db: Session) -> int:
    """已加密落库的凭据条数；换主密钥前用它算出「会让几条失效」。"""
    keys = [spec.key for spec in SPECS if spec.kind == "secret"]
    if not keys:
        return 0
    rows = db.query(SystemSetting).filter(SystemSetting.skey.in_(keys)).all()
    return sum(1 for row in rows if crypto.is_encrypted(row.svalue))


def set_master_key(db: Session, operator: str, rotate: bool = False) -> dict:
    """生成主密钥并写入文件，**不重启即生效**。

    为什么默认拒绝轮换：换主密钥不是升级，是**作废**——旧密文永久解不开，
    页面上所有已存凭据都变成「需重填」。误点一下的代价是把运维拽回来重配一遍，
    所以有密文时必须让调用方再确认一次（``rotate=True``）。
    """
    affected = encrypted_secret_count(db)
    if affected and not rotate:
        raise ValueError(
            f"已有 {affected} 条加密凭据，更换主密钥会让它们全部解不开（只能重填）。"
            "确认要换，请勾选「确认更换」后再提交。"
        )
    path = crypto.write_key()          # 内部自己生成 64 位十六进制
    return {
        "master_key": True,
        "source": crypto.source(),
        "file": path,
        "affected": affected,
        "rotated": bool(affected),
    }


def write(db: Session, changes: dict[str, Any], operator: str) -> dict:
    """保存运行期配置；返回 :func:`describe` 同结构。

    语义：secret 收到 ``MASK`` 或空串表示**不修改**，收到 ``CLEAR`` 表示清空。
    这与巡检 MCP token 的做法一致，避免「页面回填掩码 → 一保存就把密钥冲掉」。
    """
    values: dict[str, str] = {}
    for key, raw in (changes or {}).items():
        spec = BY_KEY.get(key)
        if spec is None:
            raise ValueError(f"未知配置项：{key}")
        if spec.kind != "secret":
            values[key] = _coerce(spec, raw)
            continue
        text = "" if raw is None else str(raw).strip()
        if text == CLEAR:
            values[key] = ""
        elif not text or text == MASK:
            continue
        else:
            if not crypto.configured():
                raise ValueError(
                    "未配置主密钥，无法加密保存密钥。"
                    "在本页顶部点「生成主密钥」即可（写入密钥卷，立即生效，无需重启）；"
                    "或在 .env 写 AEGIS_MASTER_KEY 后重启后端。"
                )
            if len(text) > spec.max_length:
                raise ValueError(f"{key} 超长（上限 {spec.max_length} 字符）")
            values[key] = crypto.encrypt(text)
    if values:
        _upsert(db, values, operator)
        db.flush()
    return describe(db)


def seed_runtime(db: Session, base: Any, operator: str = "system") -> int:
    """首次升级：把 `.env` 里的值导入库，**只补库里还没有的 key**。

    之后以页面为准，`.env` 只作为启动默认值。没有主密钥时跳过 secret——
    宁可让运维先把 AEGIS_MASTER_KEY 配上，也不把凭据写成明文。
    返回写入的 key 数量。
    """
    existing = {row.skey for row in db.query(SystemSetting).filter(
        SystemSetting.skey.in_(list(BY_KEY))).all()}
    values: dict[str, str] = {}
    for spec in SPECS:
        if spec.key in existing:
            continue
        fallback = getattr(base, spec.key, None)
        if fallback in (None, ""):
            continue
        if spec.kind == "secret":
            if not crypto.configured():
                continue
            values[spec.key] = crypto.encrypt(str(fallback))
            continue
        if spec.kind == "bool":
            values[spec.key] = "1" if fallback else "0"
        else:
            values[spec.key] = str(fallback)
    if values:
        _upsert(db, values, operator)
        db.flush()
    return len(values)
