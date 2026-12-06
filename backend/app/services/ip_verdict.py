"""通用、可配置的 IP 真伪判定（研判层，不改 ``src_ip`` 主判定）。

设计目标：
- 与具体网络解耦：每个公司只需填自己的可信代理网段，其余用 RFC 标准段 +
  统一算法判定，不把任何厂商 IP 硬编码进逻辑。
- 只产出研判字段（``ip_verdict`` / ``src_ip_source`` / ``src_ip_confidence`` /
  ``spoof_reason`` / ``verdict_client_ip``），**绝不改** ``src_ip`` /
  ``source_ip`` / ``xff_ip`` / ``xff_raw`` 四个事实/契约字段——封禁主键保持
  稳定，XFF 伪造只进研判。
- 聚合口径统一走 :func:`display_ip`：配了可信代理网段时用判定出的真实
  客户端，没配时把私网代理源单列展示，不让它霸占攻击 Top 榜。
- 允许缺失：任一输入缺失时给出 ``unresolved``，不抛异常。

判定口径见 ``docs/log-source-spec.md`` §3.3.2。配置来源：**系统设置页**
（``system_setting`` 表，保存即生效，见 :mod:`app.services.sysconf`）；
``.env`` 的 ``IP_VERDICT_*`` 只在首次升级时由 bootstrap 导入一次，之后以页面为准。

⚠️ **「可信代理网段」不是放行名单**：它只表示"这台设备会转发真实客户端、
它的 X-Forwarded-For 可以采信"。来自该网段的攻击报文照常判定、照常进候选、
照常封禁，只是封禁 / 展示用的 IP 换成 XFF 里的真实客户端。

三层含义（与字段契约一一对应）：
- 事实层 ``source_ip``：L3 直连源，IP 层不可伪造；它只说明"直连谁"。
- 取信层 ``xff_ip``/``xff_raw``：L7 XFF，可伪造；只在直连源命中可信代理
  网段时采信，取链策略按配置从"跳过可信代理"或"链尾"推导客户端。
- 封禁层 ``src_ip``：平台主判定，保持现状；本模块只给建议与依据。
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from app.config import settings as default_settings

# ---------------------------------------------------------------- RFC 标准段
# 这些网段不可能作为"公网客户端"出现在 XFF 里；出现即视为伪造/无效。
# 均为 RFC 标准，与任何公司拓扑无关，故作为默认值；公司可用环境变量整段覆盖，
# 但通常不需要改——要改的是下面的「可信代理网段」。
DEFAULT_SPOOFED_RANGES: tuple[str, ...] = (
    "0.0.0.0/8",           # RFC 1122 "this network"
    "10.0.0.0/8",          # RFC 1918 A 类私网
    "100.64.0.0/10",       # RFC 6598 CGNAT
    "127.0.0.0/8",         # RFC 1122 回环
    "169.254.0.0/16",      # RFC 3927 link-local
    "172.16.0.0/12",       # RFC 1918 B 类私网
    "192.0.0.0/24",        # RFC 6890 IETF 协议分配
    "192.168.0.0/16",      # RFC 1918 C 类私网
    "198.18.0.0/15",       # RFC 2544 基准测试
    "224.0.0.0/4",         # 组播
    "240.0.0.0/4",         # 保留
    "::1/128",             # IPv6 回环
    "fc00::/7",            # IPv6 唯一本地
    "fe80::/10",           # IPv6 link-local
)

# 取链策略：从哪一端取"真实客户端"。
# skip_trusted = 从右往左跳过可信代理，取第一个公网 IP（默认，最稳）；
# rightmost    = 取链尾（兼容历史 xff_ip 口径）；
# leftmost     = 取链首（原始客户端声明，最易被伪造，仅特殊拓扑用）。
CHAIN_POLICIES = {"skip_trusted", "rightmost", "leftmost"}
ON_UNRESOLVED = {"observe_only", "mark_suspicious"}


@dataclass(frozen=True)
class IpVerdictConfig:
    """一次判定的有效配置。不可变，便于缓存与并发复用。"""

    enabled: bool = True
    trusted_proxy_cidrs: tuple[str, ...] = ()
    spoofed_ranges: tuple[str, ...] = DEFAULT_SPOOFED_RANGES
    xff_chain_policy: str = "skip_trusted"
    on_unresolved: str = "observe_only"


def _cidrs(raw: Any, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    """把 JSON 数组 / 逗号串归一成 CIDR 元组；坏值丢弃，不抛异常。"""
    import json

    if raw in (None, ""):
        return default
    if isinstance(raw, (list, tuple)):
        items = [str(x).strip() for x in raw]
    else:
        text = str(raw).strip()
        if text.startswith("["):
            try:
                items = [str(x).strip() for x in json.loads(text)]
            except (ValueError, TypeError):
                items = []
        else:
            # 页面里是「每行一个网段」，.env 里是逗号分隔——换行也当分隔符
            items = [x.strip() for x in text.replace("\n", ",").split(",")]
    # 归一 + 丢弃坏值：带主机位的网段（如文档示例 192.0.2.5/24）规范成 192.0.2.0/24
    out: list[str] = []
    for x in items:
        if not x:
            continue
        try:
            out.append(str(ipaddress.ip_network(x, strict=False)))
        except (ValueError, TypeError):
            continue
    return tuple(out)


def load_config(base: Any = None, *, db: Any = None) -> IpVerdictConfig:
    """构造判定配置。

    **配置权威来源是数据库（系统设置页）**，``.env`` 只在没有 DB 会话时兜底
    （测试、试取无会话等场景）。传 ``db`` 时按库里配置构造，页面保存即生效，
    不必重建容器；这是本版本把配置从 ``.env`` 迁到页面的关键。
    """
    base = base or default_settings
    db_values: dict[str, Any] = {}
    if db is not None:
        try:
            from app.services import sysconf

            db_values = sysconf.ip_verdict_values(db)
        except Exception:  # pragma: no cover - 读配置失败不能拖垮采集
            db_values = {}

    def pick(key: str, env_name: str, fallback: Any) -> Any:
        if key in db_values:
            return db_values[key]
        return getattr(base, env_name, fallback)

    policy = str(pick("xff_chain_policy", "ip_verdict_xff_chain_policy",
                      "skip_trusted") or "skip_trusted").strip().lower()
    unresolved = str(pick("on_unresolved", "ip_verdict_on_unresolved",
                          "observe_only") or "observe_only").strip().lower()
    return IpVerdictConfig(
        enabled=bool(pick("enabled", "ip_verdict_enabled", True)),
        trusted_proxy_cidrs=_cidrs(pick("trusted_proxies", "ip_verdict_trusted_proxies", "[]")),
        spoofed_ranges=_cidrs(pick("spoofed_ranges", "ip_verdict_spoofed_ranges", ""),
                              DEFAULT_SPOOFED_RANGES),
        xff_chain_policy=policy if policy in CHAIN_POLICIES else "skip_trusted",
        on_unresolved=unresolved if unresolved in ON_UNRESOLVED else "observe_only",
    )


@lru_cache(maxsize=32)
def _networks(cidrs: tuple[str, ...]) -> tuple[ipaddress._BaseNetwork, ...]:
    """解析 CIDR 元组并缓存——判定时每条记录 × 每个 XFF 跳都会调用它。

    入参是 tuple（可哈希），同一份配置在一次采集周期里只解析一次；
    5000 条记录 × 多个 hop 的重复 ip_network() 开销就此省掉。
    """
    out: list[ipaddress._BaseNetwork] = []
    for cidr in cidrs:
        try:
            # strict=False：用户写 10.0.0.5/24 这类带主机位的网段也能归一
            out.append(ipaddress.ip_network(cidr, strict=False))
        except (ValueError, TypeError):
            continue
    return tuple(out)


def parse_ip(value: Any) -> ipaddress._BaseAddress | None:
    """解析单值 IP；XFF 链里带端口、带引号、占位符都在这里挡掉。"""
    text = str(value or "").strip().strip('"\'')
    if not text or text in {"-", "unknown", "null", "None"}:
        return None
    # 去掉 IPv4:port / [IPv6]:port
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _in_ranges(ip: ipaddress._BaseAddress, ranges: tuple[ipaddress._BaseNetwork, ...]) -> bool:
    return any(ip in net for net in ranges)


def is_public_ip(value: Any, cfg: IpVerdictConfig) -> bool:
    """是否为可判定的公网客户端 IP：合法、且不在伪造/保留段内。"""
    ip = parse_ip(value)
    if ip is None:
        return False
    return not _in_ranges(ip, _networks(cfg.spoofed_ranges))


# XFF 别名的兜底 / 补充：主清单以 patrol.FIELD_ALIASES["xff"] 为单一来源，
# 这里只补平台契约字段与已知设备头名（Graylog 规则派生的 src_ip_xff、
# 部分 WAF 的 XForwardedFor2），避免两处全量复述、后续加设备头名只改 patrol。
_XFF_EXTRA_ALIASES = ("xff_raw", "XForwardedFor2", "src_ip_xff")


def xff_aliases() -> tuple[str, ...]:
    """XFF 字段别名：patrol 主清单 + 契约/设备补充名（去重保序）。"""
    base: tuple[str, ...] = ()
    try:
        from app.services import patrol

        base = tuple(patrol.FIELD_ALIASES["xff"])
    except Exception:  # pragma: no cover - 仅在循环导入/极端环境下
        base = ("xforwardedfor", "x_forwarded_for", "xff", "client_ip_forwarded",
                "x-forwarded-for")
    out = list(base)
    for name in _XFF_EXTRA_ALIASES:
        if name not in out:
            out.append(name)
    return tuple(out)


def _xff_chain(record: dict[str, Any]) -> tuple[str, ...]:
    """取 XFF 链，按"链首=原始客户端、链尾=最近代理"的标准顺序返回。"""
    raw = str(record.get("xff_raw") or "")
    if not raw:
        for name in xff_aliases():
            if record.get(name):
                raw = str(record[name])
                break
    hops = tuple(h.strip() for h in raw.split(",") if h.strip() and h.strip() != "-")
    return hops


def client_from_xff(chain: tuple[str, ...], cfg: IpVerdictConfig) -> str:
    """按取链策略从 XFF 推导"真实客户端"。

    - skip_trusted：从右往左跳过可信代理与伪造段，取第一个公网 IP（默认）；
    - rightmost：从右往左取第一个非伪造段 IP（历史链尾口径）；
    - leftmost：从左往右取第一个非伪造段 IP（原始客户端声明）。

    三种策略都跳过 ``spoofed_ranges``：私网/回环/CGNAT 永远不能当客户端，
    否则极端配置会把自家代理当成攻击源。只有 skip_trusted 额外跳过可信代理。
    """
    if not chain:
        return ""
    trusted = _networks(cfg.trusted_proxy_cidrs)
    spoofed = _networks(cfg.spoofed_ranges)
    if cfg.xff_chain_policy == "leftmost":
        ordered = chain
    else:
        # rightmost 与 skip_trusted 都从右往左；差别在是否额外跳过可信代理
        ordered = tuple(reversed(chain))
    for hop in ordered:
        ip = parse_ip(hop)
        if ip is None:
            continue
        if _in_ranges(ip, spoofed):
            continue
        if cfg.xff_chain_policy == "skip_trusted" and _in_ranges(ip, trusted):
            continue
        return str(ip)
    return ""


def judge_ip(record: dict[str, Any], cfg: IpVerdictConfig) -> dict[str, Any]:
    """判定单条记录的 IP 真伪，**只写研判字段，不改事实/契约字段**。

    写入字段：
    - ``ip_verdict``: real_client / spoofed_candidate / unresolved
    - ``src_ip_source``: l3 / xff / none
    - ``src_ip_confidence``: high / medium / low / none
    - ``spoof_reason``: 逗号分隔的标记，如 xff_private,l3_untrusted,no_xff
    """
    if not cfg.enabled:
        return record

    # L3 = 网络层直连源。优先 source_ip；没有该字段的流（如部分 IPS/WAF）
    # 用 src_ip 兜底——它同样是设备可见源，缺 source_ip 时语义等价，
    # 否则这些流会被全部误判成 unresolved。
    l3_raw = str(record.get("source_ip") or record.get("src_ip") or "").strip()
    chain = _xff_chain(record)
    reasons: list[str] = []
    verdict_client = ""      # 判定推导出的真实客户端，供聚合/展示用
    l3_ip = parse_ip(l3_raw)
    l3_public = is_public_ip(l3_raw, cfg)
    trusted = _networks(cfg.trusted_proxy_cidrs)
    l3_trusted = bool(l3_ip and _in_ranges(l3_ip, trusted))

    # XFF 里出现私网/保留地址 = 伪造迹象；但落在「可信代理网段」内的跳是
    # 代理转发时追加自己的正常行为，不算伪造。
    if any(
        (not is_public_ip(h, cfg))
        and not (parse_ip(h) and _in_ranges(parse_ip(h), trusted))
        for h in chain
    ):
        reasons.append("xff_private")

    verdict = "unresolved"
    source = "none"
    confidence = "none"

    if l3_public:
        # 决策树①：L3 直连公网 → 真实客户端，不可伪造
        verdict, source, confidence = "real_client", "l3", "high"
        verdict_client = str(l3_ip)
        # XFF 与 L3 冲突：L3 已是公网客户端（前面没有代理），XFF 链中却出现
        # 任何与之不同的公网 IP（常见于链首伪造）→ 头注入。逐跳检查全部公网值。
        l3_str = str(l3_ip)
        if any(is_public_ip(h, cfg) and str(parse_ip(h)) != l3_str for h in chain):
            reasons.append("xff_conflict")
    elif l3_trusted:
        # 决策树②：L3 命中可信代理网段 → 采信 XFF
        xff_client = client_from_xff(chain, cfg)
        if xff_client:
            # 决策树③：XFF 跳过可信代理后有公网 → 判为客户端
            verdict, source, confidence = "real_client", "xff", "medium"
            verdict_client = xff_client
        else:
            reasons.append("no_public_xff" if chain else "no_xff")
    else:
        # L3 私网/回环且不在白名单，或缺失 → 无法还原真实客户端
        reasons.append("l3_untrusted" if l3_ip else "no_l3")
        # 配置要求「不可判定时倾向可疑」：只追加研判标记，仍不封禁、不改主键
        if cfg.on_unresolved == "mark_suspicious":
            reasons.append("unresolved_suspicious")

    # 伪造迹象只降级置信度，不改 src_ip；到 low 以下仍标 unresolved 供研判分流
    if reasons and verdict == "real_client":
        confidence = "low" if "xff_conflict" in reasons else "medium"
        if "xff_conflict" in reasons:
            verdict = "spoofed_candidate"

    record["ip_verdict"] = verdict
    record["src_ip_source"] = source
    record["src_ip_confidence"] = confidence
    record["spoof_reason"] = ",".join(reasons)
    # 只有判为 real_client 才给出可用于聚合的客户端 IP；伪造/不可判定留空。
    record["verdict_client_ip"] = verdict_client if verdict == "real_client" else ""
    return record


def display_ip(record: dict[str, Any], cfg: IpVerdictConfig | None = None,
               raw_ip: Any = None) -> tuple[str, bool]:
    """返回 ``(聚合/展示用 IP, 是否为待还原代理源)``——C 方案的统一口径。

    - 配了可信代理网段，且判定出真实客户端 → 用推导 IP（真实攻击源），
      ``is_proxy=False``，直接进攻击 Top 榜；
    - 没配白名单（或判不出来）时，原始 IP 落在私网/保留段 → 原值照返，
      ``is_proxy=True``，调用方把它单列到「经代理/待还原」，不混进攻击榜；
    - 公网直连等其它情况 → 原值 + ``False``，与旧版行为一致。

    ``raw_ip`` 由调用方传入其契约字段的归一值（patrol._first），避免本模块
    反向 import patrol 造成模块循环。本函数不修改 record。
    """
    cfg = cfg or load_config()
    raw = str(raw_ip if raw_ip is not None
              else (record.get("src_ip") or record.get("source_ip") or "")).strip()
    derived = str(record.get("verdict_client_ip") or "").strip()
    if (cfg.enabled and cfg.trusted_proxy_cidrs and derived
            and record.get("ip_verdict") == "real_client"):
        return derived, False
    if cfg.enabled and raw and not is_public_ip(raw, cfg):
        return raw, True
    return raw, False


def apply(records: list[dict[str, Any]], cfg: IpVerdictConfig | None = None) -> list[dict[str, Any]]:
    """批量判定；供巡检与试取共用。判定失败不影响主链路。"""
    cfg = cfg or load_config()
    for record in records:
        try:
            judge_ip(record, cfg)
        except Exception:  # 研判层永不拖垮采集
            record.setdefault("ip_verdict", "unresolved")
            record.setdefault("src_ip_source", "none")
            record.setdefault("src_ip_confidence", "none")
            record.setdefault("spoof_reason", "judge_error")
    return records
