"""LBA 登录行为分析（v1）：按需从零信任流聚合，契约见 docs/lba-api.md。

与巡检的关系：复用同一套 MCP 取数基建（客户端、拼参、列式解析、字段映射），
LBA 只消费 ``source_code=ztna`` 的流，按用户/设备/IP 维度聚合，不落新表。

v1 口径（契约里依赖事件引擎的字段先给安全默认值，lba-collector 落地后替换）：
- ``pending_events`` 恒 0（风险事件引擎未实现）；
- ``risk_history`` 恒空列表；
- ``devices_total`` = 窗口内活跃的**物理终端**台数，读 ``lba_device_registry``
  台账（2026-12-06 起；此前从 hourly 的 devices JSON 现算，被候选集 300 截断）；
- 风险等级是**启发式**：跨 IP / 跨国家 / 多客户端指纹 → medium/high，只做提示不下结论
  （报表台数按物理终端，风险信号仍按「终端类型 × 浏览器」指纹，两套口径刻意并存）；
- 真机约束：网关对认证失败也回 200，status_code 不能区分认证成败，风险判定
  不依赖它；``employee_*`` 仅部分消息携带，匿名消息不进用户维度聚合。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.cache import cache
from app.common import BizError
from app.database import utcnow
from app.config import settings as default_settings
from app.models import LbaCollectState, LbaDeviceRegistry, LbaUserHourly
from app.services import geoip, lba_whitelist, patrol

import ipaddress
import urllib.parse
from app.services.patrol_settings import PatrolConfig, load as load_config

logger = logging.getLogger("aegis")

RISK_LEVELS = ("low", "medium", "high")
# 客户端判定树（2026-11-29 用户定义）：feishu_mobile / feishu_pc / mobile / pc 四类；
# feishu / tablet 为历史存储值仅作读取兼容，新判定不再产出
UA_CLASSES = {"feishu_mobile", "feishu_pc", "mobile", "pc", "feishu", "tablet", "other", "unknown"}
COOP_CLIENTS = {"feishu", "feishu_mobile", "feishu_pc"}   # 飞书全系 = 协同客户端
_FEISHU_UA_WORDS = ("lark", "feishu")                     # 不区分大小写
_MOBILE_UA_WORDS = ("mobile", "iphone", "ipad", "android", "openharmony")
# 客户端分布展示顺序：2026-12-06 起按**物理终端**统计（pc/mobile/other）。
CLIENT_ORDER = ("pc", "mobile", "other", "unknown")

# 二级子类：终端平台（来自 UA 的 OS 段）。2026-12-06 用户定义——PC 下分
# Windows/macOS/Linux，移动下分 Android/iOS/HarmonyOS，参与设备台数。
PLATFORM_ORDER = ("windows", "macos", "linux", "android", "ios", "harmony",
                  "other", "unknown")
PLATFORM_LABELS = {
    "windows": "Windows", "macos": "macOS", "linux": "Linux",
    "android": "Android", "ios": "iOS", "harmony": "HarmonyOS",
    "other": "其他系统", "unknown": "未识别",
}
# 平台 → 一级终端；同时用于校验：UA 判定树与 OS 段冲突时以 OS 为准
# （例：鸿蒙 UA 首段常带 Linux，之前会被算成 PC）
TERMINAL_OF_PLATFORM = {
    "windows": "pc", "macos": "pc", "linux": "pc",
    "android": "mobile", "ios": "mobile", "harmony": "mobile",
}
# 只有明确可识别的平台才进指纹；other/unknown 回退终端粒度，防 UA 抖动拆机
FINGERPRINT_PLATFORMS = frozenset(TERMINAL_OF_PLATFORM)


# 窗口与限额：页面按需选 1 小时 / 24 小时 / 7 天 / 30 天，全部读本地预聚合；
# 单次聚合最多拉 5000 条，配合缓存控制 MCP 压力
RANGE_WINDOWS: dict[str, timedelta] = {
    "1h": timedelta(hours=1), "24h": timedelta(hours=24),
    "7d": timedelta(days=7), "30d": timedelta(days=30),
}
DEFAULT_RANGE = "24h"
WINDOW_24H = timedelta(hours=24)
WINDOW_7D = timedelta(days=7)
FETCH_LIMIT = 5000
TIMELINE_MAX = 200
CACHE_TTL_OVERVIEW = 120
CACHE_TTL_PROFILE = 60
STORE_FRESH_AFTER = timedelta(minutes=15)   # 采集器超 15 分钟没跑 → 判「采集已停」并提示，不再回落实时聚合

# 首屏候选集上限（2026-12-03 真机反馈：24h 1 万用户全量拉导致 timeout）
# 概览/列表是统计展示 + 少量清单，不需要把每个用户所有小时桶都拉出来算。
# SQL 层先收窄到最近活跃 + 失败倾向的 TOP N 用户，再在 Python 里做画像/风险。
CANDIDATE_USER_LIMIT = 300
# 异常列表在候选集内：高危/中危全给，低风险只补最新 N 条（用户诉求）
LIST_LOW_FILL = 20

# 风险启发阈值：口径与 docs/lba-design.md §风险策略对齐（v1 无事件引擎的降级版）
# 2026-11-30 跨 IP 改设备口径：同一台设备的多 IP 是漫游（WiFi↔4G 切换），不计
# 风险；跨 IP 信号等价于「有公网足迹的设备数」——盗号者新机器+新网络必换指纹
HIGH_DEVICE_COUNT = 5      # 有公网足迹的设备 ≥5 → high
HIGH_COUNTRY_COUNT = 2     # 7d 内跨 ≥2 个国家 → high（IP 维度保留：地理矛盾最强信号）
MEDIUM_DEVICE_COUNT = 3    # 有公网足迹的设备 ≥3 → medium


# ---------------------------------------------------------------- UA 派生
def parse_ua(ua_raw: str | None) -> dict[str, str]:
    """从 UA 文本派生 (browser, browser_ver, os)；与 pipeline ztna.rules 同口径。"""
    text = (ua_raw or "").strip()
    lowered = text.lower()
    browser = "other"
    ver = ""
    for token in ("feishu", "lark"):
        if token in lowered:
            browser = "feishu"
            break
    if browser == "other":
        for name, marker in (("edge", "edg/"), ("chrome", "chrome/"),
                             ("firefox", "firefox/"), ("safari", "safari/")):
            if marker in lowered:
                browser = name
                break
    if browser != "other":
        match = re.search(re.escape(browser.replace("edge", "edg")) + r"/(\d+)", lowered)
        if browser == "safari":
            match = re.search(r"version/(\d+)", lowered) or match
        if match:
            ver = match.group(1)
    if "windows" in lowered:
        os_name = "windows"
    # iOS 必须在 macOS 之前：iPhone/iPad UA 里也带 "like Mac OS X"，
    # 旧顺序会把所有 iPhone 判成 macos（进而算成 PC）
    elif "iphone" in lowered or "ipad" in lowered:
        os_name = "ios"
    elif "macintosh" in lowered or "mac os" in lowered:
        os_name = "macos"
    elif "android" in lowered:
        os_name = "android"
    # 鸿蒙要在 linux 之前：OpenHarmony/ArkWeb 的 UA 常带 Linux 段，
    # 否则手机会落到 PC 下的 Linux
    elif "openharmony" in lowered or "harmonyos" in lowered or "arkweb" in lowered:
        os_name = "harmony"
    elif "linux" in lowered:
        os_name = "linux"
    else:
        os_name = "other"
    return {"browser": browser, "browser_ver": ver, "os": os_name}


def classify_ua_raw(ua_raw: str) -> str:
    """纯 UA 字符串判定（2026-11-29 判定树）。

    ua_class_of 与 store 读路径的设备归一化共用：判定树升级前后同一 UA
    会以不同 ua_class 入库，读路径必须能从 ua_raw 重算统一口径。
    """
    lowered = ua_raw.lower()
    is_feishu = any(w in lowered for w in _FEISHU_UA_WORDS)
    is_mobile = any(w in lowered for w in _MOBILE_UA_WORDS)
    if is_feishu:
        return "feishu_mobile" if is_mobile else "feishu_pc"
    return "mobile" if is_mobile else "pc"


def ua_class_of(record: dict[str, Any]) -> str:
    """客户端判定（2026-11-29 判定树，ua_raw 优先）。

    为什么不信配置值：真机管道把 ua_is_pc=true 统一标 pc，而飞书 PC 客户端
    的 ua_is_pc 也是 true——配置值会把飞书埋没。仅 ua_raw 缺失时回退旧词表。

    判定顺序见 :func:`classify_ua_raw`。
    """
    ua_raw = str(record.get("ua_raw") or "").strip()
    if ua_raw:
        return classify_ua_raw(ua_raw)
    value = str(record.get("ua_class") or "").strip().lower()
    if value in UA_CLASSES and value != "unknown":
        return value
    return "unknown"


def terminal_class_of(ua_class: str) -> str:
    """细分客户端类型 → **物理终端类型**（2026-12-06 用户定义）。

    产品口径：报表里的「设备台数」指的是物理终端，一台笔记本上装 Chrome、
    Edge、飞书客户端，升级多少次版本，都还是同一台。所以统计粒度只保留
    pc / mobile / other / unknown 四类，飞书全系按 pc/mobile 归并。
    """
    value = str(ua_class or "").strip().lower()
    if value in ("pc", "feishu", "feishu_pc"):
        return "pc"
    if value in ("mobile", "feishu_mobile", "tablet"):
        return "mobile"
    if value == "other":
        return "other"
    return "unknown"


def device_key_of(username: str, terminal_class: str, platform: str | None = None) -> str:
    """物理终端指纹：``sha1(username | 平台)``。

    2026-12-06 二次修订（用户定义）：平台参与台数——一台 Windows 笔记本 +
    一台 Linux 服务器确实是两台物理终端；同一台机器换浏览器、升级版本仍算
    一台（``channel`` 不进指纹）。两台同系统电脑仍并成一台，因为 UA 里没有
    硬件标识，这是该口径的能力上限。

    ``platform`` 未传或不可识别时回退终端类型，产出的键与旧口径完全一致，
    所以老调用点不必同时改。
    """
    seg = platform if str(platform or "").lower() in FINGERPRINT_PLATFORMS \
        else (terminal_class or "unknown")
    raw = f"{username}|{seg}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def platform_of(record: dict[str, Any]) -> str:
    """二级子类：终端平台（UA 的 OS 段）。

    只在 ``ua_raw`` 存在时判定。早期 store 行没有 ua_raw，返回 unknown——
    平台不参与指纹，回退到终端粒度，与升级前口径等价：宁可少分一层，
    也不能因为 UA 缺失把同一台机器拆成两台。
    """
    ua_raw = str(record.get("ua_raw") or "").strip()
    if not ua_raw:
        return "unknown"
    os_name = parse_ua(ua_raw)["os"]
    return os_name if os_name in PLATFORM_ORDER else "other"


def terminal_of_platform(platform: str) -> str:
    """平台 → 一级终端；未识别返回空串（调用方保留 UA 判定树结果）。"""
    return TERMINAL_OF_PLATFORM.get(str(platform or "").strip().lower(), "")


def channel_of(browser: str) -> str:
    """三级入口：客户端家族。飞书端与浏览器分开，才能看「移动 · 飞书端」。"""
    value = str(browser or "").strip().lower()
    return value or "other"



def _browser_label(meta_d: dict[str, Any]) -> str:
    """浏览器标签：``chrome 120``；缺版本时只留家族名。"""
    browser = str(meta_d.get("browser") or "").strip()
    ver = str(meta_d.get("browser_ver") or "").strip()
    return f"{browser} {ver}".strip() if browser else ""


def canonical_device(username: str, dkey: str, meta_d: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """store 设备条目读时归一化：统一到**物理终端**指纹（2026-12-06）。

    两件事一起做：
    1. 按 ``ua_raw`` 重算细分类型（判定树换版后同 UA 曾被拆成两张卡）；
    2. 指纹从「用户+类型+浏览器+版本」迁到「用户+终端类型」，历史行里的旧
       指纹在读取时重算，同终端跨浏览器桶合并到一张卡，历史数据自愈无需
       改表。合并出的 ``browsers`` 供设备卡展示「这台机器用过哪些浏览器」。
    """
    ua_raw = str(meta_d.get("ua_raw") or "").strip()
    old_cls = str(meta_d.get("ua_class") or "").strip().lower()
    if ua_raw:
        cls = classify_ua_raw(ua_raw)
    else:                                # 无 ua_raw 的更老数据：保持原值兜底
        cls = old_cls if old_cls in UA_CLASSES and old_cls != "unknown" else "unknown"
    # 平台优先：鸿蒙 UA 首段带 Linux、旧 iPad UA 带 Mac OS X，用 OS 段校正终端
    platform = platform_of(meta_d)
    terminal = terminal_of_platform(platform) or terminal_class_of(cls)
    new_key = device_key_of(username, terminal, platform)
    browsers = [str(b) for b in (meta_d.get("browsers") or []) if b]
    label = _browser_label(meta_d)
    if label and label not in browsers:
        browsers.append(label)
    cmeta = {**meta_d, "ua_class": cls, "terminal_class": terminal,
             "platform": platform, "channel": channel_of(meta_d.get("browser") or ""),
             "browsers": browsers}
    return new_key, cmeta


def home_region_of(user: dict[str, Any]) -> tuple[str, bool]:
    """预判常住地（2026-12-01 用户定义）：按 IP 归属频次取最高频为常住地。

    内网 IP 也算一种归属地（用户给的样例含"内网"）。返回 ``(region, mixed)``：
    region = 出现 IP 数最多的归属（内网/中国/具体国家/未知）；
    mixed  = 是否存在多个不同归属——常驻用户一般只有一个归属地，出现多个
             说明可能异地登录/出差，前端据此标黄提示辅助人工研判。
    """
    counter: dict[str, int] = {}
    for _ip, meta in (user.get("ip_7d") or {}).items():
        region = "内网" if meta.get("internal") else (meta.get("country") or "未知")
        counter[region] = counter.get(region, 0) + 1
    if not counter:
        return "未知", False
    region = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    return region, len(counter) > 1


# ---------------------------------------------------------------- 取数
def _ztna_stream(cfg: PatrolConfig) -> dict[str, Any]:
    """LBA 只读零信任主访问流：purpose 必须包含 lba（同源的 ZTNA-AUTH 只给巡检）。

    老配置/测试里手工构造的流可能没有 purpose 键，视为兼容主访问流；明确声明
    purpose 且不含 lba 的流（认证前 302 流等）跳过，避免采集全量访问日志时选错。
    """
    for stream in cfg.streams:
        if stream.get("source_code") != "ztna" or not stream.get("enabled", True):
            continue
        purpose = stream.get("purpose")
        if purpose is None or "lba" in {str(p).lower() for p in purpose}:
            return stream
    raise BizError("行为分析数据源未配置（零信任流缺失或已停用）", 503, 503)


def _fetch_window(cfg: PatrolConfig, start: datetime, end: datetime) -> list[dict[str, Any]]:
    """拉取窗口内的零信任记录（已套字段映射）；失败抛 503 让前端显示明确错误。"""
    stream = _ztna_stream(cfg)
    client = patrol.build_client(cfg)
    records, status = patrol._fetch_stream(client, stream, start, end, FETCH_LIMIT, cfg=cfg)
    if status.get("error"):
        raise BizError(f"行为分析数据源暂不可用：{status['error']}", 503, 503)
    return records


def _cached(key: str, ttl: int, producer, force: bool = False) -> dict[str, Any]:
    """读缓存；force=True 时跳过缓存重算（前端「更新」按钮语义：重读本地数据）。"""
    if not force:
        cached_value = cache.get(key)
        if cached_value:
            try:
                return json.loads(cached_value)
            except (ValueError, TypeError):
                cache.delete(key)
    data = producer()
    cache.set(key, json.dumps(data, ensure_ascii=False, default=str), ex=ttl)
    return data


# ---------------------------------------------------------------- 聚合
def _ts_ms(seen_at: datetime) -> int:
    return int(seen_at.replace(tzinfo=timezone.utc).timestamp() * 1000)


# 展示时区：中国标准时间（UTC+8，无夏令时）。存储口径统一 UTC naive
# （bucket/水位/JSON 时间串都是 UTC），只在展示边界转换——用户反馈
# 「窗口时间比本地晚 8 小时」的根因就是 _fmt 直出 UTC。
DISPLAY_TZ = timezone(timedelta(hours=8))


def _to_display(seen_at: Any) -> datetime:
    """任意口径时间 → 北京时间 aware。字符串（store JSON 里的 UTC 时间串）按 UTC 解析。"""
    if isinstance(seen_at, str):
        seen_at = datetime.strptime(seen_at, "%Y-%m-%d %H:%M:%S")
    if seen_at.tzinfo is None:
        seen_at = seen_at.replace(tzinfo=timezone.utc)
    return seen_at.astimezone(DISPLAY_TZ)


def _fmt(seen_at: Any) -> str:
    """时间转显示串（北京时间）。预聚合 JSON 里的 UTC 时间串同样转换。"""
    if not seen_at:
        return ""
    return _to_display(seen_at).strftime("%Y-%m-%d %H:%M:%S")


# 判定为「无身份」的字面值：设备常用这些占位符表示缺失（``_first`` 已滤掉
# ``-``/none/null/n/a，这里补语义等价词，避免把占位符当成真实账号落库）。
ANON_USERNAMES = {"anonymous", "unknown", "未知", "匿名"}


def _record_username(record: dict[str, Any]) -> str | None:
    """身份解析：只认契约字段 ``username``，取不到即判匿名。

    **不允许拿 ``display_name``（姓名）兜底。** 姓名是 ``username`` 的展示属性，
    不是主体标识：拿它当主键会同时产生三种错误——部分消息只带姓名时同一个人
    分裂成两个用户；同名同事被合并成一个人（行为、封禁、画像全串）；员工改名后
    历史记旧名、新数据记新名，一个人变两个。表结构也固定了这一点：唯一键是
    ``(username, bucket)``，``display_name`` 可空且不参与聚合。

    取不到身份不是故障而是访问日志的常态（认证前请求、非 SSO 应用、设备探针），
    但它必须**可见**：``merge_records`` 会把它归到 ``(anonymous)`` 主体，流量、
    IP、域名、时段都保留，只是不计入用户数。这样「拿不到身份」与「没人访问」
    在页面上不再同形。

    设备列名（``employee_id``）由 ``field_mapping`` 在反写阶段换成 ``username``，
    这里不再按厂商列名猜——换环境只改映射，不改代码。
    """
    value = str(patrol._first(record, patrol.FIELD_ALIASES["username"]) or "").strip()
    if value and value.lower() not in ANON_USERNAMES:
        return value[:64]
    return None


def _is_public_ip(ip: str) -> bool:
    """公网地址判定：内网/环回/保留地址不参与异常判定（与巡检口径一致）。"""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _domain_from_url(url: str) -> str:
    """从绝对 URL 派生域名；纯路径（/api/x）派生不出，返回空串。"""
    url = str(url or "").strip()
    if not url:
        return ""
    return (urllib.parse.urlparse(url).hostname or "").lower()


_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(\s*(?:https?://)?([^)\s]+)\s*\)")


def _clean_domain(raw: str) -> str:
    """清洗 dst_domain 脏值（2026-11-30 真机实测）。

    真机 pipeline 规则把域名写成了 markdown 链接 ``[oa.xx.com](https://oa.xx.com)``，
    原样入库会让时间线/多域名统计全乱。统一还原成纯域名：
    - markdown 链接 → 取显示文本（为空则取链接内的主机名）
    - 带 scheme（https://x.com/a）→ urlparse 取主机名
    - 普通值 → 去路径/端口/结尾点
    """
    text = str(raw or "").strip().lower()
    if not text or text == "-":          # 网关「-」占位符（部分设备用 - 表示缺失）
        return ""
    match = _MD_LINK_RE.search(text)
    if match:
        host = match.group(1).strip()
        if not host:
            host = _domain_from_url(match.group(2))
        return host.rstrip(".")
    if "://" in text:
        return _domain_from_url(text)
    return text.split("/")[0].split(":")[0].rstrip(".")


def _norm_records(records: list[dict[str, Any]], fallback: datetime) -> list[dict[str, Any]]:
    """取回记录 → LBA 视图：补时间、UA 派生、IP 归属；坏行跳过不毁整体。"""
    out: list[dict[str, Any]] = []
    for record in records:
        ip_value = str(patrol._first(record, patrol.FIELD_ALIASES["ip"]) or "").strip()
        # 时间列与巡检同口径：先看平台字段 ts，再按别名表兜底（event_time/@timestamp/…）。
        # 只认 timestamp 一个名字时，真机流时间列稍有出入，全部记录都会被打上
        # 「当前时间」兜底——三个时间窗口的数据就会一模一样（2026-11-28 排查）。
        time_text = str(record.get("ts") or "") or patrol._first(
            record, patrol.FIELD_ALIASES["timestamp"])
        seen_at = patrol._parse_time(time_text, fallback)
        ua = parse_ua(record.get("ua_raw"))
        try:
            status_code = int(str(record.get("status_code") or "").strip() or 0)
        except ValueError:
            status_code = 0
        info = geoip.lookup(ip_value) if ip_value else None
        # dst_domain 优先；缺失时从绝对 URL 兜底派生（VM 旧配置没配 dst_domain
        # 时时间线仍有域名；request_uri 是纯路径时派生不出，仍需补字段）。
        # 真机 pipeline 把域名写成 markdown 链接——统一 _clean_domain 还原
        domain_value = _clean_domain(
            patrol._first(record, patrol.FIELD_ALIASES["domain"]))
        if not domain_value:
            # 兜底也要走别名：url 的契约名可能被映射成 request_uri 之类，
            # 只认 record["url"] 时映射一改，兜底就静默失效。
            domain_value = _domain_from_url(
                patrol._first(record, patrol.FIELD_ALIASES["url"]))
        out.append({
            "username": _record_username(record),
            "display_name": str(record.get("display_name") or "").strip()[:64],
            "internal": not _is_public_ip(ip_value) if ip_value else True,
            "src_ip": ip_value,
            "seen_at": seen_at,
            "url": str(record.get("url") or "")[:255],
            "domain": domain_value[:255],
            "method": str(record.get("method") or "").upper()[:8],
            "status_code": status_code,
            "app_id": str(record.get("app_id") or ""),
            "ua_raw": str(record.get("ua_raw") or "")[:255],
            "ua_class": ua_class_of(record),
            "browser": ua["browser"],
            "browser_ver": ua["browser_ver"],
            "os": ua["os"],
            "country": (info.country if info else None) or "",
            "city": (info.city if info else None) or "",
            "isp": (info.isp if info else None) or "",
        })
    return out


def _coop_only(user: dict[str, Any]) -> bool:
    """全部公网 IP 都来自协同客户端（如飞书）→ 跨 IP/跨国不作为风险依据。

    判定素材：ip_7d 每项的 clients（实时路径是 set，预聚合路径是 list）。
    无任何公网 IP 时返回 False（不豁免），与无数据时保守口径一致。
    """
    clients: set[str] = set()
    for meta in user["ip_7d"].values():
        if not meta.get("internal", True):
            clients |= set(meta.get("clients") or ())
    return bool(clients) and clients <= COOP_CLIENTS


def _public_device_count(user: dict[str, Any]) -> int:
    """有公网足迹的**客户端指纹**数（终端类型 × 浏览器）。

    两套口径刻意不同（2026-12-06）：
    - **报表台数**按物理终端（``platform``），一台笔记本换浏览器不算新终端；
    - **风险信号**必须按「终端大类 × 浏览器」指纹——正常员工一台手机就装飞书
      与 Safari 两个客户端，若指纹再叠加 platform，阈值 3 太容易触发；而盗号者
      换浏览器、换机器都会改变指纹，这个信号才有区分度。

    公网足迹判定不变：任一 IP 为公网即计入，纯内网终端排除（2026-11-30 口径，
    内网多端是正常办公形态）；IP 明细缺失（更老的 store 行 ips 为空）时按有公网
    处理，保守不放过。
    """
    prints: set[tuple[str, str]] = set()
    for device in user["devices"].values():
        ips = device.get("ips") or {}
        if ips and not any(not (m or {}).get("internal", True) for m in ips.values()):
            continue
        terminal = (device.get("terminal_class")
                    or terminal_class_of(str(device.get("ua_class") or "")))
        browsers = [str(b) for b in (device.get("browsers") or []) if b]
        if browsers:
            for label in browsers:
                prints.add((terminal, label))
        else:      # 老数据没有 browsers 集合：退回单条浏览器明细
            prints.add((terminal, f"{device.get('browser') or ''} "
                                  f"{device.get('browser_ver') or ''}".strip()))
    return len(prints)


def _risk_assessment(stats: dict[str, Any]) -> tuple[str, list[str]]:
    """风险等级 + 命中依据，唯一判定出口（等级与展示文案共用，避免漂移）。

    加白启用后优先读 ``risk_*``（已剔除白设备/IP/事件）；未启用或无 risk_*
    时回退原字段，行为保持不变。多条信号同时命中时全部列出，便于人工研判。
    """
    # 注意：dict.get 的默认值会立即求值，不能写 stats["fails_window"]——
    # 加白测试里的最小 user 可能没有该键，用嵌套 get 兼容。
    fails = stats.get("risk_fails", stats.get("fails_window", 0))
    if stats.get("coop_only"):
        # 协同客户端豁免：出口 IP 固定，多 IP/跨国属正常；仅保留失败次数判定
        if fails >= 10:
            return "high", [f"协同客户端豁免策略下仍有 401/403 失败 {fails} 次（阈值 10）"]
        return "low", []
    if stats.get("risk_ip_count", stats.get("ip_count_7d", 0)) == 0:
        # 全内网访问：无公网足迹，跨 IP/跨国/一号多端均不计风险（2026-11-30
        # 真机反馈：3 台内网 PC 飞书被判 medium——内网多端是正常办公形态）
        return "low", []
    public_devices = stats.get("risk_public_devices")
    if public_devices is None:
        public_devices = _public_device_count(stats)
    country_count = stats.get("risk_country_count", stats.get("country_count_7d", 0))
    reasons: list[str] = []
    if public_devices >= HIGH_DEVICE_COUNT:
        reasons.append(f"公网客户端指纹 {public_devices} 个（终端×浏览器，阈值 {HIGH_DEVICE_COUNT}）")
    if country_count >= HIGH_COUNTRY_COUNT:
        reasons.append(f"跨 {country_count} 个国家/地区（阈值 {HIGH_COUNTRY_COUNT}）")
    if fails >= 10:
        reasons.append(f"401/403 失败 {fails} 次（阈值 10）")
    if reasons:
        return "high", reasons
    if public_devices >= MEDIUM_DEVICE_COUNT:
        return "medium", [f"公网客户端指纹 {public_devices} 个"
                          f"（终端×浏览器，阈值 {MEDIUM_DEVICE_COUNT}）"]
    return "low", []


def _classify_risk(stats: dict[str, Any]) -> str:
    """兼容入口：只取等级；新代码请用 _risk_assessment 同时取依据。"""
    return _risk_assessment(stats)[0]


def finalize_risk(users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """白名单应用后重算等级与依据。

    2026-12-02 修复：apply() 只改 ``risk_*`` 字段，旧代码没有重算 ``risk``，
    导致启用飞书预设后等级仍停在 high/medium。所有读路径在 apply 后必须调用。
    """
    for user in users:
        user["risk"], user["risk_reasons"] = _risk_assessment(user)
    return users


def _aggregate(db: Session | None, cfg: PatrolConfig, now: datetime,
               username: str | None = None,
               window: timedelta = WINDOW_7D) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """窗口内记录 → 按用户聚合的基础统计（含设备与 IP 明细，供列表与详情共用）。

    返回 ``(users, meta)``：meta 带取数诊断信息（取回条数、数据时间跨度），
    供前端展示「实际统计范围」，三个窗口数据一样时一眼能看出是窗口没生效
    还是日志本身跨度就短。
    """
    raw = _fetch_window(cfg, now - window, now)
    records = _norm_records(raw, now)
    meta: dict[str, Any] = {
        "fetched": len(raw), "records": len(records),
        "data_first_seen": min((r["seen_at"] for r in records), default=None),
        "data_last_seen": max((r["seen_at"] for r in records), default=None),
    }
    if username is not None:
        records = [r for r in records if r["username"] == username]
    users: dict[str, dict[str, Any]] = {}

    for rec in records:
        name = rec["username"]
        if name is None:
            continue
        user = users.setdefault(name, {
            "username": name, "display_name": "", "last_active": rec["seen_at"],
            "requests_window": 0, "fails_window": 0, "ip_7d": {}, "devices": {},
            "timeline": [],
        })
        if not user["display_name"] and rec["display_name"]:
            user["display_name"] = rec["display_name"]
        if rec["seen_at"] > user["last_active"]:
            user["last_active"] = rec["seen_at"]
        if rec["seen_at"] >= now - window:
            user["requests_window"] += 1
            if rec["status_code"] in (401, 403):
                user["fails_window"] += 1
            if len(user["timeline"]) < TIMELINE_MAX:
                user["timeline"].append(rec)
        if rec["src_ip"]:
            ip_entry = user["ip_7d"].setdefault(rec["src_ip"], {
                "first_seen": rec["seen_at"], "last_seen": rec["seen_at"],
                "internal": rec["internal"],
                "country": rec["country"], "city": rec["city"], "isp": rec["isp"],
                "clients": set()})
            ip_entry["first_seen"] = min(ip_entry["first_seen"], rec["seen_at"])
            ip_entry["last_seen"] = max(ip_entry["last_seen"], rec["seen_at"])
            ip_entry["clients"].add(rec["ua_class"])
        dkey = device_key_of(name, terminal_class_of(rec["ua_class"]))
        device = user["devices"].setdefault(dkey, {
            "device_key": dkey, "ua_class": rec["ua_class"],
            "terminal_class": terminal_class_of(rec["ua_class"]),
            "browser": rec["browser"], "browser_ver": rec["browser_ver"],
            "managed": "unknown", "browsers": [],
            "ua_raw": rec["ua_raw"], "last_active": rec["seen_at"], "ips": {}})
        device["last_active"] = max(device["last_active"], rec["seen_at"])
        label = _browser_label({"browser": rec["browser"], "browser_ver": rec["browser_ver"]})
        if label and label not in device["browsers"]:
            device["browsers"].append(label)
        if rec["src_ip"]:
            device["ips"][rec["src_ip"]] = user["ip_7d"][rec["src_ip"]]

    for user in users.values():
        user["device_count"] = len(user["devices"])
        # 内网 IP 不参与异常判定：跨 IP / 跨国家只统计公网地址（2026-11-26 真机
        # 反馈：零信任日志里内网占比极高，混入后全员误报）。内网地址仍保留在
        # ip_7d / 设备轨迹明细里，供用户详情展示。
        public_ips = {ip: v for ip, v in user["ip_7d"].items() if not v["internal"]}
        user["ip_count_7d"] = len(public_ips)
        user["country_count_7d"] = len({v["country"] for v in public_ips.values() if v["country"]})
        user["home_region"], user["home_region_mixed"] = home_region_of(user)
        user["coop_only"] = _coop_only(user)
        user["risk"] = _classify_risk(user)
    return list(users.values()), meta


# ---------------------------------------------------------------- 采集库读数
def _loads_json(text: str | None) -> Any:
    """预聚合 JSON 列的安全解析；坏数据返回 None 交由调用方兜底。"""
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _store_fresh(db: Session, now: datetime) -> bool:
    """采集器 15 分钟内跑过才认为预聚合可用；没跑过/刚部署 → 回落实时聚合。"""
    state = db.query(LbaCollectState).filter_by(source_code="ztna").first()
    return bool(state and state.last_run_at and state.last_status == "ok"
                and now - state.last_run_at <= STORE_FRESH_AFTER)


def _candidate_usernames(db: Session, start: datetime, now: datetime,
                         limit: int) -> set[str]:
    """SQL 层先收窄候选用户，避免把全量用户的全量小时桶拉进内存。

    双轨取：一半按「401/403 失败次数」倒序（抓真异常），一半按最近活跃
    倒序（抓最新登录）。两路并集去重后通常 300 人左右，覆盖异常清单与
    概览分布图；总数类指标另走 SQL 聚合，不受候选集影响。

    2026-12-19 性能：原实现对窗口每个用户做两遍 GROUP BY（风险轨 + 活跃轨），
    每遍都要扫整个窗口。改为**一次**分组取 (username, SUM(fails), MAX(last_active))，
    在内存里各自截前一半（结果只有用户数行）。配合覆盖索引
    idx_lba_user_hour_scan 时整条查询 index-only，不读 events/ips/devices 大 JSON。
    """
    if limit <= 0:
        return set()
    rows = (
        db.query(
            LbaUserHourly.username,
            func.coalesce(func.sum(LbaUserHourly.fails), 0).label("fails"),
            func.max(LbaUserHourly.last_active).label("last_active"),
        )
        .filter(
            LbaUserHourly.bucket >= start - timedelta(hours=1),
            LbaUserHourly.bucket <= now,
        )
        .group_by(LbaUserHourly.username)
        .all()
    )
    if not rows:
        return set()
    half = max(1, limit // 2)
    risk_names = sorted(
        rows,
        key=lambda r: (int(r[1] or 0), r[2] or datetime.min),
        reverse=True,
    )[:half]
    fresh_names = sorted(
        rows,
        key=lambda r: r[2] or datetime.min,
        reverse=True,
    )[:limit - half]
    return {r[0] for r in risk_names} | {r[0] for r in fresh_names}

def _users_from_store(db: Session, now: datetime, window: timedelta,
                      username: str | None = None,
                      with_timeline: bool = True,
                      limit_users: int = 0) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """读 ``lba_user_hourly`` 预聚合 → 与 ``_aggregate`` 同构的用户统计。

    行按小时桶存：窗口起点落在某小时中间时，该「边界行」的请求/失败按
    事件时间戳精确裁剪（其余整行计入），避免 1h 窗口被天/小时粒度带偏。

    ``limit_users>0`` 时先用 SQL 收窄候选用户（首屏概览/列表专用，用户详情
    传 0 走精确查询）。``with_timeline=False`` 时整桶行不再解析 events JSON，
    只有边界桶需要按事件时间裁剪才解析——这是首屏从分钟级降到秒级的关键。
    """
    from app.services.lba_collector import EVENTS_CAP  # 事件封顶说明：边界行裁剪在封顶内进行
    start = now - window
    start_ms = _ts_ms(start)
    # 只查需要的列：events / event_keys / domains 都是大 TEXT，概览/列表不解析
    # 时间线时整列读出来纯属浪费（1 万用户 × 24 桶 × events JSON 是真机超时主因）。
    columns = [
        LbaUserHourly.id, LbaUserHourly.username, LbaUserHourly.display_name,
        LbaUserHourly.bucket, LbaUserHourly.requests, LbaUserHourly.fails,
        LbaUserHourly.ips, LbaUserHourly.devices, LbaUserHourly.last_active,
    ]
    if with_timeline:
        columns.append(LbaUserHourly.events)
    query = db.query(*columns).filter(
        LbaUserHourly.bucket >= start - timedelta(hours=1),
        LbaUserHourly.bucket <= now)
    if username is not None:
        query = query.filter(LbaUserHourly.username == username)
    candidates: set[str] = set()
    if username is None and limit_users > 0:
        candidates = _candidate_usernames(db, start, now, limit_users)
        if not candidates:
            return [], {"fetched": 0, "records": 0, "rows": 0,
                        "data_first_seen": None, "data_last_seen": None,
                        "candidates": 0}
        query = query.filter(LbaUserHourly.username.in_(candidates))
    rows = query.all()
    # 非时间线场景：边界桶（窗口起点落在整点中间的那一小时）仍需按事件时间
    # 精确裁剪，单独批量取这些行的 events（每候选用户最多 1 行，不逐行查）。
    boundary_events: dict[int, str | None] = {}
    if not with_timeline:
        boundary_ids = [r.id for r in rows if r.bucket < start]
        for offset in range(0, len(boundary_ids), 400):
            chunk = boundary_ids[offset:offset + 400]
            for bid, raw_events in db.query(
                LbaUserHourly.id, LbaUserHourly.events
            ).filter(LbaUserHourly.id.in_(chunk)).all():
                boundary_events[bid] = raw_events

    users: dict[str, dict[str, Any]] = {}
    for row in rows:
        boundary = row.bucket < start
        if boundary:
            # 边界桶：窗口起点落在小时中间，必须按事件时间精确裁剪。
            # with_timeline=False 时主查询没取 events，用批量预取的边界行内容。
            raw_events = row.events if with_timeline else boundary_events.get(row.id)
            events = [e for e in (_loads_json(raw_events) or [])
                      if e.get("ts", 0) >= start_ms]
            delta_req = len(events)
            delta_fail = sum(1 for e in events if e.get("status_code") in (401, 403))
        else:
            # 整桶：计数直接取列值；概览/列表不需要时间线，跳过 events JSON
            # 解析（1 万用户 × 24 桶 × 200 事件曾是首屏 timeout 主因）
            events = (_loads_json(row.events) or []) if with_timeline else []
            delta_req = row.requests
            delta_fail = row.fails
        user = users.setdefault(row.username, {
            "username": row.username, "display_name": row.display_name or "",
            "last_active": row.last_active, "requests_window": 0, "fails_window": 0,
            "ip_7d": {}, "devices": {}, "timeline": [],
        })
        if not user["display_name"] and row.display_name:
            user["display_name"] = row.display_name
        user["last_active"] = max(user["last_active"], row.last_active)
        user["requests_window"] += delta_req
        user["fails_window"] += delta_fail
        # 概览/异常列表不需要时间线——跳过可省掉「桶数 × 200 事件」的
        # extend + 排序（真机 24h × 87 用户 ≈ 43 万条，是首屏超时的主因）
        if with_timeline:
            user["timeline"].extend(events[:EVENTS_CAP])
        ips = _loads_json(row.ips) or {}
        devices = _loads_json(row.devices) or {}
        for ip, meta_i in ips.items():
            entry = user["ip_7d"].setdefault(ip, meta_i)
            entry["first"] = min(entry["first"], meta_i["first"])
            entry["last"] = max(entry["last"], meta_i["last"])
            for client in (meta_i.get("clients") or ()):   # 跨小时桶 union 客户端
                entry.setdefault("clients", [])
                if client not in entry["clients"]:
                    entry["clients"].append(client)
        for dkey, meta_d in devices.items():
            # 判定树换版修复：按 ua_raw 重算 class + 指纹，旧桶/新桶同一设备
            # 归并到同一指纹；跨小时桶合并 ips union、last_active 取最新
            # （旧逻辑按 last_active 整条覆盖，会丢掉其它小时桶的 IP 明细）
            ckey, cmeta = canonical_device(row.username, dkey, meta_d)
            old = user["devices"].get(ckey)
            if old is None:
                # 老版本 store 行的设备 JSON 没有 ips/managed——补默认值，
                # 设备卡片 payload 才能安全渲染（KeyError 'ips' 修复）
                user["devices"][ckey] = {
                    "device_key": ckey, "managed": "unknown", "ips": {}, **cmeta,
                    "browsers": list(cmeta.get("browsers") or [])}
                continue
            # 浏览器集合取并集：一台物理终端用过的浏览器都留在卡里
            for label in (cmeta.get("browsers") or []):
                if label not in old.setdefault("browsers", []):
                    old["browsers"].append(label)
            if str(cmeta.get("last_active") or "") > str(old.get("last_active") or ""):
                old["last_active"] = cmeta.get("last_active")
                # 展示用明细跟随最近一次活跃：平台与入口可能换了，终端不变
                for field in ("ua_class", "ua_raw", "browser", "browser_ver",
                              "platform", "channel"):
                    if cmeta.get(field):
                        old[field] = cmeta[field]
            for ip, dip in (cmeta.get("ips") or {}).items():
                o = old.setdefault("ips", {}).setdefault(ip, dict(dip))
                if o is dip:
                    continue
                o["first_seen"] = min(str(o.get("first_seen") or ""),
                                      str(dip.get("first_seen") or ""))
                o["last_seen"] = max(str(o.get("last_seen") or ""),
                                     str(dip.get("last_seen") or ""))
                if not o.get("country") and dip.get("country"):
                    o["country"] = dip["country"]

    result: list[dict[str, Any]] = []
    for user in users.values():
        user["timeline"] = (sorted(user["timeline"], key=lambda e: e["ts"], reverse=True)
                            if with_timeline else [])
        user["device_count"] = len(user["devices"])
        # 内网 IP 不参与异常判定，口径与实时聚合一致
        public_ips = {ip: v for ip, v in user["ip_7d"].items()
                      if not v.get("internal", True)}
        user["ip_count_7d"] = len(public_ips)
        user["country_count_7d"] = len({v.get("country") for v in public_ips.values()
                                        if v.get("country")})
        user["home_region"], user["home_region_mixed"] = home_region_of(user)
        user["coop_only"] = _coop_only(user)
        user["risk"], user["risk_reasons"] = _risk_assessment(user)
        result.append(user)

    in_window_requests = sum(u["requests_window"] for u in result)
    meta = {
        "fetched": in_window_requests, "records": in_window_requests,
        "rows": len(rows),
        "candidates": len(candidates) if candidates else None,
        "data_first_seen": min((r.bucket for r in rows), default=None),
        "data_last_seen": max((r.last_active for r in rows), default=None),
    }
    return result, meta


def _store_has_rows(db: Session, now: datetime, window: timedelta) -> bool:
    """预聚合表在该窗口（含前置小时桶）里是否有数据。"""
    return db.query(LbaUserHourly.bucket).filter(
        LbaUserHourly.bucket >= now - window - timedelta(hours=1)).first() is not None


def _tree_payload(tree: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """设备三层结构 → 有序列表（终端 → 平台 → 入口）。

    台账路径与候选集回退路径共用，保证两种口径的页面结构一致，只是数据
    来源不同（``device_scope`` 会标出来源）。
    """
    return [
        {
            "terminal": key,
            "count": node["count"],
            "platforms": sorted(
                ({"platform": p, "count": c["count"],
                  "channels": dict(sorted(c["channels"].items(), key=lambda kv: -kv[1]))}
                 for p, c in node["platforms"].items()),
                key=lambda x: (PLATFORM_ORDER.index(x["platform"])
                               if x["platform"] in PLATFORM_ORDER else 99,
                               -x["count"]),
            ),
        }
        for key, node in sorted(
            tree.items(),
            key=lambda kv: (CLIENT_ORDER.index(kv[0]) if kv[0] in CLIENT_ORDER else 99))
    ]


def _store_global_stats(db: Session, now: datetime, window: timedelta) -> dict[str, Any]:
    """总数类指标走 SQL 聚合，不受候选集裁剪影响。

    活跃用户数、请求总量这类"全量才准"的数字用 COUNT(DISTINCT)/SUM 直接让
    MySQL 扫列，不解析 JSON；画像分布和风险清单才用候选集近似。失败时回退
    到候选集计算，绝不让统计接口 500。

    设备台数（2026-12-06）改读 ``lba_device_registry`` 台账：一台物理终端一行，
    ``last_seen >= 窗口起点`` 即窗口内活跃。台账未回填（0 行）时返回空 dict，
    调用方回退候选集口径并在 ``device_scope`` 里标明，避免把 0 当成真实值。
    """
    start = now - window
    stats: dict[str, Any] = {}
    try:
        row = db.query(
            func.count(func.distinct(LbaUserHourly.username)).label("users"),
            func.coalesce(func.sum(LbaUserHourly.requests), 0).label("requests"),
            func.count(LbaUserHourly.id).label("rows"),
        ).filter(
            LbaUserHourly.bucket >= start - timedelta(hours=1),
            LbaUserHourly.bucket <= now,
        ).one()
        stats.update({"active_users": int(row.users or 0),
                      "requests_total": int(row.requests or 0),
                      "rows": int(row.rows or 0)})
    except Exception:
        logger.warning("LBA 全局统计失败，回退候选集口径", exc_info=True)
        return {}
    try:
        device_rows = (db.query(LbaDeviceRegistry.terminal_class,
                                LbaDeviceRegistry.platform,
                                func.count(LbaDeviceRegistry.id))
                       .filter(LbaDeviceRegistry.last_seen >= start)
                       .group_by(LbaDeviceRegistry.terminal_class,
                                 LbaDeviceRegistry.platform).all())
        total = sum(int(n or 0) for _cls, _pf, n in device_rows)
        if total > 0:
            stats["devices_total"] = total
            stats["device_breakdown"] = {}
            tree: dict[str, dict[str, Any]] = {}
            for terminal, platform, n in device_rows:
                t = str(terminal or "unknown")
                p = str(platform or "unknown")
                count = int(n or 0)
                stats["device_breakdown"][t] = stats["device_breakdown"].get(t, 0) + count
                node = tree.setdefault(t, {"terminal": t, "count": 0, "platforms": {}})
                node["count"] += count
                cell = node["platforms"].setdefault(
                    p, {"platform": p, "count": 0, "channels": {}})
                cell["count"] += count
            # 三级入口按「设备用过的客户端并集」统计：一台机器既装飞书又用
            # 浏览器会同时计入两边，所以入口合计可能大于台数——页面必须标注，
            # 否则又会读成「设备数对不上」。browsers 是低基数 JSON，逐行解析
            # 只在窗口内活跃设备（千级）上跑，不影响首屏。
            # 入口明细单独兜一层：个别脏 JSON 不能让整棵树（含台数）丢掉
            try:
                detail = (db.query(LbaDeviceRegistry.terminal_class,
                                   LbaDeviceRegistry.platform,
                                   LbaDeviceRegistry.browsers,
                                   LbaDeviceRegistry.browser)
                          .filter(LbaDeviceRegistry.last_seen >= start).all())
                for terminal, platform, browsers_json, browser in detail:
                    node = tree.get(str(terminal or "unknown"))
                    cell = (node or {}).get("platforms", {}).get(str(platform or "unknown"))
                    if not cell:
                        continue
                    labels = [str(x) for x in (_loads_json(browsers_json) or []) if x]
                    if not labels and browser:
                        labels = [str(browser)]
                    for fam in {channel_of(label.split(" ")[0]) for label in labels}:
                        cell["channels"][fam] = cell["channels"].get(fam, 0) + 1
            except Exception:
                logger.warning("LBA 入口分布统计失败，仅返回终端/平台两级", exc_info=True)
            stats["device_tree"] = _tree_payload(tree)
    except Exception:
        # 老库还没建表/未回填：不影响用户数，交给调用方回退
        logger.warning("LBA 设备台账统计失败，设备数回退候选集口径", exc_info=True)
    return stats


def _collect_users(db: Session | None, cfg: PatrolConfig, now: datetime,
                   username: str | None = None,
                   window: timedelta = WINDOW_7D,
                   with_timeline: bool = True,
                   limit_users: int = 0) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """统一取数入口：**100% 只读本地预聚合表，永不回落 Graylog**（2026-12-02 用户确认）。

    产品逻辑：后台 Beat 每 5 分钟从 Graylog 增量采集落 MySQL；页面所有窗口
    （1h/24h/7d/30d）只读本地表——前端「更新」按钮语义=跳过缓存重读本地，
    全程不打 Graylog。任何窗口实时拉 Graylog 都可能超前端 axios 15s 超时，
    且预聚合滞后最多 5 分钟，回落没有价值。

    表空（首次部署/回填中）→ 空集 + source=store_empty（前端提示"数据生成中"）；
    读异常 → 空集 + source=store_error。诊断行看 source 即可定位。
    """
    if db is not None:
        if _store_fresh(db, now) or _store_has_rows(db, now, window):
            try:
                import time as _time
                _t0 = _time.perf_counter()
                users, meta = _users_from_store(db, now, window, username=username,
                                                with_timeline=with_timeline,
                                                limit_users=limit_users)
                _cost_ms = int((_time.perf_counter() - _t0) * 1000)
                # 真机首屏超时排查：每次实际取数都留耗时行，看是否是聚合慢
                logger.info("LBA 取数 window=%s rows=%s users=%s limit=%s timeline=%s cost=%dms",
                            getattr(window, "days", 1), meta.get("rows"), len(users),
                            limit_users, with_timeline, _cost_ms)
                meta["source"] = "store"
                return users, meta
            except Exception:
                logger.warning("LBA 读取预聚合失败", exc_info=True)
                return [], _empty_meta("store_error")
        # 预聚合表空（首次部署/正在回填）：不回落 Graylog，返回空集
        return [], _empty_meta("store_empty")
    # db 为空（理论上不会发生）：返回空集，不打 Graylog
    return [], _empty_meta("store_empty")


def _empty_meta(source: str) -> dict[str, Any]:
    """store 无数据/出错时的空结果诊断信息，结构与 _users_from_store 对齐。"""
    return {"fetched": 0, "records": 0, "rows": 0,
            "data_first_seen": None, "data_last_seen": None, "source": source}


def _device_payload(device: dict[str, Any]) -> dict[str, Any]:
    """设备卡片 payload。

    双来源容忍：实时聚合与预聚合（store）产出的设备字典键不完全一致——
    老版本 store 行甚至没有 ips/managed（2026-11-28 真机 KeyError 'ips'），
    全部 .get 兜底；IP 明细时间键名兼容 first_seen/last_seen 与 first/last。
    """
    raw_ips = device.get("ips") or {}

    def _ip_sort(item: tuple[str, dict[str, Any]]) -> str:
        meta = item[1]
        return str(meta.get("last_seen") or meta.get("last") or "")

    ips = sorted(raw_ips.items(), key=_ip_sort, reverse=True)
    return {
        "device_key": device.get("device_key") or "",
        "ua_class": device.get("ua_class") or "",
        "terminal_class": device.get("terminal_class") or terminal_class_of(
            device.get("ua_class") or ""),
        # 二级平台 / 三级入口：三级不参与台数，只用于解释「这台机器怎么进来的」
        "platform": device.get("platform") or platform_of(device),
        "channel": device.get("channel") or channel_of(device.get("browser") or ""),
        "browsers": [str(b) for b in (device.get("browsers") or []) if b],
        "browser": device.get("browser") or "",
        "browser_ver": device.get("browser_ver") or "",
        "managed": device.get("managed") or "unknown",
        "ua_raw": device.get("ua_raw") or "",
        "last_active": _fmt(device.get("last_active")),
        "ips": [{
            "ip": ip, "internal": bool(meta.get("internal")),
            "country": ("内网" if meta.get("internal") else None) or (meta.get("country") or "未知"),
            "city": "" if meta.get("internal") else (meta.get("city") or ""),
            "isp": meta.get("isp") or "",
            "first_seen": _fmt(meta.get("first_seen") or meta.get("first")),
            "last_seen": _fmt(meta.get("last_seen") or meta.get("last")),
        } for ip, meta in ips],
    }


# ---------------------------------------------------------------- 对外入口
def _range_of(range_key: str | None) -> str:
    """校验时间范围参数：``1h/24h/7d``，非法值直接 400。"""
    key = (range_key or DEFAULT_RANGE).strip().lower()
    if key not in RANGE_WINDOWS:
        raise BizError(f"range 需为 {'/'.join(RANGE_WINDOWS)}", 400, 400)
    return key


def _collect_hint(db: Session | None) -> dict[str, Any]:
    """概览附带的采集器判据（精简版）。

    「1h 完全无数据」在页面上有且只有三种成因：采集器停了、上游没日志、
    拉到了没入表。不把这三种判据一起返回，人只能看到一个 0，然后自己猜。
    """
    if db is None:
        return {}
    try:
        from app.services.lba_collector import collect_status
        st = collect_status(db, light=True)
    except Exception:
        logger.warning("LBA 采集状态读取失败", exc_info=True)
        return {}
    keep = ("verdict", "configured", "last_run_at", "last_status", "last_message",
            "lag_minutes", "fresh", "last_fetched", "last_users", "last_anonymous",
            "data_last_bucket", "data_last_seen")
    return {k: st.get(k) for k in keep}


def login_overview(db: Session | None = None, range_key: str = "",
                   refresh: bool = False) -> dict[str, Any]:
    range_key = _range_of(range_key)
    cfg = load_config(db, base=default_settings)
    window = RANGE_WINDOWS[range_key]
    def produce() -> dict[str, Any]:
        now = utcnow()
        users, meta = _collect_users(db, cfg, now, window=window, with_timeline=False,
                                     limit_users=CANDIDATE_USER_LIMIT)
        lba_whitelist.apply(db, users)
        finalize_risk(users)   # apply 改了 risk_*，必须重算等级与依据
        # 活跃用户数/请求总量是全量口径，SQL 聚合保证数字准确；
        # 画像分布与风险清单走候选集（几百用户）近似，秒级返回。
        global_stats = _store_global_stats(db, now, window) if db is not None else {}
        device_keys = {d["device_key"] for u in users for d in u["devices"].values()}
        pending = [u for u in users if u["risk"] in ("medium", "high")]
        # 设备台数优先读台账（全量、物理终端口径）；台账 0 行说明老库还没回填，
        # 退回候选集口径并显式标记 device_scope，避免 300 被当成真实台数。
        candidate_breakdown: dict[str, int] = {}
        candidate_tree: dict[str, dict[str, Any]] = {}
        for u in users:
            for d in u["devices"].values():
                cls = d.get("terminal_class") or terminal_class_of(d.get("ua_class"))
                plat = d.get("platform") or platform_of(d)
                candidate_breakdown[cls] = candidate_breakdown.get(cls, 0) + 1
                node = candidate_tree.setdefault(
                    cls, {"terminal": cls, "count": 0, "platforms": {}})
                node["count"] += 1
                cell = node["platforms"].setdefault(
                    plat, {"platform": plat, "count": 0, "channels": {}})
                cell["count"] += 1
                chan = d.get("channel") or channel_of(d.get("browser") or "")
                cell["channels"][chan] = cell["channels"].get(chan, 0) + 1
        if global_stats.get("devices_total"):
            devices_total = int(global_stats["devices_total"])
            breakdown = global_stats.get("device_breakdown") or {}
            device_tree = global_stats.get("device_tree") or []
            device_scope = "registry"
        else:
            devices_total = len(device_keys)
            breakdown = candidate_breakdown
            device_tree = _tree_payload(candidate_tree)
            device_scope = "candidates"
        # 国家/地区分布（总报表环形图）：按 AI 预判常住地统计用户数——
        # 常驻用户一般单归属地，一眼看出整体用户地域构成；多归属地用户计入
        # 其最高频归属，与异常列表"AI预判常住地"列口径一致。
        country_breakdown: dict[str, int] = {}
        for u in users:
            region = u.get("home_region") or "未知"
            country_breakdown[region] = country_breakdown.get(region, 0) + 1
        return {
            "range": range_key,
            "active_users": (global_stats.get("active_users")
                             or len({u["username"] for u in users})),
            "devices_total": devices_total,
            "device_scope": device_scope,
            "client_breakdown": {k: breakdown[k] for k in CLIENT_ORDER if breakdown.get(k)},
            # 三层设备构成：终端（台数）→ 平台（台数）→ 入口（并集，可能大于台数）
            "device_tree": device_tree,
            "country_breakdown": dict(sorted(country_breakdown.items(), key=lambda kv: -kv[1])),
            "pending_anomaly_users": len(pending),
            "high_risk_users": len([u for u in users if u["risk"] == "high"]),
            "requests_total": (global_stats.get("requests_total")
                               or sum(u["requests_window"] for u in users)),
            "window_desc": {
                "window": range_key, "source": meta["source"],
                "window_start": _fmt(now - window), "window_end": _fmt(now),
                "fetched": meta["fetched"], "records": meta["records"],
                "candidates": meta.get("candidates") or len(users),
                "data_first_seen": _fmt(meta["data_first_seen"]) if meta["data_first_seen"] else "",
                "data_last_seen": _fmt(meta["data_last_seen"]) if meta["data_last_seen"] else "",
                # 采集器判据：窗口 0 条时页面必须能自证「上游没日志」还是「采集没跑」。
                # 延迟 import 避开 lba ↔ lba_collector 的循环依赖。
                "collect": _collect_hint(db),
            },
        }

    return _cached(f"lba:overview:{range_key}", CACHE_TTL_OVERVIEW, produce, force=refresh)


def anomaly_users(db: Session | None = None, risk_level: str = "",
                  page: int = 1, page_size: int = 20, range_key: str = "",
                  refresh: bool = False) -> dict[str, Any]:
    if risk_level and risk_level not in RISK_LEVELS:
        raise BizError(f"risk_level 需为 {'/'.join(RISK_LEVELS)} 或留空", 400, 400)
    page = max(1, page)
    page_size = min(max(1, page_size), 100)
    range_key = _range_of(range_key)
    window = RANGE_WINDOWS[range_key]
    key = f"lba:anomaly:{risk_level or 'all'}:{range_key}:{page}:{page_size}"

    def produce() -> dict[str, Any]:
        cfg = load_config(db, base=default_settings)
        now = utcnow()
        users, _meta = _collect_users(db, cfg, now, window=window, with_timeline=False,
                                      limit_users=CANDIDATE_USER_LIMIT)
        lba_whitelist.apply(db, users)
        finalize_risk(users)   # apply 改了 risk_*，必须重算等级与依据
        items = []
        for u in users:
            if risk_level and u["risk"] != risk_level:
                continue
            items.append({
                "username": u["username"], "display_name": u["display_name"],
                "risk": u["risk"],
                "fails": int(u.get("risk_fails", u.get("fails_window", 0))),
                "risk_reasons": u.get("risk_reasons") or [],
                "device_count": u["device_count"],
                "device_types": sorted({d["ua_class"] for d in u["devices"].values()}),
                "ip_count_7d": u["ip_count_7d"],
                "country_count_7d": u["country_count_7d"],
                "home_region": u.get("home_region") or "未知",
                "home_region_mixed": bool(u.get("home_region_mixed")),
                "whitelisted": bool(u.get("whitelisted")),
                "white_rules": u.get("white_rules") or [],
                "pending_events": 0,          # 事件引擎未落地，v1 恒 0
                "last_active": _fmt(u["last_active"]),
            })
        risk_order = {"high": 0, "medium": 1, "low": 2}
        # 先按最近活跃倒序（同风险内保持活跃度倒序）
        items.sort(key=lambda x: x["last_active"], reverse=True)
        if not risk_level:
            # 用户诉求：高危/中危全部保留，低风险只补最新 LIST_LOW_FILL 条。
            # 上面已按活跃度倒序，这里保留前 N 条低风险即可；显式筛选
            # risk_level=low 时不截断（用户点名要看低风险清单）。
            low_seen = 0
            kept = []
            for item in items:
                if item["risk"] == "low":
                    low_seen += 1
                    if low_seen > LIST_LOW_FILL:
                        continue
                kept.append(item)
            items = kept
        items.sort(key=lambda x: risk_order[x["risk"]])
        total = len(items)
        start = (page - 1) * page_size
        return {"items": items[start:start + page_size], "total": total,
                "page": page, "page_size": page_size}

    return _cached(key, CACHE_TTL_OVERVIEW, produce, force=refresh)


def user_profile(db: Session | None = None, username: str = "",
                 range_key: str = "", refresh: bool = False) -> dict[str, Any]:
    username = (username or "").strip()[:64]
    if not username:
        raise BizError("username 不能为空", 400, 400)
    range_key = _range_of(range_key)
    window = RANGE_WINDOWS[range_key]
    key = f"lba:profile:{username}:{range_key}"

    def produce() -> dict[str, Any]:
        cfg = load_config(db, base=default_settings)
        now = utcnow()
        matches, _meta = _collect_users(db, cfg, now, username=username, window=window)
        if not matches:
            raise BizError(f"用户 {username} 在所选时间范围内无行为记录", 404, 404)
        user = matches[0]
        lba_whitelist.apply(db, matches)
        finalize_risk(matches)
        timeline = user["timeline"]
        entries: list[dict[str, Any]] = []
        for ev in timeline[:TIMELINE_MAX]:
            # store 旧行 events 的 domain 可能为空（采集时旧代码未派生），
            # 也可能存了 markdown 链接原始串（pipeline 脏值）——读路径统一清洗
            domain = (_clean_domain(ev.get("domain"))
                      or _domain_from_url(ev.get("url")))
            if "seen_at" in ev:                       # 实时聚合路径：原始记录字典
                entries.append({
                    "ts": _ts_ms(ev["seen_at"]), "app_id": ev["app_id"], "url": ev["url"],
                    "domain": domain, "method": ev["method"],
                    "status_code": ev["status_code"], "src_ip": ev["src_ip"]})
            else:                                     # 预聚合路径：时间线快照
                entries.append({
                    "ts": ev["ts"], "app_id": ev.get("app_id") or "", "url": ev.get("url") or "",
                    "domain": domain, "method": ev.get("method") or "",
                    "status_code": int(ev.get("status_code") or 0),
                    "src_ip": ev.get("src_ip") or ""})
        return {
            "username": user["username"], "display_name": user["display_name"],
            "range": range_key, "risk": user["risk"],
            "fails": int(user.get("risk_fails", user.get("fails_window", 0))),
            "risk_reasons": user.get("risk_reasons") or [],
            "whitelisted": bool(user.get("whitelisted")),
            "white_rules": user.get("white_rules") or [],
            "white_device_keys": user.get("white_device_keys") or [],
            "requests": user["requests_window"],
            "ip_count_7d": user["ip_count_7d"],
            "country_count_7d": user["country_count_7d"],
            "device_count": user["device_count"],
            "timeline": entries,
            "devices": [_device_payload(d) for d in
                        sorted(user["devices"].values(),
                               key=lambda d: str(d.get("last_active") or ""),
                               reverse=True)],
            "risk_history": [],            # 事件引擎未落地，v1 恒空
        }

    return _cached(key, CACHE_TTL_PROFILE, produce, force=refresh)


def search_users(db: Session | None = None, q: str = "",
                 limit: int = 20) -> list[dict[str, Any]]:
    """按用户名/展示名或源 IP 搜索用户（只读预聚合表，不打 Graylog）。

    输入是 IP 时按 ``ips`` JSON 的 key 边界匹配（``"1.2.3.4":``），避免
    1.2.3.4 误命中 11.2.3.4；否则按用户名/展示名模糊匹配。同一用户在多个
    小时桶命中时按 username 聚合成一条，返回最近活跃时间。
    """
    q = (q or "").strip()[:128]
    if not q or db is None:
        return []
    limit = min(max(1, limit), 50)

    try:
        ipaddress.ip_address(q)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        # JSON key 边界匹配：文本形如 {"10.1.2.3": {...}}，前后补 % 且要求
        # key 结尾紧跟 ":，避免 1.2.3.4 误命中 11.2.3.4。IPv6 同理。
        rows = (db.query(LbaUserHourly.username, LbaUserHourly.display_name,
                         func.max(LbaUserHourly.last_active).label("last"))
                .filter(LbaUserHourly.ips.like(f'%"{q}":%'))
                .group_by(LbaUserHourly.username, LbaUserHourly.display_name)
                .order_by(func.max(LbaUserHourly.last_active).desc())
                .limit(limit).all())
    else:
        like = f"%{q}%"
        rows = (db.query(LbaUserHourly.username, LbaUserHourly.display_name,
                         func.max(LbaUserHourly.last_active).label("last"))
                .filter(or_(LbaUserHourly.username.like(like),
                            LbaUserHourly.display_name.like(like)))
                .group_by(LbaUserHourly.username, LbaUserHourly.display_name)
                .order_by(func.max(LbaUserHourly.last_active).desc())
                .limit(limit).all())

    return [{"username": r.username, "display_name": r.display_name or "",
             "last_active": _fmt(r.last), "match_type": "ip" if is_ip else "text"}
            for r in rows]
