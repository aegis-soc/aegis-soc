"""AI 外发数据的字段分级与脱敏。

**白名单制**：只有明确列入 ``SAFE_FIELDS`` / ``MASKED_FIELDS`` 的字段才可能
出网，其余一律丢弃（default-deny）。不采用「黑名单删敏感字段」的原因：
日志字段名随设备厂商变化（``patrol.FIELD_ALIASES`` 里 IP 就有 9 个别名），
漏一个就等于把原文发出去了。

四个档位，对应 ``AI_EXTERNAL_LEVEL``：

- ``none``    完全不外发，只用规则模板；
- ``summary``  只发 A 档（规则名 / 动作 / 严重度 / 计数 / 分钟级时间桶）；
- ``feature``  再发 B 档（脱敏后的 URL、账号哈希、UA 解析结果）；
- ``full``     显式选中的「全量」档（慎重）：A + B + C 全部原样外发，含内网 IP、
  账号原文、Cookie / 凭据、报文原文与错误原文。默认关闭，保存时要求管理员
  二次确认，审计里记录命中项但**不拦截**。

前三档下 C 档（内网 IP、账号原文、Cookie、报文原文、设备指纹、配置原文）
**不在白名单里**，没有任何代码路径能让它们出网；只有管理员显式切到
``full`` 档才会放行——这是 deliberate 的设计，不是调用方自觉。

脱敏之外还有一道 ``scan_sensitive`` 文本级复检：``summary`` / ``feature``
下字段脱敏漏网（例如 URL 路径里嵌了内网 IP、UA 里带了工号）时，出网前对
最终报文再扫一遍，命中即拒发（fail-closed）；``full`` 档命中只记录到审计
``sensitive`` 字段供核对，不拦截（C 档内容本来就会被它命中）。
"""
from __future__ import annotations

import hashlib
import hmac
import re
from urllib.parse import urlsplit

# ---------------------------------------------------------------- 字段分级

# A 档：可直接外发。都是"攻击是什么"的描述，不含"谁、在哪、什么资产"。
SAFE_FIELDS: dict[str, str] = {
    "stream": "日志流（IPS/WAF/ZTNA）",
    "action": "处置动作",
    "severity": "严重度",
    "rule": "规则/签名名",
    "request_type": "请求类型",
    "scan_categories": "扫描器分类",
    "country": "来源国家",
    "asn": "来源 ASN",
}

# B 档：脱敏后可外发。``feature`` 档才发。
MASKED_FIELDS: dict[str, str] = {
    "url": "URL（只留路径模板与参数名）",
    "username": "账号（HMAC 别名）",
    "domain": "域名（只留可注册域，其余压成内部域名）",
    "ua_raw": "User-Agent（只留平台与入口）",
    "ip": "外网来源 IP（可关闭，关闭后只留国家）",
}

# C 档：永不外发。显式列出是为了自检：一旦有人把它们塞进输出，直接抛错，
# 而不是悄悄发出去。真正的防线是"不在白名单里"，这份清单只是最后一道断言。
FORBIDDEN_FIELDS: frozenset[str] = frozenset({
    "ip_l3", "xff", "src_ip", "source_ip", "dst_ip", "dst_domain",
    "payload", "raw", "raw_log", "message", "body", "request_body",
    "cookie", "set_cookie", "authorization", "token", "session", "jwt",
    "password", "passwd", "secret", "credential",
    "employee_id", "display_name", "real_name", "email", "phone", "id_card",
    "device_id", "device_key", "cert_sn", "fingerprint",
    "config", "env", "connection_string",
})

LEVELS = ("none", "summary", "feature", "full")

# 路径里的"实例段"模板化：数字、UUID、长十六进制一律折叠
_NUM_SEG = re.compile(r"(?<=/)\d+(?=/|$)")
_UUID_SEG = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX_SEG = re.compile(r"(?<=/)[0-9a-fA-F]{8,}(?=[./]|$)")

# 公开后缀：只有落在这里的域名才允许保留"可注册域"，其余按内部域名处理。
_PUBLIC_TLDS = frozenset({
    "com", "cn", "net", "org", "io", "gov", "edu", "co", "info", "biz",
    "top", "xyz", "site", "cloud", "tech", "me", "cc", "tv", "hk", "tw",
})

# 顺序即优先级：iPhone 的 UA 里写着 "like Mac OS X"，iOS 必须排在 macOS 前面
_UA_PLATFORM = (
    ("windows", re.compile(r"Windows NT", re.I)),
    ("android", re.compile(r"Android", re.I)),
    ("ios", re.compile(r"iPhone|iPad|iPod", re.I)),
    ("macos", re.compile(r"Macintosh|Mac OS X", re.I)),
    ("linux", re.compile(r"Linux", re.I)),
)
_UA_CHANNEL = (
    ("feishu", re.compile(r"Lark|Feishu|飞书", re.I)),
    ("chrome", re.compile(r"Chrome/", re.I)),
    ("edge", re.compile(r"Edg/", re.I)),
    ("safari", re.compile(r"Safari/", re.I)),
    ("firefox", re.compile(r"Firefox/", re.I)),
    ("curl", re.compile(r"curl/", re.I)),
    ("python", re.compile(r"python-requests|aiohttp", re.I)),
)


def templatize_path(path: str) -> str:
    """``/user/12345/order/a1b2c3d4e5f6`` → ``/user/{id}/order/{hash}``。

    保留路径形状（扫描器特征全靠形状），去掉可能被第三方反查的实例值。
    """
    value = _UUID_SEG.sub("{uuid}", path or "")
    value = _HEX_SEG.sub("{hash}", value)
    value = _NUM_SEG.sub("{id}", value)
    return value[:200]


def mask_url(url: str) -> str:
    """只留路径模板与参数名，query 值一律 ``***``。

    参数值是最容易夹带 token / 手机号 / 身份证的地方，而且对判断攻击类型
    没有价值——"有没有传 file 参数"比"传了什么"重要。
    """
    raw = (url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw if "://" in raw else "http://" + raw)
    path = templatize_path(parts.path or "/")
    names = []
    for pair in (parts.query or "").split("&"):
        name = pair.split("=", 1)[0].strip()
        if name:
            names.append(f"{name}=***")
    return path + ("?" + "&".join(names) if names else "")


def mask_account(value: str, salt: str = "") -> str:
    """账号 → ``u_xxxxxx``。同一盐下同名稳定，便于同一次分析里做聚合。

    诚实说明边界：工号/邮箱空间很小（几百到几万人），拿到盐就能穷举回来。
    盐只存在后端环境变量里、不落库不下发前端，够用于"防止随手外泄"，不够
    用于对抗已拿到配置的攻击者。要求更高时把 ``AI_REDACT_SALT`` 换成随机
    32 字节并单独保管。
    """
    text = (value or "").strip()
    if not text:
        return ""
    key = (salt or "aegis-ai").encode("utf-8")
    digest = hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()
    return "u_" + digest[:6]


def mask_domain(value: str) -> str:
    """保留可公开的注册域，公司自有后缀一律压成「内部域名」。"""
    text = (value or "").strip().lower().rstrip(".")
    if not text or "." not in text:
        return "内部域名" if text else ""
    labels = text.split(".")
    if labels[-1] in _PUBLIC_TLDS and len(labels) >= 2:
        return ".".join(labels[-2:])
    return "内部域名"


def mask_ua(value: str) -> dict[str, str]:
    """UA → 平台 + 入口。原文里常带定制客户端标识与工号，不整串外发。"""
    text = value or ""
    platform = next((name for name, pat in _UA_PLATFORM if pat.search(text)), "unknown")
    channel = next((name for name, pat in _UA_CHANNEL if pat.search(text)), "other")
    return {"platform": platform, "channel": channel}


def mask_ip(value: str, *, allow: bool = True) -> str:
    """外网来源 IP 属公开威胁情报，可以留；关闭开关后只留占位符。"""
    text = (value or "").strip()
    if not text:
        return ""
    return text if allow else "外网地址"


def redact_record(record: dict, *, level: str = "summary",
                  allow_source_ip: bool = True, salt: str = "") -> tuple[dict, int]:
    """按档位裁剪一条日志记录；返回 ``(可外发的字段, 脱敏次数)``。

    未列入白名单的键直接丢弃——包括调用方新加的字段，必须先在这里登记
    才会被发送。这是 default-deny 的实现点。``full`` 档例外：显式选中后
    全部字段（含 C 档）原样返回，用于「慎重」场景。
    """
    if level not in LEVELS:
        level = "summary"
    if level == "none":
        return {}, 0
    if level == "full":
        # 全量档（慎重）：管理员显式选中后 C 档也可外发，字段原样保留；
        # 仍经 guard 审计与出口复检记录，只是不拦截。
        return {k: v for k, v in (record or {}).items()
                if v not in (None, "", [], {})}, 0

    out: dict = {}
    masked = 0
    for key, value in (record or {}).items():
        if key in FORBIDDEN_FIELDS:
            # 不该出现在这里的键：说明上游把原文塞进了待发结构，直接失败
            raise ValueError(
                f"禁止外发的字段出现在待发数据里：{key}"
                "（原始日志请先归一化，只传 ip / url / rule 这类规范字段）")
        if value in (None, "", [], {}):
            continue
        if key in SAFE_FIELDS:
            out[key] = value
            continue
        if level != "feature" or key not in MASKED_FIELDS:
            continue                       # default-deny：没登记就不发
        if key == "url":
            out["url"] = mask_url(str(value))
            masked += 1
        elif key == "username":
            out["username"] = mask_account(str(value), salt)
            masked += 1
        elif key == "domain":
            out["domain"] = mask_domain(str(value))
            masked += 1
        elif key == "ua_raw":
            out["ua"] = mask_ua(str(value))
            masked += 1
        elif key == "ip":
            out["ip"] = mask_ip(str(value), allow=allow_source_ip)
            masked += 1
    return out, masked


# ---------------------------------------------------------------- 文本级复检

# 出网前对最终报文再扫一遍。这些模式只用于"拦下"，不做自动替换——
# 命中说明上游脱敏逻辑有漏洞，应该修上游，而不是在出口打补丁掩盖问题。
# 需要"清洗后再发"的场景（巡检摘要里会带白名单网段、账号名）用扫下方
# ``scrub_text``，那是拼报文阶段的事，两件事不要混。
_INTERNAL_IP = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168"
    r"|127\.0|169\.254)\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?(?![\d.])")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_MOBILE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_ID_CARD = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
_JWT = re.compile(r"eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}")
_CREDENTIAL = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|token|sessionid|jsessionid"
    r"|phpsessid|authorization|cookie)\b\s*[=:]\s*\S+")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_CONN_STR = re.compile(
    r"(?i)\b(?:mysql|postgres(?:ql)?|redis|mongodb|jdbc):[^\s\"']*@")

SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("内网IP", _INTERNAL_IP),
    ("邮箱", _EMAIL),
    ("手机号", _MOBILE),
    ("身份证", _ID_CARD),
    ("JWT", _JWT),
    ("凭据键值", _CREDENTIAL),
    ("私钥", _PRIVATE_KEY),
    ("连接串", _CONN_STR),
)

# 逐项替换用的占位符。保留"这里原本有个内网网段"的信号，而不是抹掉——
# 模型看到"白名单 {内网网段} 过宽"仍能给出有意义的建议。
_SCRUB_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (_INTERNAL_IP, "{内网网段}"),
    (_EMAIL, "{邮箱}"),
    (_MOBILE, "{手机号}"),
    (_ID_CARD, "{证件号}"),
    (_JWT, "{令牌}"),
    (_CREDENTIAL, "{凭据}"),
    (_PRIVATE_KEY, "{私钥}"),
    (_CONN_STR, "{连接串}"),
)


def scrub_text(text: str) -> tuple[str, int]:
    """拼报文阶段的清洗：把敏感片段换成占位符，返回 ``(清洗后文本, 处数)``。

    用于自由文本（巡检摘要、检查建议、用户提问）——这类内容没法按字段
    白名单裁，只能按模式替换。替换后仍要过 ``scan_sensitive`` 复检，两层
    都通过才外发。
    """
    value = text or ""
    count = 0
    for pattern, placeholder in _SCRUB_RULES:
        value, hits = pattern.subn(placeholder, value)
        count += hits
    return value, count


def scan_sensitive(text: str) -> list[str]:
    """返回命中项的名称列表；空列表表示可以外发。"""
    blob = text or ""
    return [name for name, pat in SENSITIVE_PATTERNS if pat.search(blob)]
