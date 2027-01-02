"""凭据盗用特征：**已拦截**的告警日志里，请求还带着身份凭据。

为什么单条即判
--------------
``url_probe`` / ``ips_observed`` 那批规则判的是「形状」——探了多少类路径、
铺开了多少个目标，因为单条告警可能是设备误报。凭据是另一回事：

* 匿名扫描器不带凭据（它没有），正常业务被 WAF 拦下的概率本来就低；
* 一条**已经被 WAF/IPS/态感拦下**的攻击请求，头上还挂着 ``Authorization:
  Basic``、Bearer/JWT、会话 Cookie 或 ``token=``，最合理的解释是攻击者手里
  有一份**盗来的凭据**（撞库/钓鱼/拖库/会话劫持所得），正在用它继续打。

所以这里与 ``url_payload`` / ``webshell_access`` 同档：**单条即事件**，并且
把候选严重度直接提到「严重」——处置不只是封 IP，还要吊销那份凭据、改口令、
踢会话。封 IP 对盗用者往往无效（代理池/移动网络），凭据本身才是根。

诚实边界
--------
1. 这是**特征命中**，不是盗用确认：命中只说明「拦截日志里有身份凭据」，
   凭据是否真属他人、是否已泄露，要人工去 Graylog 核对原始请求与账号归属；
2. 只认**已拦截**（``block`` / ``ban`` / ``reject``）的**告警类**日志。放行/
   仅记录的攻击不带凭据也照样由别的规则判；访问类（零信任全量日志）每条正常
   请求都带 Cookie，按 IP 判必然误伤，不在本模块口径内；
3. 只认**身份/会话类**载体。分析类 Cookie（``_ga`` / ``Hm_lvt_``）、主题/语言
   偏好、``Set-Cookie``（服务端下发的，不是客户端出示的）、CSRF/XSRF 令牌
   （每会话一次性防伪标记，不是身份凭据）一律不算——把它们算进来，这条规则
   就会变成「凡是有 Cookie 就严重」，噪音淹没真信号；
4. 口令参数（``password=``）不算：那是登录尝试（爆破），不是凭据重放。

脱敏纪律（**硬约束**）
----------------------
凭据原文等同口令：本模块**只输出载体名 + 类型 + ``***``**，任何函数都不返回
凭据值本身，调用方（巡检证据、候选样本、告警记录、飞书卡片、AI 外发）因此
不可能把原文写出去。需要核对原文时去 Graylog 看那条消息，平台不留副本。
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

MAX_TEXT = 4096          # 单列最长判前 4KB：超长头（缓冲区填充/日志损坏）不必全扫
MAX_HITS = 5             # 单条日志最多记 5 条命中，防一条日志刷满证据
MAX_COOKIE_HITS = 2      # 其中 Cookie 最多 2 条：一个请求可能挂十几个会话类 Cookie
MIN_VALUE_LEN = 8        # Cookie/令牌值的最短长度：``token=1`` 这类不是凭据
EVIDENCE_MAX = 120

# 「没给值」与「已失效」的字面量：设备常用 -/null 占位，登出后 Cookie 值写
# deleted/expired。这些都不是凭据，判空要连它们一起判。
BLANK_VALUES = frozenset({
    "", "-", "null", "none", "n/a", "deleted", "expired", "logout",
    "false", "true", "0",
})

# 身份凭据的名字特征（小写匹配，按词边界）：会话 / 令牌 / 认证 / 票据 / 密钥。
# 边界用「前后不是字母数字」而不是 ``\b``：``session_id`` / ``connect.sid`` /
# ``x-auth-token`` 里的下划线、点、连字符都算边界，而 ``sidebar`` 不会被
# ``sid`` 误命中（后面跟着字母）。
_CRED_NAME = re.compile(
    r"(?<![a-z0-9])(?:session|sessionid|sessid|sess|sid|jsessionid|phpsessid|"
    r"aspsessionid|castgc|token|jwt|auth|authorization|authentication|login|"
    r"ticket|sso|cas|remember|credential|passport|secret|"
    r"api[_\-.]?key|access[_\-.]?key)(?![a-z0-9])")
# 明确不是身份凭据的名字：CSRF/XSRF 是每会话防伪标记，泄露它不等于泄露身份。
_NOT_CREDENTIAL = re.compile(r"csrf|xsrf")

# JWT：三段 base64url，首段固定 eyJ（{" 的 base64 前缀）。前后不接 base64url
# 字符，避免从一长串随机串里截出假令牌。
_JWT = re.compile(
    r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}")

# Authorization 的方案名与凭据体
_AUTH_SCHEME = re.compile(r"^([A-Za-z0-9._\-]+)[ \t]+(.*)$", re.S)

# 请求头原文的分隔：真机有给真换行的，也有把 \r\n 转义成字面量的
_HEADER_SPLIT = re.compile(r"\\r\\n|\\n|[\r\n]+")

KIND_LABELS: dict[str, str] = {
    "authorization_basic": "Basic 账号口令",
    "authorization_bearer": "Bearer 令牌",
    "authorization_digest": "Digest 认证凭据",
    "authorization_other": "其它认证凭据",
    "authorization_raw": "Authorization 凭据",
    "jwt": "JWT 令牌",
    "session_cookie": "会话/身份 Cookie",
    "token_header": "令牌请求头",
    "token_field": "设备令牌列",
    "token_param": "URL 令牌参数",
}
CREDENTIAL_KINDS: tuple[str, ...] = tuple(KIND_LABELS)


@dataclass(frozen=True)
class CredentialHit:
    """一条凭据命中：kind 归类、label 人话、carrier 载体（**已含掩码**）。

    刻意不存凭据值：这个 dataclass 会被落库、进告警、进飞书卡片，任何一处
    带上原文都是一次凭据泄露。需要原文只能回 Graylog 查那条消息。
    """

    kind: str
    label: str
    carrier: str

    @property
    def evidence(self) -> str:
        return f"{self.carrier}（{self.label}·凭据已脱敏）"[:EVIDENCE_MAX]


def _text(value: Any) -> str:
    """取列值：list 取首元素（Graylog 多值列），dict 跳过，占位符按空处理。"""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    if isinstance(value, dict) or value is None:
        return ""
    text = str(value).strip()
    return "" if text.lower() in BLANK_VALUES else text[:MAX_TEXT]


def _is_value(text: str) -> bool:
    """够不够格当凭据值：非占位符且长度达标（``token=1`` 不算）。"""
    return bool(text) and text.lower() not in BLANK_VALUES \
        and len(text) >= MIN_VALUE_LEN


def _name_is_credential(name: str) -> bool:
    lowered = (name or "").strip().lower()
    return bool(lowered) and not _NOT_CREDENTIAL.search(lowered) \
        and _CRED_NAME.search(lowered) is not None


def _jwt_in(text: str) -> bool:
    return "eyJ" in text and _JWT.search(text) is not None


def _authorization_hits(value: str, carrier: str = "Authorization") -> list[CredentialHit]:
    """Authorization 头：按方案分类。头本身就是显式凭据载体，值不设长度门槛
    （``Basic YTpi`` 只有 4 字符也是真凭据），但必须非空。
    """
    text = (value or "").strip()
    if not text or text.lower() in BLANK_VALUES:
        return []
    if _jwt_in(text):
        return [CredentialHit("jwt", KIND_LABELS["jwt"], f"{carrier}: Bearer ***")]
    match = _AUTH_SCHEME.match(text)
    if match is None:
        # 只有方案名没有凭据体（``Basic`` / ``Bearer``）：空头，不是凭据
        if text.lower() in {"basic", "bearer", "digest", "negotiate", "ntlm", "token"}:
            return []
        # 设备把方案名剥掉了，只剩凭据体：仍是 Authorization 列的值，照判
        return [CredentialHit("authorization_raw", KIND_LABELS["authorization_raw"],
                              f"{carrier}: ***")]
    scheme = match.group(1).lower()
    body = match.group(2).strip()
    if not body or body.lower() in BLANK_VALUES:
        return []
    if scheme == "basic":
        return [CredentialHit("authorization_basic", KIND_LABELS["authorization_basic"],
                              f"{carrier}: Basic ***")]
    if scheme == "bearer":
        return [CredentialHit("authorization_bearer", KIND_LABELS["authorization_bearer"],
                              f"{carrier}: Bearer ***")]
    if scheme == "digest":
        return [CredentialHit("authorization_digest", KIND_LABELS["authorization_digest"],
                              f"{carrier}: Digest ***")]
    return [CredentialHit("authorization_other", KIND_LABELS["authorization_other"],
                          f"{carrier}: {match.group(1)[:24]} ***")]


def _cookie_hits(value: str) -> list[CredentialHit]:
    """Cookie 头：只认身份/会话类名字 + 够长的值，最多 2 条。

    分析类（``_ga`` / ``Hm_lvt_``）、偏好类（``theme`` / ``lang``）名字命不中
    特征词，自然被排除；``sid=deleted`` 这类登出占位也排除。
    """
    out: list[CredentialHit] = []
    for pair in (value or "").split(";"):
        name, sep, raw = pair.partition("=")
        if not sep:
            continue
        name = name.strip()
        body = raw.strip().strip('"')
        if not _name_is_credential(name) or not _is_value(body):
            continue
        out.append(CredentialHit("session_cookie", KIND_LABELS["session_cookie"],
                                 f"Cookie: {name[:40]}=***"))
        if len(out) >= MAX_COOKIE_HITS:
            break
    return out


def _header_hits(blob: str) -> list[CredentialHit]:
    """请求头原文：设备没有独立凭据列时，从这里解析出 Authorization / Cookie /
    令牌头。``Set-Cookie`` 是服务端下发的，不是客户端出示的凭据，跳过。
    """
    out: list[CredentialHit] = []
    for line in _HEADER_SPLIT.split(blob or ""):
        name, sep, value = line.partition(":")
        if not sep:
            continue
        key = name.strip().lower()
        body = value.strip()
        if not body:
            continue
        if key in {"authorization", "proxy-authorization"}:
            out.extend(_authorization_hits(body, carrier=name.strip()[:40]))
        elif key == "cookie":
            out.extend(_cookie_hits(body))
        elif key == "set-cookie":
            continue
        elif _name_is_credential(key) and _is_value(body):
            out.append(CredentialHit("token_header", KIND_LABELS["token_header"],
                                     f"Header {name.strip()[:40]}: ***"))
    return out


def _param_hits(query: str) -> list[CredentialHit]:
    """查询串里的令牌参数：``?token=`` / ``?access_token=`` / ``?jwt=``。

    只判参数名与值长度，**不返回参数值**；``password=`` 不在特征词里（那是
    登录尝试，不是凭据重放）。
    """
    out: list[CredentialHit] = []
    for pair in (query or "").split("&"):
        name, sep, raw = pair.partition("=")
        if not sep:
            continue
        name = unquote(name.strip())
        body = unquote(raw.strip())
        if not _name_is_credential(name) or not _is_value(body):
            continue
        out.append(CredentialHit("token_param", KIND_LABELS["token_param"],
                                 f"Query {name[:40]}=***"))
    return out


def _query_of(url: str, query: str) -> str:
    """把 URL 自带的查询串与独立 query 列合并（与 url_payload.join_url 同口径）。"""
    text = (url or "").strip()
    own = text.split("?", 1)[1].split("#", 1)[0] if "?" in text else ""
    extra = (query or "").strip().lstrip("?")
    if own and extra:
        return f"{own}&{extra}"
    return own or extra


def scan(fields: dict[str, Any] | None) -> list[CredentialHit]:
    """扫一条日志的凭据载体，返回命中（最多 5 条，**全部已脱敏**）。

    ``fields`` 用平台契约字段名（由 ``patrol.FIELD_ALIASES`` 归一后传入）：
    ``authorization`` / ``cookie`` / ``headers`` / ``token`` / ``query`` / ``url``。
    本模块不认设备列名、不读整条原始日志——只判请求凭据，不翻报文正文。

    判定顺序即证据优先级：Authorization → 请求头原文 → 设备令牌列 →
    URL 令牌参数 → Cookie → 兜底 JWT。同 ``(kind, carrier)`` 只记一次。
    """
    values = {key: _text(value) for key, value in (fields or {}).items()}
    auth = values.get("authorization", "")
    cookie = values.get("cookie", "")
    headers = values.get("headers", "")
    token = values.get("token", "")
    url = values.get("url", "")
    query = _query_of(url, values.get("query", ""))
    if not any((auth, cookie, headers, token, query)):
        return []

    hits: list[CredentialHit] = []
    seen: set[tuple[str, str]] = set()

    def add(items: list[CredentialHit]) -> None:
        for hit in items:
            if len(hits) >= MAX_HITS:
                return
            key = (hit.kind, hit.carrier)
            if key in seen:
                continue
            seen.add(key)
            hits.append(hit)

    if auth:
        add(_authorization_hits(auth))
    if headers:
        add(_header_hits(headers))
    if token:
        if _jwt_in(token):
            add([CredentialHit("jwt", KIND_LABELS["jwt"], "Field token: ***（JWT）")])
        elif _is_value(token):
            add([CredentialHit("token_field", KIND_LABELS["token_field"],
                               "Field token: ***")])
    if query:
        add(_param_hits(query))
    if cookie:
        add(_cookie_hits(cookie))
    # 兜底 JWT：凭据藏在别的列（如 headers 里的自定义头）时也要抓到。
    # 先做便宜的子串判断再上正则，避免每条日志都跑一遍三段匹配。
    if not any(h.kind == "jwt" for h in hits):
        for text in (auth, headers, token, query, cookie):
            if text and _jwt_in(text):
                add([CredentialHit("jwt", KIND_LABELS["jwt"], "JWT ***")])
                break
    return hits


# ---------------------------------------------------------------- 报文脱敏
# 凭据盗用专属 AI 复核要看「具体报文」才能分清访问控制误拦与真攻击，但凭据值
# 本身依旧永不出网（硬约束）。mask_packet 把原始报文里的凭据**值**抹掉、保留
# 载体与类型，其余上下文（URL、策略名、动作、UA、正文）原样留给模型。
#
# 记法刻意用方括号 ``Authorization[Basic 已脱敏]`` / ``Cookie[JSESSIONID 已脱敏]``
# 而不是 ``Authorization: Basic ***``：出网复检的凭据键值模式认的是
# ``关键词[=:]值`` 形状，``Authorization: Basic ***`` 这种**已脱敏**的载体也会
# 被误命中而拒发。方括号记法既保留「什么载体、什么方案」的判断信息，又不是
# 键值对——这不是绕过复检，值确实已经没了，复检该拦的是真值不是载体名。
PACKET_MAX = 1500        # 单条脱敏报文样本上限：够模型看清上下文，又不刷爆 token

# Authorization / Proxy-Authorization 键值（兼容 JSON 引号键与裸头）。
# 值分两种取法：**引号值**取到闭引号（JSON 单行报文里不会吞掉后面的字段）；
# **裸值**取到行尾 / 转义换行字面量——Digest 的 username=/response= 等认证
# 材料整段都在值里，按空白截断会把 response 哈希留在报文里（那是凭据材料）。
_AUTH_KV = re.compile(
    r"(?i)[\"']?\b(proxy-authorization|authorization)\b[\"']?\s*[:=]\s*"
    r"(?:[\"'](?P<quoted>(?:[^\"'\\]|\\.)*)[\"']"
    r"|(?P<bare>(?:(?!\\r\\n|\\n)[^\r\n])*))")

# Cookie 头键值：同样引号值 / 裸值两路，裸值到行尾或转义换行字面量之前。
_COOKIE_KV = re.compile(
    r"(?i)[\"']?\bcookie\b[\"']?\s*[:=]\s*"
    r"(?:[\"'](?P<quoted>(?:[^\"'\\]|\\.)*)[\"']"
    r"|(?P<bare>(?:(?!\\r\\n|\\n)[^\r\n])*))")

# 其余凭据键值（令牌头 / URL 参数 / JSON 字段）：名字命中特征词即抹值。
# 与 _CRED_NAME 同口径但收窄到「带值的键值对」，避免把正文里的单词抹掉。
_CRED_KV = re.compile(
    r"(?i)[\"']?\b(password|passwd|pwd|secret|token|sessionid|jsessionid|"
    r"phpsessid|aspsessionid|session|sessid|sess|sid|auth|authorization|"
    r"authentication|login|ticket|sso|cas|remember|remember_me|credential|"
    r"passport|castgc|jwt|api[_\-.]?key|access[_\-.]?key|access_token|"
    r"auth_token|id_token|refresh_token|x[_\-.]?auth[_\-.]?token|"
    r"x[_\-.]?access[_\-.]?token|x[_\-.]?api[_\-.]?key)\b[\"']?\s*[:=]\s*"
    r"[\"']?[^\s,;&\"'\]\}]*[\"']?")


def _auth_sub(match: re.Match[str]) -> str:
    name = "Proxy-Authorization" if match.group(1).lower().startswith("proxy") \
        else "Authorization"
    value = match.group("quoted")
    if value is None:
        value = match.group("bare") or ""
    scheme = _AUTH_SCHEME.match(value.strip())
    label = scheme.group(1)[:24] if scheme else ""
    return f"{name}[{label} 已脱敏]" if label else f"{name}[已脱敏]"


def _cookie_sub(match: re.Match[str]) -> str:
    """Cookie 值逐对处理：身份/会话类抹值留名，分析/偏好类原样保留。"""
    value = match.group("quoted")
    if value is None:
        value = match.group("bare") or ""
    pairs: list[str] = []
    for pair in value.split(";"):
        name, eq, raw = pair.partition("=")
        name = name.strip()
        if not name:
            continue
        if eq and _name_is_credential(name) and raw.strip().strip('"').lower() \
                not in BLANK_VALUES:
            pairs.append(f"{name[:40]} 已脱敏")
        else:
            pairs.append(pair.strip()[:80])
    return "Cookie[" + "; ".join(pairs) + "]" if pairs else "Cookie[已脱敏]"


def _cred_sub(match: re.Match[str]) -> str:
    name = match.group(1)
    return f"{name}[已脱敏]"


def mask_packet(text: Any) -> tuple[str, int]:
    """把原始报文里的凭据值抹掉，返回 ``(脱敏报文, 脱敏处数)``。

    顺序：JWT → Authorization → Cookie → 其余凭据键值。调用方随后还要过
    ``ai.redact.scrub_text``（内网 IP / 邮箱 / 手机号等）与 ``scan_sensitive``
    复检——复检仍有命中就**丢弃该样本**（fail-closed），绝不落库/外发。
    本函数不返回任何凭据值；空输入返回 ``("", 0)``。
    """
    raw = _text(text)
    if not raw:
        return "", 0
    count = 0
    value = raw[:MAX_TEXT]
    value, n = _JWT.subn("{令牌}", value)
    count += n
    value, n = _AUTH_KV.subn(_auth_sub, value)
    count += n
    value, n = _COOKIE_KV.subn(_cookie_sub, value)
    count += n
    value, n = _CRED_KV.subn(_cred_sub, value)
    count += n
    return value[:PACKET_MAX], count


# ---------------------------------------------------------------- 凭据画像（解码派生）
# 报文里凭据值已被抹掉（``Authorization[Basic 已脱敏]``），模型只看载体名没法判
# 「这是真身份凭据还是自动生成的匿名会话号」。这里在**服务端**把凭据解码成
# 一组不含原文的派生事实（长度、格式、弱口令/占位符/默认账号布尔、JWT 的
# alg/声明名/是否过期、Cookie 是否会话型随机串），随报文一起给模型——值本身
# 依旧永不出网。旧轮次样本没有 ``cred``，模型按「无画像」处理即可。

PROFILE_MAX = 5           # 单条样本最多画像条数（与 MAX_HITS 同档）

_COMMON_USERS = frozenset({
    "admin", "administrator", "root", "user", "test", "guest", "demo",
    "oracle", "postgres", "mysql", "sa", "system", "sys", "operator",
    "manager", "superadmin", "ubuntu", "centos", "ec2-user", "docker",
    "kube", "svc", "service", "api", "apiuser", "backup", "monitor",
    "www", "webmaster", "ftp", "tomcat", "weblogic", "jboss", "nagios",
    "zabbix", "support", "dev", "developer", "qa", "uat", "prod", "training",
})

_WEAK_SECRETS = frozenset({
    "pass", "1234", "12345", "123456", "1234567", "12345678", "123456789",
    "1234567890", "111111", "000000", "888888", "666666", "abc123", "qwerty",
    "password", "password1", "p@ssw0rd", "passw0rd", "admin", "admin123",
    "admin@123", "root", "test", "test123", "guest", "changeme", "letmein",
    "welcome", "default", "iloveyou", "123qwe", "qwe123", "1q2w3e4r",
    "zxcvbnm", "asdfgh", "abc@123", "aa123456", "secret", "token",
})

_PLACEHOLDER_VALUES = frozenset({
    "undefined", "null", "none", "nan", "changeme", "change_me", "change-me",
    "password", "secret", "token", "jwt", "abc", "abc123", "test", "test123",
    "dummy", "example", "sample", "placeholder", "redacted", "your-token",
    "your_token", "your-api-key", "your_api_key", "insert-token", "insert_token",
})

_SERVICE_USER_TOKENS = (
    "svc", "service", "api", "bot", "robot", "monitor", "backup", "system",
    "sys", "auto", "integration", "sync", "agent", "daemon", "app", "client",
    "proxy", "gateway", "health", "probe", "cron", "job", "batch", "scheduler",
    "deploy", "ops", "devops", "readonly", "guest", "test", "qa", "uat",
    "demo", "temp",
)

_SESSION_COOKIE_NAMES = frozenset({
    "jsessionid", "phpsessid", "aspsessionid", "aspsessionidacss",
    "aspsessionidqss", "asp.net_sessionid", "sessionid", "session_id",
    "sessid", "sess", "sid", "connect.sid", "_session_id", "cfid", "cftoken",
})

_JWT_CLAIM_KEYS = (
    "sub", "iss", "aud", "exp", "iat", "nbf", "jti", "scope", "scp",
    "role", "roles", "groups", "name", "preferred_username", "username",
    "email", "uid", "user_id", "client_id", "azp", "sid", "tenant", "org",
)
_IDENTITY_CLAIMS = (
    "sub", "preferred_username", "username", "email", "uid", "user_id",
    "name", "client_id",
)

_KV_JSON = re.compile(
    r'["\']([A-Za-z0-9_.\-]+)["\']\s*:\s*["\']([^"\']*)["\']')


def _b64_decode(text: str) -> bytes | None:
    s = (text or "").strip().replace(" ", "")
    if not s:
        return None
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_",
                                validate=False)
    except Exception:
        return None


def _b64_json(part: str) -> dict[str, Any] | None:
    raw = _b64_decode(part)
    if raw is None:
        return None
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _format_of(value: str) -> str:
    v = value or ""
    low = v.lower()
    if re.fullmatch(r"[0-9a-f]{32}", low):
        return "hex32"
    if re.fullmatch(r"[0-9a-f]{64}", low):
        return "hex64"
    if re.fullmatch(r"[0-9a-f]{40}", low):
        return "hex40"
    if re.fullmatch(r"[0-9a-f]{16}", low):
        return "hex16"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    low):
        return "uuid"
    if re.fullmatch(r"[0-9a-f]+", low):
        return "hex"
    if re.fullmatch(r"\d+", v):
        return "numeric"
    if re.fullmatch(r"[A-Za-z0-9]+", v):
        return "alnum"
    if re.fullmatch(r"[A-Za-z0-9_\-]+", v):
        return "base64url"
    return "other"


def _looks_placeholder(value: str) -> bool:
    v = (value or "").strip().strip('"').lower()
    if not v:
        return True
    if v in _PLACEHOLDER_VALUES or v in _WEAK_SECRETS:
        return True
    if len(set(v)) <= 2:
        return True
    return any(tag in v for tag in (
        "***", "xxxx", "changeme", "${", "{{", "your_", "your-",
        "placeholder", "example", "dummy", "redacted"))


def _looks_random(value: str) -> bool:
    v = value or ""
    return len(v) >= 16 and len(set(v)) >= 8 and not _looks_placeholder(v)


def _service_user(user: str) -> bool:
    low = (user or "").strip().lower()
    return any(tok in low for tok in _SERVICE_USER_TOKENS)


def _looks_jwt(text: str) -> bool:
    """三段式且头部可解出 JSON（含 alg）即按 JWT 解码画像。

    比 ``_jwt_in`` 宽：``alg=none`` 的令牌签名段为空，``_JWT`` 正则要求三段都
    非空会漏掉——而「无签名 JWT」本身就是重要信号。
    """
    value = (text or "").strip()
    if _jwt_in(value):
        return True
    parts = value.split(".")
    if len(parts) != 3:
        return False
    header = _b64_json(parts[0])
    return bool(header) and ("alg" in header or "typ" in header)


def _jwt_profile(token: str) -> dict[str, Any]:
    """JWT 载荷解码后的非机密事实：只输出 alg、声明**名**、是否过期/有身份。"""
    out: dict[str, Any] = {
        "token_type": "jwt", "alg": "", "alg_none": False,
        "claims": [], "has_identity": False, "expiry": "absent",
        "payload_decodable": False,
    }
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        out["malformed"] = True
        return out
    out["signed"] = bool(parts[2])
    header = _b64_json(parts[0])
    if header:
        alg = re.sub(r"[^A-Za-z0-9_\-]", "", str(header.get("alg") or ""))[:16]
        out["alg"] = alg
        out["alg_none"] = alg.lower() == "none"
    payload = _b64_json(parts[1])
    if payload is not None:
        out["payload_decodable"] = True
        claims = [k for k in _JWT_CLAIM_KEYS
                  if payload.get(k) not in (None, "", [])]
        out["claims"] = claims[:12]
        out["has_identity"] = any(
            payload.get(k) not in (None, "", []) for k in _IDENTITY_CLAIMS)
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            out["expiry"] = "expired" if exp < time.time() else "valid"
    return out


def _opaque_profile(value: str) -> dict[str, Any]:
    text = (value or "").strip().strip('"')
    return {
        "token_type": "opaque",
        "len": len(text),
        "format": _format_of(text),
        "looks_random": _looks_random(text),
        "placeholder": _looks_placeholder(text),
    }


def _basic_profile(body: str) -> dict[str, Any]:
    """Basic 凭据：只输出能否解码、账号/口令长度与弱口令/默认账号等布尔。

    ``empty_credentials``：解出来是空账号+空口令（如 ``Basic Og==`` 解出 ``:``），
    等于根本没有携带凭据——扫描器/代理客户端/空配置常见，不是盗用证据。
    """
    out: dict[str, Any] = {"decodable": False, "empty_credentials": False}
    raw = _b64_decode(body)
    if raw is None:
        return out
    text = raw.decode("utf-8", "replace")
    user, sep, pwd = text.partition(":")
    out["decodable"] = True
    out["has_colon"] = bool(sep)
    out["user_len"] = len(user)
    out["pass_len"] = len(pwd)
    out["empty_credentials"] = bool(sep) and not user and not pwd
    if sep:
        user_low = user.strip().lower()
        out["user_common"] = user_low in _COMMON_USERS
        out["user_service_like"] = _service_user(user)
        out["pass_weak"] = (
            not pwd or pwd.lower() in _WEAK_SECRETS or pwd == user
            or _looks_placeholder(pwd))
        out["placeholder"] = _looks_placeholder(text)
    return out


def _digest_field_len(body: str, name: str) -> int:
    match = re.search(rf'(?i)\b{name}\s*=\s*"?([^",\s]*)"?', body or "")
    return len(match.group(1)) if match else 0


def _digest_profile(body: str) -> dict[str, Any]:
    low = (body or "").lower()
    return {
        "user_len": _digest_field_len(body, "username"),
        "has_username": "username=" in low,
        "has_response": "response=" in low,
        "has_nonce": "nonce=" in low,
    }


def _profile_authorization(value: str, carrier: str = "Authorization") -> dict[str, Any] | None:
    text = (value or "").strip()
    if not text or text.lower() in BLANK_VALUES:
        return None
    match = _AUTH_SCHEME.match(text)
    if match is None:
        if text.lower() in {"basic", "bearer", "digest", "negotiate", "ntlm", "token"}:
            return None
        kind = "authorization_raw"
        if _looks_jwt(text):
            return {"carrier": carrier, "kind": kind, **_jwt_profile(text)}
        return {"carrier": carrier, "kind": kind, **_opaque_profile(text)}
    scheme_raw = re.sub(r"[^A-Za-z0-9._\-]", "", match.group(1))[:24]
    scheme = scheme_raw.lower()
    body = match.group(2).strip()
    if not body or body.lower() in BLANK_VALUES:
        return None
    if scheme == "basic":
        return {"carrier": carrier, "kind": "authorization_basic",
                **_basic_profile(body)}
    if scheme == "bearer":
        out = {"carrier": carrier, "kind": "authorization_bearer"}
        out.update(_jwt_profile(body) if _looks_jwt(body) else _opaque_profile(body))
        return out
    if scheme == "digest":
        return {"carrier": carrier, "kind": "authorization_digest",
                **_digest_profile(body)}
    out = {"carrier": carrier, "kind": "authorization_other", "scheme": scheme_raw}
    out.update(_jwt_profile(body) if _looks_jwt(body) else _opaque_profile(body))
    return out


def _cookie_class(name: str) -> str:
    low = (name or "").strip().lower()
    if low in _SESSION_COOKIE_NAMES or any(tok in low for tok in (
            "jsession", "phpsess", "aspsess", "sessionid", "session_id",
            "sessid", "connect.sid")):
        return "session_id"
    if "remember" in low:
        return "remember"
    if any(tok in low for tok in ("sso", "castgc", "ticket", "cas")):
        return "sso"
    if any(tok in low for tok in ("token", "jwt")):
        return "token"
    if any(tok in low for tok in ("auth", "login", "credential", "passport")):
        return "auth"
    return "other"


def _profile_cookie(name: str, value: str) -> dict[str, Any]:
    v = (value or "").strip().strip('"')
    klass = _cookie_class(name)
    item: dict[str, Any] = {
        "carrier": f"Cookie[{name[:40]}]", "kind": "session_cookie",
        "name_class": klass,
    }
    if v.startswith("eyJ") and _looks_jwt(v):
        item.update(_jwt_profile(v))
    else:
        item.update(_opaque_profile(v))
        # 会话型 Cookie + 随机串：典型是服务端首次访问自动下发的匿名会话号，
        # 不代表已登录身份（如 JSESSIONID=32 位十六进制）。
        item["auto_generated_session"] = (klass == "session_id"
                                          and item["looks_random"])
    return item


def _profile_token_carrier(value: str, carrier: str, kind: str,
                           name: str = "") -> dict[str, Any] | None:
    text = (value or "").strip().strip('"')
    if not _is_value(text):
        return None
    item: dict[str, Any] = {"carrier": carrier, "kind": kind}
    if name:
        item["name"] = name[:40]
    item.update(_jwt_profile(text) if _looks_jwt(text) else _opaque_profile(text))
    return item


def _cookie_profiles(value: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for pair in (value or "").split(";"):
        name, sep, raw = pair.partition("=")
        if not sep:
            continue
        name = name.strip()
        val = raw.strip().strip('"')
        if not _name_is_credential(name) or not _is_value(val):
            continue
        out.append(_profile_cookie(name, val))
        if len(out) >= MAX_COOKIE_HITS:
            break
    return out


def _profile_headers_blob(blob: str) -> list[dict[str, Any]]:
    """请求头原文/JSON 报文 → 分析 Authorization / Cookie / 令牌头。"""
    out: list[dict[str, Any]] = []
    for line in _HEADER_SPLIT.split(blob or ""):
        name, sep, value = line.partition(":")
        if not sep:
            continue
        raw_name = name.strip().strip('"\'')
        key = raw_name.lower()
        body = value.strip().strip(",")
        if not body:
            continue
        if key in {"authorization", "proxy-authorization"}:
            item = _profile_authorization(
                body.strip('"'),
                carrier="Proxy-Authorization" if key.startswith("proxy") else "Authorization")
            if item:
                out.append(item)
        elif key == "cookie":
            out.extend(_cookie_profiles(body.strip('"')))
        elif key == "set-cookie":
            continue
        elif _name_is_credential(key):
            item = _profile_token_carrier(
                body.strip('"').strip(","), f"Header[{raw_name[:40]}]",
                "token_header", raw_name)
            if item:
                out.append(item)
    # JSON 形态（单行、带引号键）走正则补扫，与上面按行解析结果按 carrier 去重。
    for match in _KV_JSON.finditer(blob or ""):
        raw_name = match.group(1)
        key = raw_name.lower()
        value = match.group(2).strip()
        if not value:
            continue
        if key in {"authorization", "proxy-authorization"}:
            item = _profile_authorization(
                value,
                carrier="Proxy-Authorization" if key.startswith("proxy") else "Authorization")
            if item:
                out.append(item)
        elif key == "cookie":
            out.extend(_cookie_profiles(value))
        elif key == "set-cookie":
            continue
        elif _name_is_credential(key):
            item = _profile_token_carrier(
                value, f"Header[{raw_name[:40]}]", "token_header", raw_name)
            if item:
                out.append(item)
    return out


def _query_profiles(query: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for pair in (query or "").split("&"):
        name, sep, raw = pair.partition("=")
        if not sep:
            continue
        pname = unquote(name.strip())
        value = unquote(raw.strip())
        if not _name_is_credential(pname) or not _is_value(value):
            continue
        item = _profile_token_carrier(
            value, f"Query[{pname[:40]}]", "token_param", pname)
        if item:
            out.append(item)
    return out


def profile_fields(fields: dict[str, Any] | None,
                   extra_blob: str = "") -> list[dict[str, Any]]:
    """把一条日志的凭据字段解码成「凭据画像」列表（**不含凭据原文**）。

    与 :func:`scan` 同一份输入（平台契约字段名：authorization / cookie /
    headers / token / query / url），同一优先级，最多 ``PROFILE_MAX`` 条。
    ``extra_blob`` 用于再扫一段原始报文（如 message 列）：设备把凭据放在独立
    列之外、报文体里也带着时，补全画像，按 carrier 去重。
    输出只含载体名、类型、长度/格式、弱口令/占位符/默认账号布尔、JWT 的
    alg/声明名/是否过期等派生事实——任何情况下都不返回凭据值本身。
    """
    values = {key: _text(value) for key, value in (fields or {}).items()}
    auth = values.get("authorization", "")
    cookie = values.get("cookie", "")
    headers = values.get("headers", "")
    token = values.get("token", "")
    url = values.get("url", "")
    query = _query_of(url, values.get("query", ""))
    blob = _text(extra_blob)
    if not any((auth, cookie, headers, token, query, blob)):
        return []

    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(items: list[dict[str, Any] | None]) -> None:
        for item in items:
            if item is None or len(out) >= PROFILE_MAX:
                return
            carrier = str(item.get("carrier") or "")
            if not carrier or carrier in seen:
                continue
            seen.add(carrier)
            out.append(item)

    if auth:
        add([_profile_authorization(auth)])
    if headers:
        add(_profile_headers_blob(headers))
    if token:
        add([_profile_token_carrier(token, "Field[token]", "token_field", "token")])
    if query:
        add(_query_profiles(query))
    if cookie:
        add(_cookie_profiles(cookie))
    if blob:
        add(_profile_headers_blob(blob))
    return out
