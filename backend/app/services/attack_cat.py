"""攻击分类词典：把设备给的规则名/威胁类型/URL 归到受控词表。

为什么需要这一层
----------------
边界分析页的 Top 源 IP 光有「次数」看不出性质：同一个 IP 打 300 次，可能是
在扫目录、在跑 SQL 注入、也可能已经被 WAF 拦了 300 次 webshell 上传——处置
结论完全不同。分类不是新判定，是**把设备已有的判定结果翻译成统一说法**。

为什么按关键词、不按设备规则 ID
------------------------------
各厂商规则库互相不通用（绿盟的 1234 号和启明的 5678 号可能是一回事），而且
版本一升级编号就变。规则名是唯一稳定的语义载体，所以以文本匹配为主：
``SQL注入攻击`` / ``SQL Injection`` / ``sqli`` 都能归到 ``sqli``。

诚实边界
--------
这是**展示用的粗分类**，不是判定依据：关键词命不中一律落 ``other``，
不猜、不因为"看着像"就归到高危类别。要更准只能靠设备自己的 ``threat_type``
字段（契约已定义），设备给了就优先用它。

词表与 ``docs/log-source-spec.md`` §3.5 完全一致，不新增取值。
"""
from __future__ import annotations

import re

# 判定顺序即优先级：越具体、越不可能误命的放前面。
# 例：「WebShell 上传」同时含 "shell" 与 "上传"，必须先命中 webshell，
# 否则会被后面的 exploit 或 other 吃掉。
CATEGORIES: tuple[str, ...] = (
    "webshell", "sqli", "xss", "c2", "bruteforce", "scan", "exploit", "other",
)

# 契约 threat_type 的合法取值（设备直接给了就采信，不做二次猜）
THREAT_TYPES = frozenset({"webshell", "sqli", "xss", "bruteforce", "c2", "scan",
                          "exploit", "other"})

_KEYWORDS: dict[str, tuple[str, ...]] = {
    "webshell": (
        "webshell", "web shell", "网马", "后门", "一句话", "冰蝎", "哥斯拉",
        "behinder", "godzilla", "antsword", "蚁剑", "菜刀", "shell上传",
        # 只收整词：powershell / busybox 里没有词边界，不会被误命中
        "shell",
    ),
    "sqli": (
        "sql注入", "sql injection", "sqli", "sqlinjection", "注入攻击",
        "union select", "union/**/select", "盲注", "报错注入", "堆叠注入",
        "sql_injection", "database injection",
    ),
    "xss": (
        "xss", "跨站脚本", "cross-site scripting", "cross site scripting",
        "script injection", "script标签",
    ),
    "c2": (
        "c2", "c&c", "cnc", "beacon", "远控", "木马", "回连", "反向连接",
        "矿池", "挖矿", "mining", "cobalt strike", "cs上线",
        "backdoor连接", "隧道", "tunnel",
    ),
    "bruteforce": (
        "brute", "bruteforce", "brute force", "爆破", "暴力破解", "暴力猜解",
        "撞库", "弱口令", "口令猜测", "password guessing", "login failed",
        "登录失败", "认证失败", "多次失败",
    ),
    "scan": (
        "scan", "scanner", "scanning", "扫描", "探测", "端口探测", "目录遍历探测",
        "dirscan", "dir scan", "portscan", "port scan", "踩点", "指纹识别",
        "nmap", "masscan", "爬虫", "crawler",
    ),
    "exploit": (
        "exploit", "exploitation", "漏洞利用", "利用攻击", "rce", "远程代码执行",
        "远程命令执行", "命令执行", "代码执行", "反序列化", "deserial",
        "文件上传", "upload", "路径穿越", "目录穿越", "path traversal",
        "文件包含", "lfi", "rfi", "ssrf", "xxe", "csrf", "越权", "提权",
        "log4j", "log4shell", "struts", "thinkphp", "shiro", "fastjson",
        "spring", "weblogic", "jboss", "tomcat", "cve-",
        "溢出", "overflower", "缓冲区",
    ),
}


def _hit(haystack: str, word: str) -> bool:
    """关键词命中：ASCII 词按词边界匹配，中文按子串匹配。

    为什么要分：纯子串匹配会把 "threat" 命中 "rat"、"resource" 命中 "rce"
    这类事故带进来——而 ``rat`` / ``poc`` / ``bot`` 这种短词一旦误命，分类就是
    错的，比不分类更糟。中文没有词边界概念，直接子串。
    """
    if not word.isascii():
        return word in haystack
    pattern = r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])"
    return re.search(pattern, haystack) is not None


def categorize(rule: str = "", threat_type: str = "", url: str = "") -> str:
    """规则名 / 威胁类型 / URL → 受控词表中的一个类别。

    优先级：设备给的 ``threat_type``（已归一）> 规则名关键词 > URL 关键词。
    URL 放最后，因为正常业务路径里就可能有 ``/upload``、``/search`` 这类词。
    """
    text = (threat_type or "").strip().lower()
    if text in THREAT_TYPES and text != "other":
        return text

    haystack = f"{rule or ''}".lower()
    if haystack:
        for category in CATEGORIES:
            for word in _KEYWORDS.get(category, ()):
                if _hit(haystack, word):
                    return category

    tail = f"{url or ''}".lower()
    if tail:
        for category in ("webshell", "sqli", "xss", "exploit"):
            for word in _KEYWORDS.get(category, ()):
                if _hit(tail, word):
                    return category
    return "other"
