"""客户端族归类：从 ``ua_raw`` 派生出「这是个什么客户端」。

为什么单独一列而不是复用 ``ua_class``：``ua_class`` 回答的是**设备类型**
（pc / mobile / 飞书），用于业务报表的终端台数；这里回答的是**客户端程序**
（浏览器 / curl / python / 扫描器）。两者语义正交——同一台笔记本上既能跑
Chrome 也能跑 python-requests，用一列会互相覆盖。

刻意**不参与任何判定**：本模块只产出字段，给页面和后续规则提供可看的东西。
2026-12-11 之前 ``ZTNA_DEFAULT_MAPPING`` 把 ``ua_class`` 映射到真机的
``ua_is_pc`` 布尔，那等于只剩「是不是 PC」，分不出 curl 与 sqlmap；这里
从 ``ua_raw`` 现算，不依赖厂商映射，老配置也不必迁移。

判定顺序即优先级：伪装成 Mozilla 的扫描器必须先被认出来，所以
headless / scanner 排在 browser 之前。
"""
from __future__ import annotations

import re

# 词表对外稳定：前端按 key 显示中文，改动需同步 i18n
UA_FAMILIES: tuple[str, ...] = (
    "browser", "curl", "python", "go", "sdk", "scanner", "headless", "other",
)

FAMILY_LABELS: dict[str, str] = {
    "browser": "浏览器",
    "curl": "命令行下载",
    "python": "Python 脚本",
    "go": "Go 程序",
    "sdk": "SDK / CLI",
    "scanner": "扫描器",
    "headless": "无头浏览器",
    "other": "其它",
}

# 顺序敏感：先认伪装者，再认正常浏览器
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("headless", re.compile(
        r"headlesschrome|phantomjs|puppeteer|selenium|playwright|headless",
        re.I)),
    ("scanner", re.compile(
        r"sqlmap|nuclei|nikto|nmap|masscan|zgrab|wpscan|gobuster|dirbuster|"
        r"acunetix|awvs|appscan|netsparker|xray/|zaproxy|owasp|"
        r"ffuf|katana|artex|cyberstrike|nessus|openvas|whatweb|arachni|"
        r"wfuzz|joomscan|droopescan|testssl",
        re.I)),
    # python 排在 scanner 之后：``python-requests`` 不会命中扫描器词表，
    # 但 ``nuclei`` 这类用 Python 写的扫描器会带 python 字样，应归扫描器。
    ("python", re.compile(
        r"python-requests|python-urllib|python-httpx|aiohttp|urllib3|"
        r"httplib2|scrapy/",
        re.I)),
    ("curl", re.compile(r"^curl/|wget/|httpie/|libwww-perl", re.I)),
    ("go", re.compile(r"go-http-client|golang|gorilla", re.I)),
    ("sdk", re.compile(
        r"aws-sdk|aws-cli|boto3?|okhttp|axios|node-fetch|undici|"
        r"apache-httpclient|httpclient/|postmanruntime|insomnia|reqwest|"
        r"restsharp|faraday|powershell|winhttp|jersey|azure-sdk|aliyun-"
        r"sdk|google-api|java/|node\.js|deno/|ruby|php/",
        re.I)),
    ("browser", re.compile(
        r"mozilla|chrome/|safari/|firefox/|edg/|msie|trident|opera/|"
        r"lark|feishu",
        re.I)),
)


def family_of(ua_raw: str | None) -> str:
    """UA 文本 → 客户端族；空 UA 返回空串（缺失要如实反映，不填 ``other``）。

    返回空串而非 ``other``：空 UA 本身就是证据（大量自动化工具干脆不发 UA），
    归成 other 会让「缺 UA 的有多少」在页面上消失。
    """
    text = (ua_raw or "").strip()
    if not text:
        return ""
    for family, pattern in _PATTERNS:
        if pattern.search(text):
            return family
    return "other"


def describe(ua_raw: str | None) -> dict[str, str]:
    """字段级输出：族 + 中文名，供页面直接显示，避免前端再维护一份词表。"""
    family = family_of(ua_raw)
    return {"family": family, "label": FAMILY_LABELS.get(family, "缺失" if not family else family)}
