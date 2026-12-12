"""URL 攻击载荷特征：看参数里「带了什么」，与 ``url_probe``（看路径「像什么」）分开。

为什么必须是两条链路
--------------------
``url_probe`` 判的是**形状**：同一源 IP 探了多少类路径、多少条不同路径。它故意
不判单条路径——管理员点 ``/admin/login``、运维看 ``/phpinfo.php`` 都是正常操作，
单条命中就封会误伤自己人。

载荷是另一回事：``union select`` 出现在参数里没有任何正常业务解释。所以这里
**单条即事件**，不要求频次；代价是必须组合特征 + 解码，否则业务搜索框里打个
``select`` 就会误报。

为什么必须解码
--------------
设备与攻击者都会编码：``union%20select``、``%253Cscript``（双重编码）、
``/**/`` 插注释。只看原文永远匹配不到——这是 WAF 规则绕过最常见的一类。

诚实边界
--------
这是**特征命中**，不是漏洞确认：命中只说明「参数里有攻击载荷的形状」，
不代表利用成功。归到 ``attack_cat`` 受控词表（sqli / xss / exploit），与
设备 ``threat_type`` 同口径，供 Top IP 分类与处置参考。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

MAX_URL = 4096          # 超长 URL（缓冲区填充/日志损坏）只判前 4KB
MAX_HITS = 5            # 单个 URL 最多记 5 条命中，防一条日志刷满证据
SNIPPET_PAD = 24        # 证据片段前后各保留的字符数
SNIPPET_MAX = 120

# (标签, 归类, 正则)。归类取 attack_cat 受控词表，不新增取值；
# 标签是给人看的细分名（union_select / jndi / traversal…）。
# 全部按**解码后的小写文本**匹配，因此正则里不要写大写。
_RAW_RULES: tuple[tuple[str, str, str], ...] = (
    # ---- SQL 注入：组合特征，不认单个 select ----
    ("union_select", "sqli", r"\bunion\b[\s(]{0,16}\bselect\b"),
    ("select_from", "sqli", r"\bselect\b.{0,40}\bfrom\b"),
    ("tautology", "sqli", r"['\"`]?\s*(?:or|and)\s+['\"`]?\d{1,3}['\"`]?\s*=\s*['\"`]?\d{1,3}"),
    ("time_based", "sqli", r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d"),
    ("db_meta", "sqli", r"information_schema|\bwaitfor\s+delay\b"),
    ("db_file", "sqli", r"\b(?:load_file|extractvalue|updatexml)\s*\("),
    # ---- XSS ----
    ("script_tag", "xss", r"<script"),
    ("js_proto", "xss", r"javascript\s*:"),
    ("dom_handler", "xss", r"\bon(?:error|load|mouseover|focus|click)\s*="),
    ("svg_tag", "xss", r"<svg[\s/>]"),
    ("cookie_theft", "xss", r"\bdocument\.(?:cookie|domain)\b"),
    # ---- 命令执行 / 注入类 ----
    ("cmd_sep", "exploit", r"[;|]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b"),
    ("cmd_subst", "exploit", r"\$\([^)]{1,40}\)"),
    ("backtick", "exploit", r"`[^`]{1,40}`"),
    ("jndi", "exploit", r"\$\{jndi:"),
    ("ssti", "exploit", r"\{\{[^}]{1,24}\}\}"),
    # ---- 文件包含 / 穿越 / 伪协议 ----
    # 单个 ".." 不算：相对路径在正常业务里就有；两个以上才像穿越。
    ("traversal", "exploit",
     r"(?:\.\./){2,}|/etc/(?:passwd|shadow)\b|\b(?:win|boot)\.ini\b"),
    ("php_wrapper", "exploit", r"(?:php|file|data|expect)://"),
    # ---- SSRF：只认云元数据与环回，普通外链跳转不判 ----
    ("ssrf_meta", "exploit",
     r"https?://(?:169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google\.internal|\[::1\])"),
    # ---- 反序列化 ----
    ("java_serial", "exploit", r"ro0ab|aced0005"),
    ("deser_obj", "exploit", r'o:\d+:"'),
)

_COMPILED: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (label, category, re.compile(pattern, re.IGNORECASE))
    for label, category, pattern in _RAW_RULES
)


@dataclass(frozen=True)
class PayloadHit:
    """一条载荷命中：归类给 Top IP 用，标签与片段给运营判断用。"""

    category: str       # attack_cat 词表：sqli / xss / exploit
    label: str          # 细分特征名，如 union_select
    snippet: str        # 解码后的上下文片段（已截断）

    @property
    def evidence(self) -> str:
        return f"{self.label}: {self.snippet}"[:SNIPPET_MAX]


def decode(raw: str) -> str:
    """URL 解码（最多两次，防双重编码）+ 去注释 + 小写。

    两次而不是循环到稳定：三层以上编码在真实攻击里几乎见不到，而循环解码会让
    正常参数里的 ``%25`` 反复展开，反而制造误报。
    """
    text = (raw or "").strip()
    for _ in range(2):
        nxt = unquote(text)
        if nxt == text:
            break
        text = nxt
    return text.replace("+", " ").replace("/**/", " ")[:MAX_URL].lower()


def join_url(url: str, query: str) -> str:
    """把路径与查询串拼起来。

    WAF 的 ``r_url`` 实测常常只有路径、参数在 ``query`` 列里；只判 ``url``
    的巡检永远看不到注入载荷——这是接这条链路时最容易踩的坑。

    公开给巡检用：扫描分类（``url_probe.classify_url``）与强特征
    （``strong_path``）同样只看路径会漏掉「路径正常、参数带探针」的请求
    （``/index.php?s=/index/\\think\\app``），三处必须用同一份拼好的串。
    """
    url = (url or "").strip()
    query = (query or "").strip().lstrip("?")
    if not url:
        return query
    if not query:
        return url
    if "?" in url:
        return f"{url}&{query}"
    return f"{url}?{query}"


def _snippet(text: str, match: re.Match[str]) -> str:
    start = max(0, match.start() - SNIPPET_PAD)
    end = min(len(text), match.end() + SNIPPET_PAD)
    piece = " ".join(text[start:end].split())
    return piece[:SNIPPET_MAX]


def scan(url: str = "", query: str = "") -> list[PayloadHit]:
    """扫一个请求的路径 + 参数，返回命中的载荷特征（最多 5 条）。

    长度 < 8 直接放过：``?a=1`` 这类短参数没有载荷空间，也省掉无谓正则。
    """
    joined = join_url(url, query)
    if len(joined) < 8:
        return []
    decoded = decode(joined)
    if len(decoded) < 8:
        return []
    hits: list[PayloadHit] = []
    seen: set[str] = set()
    for label, category, pattern in _COMPILED:
        if label in seen:
            continue
        match = pattern.search(decoded)
        if match is None:
            continue
        seen.add(label)
        hits.append(PayloadHit(category=category, label=label,
                               snippet=_snippet(decoded, match)))
        if len(hits) >= MAX_HITS:
            break
    return hits
