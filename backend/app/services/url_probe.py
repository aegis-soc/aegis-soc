"""扫描器 URL 特征库：归一化路径、归类探测器、识别强特征文件。

设计前提先说清楚——**为什么按类别、不按单条路径判**

正常管理员会访问 ``/admin/login``，运维排查会看 ``/phpinfo.php``，单条 URL
命中就判「扫描」会把自己人封掉。真正能区分扫描器的不是某一条路径，而是
**形状**：一个源 IP 在几分钟内对多个类别、大量不同路径发请求，并且会去拉
``.env``、``www.zip`` 这类正常业务永远不会访问的文件。

所以本模块只提供三件基础能力，判定阈值与闸门留在
:func:`app.services.patrol.build_candidates`：

1. :func:`normalize_path` —— 去掉 query / fragment / 主机名，折叠重复斜杠；
2. :func:`classify` —— 返回命中的类别集合（后台 / 脚本 / 备份 / 配置 / CMS）；
3. :func:`is_strong` —— 返回是否命中「正常业务不可能请求」的强特征。

调用方约定：**只对告警类日志（IPS / WAF / 态感）调用**。零信任等全量访问
日志里的 URL 是正常业务请求，拿去判扫描必然误报，这在巡检里由
``log_nature=access`` 分支提前 ``continue`` 掉。
"""
from __future__ import annotations

import re
import urllib.parse

# 类别中文名：写进理由与页面提示，避免页面再维护一份映射
CATEGORY_LABELS: dict[str, str] = {
    "admin": "后台探测",
    "script": "脚本探测",
    "backup": "备份探测",
    "config": "配置探测",
    "cms": "CMS 探测",
}

# 「敏感类」：正常运维也会点 /admin 与 /phpinfo.php，但不会去拉 .env 和备份包。
# 多类别判定必须至少含其中一个，否则两个普通运维动作就能凑够类别数。
SENSITIVE_CATEGORIES = frozenset({"config", "backup"})

# 路径 → 类别。一条路径可命中多类（如 /admin/config.php 同时是后台与配置探测）。
# 正则作用在已归一化的路径上（小写、无 query、无尾部斜杠）。
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("admin", re.compile(
        r"/(admin|manage|manager|administrator|backend|console|dashboard|wp-admin|"
        r"wp-login|phpmyadmin|pma|myadmin|dede|cms|thinkphp|druid|actuator|"
        r"swagger|api-docs)(/|\.|$)", re.I)),
    ("script", re.compile(
        r"/(phpinfo|php_info|phptest|infophp|test|shell|cmd|eval|upload|backdoor|"
        r"webshell|spy|1|2|3|x|xx|abc)\.php$", re.I)),
    ("backup", re.compile(
        r"\.(bak|old|orig|save|swp|swo|sql|zip|rar|7z|tar|tgz|gz|bz2|war|jar|dump)$", re.I)),
    ("backup", re.compile(
        r"/(backup|backups|bak|dump|db|database|www|web|wwwroot)(/|$)", re.I)),
    ("config", re.compile(
        r"/(\.env|\.git|\.svn|\.hg|\.ds_store|\.htaccess|\.htpasswd|web\.config|"
        r"app\.config|config\.(php|json|ini|yaml|yml)|application\.(yml|yaml|properties)|"
        r"settings\.py|web-inf)(/|\.|$)", re.I)),
    ("cms", re.compile(
        r"/(wp-content|wp-includes|wp-json|xmlrpc\.php|uc_server|ucenter|phpcms|ecshop|"
        r"shopex|kindeditor|fckeditor|ueditor|joomla|magento|discuz|supe)(/|\.|$)", re.I)),
)

# 强特征：正常业务几乎不可能请求的路径，单条命中即可判定（不能等多样性）。
# 这里刻意收窄到「配置文件本体 + 整站备份包名」，不含 .php 探测与 /admin，
# 因为那两类有真实的正常访问。
_STRONG: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/\.env(\.[a-z0-9]+)?$", re.I),
    re.compile(r"^/\.git/(config|head|index|description|packed-refs)$", re.I),
    re.compile(r"^/\.svn/(entries|wc\.db|all-wcprops)$", re.I),
    re.compile(r"^/\.(ds_store|htpasswd)$", re.I),
    re.compile(r"^/web\.config$", re.I),
    re.compile(r"^/web-inf/web\.xml$", re.I),
    re.compile(r"^/(www|web|wwwroot|website|site|backup|db|database|dump|data|src|code)"
               r"\.(zip|rar|7z|tar\.gz|tgz|sql|bak)$", re.I),
)


def normalize_path(url: str) -> str:
    """把 URL 压成可比较的路径：小写、无 query/fragment、无尾部斜杠。

    ``http://host/Admin/?x=1`` 与 ``/admin`` 归一后相同——扫描器经常混着大小写
    和 query 串发，不归一会让「同一路径」被算成多个，虚构出路径多样性。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = urllib.parse.urlparse(raw).path or "/"
    raw = raw.split("#", 1)[0].split("?", 1)[0]
    if not raw.startswith("/"):
        raw = "/" + raw
    raw = re.sub(r"/{2,}", "/", raw).lower()
    raw = raw.rstrip("/") or "/"
    return raw[:512]


def classify(path: str) -> set[str]:
    """返回该路径命中的探测器类别集合；未命中返回空集。"""
    if not path:
        return set()
    return {cat for cat, pattern in _PATTERNS if pattern.search(path)}


def is_strong(path: str) -> bool:
    """是否命中「正常业务不可能访问」的强特征路径（判定见模块说明）。"""
    if not path:
        return False
    return any(pattern.match(path) for pattern in _STRONG)


def payload(paths: list[str], limit: int = 5) -> dict[str, object]:
    """给理由/详情用的归类快照：类别、各路径归属、是否含强特征。"""
    normalized = [normalize_path(p) for p in paths if p]
    rows: list[dict[str, object]] = []
    seen: set[str] = set()
    for path in normalized:
        if path in seen:
            continue
        seen.add(path)
        cats = classify(path)
        if not cats:
            continue
        rows.append({"path": path, "categories": sorted(cats),
                     "strong": is_strong(path),
                     "labels": [CATEGORY_LABELS[c] for c in sorted(cats)]})
        if len(rows) >= limit:
            break
    return {
        "categories": sorted({c for row in rows for c in row["categories"]}),  # type: ignore[union-attr]
        "paths": rows,
        "strong": any(row["strong"] for row in rows),
    }
