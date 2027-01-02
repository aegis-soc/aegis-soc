"""扫描器 URL 特征库（规则库）：归一化路径、归类探测器、识别强特征。

设计前提先说清楚——**为什么按类别、不按单条路径判**

正常管理员会访问 ``/admin/login``，运维排查会看 ``/phpinfo.php``，单条 URL
命中就判「扫描」会把自己人封掉。真正能区分扫描器的不是某一条路径，而是
**形状**：一个源 IP 在几分钟内对多个类别、大量不同路径发请求，并且会去拉
``.env``、``www.zip`` 这类正常业务永远不会访问的文件。

所以本模块只提供基础能力，判定阈值与闸门留在
:func:`app.services.patrol.build_candidates`：

1. :func:`normalize_path` —— 去掉 query / fragment / 主机名，折叠重复斜杠；
2. :func:`classify` —— 返回命中的类别集合；
3. :func:`db_panel_of` —— 数据库管理面板的「产品族」（同一产品的子路径算一族）；
4. :func:`strong_path` —— 是否命中「正常业务不可能请求」的强特征。

**怎么加路径（维护方式）**

- 普通路径、目录前缀 → 往 :data:`PATH_RULES` 对应类别里加一个字符串；
  匹配规则是「完全相等」或「以该路径 + / 开头」，所以 ``/actuator`` 自动覆盖
  ``/actuator/env``、``/actuator/health``，不必逐条罗列；
- 只应匹配入口本身、子路径是正常业务 API 的（如 ``/console`` 下的控制台接口）
  → 再加进 :data:`EXACT_ONLY_PATHS`，前缀遍历时跳过；
- 带变量的族（``.env.*``、``application-*.yml``、``*.bak``、``adminer-4.8.1.php``）
  → 往 :data:`REGEX_RULES` 里加一条正则；
- 正常业务永不访问、单条即可判定的 → 再加进 :data:`STRONG_PATHS` /
  :data:`STRONG_PATTERNS`，**只收配置文件本体与整站备份包**，不要把普通探测页
  放进来（``/phpinfo.php`` 有真实访问）。

调用方约定：**只对告警类日志（IPS / WAF / 态感）调用**。零信任等全量访问
日志里的 URL 是正常业务请求，拿去判扫描必然误报，这在巡检里由
``log_nature=access`` 分支提前 ``continue`` 掉。
"""
from __future__ import annotations

import re
import urllib.parse

# 类别中文名：写进理由与页面提示，避免页面再维护一份映射
CATEGORY_LABELS: dict[str, str] = {
    "db": "数据库面板",
    "admin": "后台探测",
    "config": "配置泄露",
    "backup": "备份泄露",
    "probe": "框架调试探针",
    "ops": "监控运维面板",
    "script": "WebShell 脚本",
    "cms": "CMS 探测",
}

# 「敏感类」：正常运维也会点 /admin 与 /phpinfo.php，也会开 /grafana 看监控，
# 但不会去拉 .env 和备份包。多类别判定必须至少含其中一个，否则几个普通运维
# 动作就能凑够类别数。
SENSITIVE_CATEGORIES = frozenset({"config", "backup"})

# ---------------------------------------------------------------- 规则库（路径）
# 键是类别，值是路径（完全相等或以 ``路径 + /`` 开头即命中）。
# 加特征只改这里；顺序无意义，类别内重复会被去重。
# 例外：``EXACT_ONLY_PATHS`` 里的路径只认完全相等，不作为前缀匹配子路径。
PATH_RULES: dict[str, tuple[str, ...]] = {
    # 数据库 & 管理面板：扫描器字典必带的一批
    "db": (
        "/phpmyadmin", "/phpadmin", "/pma", "/myadmin",
        "/adminer", "/mysql", "/mysqladmin", "/mariadb",
        "/phppgadmin", "/phpsqladmin", "/pgadmin",
        "/dbadmin", "/sqladmin", "/sqlbuddy", "/dbconsole",
    ),
    # 后台 / 管理入口（注意：不含 /login、/user 这类正常业务路径）
    "admin": (
        "/admin", "/adminlogin", "/admin_login", "/adminpanel", "/admin-panel",
        "/adminconsole", "/admin_area", "/adminarea", "/admincp", "/administrator",
        "/manage", "/manager", "/backend", "/console", "/dashboard",
        "/cpanel", "/webadmin", "/sysadmin", "/siteadmin", "/superadmin",
        "/wp-admin", "/wp-login", "/wp-login.php",
        "/dede", "/dedecms", "/thinkphp",
    ),
    # 配置 / 源码 / 版本库泄露
    "config": (
        "/.git", "/.svn", "/.hg", "/.ds_store", "/.htaccess", "/.htpasswd",
        "/.npmrc", "/.dockercfg", "/.aws", "/.ssh",
        "/web.config", "/app.config", "/web-inf", "/meta-inf",
        "/config.php", "/config.inc.php", "/config.json", "/config.ini",
        "/config.yaml", "/config.yml",
        "/db.php", "/db_config.php", "/dbconfig.php", "/database.php",
        "/database.yml", "/application.properties", "/application.yml",
        "/application.yaml", "/bootstrap.yml", "/settings.py",
        "/composer.json", "/composer.lock", "/package-lock.json",
        "/yarn.lock", "/gemfile.lock", "/pom.xml", "/build.gradle",
        "/docker-compose.yml", "/docker-compose.yaml", "/id_rsa",
    ),
    # 备份目录（文件名类由后缀正则与强特征负责，这里只收明确的备份目录）
    "backup": (
        "/backup", "/backups", "/bak", "/dump", "/dumps",
        "/db_backup", "/sql_backup", "/www_backup",
    ),
    # 框架漏洞探针、调试页、接口文档（Spring / Shiro / Swagger / ThinkPHP）
    "probe": (
        "/actuator", "/heapdump", "/threaddump", "/jolokia", "/trace",
        "/env", "/mappings", "/beans", "/configprops", "/autoconfig",
        "/loggers", "/httptrace", "/auditevents",
        "/shiro", "/rememberme", "/jmx-console", "/web-console",
        "/invoker", "/struts", "/struts2", "/public/index.php", "/.url",
        "/api-docs", "/v2/api-docs", "/v3/api-docs", "/swagger",
        "/swagger-ui.html", "/swagger-resources", "/swagger.json",
        "/openapi.json", "/doc.html", "/knife4j",
        "/phpinfo", "/phpinfo.php", "/php_info.php", "/info.php",
        "/test", "/test.php", "/debug", "/debug.php",
        "/status", "/status.php", "/server-status", "/server-info",
        "/trace.axd", "/elmah.axd",
    ),
    # 监控 / 运维平台（真正运维只会开自己那一个，不会挨个点）
    "ops": (
        "/zabbix", "/nagios", "/icinga", "/centreon", "/munin", "/cacti",
        "/prometheus", "/grafana", "/kibana", "/elasticsearch", "/logstash",
        "/graylog", "/netdata", "/consul", "/jaeger", "/skywalking",
        "/druid", "/monitor", "/monitoring", "/phpldapadmin",
    ),
    # WebShell / 一句话（文件名本身就是特征）
    "script": (
        "/shell.php", "/cmd.php", "/eval.php", "/exec.php", "/backdoor.php",
        "/webshell.php", "/spy.php", "/phpspy.php", "/c99.php", "/r57.php",
        "/wso.php", "/b374k.php",
    ),
    # CMS 固定路径
    "cms": (
        "/wp-content", "/wp-includes", "/wp-json", "/xmlrpc.php", "/wp-cron.php",
        "/wp-config.php", "/uc_server", "/ucenter", "/phpcms", "/ecshop",
        "/shopex", "/kindeditor", "/fckeditor", "/ueditor", "/joomla",
        "/magento", "/discuz", "/supe", "/siteserver",
    ),
}

# 个别路径只应匹配「入口本身」，不覆盖子路径：默认前缀匹配会把挂在同一前缀下
# 的整站业务 API 全吞进类别。典型是零信任控制台自己的 ``/console/console/v2/...``
# 接口——未认证时前端会并发拉十几个，若 ``/console`` 按前缀命中 admin 类，就会把
# 控制台正常加载误判成「后台探测目录爆破」。这类路径放这里，只认精确相等
# （``/console``、``/console/``、``/console?x=1`` 仍算 admin，``/console/xxx`` 不算）。
# 刻意不收 ``/admin``、``/manage``、``/dashboard`` 等：扫描器字典就是拿这些前缀
# 拼子路径（/admin/login、/admin/index.php）探测的，收窄会漏掉真实后台爆破。
EXACT_ONLY_PATHS: frozenset[str] = frozenset({"/console"})

# ---------------------------------------------------------------- 规则库（正则族）
# 带变量的路径、后缀特征放这里：``(类别, 正则)``，正则在归一化路径上 search。
REGEX_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # 数据库面板：adminer-4.8.1.php / adminer.php 这类带版本的文件名
    ("db", re.compile(
        r"^/(phpmyadmin|phpadmin|pma|myadmin|adminer|mysql|mysqladmin|mariadb|"
        r"phppgadmin|phpsqladmin|pgadmin|dbadmin|sqladmin|sqlbuddy|dbconsole)"
        r"([-/]|\.php|$)", re.I)),
    # .env 家族：.env / .env.local / .env.prod / .env.production
    ("config", re.compile(r"^/\.env(\.[a-z0-9_-]+)*$", re.I)),
    # Spring Boot 多环境配置
    ("config", re.compile(r"^/application(-[a-z0-9]+)?\.(yml|yaml|properties)$", re.I)),
    # 备份 / 导出文件后缀（.sql / .bak / .old…）：这类后缀几乎不可能是正常页面
    ("backup", re.compile(r"\.(bak|old|orig|save|swp|swo|bk|dump|sql)$", re.I)),
    # 压缩包只有在「备份目录」或「整站名」下才算泄露——/download/report.zip
    # 是正常业务下载，不能因为后缀是 zip 就归进备份探测
    ("backup", re.compile(
        r"/(backup|backups|bak|dump|dumps|db_backup|sql_backup|www_backup)"
        r"/.*\.(zip|rar|7z|tar|tgz|gz)$", re.I)),
    ("backup", re.compile(
        r"^/(www|web|wwwroot|website|site|htdocs|public_html|backup|bak|db|database|"
        r"dump|data|sql|src|code)\.(zip|rar|7z|tar|tgz|gz)$", re.I)),
    # 一句话 WebShell 的短文件名
    ("script", re.compile(r"^/(1|2|3|x|xx|abc|test2|qq|id)\.php$", re.I)),
)

# ---------------------------------------------------------------- 强特征（单条即判）
# 只收「配置文件本体 + 整站备份包 + 版本库元数据」：正常业务几乎不可能请求，
# 而 /phpinfo.php、/admin 这类有真实访问的探测页刻意不收。
STRONG_PATHS: tuple[str, ...] = (
    "/.git", "/.git/config", "/.git/head", "/.git/index",
    "/.git/description", "/.git/packed-refs", "/.git/logs/head",
    "/.svn", "/.svn/entries", "/.svn/wc.db",
    "/.hg", "/.hg/hgrc",
    "/.ds_store", "/.htpasswd", "/.npmrc", "/.dockercfg",
    "/web.config", "/web-inf/web.xml", "/meta-inf/context.xml",
)

# ---------------------------------------------- WebShell 文件名（单条即判，独立规则）
# 与上面的 STRONG_PATHS 分开：这里是「后门本体」，不是「配置泄露」。单独成规则是
# 因为两者的处置含义不同——.env 泄露要找开发改配置，shell.php 可能意味着这台机器
# 已经被拿下过，要按入侵事件查。
#
# 为什么不合并进 ``script`` 类别：那只是「多向量扫描」的一个类别，单条 `/shell.php`
# 凑不够类别数，等于看见了也不报警。而 webshell 文件名本身几乎没有正常业务解释。
#
# 精度怎么守：**名 + 后缀**双条件，且分两档——
# - 特征名（shell / cmd / eval / c99 …）任意目录都算，因为业务不会把页面叫 eval.php；
# - 极短泛名（1.php / x.php …）只算站点根，``/upload/1.php`` 可能是正常上传产物。
# 刻意不收的「看着像后门、其实是业务」的名字：``conn.php``（数据库连接）、
# ``upfile.php`` / ``upload.php``（上传处理器）、``system.php``（部分 CMS 的系统设置页）
# ——单条即判的规则里，这类名字一个就够毁掉整条规则的可用性。
WEBSHELL_EXTS: frozenset[str] = frozenset({
    "php", "php3", "php4", "php5", "phtml", "pht",
    "jsp", "jspx", "jspf", "asp", "aspx", "ashx", "asa", "cer",
})

WEBSHELL_NAMES: frozenset[str] = frozenset({
    # 国际通用家族
    "c99", "r57", "b374k", "wso", "wso2", "1ndex", "priv8", "bypass",
    # 一句话 / 小马
    "shell", "cmd", "eval", "exec", "assert", "passthru",
    "spy", "phpspy", "webshell", "web_shell", "backdoor", "hack", "hacker",
    "xiaoma", "dama",
})

WEBSHELL_ROOT_NAMES: frozenset[str] = frozenset({
    "1", "2", "3", "4", "5", "x", "xx", "xxx", "abc", "id", "qq", "test2",
})

STRONG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/\.env(\.[a-z0-9_-]+)*$", re.I),
    re.compile(r"^/(www|web|wwwroot|website|site|htdocs|public_html|backup|bak|db|"
               r"database|dump|data|sql|src|code)\.(zip|rar|7z|tar|tar\.gz|tgz|sql|bak|dump)$",
               re.I),
    # 配置文件带备份后缀：config.php.bak / application-prod.yml.old / robots.txt.bak
    re.compile(r"^/(config\.php|config\.inc\.php|config\.json|config\.ini|db\.php|"
               r"db_config\.php|database\.php|web\.config|settings\.py|robots\.txt)"
               r"\.(bak|old|orig|save|swp|swo|txt|zip|rar|tar|gz)$", re.I),
    re.compile(r"^/application(-[a-z0-9]+)?\.(yml|yaml|properties)\."
               r"(bak|old|orig|save|swp|swo)$", re.I),
    re.compile(r"^/web-inf/web\.xml\.(bak|old|orig|save|swp|swo|txt)$", re.I),
)

# 强特征（query 段）：路径本身正常，参数里带着 PHP 命名空间或命令拼接。
# 例：``/index.php?s=/index/\think\app/invokefunction&function=call_user_func``
# 注意：正则作用在 ``query_of()`` 的结果上（已无开头的 ``?``），所以首个参数
# 用 ``^`` 匹配，后续参数用 ``[&]``——只写 ``[?&]`` 会漏掉第一个参数。
STRONG_QUERY: tuple[re.Pattern[str], ...] = (
    re.compile(r"\\think\\|invokefunction|call_user_func|phpinfo\(|base64_decode\(", re.I),
    re.compile(r"(?:^|[&])(cmd|exec|command|eval|system|passthru|assert|shell)="
               r"[^&]*(?:[;|`]|\$\(|\.\./|\\|/etc/|/bin/)", re.I),
    re.compile(r"(?:^|[&])(file|path|page|include|template)=(?:\.\./|/etc/|/proc/|php:|"
               r"file:|\.\.%2f)", re.I),
)

# query 段弱特征：只加类别，不单独判定（ThinkPHP 路由参数、LFI 风格参数）
QUERY_PROBES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("probe", re.compile(r"(?:^|[&])s=/", re.I)),
    ("probe", re.compile(r"(?:^|[&])(file|path|page|include|template)="
                         r"(?:\.\./|/etc/|/proc/|php:|file:|\.\.%2f)", re.I)),
)

# 数据库面板产品族：同一产品的不同子路径算一族（/phpmyadmin 与 /phpmyadmin/sql.php
# 不是两种工具）。判定「探测多个不同面板」要按族算，不能按路径数算。
_DB_FAMILY: dict[str, str] = {
    "phpmyadmin": "phpmyadmin", "phpadmin": "phpmyadmin", "pma": "phpmyadmin",
    "myadmin": "phpmyadmin",
    "adminer": "adminer",
    "mysql": "mysql", "mysqladmin": "mysql", "mariadb": "mysql",
    "phppgadmin": "postgres", "phpsqladmin": "postgres", "pgadmin": "postgres",
    "dbadmin": "generic", "sqladmin": "generic", "sqlbuddy": "generic",
    "dbconsole": "generic",
}


def _build_index() -> dict[str, frozenset[str]]:
    index: dict[str, set[str]] = {}
    for category, paths in PATH_RULES.items():
        for path in paths:
            index.setdefault(path, set()).add(category)
    return {path: frozenset(categories) for path, categories in index.items()}


_INDEX = _build_index()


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


def query_of(url: str) -> str:
    """取 query 段（小写、截断）。路径归一化会丢掉它，但 RCE 探针全在参数里。"""
    raw = str(url or "")
    if "?" not in raw:
        return ""
    query = raw.split("?", 1)[1].split("#", 1)[0]
    return query[:512].lower()


def _lookup(path: str) -> set[str]:
    """完全匹配 + 逐段前缀匹配（一次字典查找一个层级，不做全量遍历）。

    ``EXACT_ONLY_PATHS`` 中的路径只参与完全匹配，前缀遍历时跳过。
    """
    categories: set[str] = set()
    hit = _INDEX.get(path)
    if hit:
        categories.update(hit)
    start = 1
    while True:
        cut = path.find("/", start)
        if cut == -1:
            break
        key = path[:cut]
        if key not in EXACT_ONLY_PATHS:
            hit = _INDEX.get(key)
            if hit:
                categories.update(hit)
        start = cut + 1
    return categories


def classify(path: str) -> set[str]:
    """返回该路径命中的探测器类别集合；未命中返回空集。"""
    if not path:
        return set()
    categories = _lookup(path)
    for category, pattern in REGEX_RULES:
        if pattern.search(path):
            categories.add(category)
    return categories


def classify_query(url: str) -> set[str]:
    """query 段携带的类别（路径正常、参数可疑）。"""
    query = query_of(url)
    if not query:
        return set()
    return {category for category, pattern in QUERY_PROBES if pattern.search(query)}


def classify_url(url: str) -> set[str]:
    """路径 + query 的合并归类。"""
    return classify(normalize_path(url)) | classify_query(url)


def db_panel_of(path: str) -> str:
    """数据库管理面板的产品族；不是数据库面板返回空串。

    按族而不是按路径算：``/phpmyadmin`` 与 ``/phpmyadmin/sql.php`` 是一次正常
    使用，只有「一次出现多个不同产品」才是扫描。
    """
    if not path:
        return ""
    for category, pattern in REGEX_RULES:
        if category != "db":
            continue
        found = pattern.search(path)
        if found:
            return _DB_FAMILY.get(found.group(1).lower(), "generic")
    return ""


def is_strong(path: str, url: str = "") -> bool:
    """是否命中「正常业务不可能访问」的强特征路径（判定见模块说明）。"""
    return bool(strong_path(path, url))


def strong_path(path: str, url: str = "") -> str:
    """命中强特征时返回证据串（路径，或 ``路径?参数``），否则返回空串。

    参数里带 ``\\think\\``、``call_user_func`` 这类 PHP 命名空间/函数名的，
    路径看上去完全正常（``/index.php``），证据必须带上 query 才能让人看懂。
    """
    if not path:
        return ""
    if path in STRONG_PATHS or any(p.match(path) for p in STRONG_PATTERNS):
        return path
    query = query_of(url)
    if query and any(p.search(query) for p in STRONG_QUERY):
        return f"{path}?{query[:48]}"
    return ""


def webshell_of(path: str) -> str:
    """命中已知 WebShell 文件名时返回该文件名（作证据），否则返回空串。

    只看**文件名 + 后缀**，不看参数：``/shell.php`` 与 ``/shell.php?cmd=id`` 是
    同一个后门，参数在 WAF 上本来就取不到（``r_url`` 只有路径）。

    两档精度：
    - 特征名（``shell`` / ``eval`` / ``c99`` …）任意目录都算——业务不会把页面叫
      ``eval.php``，上传目录里出现 ``shell.php`` 更不是巧合；
    - 极短泛名（``1.php`` / ``x.php`` …）只算**站点根**，``/upload/1.php`` 可能是
      正常上传产物，算进来会让所有带上传功能的业务站被误判。
    """
    norm = normalize_path(path)
    if not norm or "." not in norm:
        return ""
    stem, _, ext = norm.rpartition(".")
    ext = ext.lower()
    if ext not in WEBSHELL_EXTS:
        return ""
    name = stem.rsplit("/", 1)[-1]
    if name in WEBSHELL_NAMES:
        return f"{name}.{ext}"
    if norm.count("/") == 1 and name in WEBSHELL_ROOT_NAMES:
        return f"{name}.{ext}"
    return ""


def payload(paths: list[str], limit: int = 5) -> dict[str, object]:
    """给理由/详情用的归类快照：类别、各路径归属、是否含强特征。"""
    rows: list[dict[str, object]] = []
    seen: set[str] = set()
    for item in paths:
        if not item:
            continue
        path = normalize_path(item)
        if path in seen:
            continue
        seen.add(path)
        categories = classify_url(item)
        if not categories:
            continue
        rows.append({
            "path": path,
            "categories": sorted(categories),
            "db_panel": db_panel_of(path),
            "strong": is_strong(path, item),
            "labels": [CATEGORY_LABELS[c] for c in sorted(categories)],
        })
        if len(rows) >= limit:
            break
    return {
        "categories": sorted({c for row in rows for c in row["categories"]}),  # type: ignore[union-attr]
        "paths": rows,
        "strong": any(row["strong"] for row in rows),
    }
