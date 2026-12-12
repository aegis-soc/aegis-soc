"""「判断 URL」到底读哪几列：从设备列名 → 别名池 → 判定入参，逐段对齐。

写这组测试的直接原因：``query`` 这一列被默认写进了复核字段的请求清单，别名池
却把它排除在外（怕和巡检自己的检索参数同名）。于是 Graylog 把 ``query`` 列返回
了，载荷规则读到的却是空串——页面「试取」显示该列有值、规则毫无反应，属于最难
查的那一类静默失效（2026-12-13 用真实形状的记录复现）。

所以这里不只测「载荷能命中」，更要测**配置里请求的列名与判定读的列名是同一套**
——以后再加一个复核字段，漏接别名池会直接红。
"""
from __future__ import annotations

from app.database import utcnow
from app.services import patrol, patrol_settings


def _record(ip: str = "8.8.5.1", **fields) -> dict:
    base = {"_stream": "WAF", "src_ip": ip, "action": "block", "severity": 3,
            "rule_name": "generic"}
    base.update(fields)
    return base


def _build(records: list[dict]):
    candidates, _ = patrol.build_candidates(records, utcnow())
    return candidates


def _keys(candidates) -> set[str]:
    return {r["key"] for r in candidates[0].rules_payload()} if candidates else set()


def _rule(candidates, key: str) -> dict:
    return next(r for r in candidates[0].rules_payload() if r["key"] == key)


# --------------------------------------------------------------- 列名 → 角色
def test_url_role_reads_every_device_column():
    """URL 角色认得三家的列名：WAF r_url、零信任 request_uri、通用 uri / cs_uri_stem。"""
    for column in patrol.FIELD_ALIASES["url"]:
        rec = _record(**{column: "/item?id=1 union select 1,2"})
        assert "web_attack_payload" in _keys(_build([rec])), f"url 列 {column} 没被读到"


def test_query_role_reads_every_device_column():
    """查询串同理：载荷在参数里，列名对不上就等于没判。"""
    for column in patrol.FIELD_ALIASES["query"]:
        rec = _record(r_url="/api/item", **{column: "id=1 union select 1,2"})
        assert "web_attack_payload" in _keys(_build([rec])), f"query 列 {column} 没被读到"


def test_requested_columns_are_readable():
    """请求到的列名若恰好是平台角色名，别名池必须读得到它。

    这是本轮 bug 的通用护栏：``_request_fields`` 决定「向 Graylog 要什么」，
    ``FIELD_ALIASES`` 决定「拿到后读什么」，两边各写一份、漏一边就是白要。
    """
    unreadable = {}
    for stream in patrol_settings.DEFAULT_STREAMS:
        requested = set(patrol._request_fields(stream))
        missing = sorted(role for role in patrol.FIELD_ALIASES
                         if role in requested and role not in patrol.FIELD_ALIASES[role])
        if missing:
            unreadable[stream["name"]] = missing
    assert not unreadable, f"请求了角色名却没接别名：{unreadable}"


# --------------------------------------------------------------- 判定链路
def test_query_column_named_query_reaches_payload_rule():
    """列名就叫 ``query``（默认请求的那个）必须能判——这正是当时失效的形状。"""
    candidates = _build([_record(r_url="/api/item",
                                 query="id=1%27%20or%20%271%27%3D%271")])
    rule = _rule(candidates, "web_attack_payload")
    assert rule["count"] == 1
    assert any("tautology" in e for e in rule["evidence"])


def test_url_only_path_without_query_does_not_fire():
    """WAF 的 r_url 只有路径时，载荷规则不该命中（这条流没给参数列）。"""
    candidates = _build([_record(r_url="/cgi-bin/authLogin.cgi")])
    assert "web_attack_payload" not in _keys(candidates)


def test_param_probe_joins_query_for_scan_evidence():
    """路径正常、探针全在参数里：拼上 query 后既进类别、也留得下证据。

    ThinkPHP RCE 探针 ``?s=/index/\\think\\app`` 是最典型的例子——只看路径
    是 ``/index.php``，任何特征库都不会命中。
    """
    candidates = _build([_record(r_url="/index.php",
                                 query="s=/index/\\think\\app")])
    rule = _rule(candidates, "scan_sensitive_file")
    assert rule["evidence"] == ["/index.php?s=/index/\\think\\app"]


def test_payload_rule_skips_access_streams():
    """访问类流（零信任全量日志）不跑载荷判定：主体是账号，不是 IP。

    这里如实钉住边界——把零信任流当告警流判，会把办公出口 NAT 的整段
    历史都拖进候选。
    """
    rec = _record(stream="ZTNA", **{"session_id": "s1",
                                    "request_uri": "/s?q=1 union select 2"})
    rec["_stream"] = "ZTNA"
    candidates = _build([rec])
    assert "web_attack_payload" not in _keys(candidates)


# ------------------------------------------------- WebShell 文件名（webshell_access）
def test_webshell_filename_is_single_hit():
    """单条 ``/shell.php`` 就进候选——这是原先「看见了也不报」的缺口。"""
    candidates = _build([_record(r_url="/shell.php")])
    rule = _rule(candidates, "webshell_access")
    assert rule["count"] == 1
    assert rule["weight"] == 5
    assert rule["desc"] and rule["threshold"]
    assert rule["evidence"] == ["shell.php · /shell.php"]


def test_webshell_in_upload_dir_and_case_insensitive():
    """上传目录里的后门才是真场景；设备常把路径大小写混着记。"""
    candidates = _build([_record(r_url="/upload/2024/SHELL.PHP")])
    assert _rule(candidates, "webshell_access")["evidence"] == [
        "shell.php · /upload/2024/shell.php"]


def test_webshell_other_extensions():
    for path in ("/cmd.jsp", "/webshell.aspx", "/c99.php"):
        candidates = _build([_record(ip="8.8.7.9", r_url=path)])
        assert "webshell_access" in _keys(candidates), f"{path} 应命中"


def test_business_filenames_are_not_webshells():
    """``conn.php`` / ``upload.php`` / ``system.php`` 是正常业务文件名，一个都不能判。"""
    for path in ("/conn.php", "/upload.php", "/upfile.php", "/system.php",
                 "/test.php", "/shell.php.bak", "/index.php"):
        candidates = _build([_record(ip="8.8.7.8", r_url=path)])
        assert "webshell_access" not in _keys(candidates), f"{path} 不该判"


def test_short_shell_names_only_at_site_root():
    """``1.php`` 是经典后门名，但 ``/upload/1.php`` 可能是正常上传产物。"""
    assert "webshell_access" in _keys(_build([_record(ip="8.8.7.7", r_url="/1.php")]))
    assert "webshell_access" not in _keys(
        _build([_record(ip="8.8.7.6", r_url="/upload/1.php")]))


def test_webshell_rule_needs_no_query_column():
    """WAF 的 r_url 只有路径也要能判——这条规则不能依赖参数列。"""
    candidates = _build([_record(r_url="/hack.php")])
    assert "webshell_access" in _keys(candidates)
