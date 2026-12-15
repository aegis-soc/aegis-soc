"""NemesIIS（CVE-2026-142748）巡检规则：WAF / IPS / 零信任三流的 URL 特征都能命中。

漏洞形状（2026-12 公开 PoC）：IIS + classic ASP.NET 未授权 RCE，一个 GET 即可。
利用请求的**路径**里同时出现：WinSxS 里的 ASP.NET Web Administration 载具页
（``netfx4-aspnet_webadmin``）、三点穿越（``.../``）、反斜杠穿越（``\\..\\``）、
VB 注入标记（``#ExternalSource`` / ``Shared Sub New``）或 U+2028 分隔符 / 弯引号。

这里锁三件事：
- 特征本身能认出来（含 URL 编码、双重编码）；
- 正常业务 URL 不会命中；
- 规则在告警类（WAF/IPS）**和访问类（零信任）**上都生效——访问类原本在
  URL 规则之前就 continue 了，不单独接线就永远扫不到。
"""
from __future__ import annotations

from app.database import utcnow
from app.services import patrol, url_exploit

# 接近公开 PoC 的真实形状：弯引号 + U+2028 换行 + Shared Sub New + 三点穿越
# + WinSxS 载具页（URL 编码后进日志）
EXPLOIT_URL = (
    "/%E2%80%9C%2C1)%E2%80%A8#If%20P%3D0%E2%80%A8End%20Sub%E2%80%A8"
    "Shared%20Sub%20New%E2%80%A8.../.../.../Windows/WinSxS/"
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3"
    "/default.aspx"
)


def _record(ip: str, *, stream: str = "WAF", action: str = "alert",
            url: str = "/index.aspx", query: str = "", severity: int = 3) -> dict:
    return {
        "_stream": stream,
        "src_ip": ip,
        "action": action,
        "severity": severity,
        "rule_name": "generic",
        "url": url,
        "uri_query": query,
    }


def test_scan_detects_exploit_shape_including_encoded():
    hits = url_exploit.scan(EXPLOIT_URL)
    labels = {h.label for h in hits}
    assert "winsxs_carrier" in labels
    assert "vb_injection" in labels
    assert "unicode_break" in labels
    assert "dot_traversal" in labels
    assert all(h.evidence for h in hits)


def test_scan_detects_backslash_traversal_in_query():
    """查询串走私 ``?\\..\\..``：拼接后 must 看得到，且要带 .aspx 载体。"""
    hits = url_exploit.scan(
        "/x86_netfx4-aspnet_webadmin_4.0.15912.0_none/default.aspx",
        query="\\..\\..\\..\\Windows\\WinSxS",
    )
    labels = {h.label for h in hits}
    assert "backslash_traversal" in labels
    assert "winsxs_carrier" in labels


def test_scan_ignores_normal_aspx_and_business_urls():
    assert url_exploit.scan("/default.aspx") == []
    assert url_exploit.scan("/oa/notice/detail.aspx?id=1") == []
    # 查询串里的省略号 / 中文引号是正常搜索内容，不能判成利用
    assert url_exploit.scan("/search.aspx?q=hello...world") == []
    assert url_exploit.scan("/search.aspx?q=%E2%80%9C%E4%BD%A0%E5%A5%BD%E2%80%9D") == []
    # 没有 .aspx 的请求不是这个漏洞
    assert url_exploit.scan("/api/.../.../list") == []


def test_rule_fires_on_waf_alert_record():
    candidates, _ = patrol.build_candidates([_record("45.33.70.7", url=EXPLOIT_URL)], utcnow())
    assert candidates, "NemesIIS 利用单条即判，必须进候选"
    counts = candidates[0].rule_counts
    # 计数值 = 命中的**特征种数**（与 web_attack_payload 同口径，按标签去重）
    assert counts.get("nemesiis_exploit") == len(url_exploit.scan(EXPLOIT_URL))
    assert candidates[0].weight >= 5
    evidence = next(r for r in candidates[0].rules_payload()
                    if r["key"] == "nemesiis_exploit")["evidence"]
    assert any("winsxs_carrier" in e for e in evidence)


def test_rule_fires_on_ips_alert_record():
    candidates, _ = patrol.build_candidates(
        [ _record("45.33.70.8", stream="IPS", action="observe", url=EXPLOIT_URL)], utcnow())
    assert candidates and "nemesiis_exploit" in candidates[0].rule_counts


def test_rule_fires_on_ztna_access_log():
    """零信任是访问类：主路径立刻 continue，不接线这条规则就永远扫不到。"""
    candidates, _ = patrol.build_candidates(
        [_record("45.33.70.9", stream="ZTNA", action="pass", url=EXPLOIT_URL)], utcnow())
    assert candidates, "访问类里的利用请求也要进候选（可封）"
    assert "nemesiis_exploit" in candidates[0].rule_counts
    assert "ZTNA" in candidates[0].streams


def test_normal_ztna_access_log_still_ignored():
    candidates, _ = patrol.build_candidates(
        [_record("45.33.70.10", stream="ZTNA", action="pass", url="/oa/index.aspx")], utcnow())
    assert candidates == []


def test_rule_meta_catalog_and_scope_cover_access_logs():
    catalog = patrol.rule_catalog()["ip"]
    rule = next(r for r in catalog if r["key"] == "nemesiis_exploit")
    assert rule["weight"] == 5
    assert rule["desc"] and rule["threshold"]
    assert "CVE-2026-142748" in rule["name"]
    assert "访问类" in rule["scope"]

    scan = patrol.empty_scan_stat()
    scan["with_url"] = 12
    scan["with_url_alert"] = 5
    rows = patrol.rule_scan_rows(scan, 0, {"nemesiis_exploit": 1}, {})
    row = next(r for r in rows if r["key"] == "nemesiis_exploit")
    # 扫描量取 with_url（含访问类），不是 with_url_alert
    assert row["scanned"] == 12
    assert row["hits"] == 1
