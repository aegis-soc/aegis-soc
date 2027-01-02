"""认证重定向扫描规则（auth_redirect_scan）：零信任认证前流 ZTNA-AUTH 的路径爆破。

业务背景：公网源 IP 未持有认证会话、不停访问零信任，网关对每个请求回 302
（l7_app_request_type=redirect_auth），URL 各不相同 = 路径爆破/扫描。现有 URL
规则都要求路径落入已知类别（.env / admin / 备份…），随机路径抓不到，所以补一条
只看「不同路径数」的规则：

- 同一公网源 IP 窗口内 redirect_auth 的不同 URL 路径 ≥ 6 即命中，不要求分类；
- 忽略任意目录下的 favicon.ico / robots.txt（如 /xx/favicon.ico）；**不排除**
  .js / .css / .png（AI 扫描器会扫 js）；
- 只统计告警类流（ZTNA-AUTH 配置为告警类），访问类（零信任主流）不参与。
"""
from __future__ import annotations

from app.database import utcnow
from app.services import patrol

IP = "45.33.21.61"


def _rec(url: str, ip: str = IP, *, stream: str = "ZTNA-AUTH",
         rtype: str = "redirect_auth", severity: int = 3, **extra) -> dict:
    rec = {"_stream": stream, "src_ip": ip, "url": url,
           "l7_app_request_type": rtype, "severity": severity}
    rec.update(extra)
    return rec


def _scan(items: list[dict], **kwargs):
    candidates, _ = patrol.build_candidates(items, utcnow(), **kwargs)
    return {c.ip: c for c in candidates}


def test_six_distinct_redirect_auth_paths_fires(client):
    """6 个不同随机路径（不落入已知分类）即命中，权重 4，证据列出去重路径。"""
    paths = [f"/x8f2k{i}" for i in range(6)]
    found = _scan([_rec(p) for p in paths])
    candidate = found[IP]
    assert candidate.rule_counts["auth_redirect_scan"] == 6
    rule = next(r for r in candidate.rules_payload()
                if r["key"] == "auth_redirect_scan")
    assert rule["weight"] == 4
    assert rule["count"] == 6
    # 证据最多列 3 条去重路径（与其它规则一致），都来自本次命中集合
    assert len(rule["evidence"]) == 3
    assert set(rule["evidence"]) <= set(paths)
    assert candidate.weight >= 4 * 6


def test_five_paths_is_below_threshold(client):
    assert _scan([_rec(f"/rand{i}") for i in range(5)]) == {}


def test_same_path_repeated_or_case_query_variants_count_once(client):
    """大小写 / query / 尾斜杠归一是同一路径；刷 50 次同一路径不算路径爆破。"""
    items = [
        _rec("/Admin/"), _rec("/admin?x=1"), _rec("/admin#top"),
        _rec("http://host/ADMIN/"),
    ]
    found = _scan(items)
    assert not any("auth_redirect_scan" in c.rule_counts for c in found.values())


def test_favicon_and_robots_are_ignored(client):
    """浏览器/爬虫自动请求的 favicon.ico、robots.txt 不能单独把路径数顶上去。"""
    items = [_rec("/favicon.ico") for _ in range(5)]
    items += [_rec("/robots.txt") for _ in range(5)]
    items += [_rec(f"/real{i}") for i in range(5)]
    found = _scan(items)
    assert not found or "auth_redirect_scan" not in found[IP].rule_counts


def test_nested_favicon_and_robots_are_ignored(client):
    """不限根目录：/xx/favicon.ico、/static/robots.txt 这类子路径同名文件同样忽略。"""
    items = [_rec(f"/app{i}/favicon.ico") for i in range(5)]
    items += [_rec(f"/static/robots.txt") for _ in range(5)]
    items += [_rec("/MAIN/favicon.ico?ver=2", rtype="redirect_auth")]
    items += [_rec(f"/real{i}") for i in range(5)]
    found = _scan(items)
    assert not found or "auth_redirect_scan" not in found[IP].rule_counts

    # 被忽略项不占不同路径数：6 条真实路径 + 多条子目录 favicon 仍只算 6
    paths = [f"/p{i}" for i in range(6)]
    items = [_rec(p) for p in paths] + [_rec(f"/widget{i}/favicon.ico") for i in range(5)]
    candidate = _scan(items)[IP]
    assert candidate.auth_redirect_paths == set(paths)
    assert candidate.rule_counts["auth_redirect_scan"] == 6


def test_noise_paths_excluded_from_other_url_rules_and_samples(client):
    """噪音路径不只从 auth_redirect_scan 去掉：其它 URL 规则计数/证据/样本也不含。"""
    paths = [f"/admin/panel{i}" for i in range(6)]
    items = ([_rec(p) for p in paths]
             + [_rec("/admin/favicon.ico"), _rec("/admin/robots.txt")])
    candidate = _scan(items)[IP]
    assert candidate.rule_counts["auth_redirect_scan"] == 6
    assert candidate.rule_counts["scan_dir_bruteforce"] == 6   # 不是 8
    assert candidate.auth_redirect_paths == set(paths)
    assert candidate.scan_paths == {"admin": set(paths)}
    assert candidate.scan_categories == {"admin"}
    for noise in ("/admin/favicon.ico", "/admin/robots.txt"):
        assert all(noise not in s for s in candidate.samples)
        for rule in candidate.rules_payload():
            assert all(noise not in e for e in rule["evidence"])


def test_js_css_png_are_counted(client):
    """AI 扫描器会主动扫 js 文件：.js / .css / .png 不能排除，仍计入不同路径。"""
    paths = ["/app.js", "/style.css", "/logo.png", "/main.js", "/x.css", "/y.png"]
    candidate = _scan([_rec(p) for p in paths])[IP]
    assert candidate.rule_counts["auth_redirect_scan"] == 6
    rule = next(r for r in candidate.rules_payload()
                if r["key"] == "auth_redirect_scan")
    assert len(rule["evidence"]) == 3
    assert set(rule["evidence"]) <= set(paths)
    assert any(e.endswith((".js", ".css", ".png")) for e in rule["evidence"])


def test_only_redirect_auth_request_type_triggers(client):
    """anonymous_access 或缺失 request_type 的日志不进入本规则。"""
    for rtype in ("anonymous_access", ""):
        items = [_rec(f"/anon{i}", rtype=rtype) for i in range(8)]
        found = _scan(items)
        assert not any("auth_redirect_scan" in c.rule_counts
                       for c in found.values())


def test_access_nature_stream_is_not_scanned(client):
    """零信任主流（访问类）里的 redirect_auth 不参与 IP 规则，不触发。"""
    items = [_rec(f"/x{i}", stream="ZTNA") for i in range(8)]
    assert _scan(items) == {}
    # 同一流显式标成访问类时也不触发
    items = [_rec(f"/x{i}", stream="ZTNA-AUTH") for i in range(8)]
    assert _scan(items, stream_nature={"ZTNA-AUTH": "access"}) == {}


def test_private_or_whitelisted_source_still_gated(client):
    """私网源 IP（未还原真实客户端）与白名单仍按既有闸门跳过。"""
    assert _scan([_rec(f"/y{i}", ip="10.32.1.9") for i in range(8)]) == {}
    assert _scan([_rec(f"/y{i}") for i in range(8)], ip_whitelist={IP}) == {}


def test_rule_catalog_exposes_meta_and_threshold(client):
    rule = next(r for r in patrol.rule_catalog()["ip"]
                if r["key"] == "auth_redirect_scan")
    assert rule["weight"] == 4
    assert rule["name"] == "认证重定向扫描"
    assert "6" in rule["threshold"]
    assert "redirect_auth" in rule["scope"]
    assert "favicon" in rule["desc"] and ".js" in rule["desc"]


def test_rule_scan_rows_use_auth_redirect_scope(client):
    scan = patrol.empty_scan_stat()
    scan["auth_redirect"] = 4
    rows = patrol.rule_scan_rows(scan, 0, {}, {})
    row = next(r for r in rows if r["key"] == "auth_redirect_scan")
    assert row["scanned"] == 4
    assert row["hits"] == 0
    assert row["floor"] == patrol.AUTH_REDIRECT_PATHS_MIN
    assert row["short"] is True            # 原料不足：扫到 4 < 门槛 6

    scan["auth_redirect"] = 12
    row = next(r for r in patrol.rule_scan_rows(
        scan, 0, {"auth_redirect_scan": 1}, {}) if r["key"] == "auth_redirect_scan")
    assert row["scanned"] == 12 and row["hits"] == 1 and row["short"] is False


def test_scan_stat_counts_redirect_auth_records_only(client):
    """扫描量自证：带 url 的非忽略 redirect_auth 告警条数；忽略项/匿名/访问类不混入。"""
    scan = patrol.empty_scan_stat()
    items = [_rec(f"/s{i}") for i in range(6)]
    items += [_rec("/favicon.ico"), _rec("/robots.txt")]
    items += [_rec("/xx/favicon.ico"), _rec("/static/robots.txt")]
    items += [_rec("/a1", rtype="anonymous_access")]
    items += [_rec("/z1", stream="ZTNA")]      # 访问类：既不计数也不进规则
    _scan(items, scan=scan)
    assert scan["auth_redirect"] == 6


def test_existing_url_rules_still_fire_alongside(client):
    """落进已知类别的 redirect_auth 路径同时命中既有目录爆破规则。"""
    paths = [f"/admin/panel{i}" for i in range(6)]
    candidate = _scan([_rec(p) for p in paths])[IP]
    assert candidate.rule_counts["scan_dir_bruteforce"] == 6
    assert candidate.rule_counts["auth_redirect_scan"] == 6


def test_console_api_paths_do_not_fire_dir_bruteforce(client):
    """回归 2027-01-02 告警：ZTNA_AUTH 11 个不同的 /console/console/v2/... 路径。

    认证重定向扫描只看路径多样性，照常命中；但这些路径是控制台自身接口，
    不应再被归进 admin 类，目录爆破必须消失。
    """
    prefix = "/console/console/v2/"
    paths = [f"{prefix}app/getapplistbycondition",
             f"{prefix}appparam/getappparamvaluebycodeext",
             f"{prefix}mobile/getoftenapp"] + [f"{prefix}mod{i}/list" for i in range(8)]
    candidate = _scan([_rec(p) for p in paths])[IP]
    assert candidate.rule_counts["auth_redirect_scan"] == 11
    assert "scan_dir_bruteforce" not in candidate.rule_counts
    assert "admin" not in candidate.scan_categories


# ---------------------------------------------------------------- 账号维度噪音路径
def _access(url: str, *, user: str = "emp-1", ip: str = IP,
            rtype: str = "redirect_auth", domain: str = "app.example.com") -> dict:
    return {"_stream": "ZTNA", "src_ip": ip, "username": user,
            "url": url, "l7_app_request_type": rtype,
            "dst_domain": domain, "severity": 2}


def test_account_auth_burst_ignores_favicon_and_robots(client):
    """同账号 58 次 redirect_auth 全是 /admin-app/favicon.ico 等噪音路径：不判认证爆发。"""
    now = utcnow()
    urls = ("/admin-app/favicon.ico",
            "https://app.example.com/Admin-App/favicon.ico?ver=2",
            "/admin-app/robots.txt")
    items = [_access(urls[i % len(urls)]) for i in range(58)]
    findings, stats = patrol.build_account_findings(items, now)
    assert findings == []
    assert stats["records"] == 58          # 访问类日志总数仍计
    assert stats["ignored_records"] == 58  # 但全部标为噪音，不计账号统计
    assert stats["accounts"] == 0

    # 真实 redirect_auth 照常计入：58 条噪音 + 12 条真实 = 12 次，不是 70 次
    mixed = items + [_access(f"/app/page{i}") for i in range(12)]
    findings, stats = patrol.build_account_findings(mixed, now)
    assert findings[0].rule_counts["acct_auth_burst"] == 12
    assert findings[0].hits == 12
    assert stats["ignored_records"] == 58


def test_ip_multi_account_ignores_noise_paths(client):
    """同出口 6 个账号各请求 favicon 不算撞库；5 个账号真实访问才算。"""
    noise = [_access("/admin-app/favicon.ico", user=f"u{i}", rtype="access")
             for i in range(6)]
    candidates, _ = patrol.build_candidates(noise, utcnow())
    assert candidates == []

    mixed = noise + [_access("/app/index", user=f"u{i}", rtype="access")
                     for i in range(5)]
    candidates, _ = patrol.build_candidates(mixed, utcnow())
    assert candidates[0].rule_counts["ip_multi_account"] == 5


# ---------------------------------------------------------------- 告警类认证重定向噪音
def test_ztna_auth_noise_redirect_not_counted_as_high_freq(client):
    """ZTNA-AUTH 配置为告警类：58 条 /admin-app/favicon.ico 自动 302 不触发高频/候选。

    修复前这些记录虽然忽略 URL 路径，但仍计入 candidate.hits，同 IP 顶到
    high_freq（≥50 条）就误报；现在整条不计频次、跨流、样本与跨窗留痕。
    """
    noise = [_rec("/admin-app/favicon.ico") for _ in range(58)]
    assert _scan(noise) == {}

    scan = patrol.empty_scan_stat()
    assert _scan(noise, scan=scan) == {}
    assert scan["records"] == 58
    assert scan["alert"] == 0 and scan["with_url"] == 0   # 不进高频/URL 规则原料
    assert scan["noise_redirect"] == 58                   # 单列供口径核对

    # 混入 6 条真实 redirect_auth 路径：只按这 6 条计认证重定向扫描，
    # hits 也只算 6 条（不是 64），样本/证据不含 favicon，也不触发 high_freq。
    real = [_rec(f"/x8f2k{i}") for i in range(6)]
    scan = patrol.empty_scan_stat()
    candidate = _scan(noise + real, scan=scan)[IP]
    assert candidate.rule_counts["auth_redirect_scan"] == 6
    assert candidate.hits == 6
    assert "high_freq" not in candidate.rule_counts
    assert candidate.auth_redirect_paths == {f"/x8f2k{i}" for i in range(6)}
    for rule in candidate.rules_payload():
        assert all("favicon" not in e for e in rule["evidence"])
    assert all("favicon" not in s for s in candidate.samples)
    assert scan["alert"] == 6 and scan["noise_redirect"] == 58 and scan["auth_redirect"] == 6


def test_ztna_auth_noise_redirect_with_attack_query_still_judged(client):
    """噪音路径上的攻击 query 仍单条即判：强特征照常成候选，但不计高频条数。"""
    items = [_rec("/admin-app/favicon.ico?s=/index/\\think\\app/invokefunction")
             for _ in range(58)]
    candidate = _scan(items)[IP]
    assert candidate.rule_counts["scan_sensitive_file"] == 1
    assert "high_freq" not in candidate.rule_counts
    assert candidate.hits == 0
    rule = next(r for r in candidate.rules_payload()
                if r["key"] == "scan_sensitive_file")
    assert any("favicon" in e for e in rule["evidence"])


def test_non_redirect_alert_on_favicon_still_counts(client):
    """WAF/IPS 对 favicon 的告警不是认证重定向噪音，照常计入高频。"""
    items = [{"_stream": "WAF", "src_ip": IP, "action": "block", "severity": 3,
              "url": "/admin/favicon.ico"} for _ in range(55)]
    candidate = _scan(items)[IP]
    assert candidate.hits == 55
    assert "high_freq" in candidate.rule_counts


def test_noise_redirect_detected_by_preauth_stream_when_rtype_missing(client):
    """日志没返回 request_type 列时，ztna+告警类认证前流仍按噪音重定向处理。"""
    items = [{"_stream": "ZTNA-AUTH", "src_ip": IP, "severity": 3,
              "url": "/admin-app/favicon.ico"} for _ in range(58)]
    # 未传 preauth_streams：缺列无法确认认证重定向，按普通告警算高频（旧行为）
    found = _scan(items)
    assert found[IP].rule_counts.get("high_freq") is not None

    scan = patrol.empty_scan_stat()
    found = _scan(items, scan=scan,
                  preauth_streams=patrol._preauth_stream_names([{
                      "name": "ZTNA-AUTH", "source_code": "ztna",
                      "log_nature": "alert"}]))
    assert found == {}
    assert scan["noise_redirect"] == 58 and scan["alert"] == 0
    # 名字/类型不匹配的普通告警流不受影响
    found = _scan(items, preauth_streams={"OTHER"})
    assert "high_freq" in found[IP].rule_counts


def test_multi_stream_only_counts_alert_streams(client):
    """同源访问类 ZTNA + 告警类 ZTNA-AUTH 不算跨流；要两条告警类流才算。"""
    # 访问类 ZTNA：同 IP 访问 5 个账号 → ip_multi_account，candidate.streams 会带入 ZTNA
    items = [_rec("/app/page", stream="ZTNA", rtype="access",
                  username=f"emp-{i}", severity=2) for i in range(5)]
    # 告警类 ZTNA-AUTH：6 个不同 redirect_auth 路径 → auth_redirect_scan
    items += [_rec(f"/scan{i}", stream="ZTNA-AUTH") for i in range(6)]
    natures = {"ZTNA": "access", "ZTNA-AUTH": "alert", "WAF": "alert"}
    cand = _scan(items, stream_nature=natures)[IP]
    assert cand.rule_counts["auth_redirect_scan"] == 6
    assert cand.streams == {"ZTNA", "ZTNA-AUTH"}     # 展示仍保留来源流
    assert cand.alert_streams == {"ZTNA-AUTH"}       # 跨流只认告警类流
    assert "multi_stream" not in cand.rule_counts

    # 加上 WAF 告警类日志后有两个独立告警类流，才命中跨流
    items.append(_rec("/waf/x", stream="WAF", rtype="", severity=3))
    cand = _scan(items, stream_nature=natures)[IP]
    assert cand.alert_streams == {"ZTNA-AUTH", "WAF"}
    assert "multi_stream" in cand.rule_counts
    rule = next(r for r in cand.rules_payload() if r["key"] == "multi_stream")
    # 证据按告警流逐行给出「流名 · URL 路径」，方便核对跨流是否靠谱
    assert rule["evidence"] == ["WAF · /waf/x", "ZTNA-AUTH · /scan0, /scan1"]


def test_multi_stream_evidence_shows_url_paths_per_stream(client):
    """跨流证据带上各流命中的 URL 路径：归一化去 query，访问类与噪音不计。"""
    natures = {"ZTNA": "access", "ZTNA-AUTH": "alert", "WAF": "alert"}
    items = [
        _rec("/Login/Page?token=secret", stream="WAF", rtype="", severity=3),
        _rec("/auth/verify?x=1", stream="WAF", rtype="", severity=3),
        _rec("/scan/10", stream="ZTNA-AUTH", rtype="redirect_auth"),
        _rec("/scan/11", stream="ZTNA-AUTH", rtype="redirect_auth"),
        # 访问类流即使同 IP 也不进跨流证据
        _rec("/app/home", stream="ZTNA", rtype="access", username="emp-1"),
        # 认证重定向噪音：不参与跨流，也不应出现在证据里
        _rec("/admin/favicon.ico", stream="ZTNA-AUTH", rtype="redirect_auth"),
    ]
    cand = _scan(items, stream_nature=natures)[IP]
    assert cand.alert_streams == {"WAF", "ZTNA-AUTH"}
    assert cand.alert_stream_urls == {
        "WAF": ["/login/page", "/auth/verify"],
        "ZTNA-AUTH": ["/scan/10", "/scan/11"],
    }
    rule = next(r for r in cand.rules_payload() if r["key"] == "multi_stream")
    assert rule["evidence"] == [
        "WAF · /login/page, /auth/verify",
        "ZTNA-AUTH · /scan/10, /scan/11",
    ]
    assert all("secret" not in line and "token" not in line
               for line in rule["evidence"])


def test_multi_stream_evidence_marks_stream_without_url(client):
    """某条告警流日志没带 URL 时，仍列出该流并标「无 URL」，不伪造路径。"""
    natures = {"ZTNA-AUTH": "alert", "WAF": "alert"}
    items = [
        {"_stream": "ZTNA-AUTH", "src_ip": IP, "severity": 3,
         "l7_app_request_type": "redirect_auth", "url": "/scan/1"},
        {"_stream": "WAF", "src_ip": IP, "severity": 3, "url": ""},
    ]
    cand = _scan(items, stream_nature=natures)[IP]
    rule = next(r for r in cand.rules_payload() if r["key"] == "multi_stream")
    assert rule["evidence"] == ["WAF · 无 URL", "ZTNA-AUTH · /scan/1"]
