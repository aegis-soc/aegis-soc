"""URL 扫描特征规则：按「形状」判，不按单条路径判。

误报边界是这组测试的重点：管理员点 /admin/login、运维看 /phpinfo.php 都是
正常操作；只有「跨多类且碰到配置/备份」「同类大量不同路径」「正常业务永不
访问的文件」三种形状才算扫描。另外，零信任等访问类日志里的 URL 是正常业务，
绝不能参与判定。
"""
from __future__ import annotations

from app.database import utcnow
from app.services import patrol, url_probe

IP = "45.33.20.71"
IP2 = "45.33.20.72"


def _rec(url: str, ip: str = IP, stream: str = "WAF", action: str = "block",
         severity: int = 3) -> dict:
    """构造一条告警类日志。action=block 确保不触发 ips_observed，规则只剩扫描。"""
    return {"src_ip": ip, "_stream": stream, "action": action,
            "severity": severity, "url": url}


def _scan(client, items: list[dict], **kwargs):
    candidates, _ = patrol.build_candidates(items, utcnow(), **kwargs)
    return {c.ip: c for c in candidates}


# ---------------------------------------------------------------- 归一化
def test_normalize_collapses_case_query_and_host(client):
    assert url_probe.normalize_path("http://h/Admin/?x=1#frag") == "/admin"
    assert url_probe.normalize_path("/a//b/") == "/a/b"
    assert url_probe.normalize_path("/") == "/"
    assert url_probe.normalize_path("") == ""


# ---------------------------------------------------------------- 不误报
def test_plain_admin_visit_is_not_a_scan(client):
    """管理员正常访问后台：只命中一个类别，不该进候选。"""
    found = _scan(client, [_rec("/admin/login")])
    assert found == {}


def test_ops_probe_without_sensitive_category_stays_clean(client):
    """运维排查：后台 + 脚本 + CMS 三类，但没有配置/备份类，仍不判扫描。"""
    items = [_rec("/admin/login"), _rec("/phpinfo.php"), _rec("/wp-content/uploads/")]
    assert _scan(client, items) == {}


# ---------------------------------------------------------------- 三种判据
def test_multi_vector_needs_three_categories_including_sensitive(client):
    """后台 + 脚本 + 配置：跨 3 类且含敏感类，判多向量扫描。"""
    items = [_rec("/admin/login"), _rec("/phpinfo.php"), _rec("/config.php")]
    candidate = _scan(client, items)[IP]
    assert candidate.rule_counts["scan_multi_vector"] == 3
    assert "scan_sensitive_file" not in candidate.rule_counts


def test_single_sensitive_file_is_enough(client):
    """正常业务不可能请求 .env，单条即判，不必等多样性。"""
    candidate = _scan(client, [_rec("/.env")])[IP]
    assert candidate.rule_counts["scan_sensitive_file"] == 1
    assert "/.env" in candidate.samples


def test_dir_bruteforce_counts_distinct_paths_in_one_category(client):
    """同类 6 个不同路径 = 目录爆破；人手不会点 6 个不同后台路径。"""
    items = [_rec(f"/admin/panel{i}") for i in range(6)]
    candidate = _scan(client, items)[IP]
    assert candidate.rule_counts["scan_dir_bruteforce"] == 6
    assert "scan_multi_vector" not in candidate.rule_counts   # 只有一类


def test_console_prefix_matches_entry_only_not_subpaths(client):
    """/console 只代表控制台入口本身：子路径是控制台自己的业务 API，不是后台探测。"""
    assert url_probe.classify("/console") == {"admin"}
    assert url_probe.classify_url("http://h/console/?x=1") == {"admin"}
    # 零信任控制台的接口挂在 /console/console/v2/... 下，不能再被算进 admin
    assert url_probe.classify("/console/console/v2/app/getapplistbycondition") == set()
    assert url_probe.classify("/console/login") == set()
    # 其它后台入口仍按目录前缀覆盖子路径（扫描器就是拼 /admin/login 这类子路径探测）
    assert url_probe.classify("/admin/panel0") == {"admin"}
    assert url_probe.classify("/manage/login") == {"admin"}
    assert url_probe.classify("/dashboard/home") == {"admin"}


def test_console_api_burst_is_not_dir_bruteforce(client):
    """回归 2027-01-02 告警：11 个不同的 /console/console/v2/... 路径曾被判目录爆破。"""
    prefix = "/console/console/v2/"
    paths = [f"{prefix}app/getapplistbycondition",
             f"{prefix}appparam/getappparamvaluebycodeext",
             f"{prefix}mobile/getoftenapp"] + [f"{prefix}mod{i}/list" for i in range(8)]
    assert len(set(paths)) == 11
    assert _scan(client, [_rec(p) for p in paths]) == {}


def test_repeated_same_path_is_not_bruteforce(client):
    """同一个路径刷 55 次：那是高频访问（high_freq），不是目录爆破。"""
    items = [_rec("/admin/login") for _ in range(55)]
    candidate = _scan(client, items)[IP]
    assert "high_freq" in candidate.rule_counts
    assert "scan_dir_bruteforce" not in candidate.rule_counts


def test_categories_do_not_leak_across_ips(client):
    """类别与路径按 IP 隔离：两台各自两类，不能拼成四类。"""
    items = [_rec("/admin/login"), _rec("/phpinfo.php"),
             _rec("/admin/login", ip=IP2), _rec("/phpinfo.php", ip=IP2)]
    assert _scan(client, items) == {}


# ---------------------------------------------------------------- 访问类不参与
def test_access_stream_url_is_never_judged(client):
    """零信任全量日志里的 URL 是真实业务访问，判扫描必然误报。"""
    items = [{"src_ip": IP, "_stream": "ZTNA", "url": "/.env", "username": "u1"}]
    candidates, _ = patrol.build_candidates(
        items, utcnow(), stream_nature={"ZTNA": "access"})
    assert candidates == []


def test_strong_match_is_case_insensitive_and_query_tolerant(client):
    candidate = _scan(client, [_rec("/.ENV?x=1")])[IP]
    assert candidate.rule_counts["scan_sensitive_file"] == 1


# ---------------------------------------------------------------- 规则库扩充
def test_dotenv_family_and_config_backup_suffix_are_strong(client):
    """规则库里的 .env.* 变体与 config.php.bak 都属于「正常业务永不访问」。"""
    candidate = _scan(client, [
        _rec("/.env.local"), _rec("/.env.prod"), _rec("/config.php.bak"),
        _rec("/WEB-INF/web.xml.bak"), _rec("/robots.txt.bak"),
    ])[IP]
    assert candidate.rule_counts["scan_sensitive_file"] == 5
    assert "/.env.prod" in candidate.samples


def test_thinkphp_rce_query_is_strong_but_plain_route_is_not(client):
    """路径都是 /index.php，只有参数里带命名空间才算强特征。"""
    rce = _scan(client, [_rec("/index.php?s=/index/\\think\\app/invokefunction")])[IP]
    assert rce.rule_counts["scan_sensitive_file"] == 1
    assert "think" in rce.samples[0]

    # 正常路由参数：只加 probe 类别，单条不足以成规则
    assert _scan(client, [_rec("/index.php?s=/api")]) == {}


def test_db_panel_sweep_is_detected_by_product_not_by_path(client):
    """扫描器挨个试数据库面板：按「产品族」算，不按路径数算。"""
    items = [_rec("/phpmyadmin"), _rec("/adminer.php"), _rec("/phpPgAdmin"), _rec("/mysql")]
    candidate = _scan(client, items)[IP]
    assert candidate.rule_counts["scan_db_panel"] == 4
    # 三类敏感目录都没碰到，多向量不成立；这条规则正是补这个空档
    assert "scan_multi_vector" not in candidate.rule_counts


def test_same_db_product_subpaths_are_one_family(client):
    """/phpmyadmin 与 /phpmyadmin/sql.php 是一次正常使用，不是两种工具。"""
    items = [_rec("/phpmyadmin"), _rec("/phpmyadmin/sql.php"), _rec("/pma"),
             _rec("/myadmin")]
    assert _scan(client, items) == {}


def test_monitoring_panels_are_one_category_and_do_not_cross_threshold(client):
    """值班同时开 Grafana + Kibana + Zabbix 是一个类别三个路径，不该判扫描。"""
    items = [_rec("/grafana"), _rec("/kibana"), _rec("/zabbix")]
    assert _scan(client, items) == {}


def test_several_ops_panels_is_dir_bruteforce(client):
    """真的挨个点 6 个监控面板，才是目录爆破形状。"""
    items = [_rec(f"/{p}") for p in
             ("zabbix", "nagios", "grafana", "kibana", "prometheus", "netdata")]
    candidate = _scan(client, items)[IP]
    assert candidate.rule_counts["scan_dir_bruteforce"] == 6


def test_db_admin_probe_without_sensitive_stays_clean(client):
    """保守边界：三个类别但都不碰配置/备份，仍不判（宁可漏，不误封）。"""
    items = [_rec("/phpmyadmin"), _rec("/admin/login"), _rec("/swagger")]
    assert _scan(client, items) == {}


def test_normal_api_and_zip_download_are_not_scans(client):
    """/api/v1/users 与 /download/report.zip 是正常业务，不能因路径外形被归类。"""
    assert _scan(client, [_rec("/api/v1/users")]) == {}
    assert _scan(client, [_rec("/download/report.zip")]) == {}
    assert _scan(client, [_rec("/robots.txt")]) == {}


def test_nested_favicon_and_robots_are_ignored_by_scan_rules(client):
    """任意目录的 favicon.ico / robots.txt 是噪音路径：不归类、不计目录爆破/样本。"""
    items = [_rec("/admin/panel0"), _rec("/admin/panel1"), _rec("/admin/panel2"),
             _rec("/admin/panel3"), _rec("/admin/panel4"), _rec("/admin/panel5"),
             _rec("/admin/favicon.ico"), _rec("/admin/robots.txt")]
    candidate = _scan(client, items)[IP]
    assert candidate.rule_counts["scan_dir_bruteforce"] == 6   # 噪音两条不计
    assert candidate.scan_paths == {"admin": {
        f"/admin/panel{i}" for i in range(6)}}
    for noise in ("/admin/favicon.ico", "/admin/robots.txt"):
        assert all(noise not in s for s in candidate.samples)
    # 只有噪音路径时根本不进候选
    assert _scan(client, [_rec("/admin/favicon.ico"), _rec("/admin/robots.txt")]) == {}


def test_noise_path_with_attack_query_is_still_judged(client):
    """favicon.ico / robots.txt 只是路径噪音：query 里的强特征仍单条即判。"""
    candidate = _scan(client, [
        _rec("/favicon.ico?s=/index/\\think\\app/invokefunction")])[IP]
    assert candidate.rule_counts["scan_sensitive_file"] == 1
    assert any("favicon.ico" in e for e in
               next(r for r in candidate.rules_payload()
                    if r["key"] == "scan_sensitive_file")["evidence"])

