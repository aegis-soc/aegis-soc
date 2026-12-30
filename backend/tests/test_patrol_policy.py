"""巡检规则策略：每条规则独立开关 + 阈值可配（默认值与旧常量一致）。

用户诉求：慢速扫描（跨窗）误报多，希望能在界面关闭，同时所有规则阈值可自定义；
关闭 slow_scan 只停这一条，slow_bruteforce / persistent_source 照常生效。
"""
from __future__ import annotations

from datetime import timedelta

from app.database import SessionLocal, utcnow
from app.models import PatrolIpRound
from app.services import patrol, patrol_settings


def test_rule_policy_defaults_cover_all_rules_and_match_constants():
    assert set(patrol_settings.DEFAULT_THRESHOLDS) == (
        set(patrol.RULES) | set(patrol.ACCOUNT_RULES))
    for key, dims in patrol_settings.DEFAULT_THRESHOLDS.items():
        assert dims["enabled"] == 1, key
    # 默认值必须与判定常量一致（否则页面显示的门槛与实际判定两张皮）
    expect = {
        ("waf_reject", "hits"): patrol.WAF_REJECT_THRESHOLD,
        ("bruteforce_login", "hits"): patrol.BRUTE_LOGIN_THRESHOLD,
        ("high_freq", "hits"): patrol.HIGH_FREQ_THRESHOLD,
        ("multi_stream", "streams"): 2,
        ("scan_multi_vector", "categories"): patrol.SCAN_CATEGORIES_MIN,
        ("scan_dir_bruteforce", "paths"): patrol.SCAN_PATHS_MIN,
        ("scan_db_panel", "panels"): patrol.SCAN_DB_PANELS_MIN,
        ("auth_redirect_scan", "paths"): patrol.AUTH_REDIRECT_PATHS_MIN,
        ("slow_scan", "hits"): patrol.SLOW_SCAN_HITS,
        ("slow_scan", "rounds"): patrol.SLOW_SCAN_ROUNDS,
        ("slow_bruteforce", "rejects"): patrol.SLOW_BF_REJECTS_1H,
        ("persistent_source", "rounds"): patrol.PERSIST_ROUNDS,
        ("persistent_source", "hits"): patrol.PERSIST_HITS,
        ("ip_multi_account", "accounts"): patrol.IP_MULTI_ACCOUNT_THRESHOLD,
        ("credential_replay", "hits"): patrol.CREDENTIAL_REPLAY_HITS,
        ("credential_replay", "severity"): patrol.CREDENTIAL_SEVERITY,
        ("acct_multi_ip", "ips"): patrol.ACCT_MULTI_IP_THRESHOLD,
        ("acct_multi_ua", "uas"): patrol.ACCT_MULTI_UA_THRESHOLD,
        ("acct_auth_burst", "hits"): patrol.ACCT_AUTH_BURST_THRESHOLD,
        ("acct_cross_domain", "domains"): patrol.ACCT_CROSS_DOMAIN_THRESHOLD,
    }
    for (key, dim), value in expect.items():
        assert patrol_settings.DEFAULT_THRESHOLDS[key][dim] == value, (key, dim)
        assert patrol._rule_dim(key, dim) == value, (key, dim)


def test_rule_switch_and_threshold_control_high_freq(client):
    now = utcnow()
    items = [{"src_ip": "45.33.80.10", "_stream": "IPS", "action": "block",
              "severity": 3} for _ in range(55)]
    candidates, _ = patrol.build_candidates(items, now)
    assert "high_freq" in candidates[0].rule_counts

    # 关闭：同一批日志不再产生候选
    candidates, _ = patrol.build_candidates(
        items, now, thresholds={"high_freq": {"enabled": 0}})
    assert candidates == []
    # 阈值调高到 60：55 条不到门槛
    candidates, _ = patrol.build_candidates(
        items, now, thresholds={"high_freq": {"enabled": 1, "hits": 60}})
    assert candidates == []
    # 阈值调低到 40：命中且计数值照常保留
    candidates, _ = patrol.build_candidates(
        items, now, thresholds={"high_freq": {"enabled": 1, "hits": 40}})
    assert "high_freq" in candidates[0].rule_counts
    assert candidates[0].hits == 55


def test_account_rule_switch_and_threshold(client):
    now = utcnow()
    items = [{"src_ip": f"45.33.81.{i + 1}", "_stream": "ZTNA",
              "username": "alice"} for i in range(2)]
    # 默认阈值 3 个源 IP：2 个不达标
    assert patrol.build_account_findings(items, now)[0] == []
    findings, _ = patrol.build_account_findings(
        items, now, thresholds={"acct_multi_ip": {"enabled": 1, "ips": 2}})
    assert findings and findings[0].rule_counts["acct_multi_ip"] == 2
    # 关闭该条规则：阈值再低也不产出
    findings, _ = patrol.build_account_findings(
        items, now, thresholds={"acct_multi_ip": {"enabled": 0, "ips": 2}})
    assert findings == []


def test_cross_window_rules_are_independent(client):
    slow = patrol.HistoryStat(ip="45.33.82.1", hits_24h=300, rounds_24h=30)
    assert patrol.history_qualifies(slow)
    assert not patrol.history_qualifies(slow, {"slow_scan": {"enabled": 0}})

    # 关掉 slow_scan 后，慢速爆破仍独立生效
    bf = patrol.HistoryStat(ip="45.33.82.2", waf_1h=20)
    assert patrol.history_qualifies(bf, {"slow_scan": {"enabled": 0}})
    cand = patrol.Candidate(ip=bf.ip)
    patrol._apply_history_rules(cand, bf, {"slow_scan": {"enabled": 0}})
    assert set(cand.rule_counts) == {"slow_bruteforce"}

    # 同时达 slow_scan 与 persistent_source 的 IP：关 slow_scan 只留长驻
    both = patrol.HistoryStat(ip="45.33.82.3", hits_24h=250, rounds_24h=50)
    assert patrol.history_qualifies(both, {"slow_scan": {"enabled": 0}})
    cand = patrol.Candidate(ip=both.ip)
    patrol._apply_history_rules(cand, both, {"slow_scan": {"enabled": 0}})
    assert "persistent_source" in cand.rule_counts
    assert "slow_scan" not in cand.rule_counts

    # 阈值可调：120 条 / 30 轮默认两条跨窗都不达标，调低后按新值命中
    mild = patrol.HistoryStat(ip="45.33.82.4", hits_24h=120, rounds_24h=30)
    assert not patrol.history_qualifies(mild)
    assert patrol.history_qualifies(
        mild, {"slow_scan": {"enabled": 1, "hits": 100, "rounds": 25}})


def test_apply_history_respects_rule_switches(client):
    now = utcnow()
    slow_ip, bf_ip = "45.33.83.1", "45.33.83.2"
    with SessionLocal() as db:
        for i in range(25):
            end = now - timedelta(minutes=5 * i)
            db.add(PatrolIpRound(
                run_id=i + 1, ip_value=slow_ip,
                agg_start=end - timedelta(minutes=5), agg_end=end,
                hits=8, waf_rejects=0, brute_logins=0, streams="WAF",
                severity=4, first_seen=end, last_seen=end))
        for i in range(12):
            end = now - timedelta(minutes=5 * i)
            db.add(PatrolIpRound(
                run_id=100 + i + 1, ip_value=bf_ip,
                agg_start=end - timedelta(minutes=5), agg_end=end,
                hits=1, waf_rejects=2, brute_logins=0, streams="WAF",
                severity=4, first_seen=end, last_seen=end))
        db.commit()

        candidates, added = patrol.apply_history(db, [], now)
        assert added == 2                     # 各由一条跨窗规则补建
        slow = next(c for c in candidates if c.ip == slow_ip)
        assert "slow_scan" in slow.rule_counts
        assert next(c for c in candidates if c.ip == bf_ip).rule_counts.get(
            "slow_bruteforce") == 24

        # 关闭 slow_scan：slow_ip 不再补建，但只靠 slow_bruteforce 的 bf_ip 仍补建
        candidates, added = patrol.apply_history(
            db, [], now, thresholds={"slow_scan": {"enabled": 0}})
        assert added == 1
        assert [c.ip for c in candidates] == [bf_ip]
        assert "slow_bruteforce" in candidates[0].rule_counts
        assert "slow_scan" not in candidates[0].rule_counts


def test_rule_scan_rows_marks_disabled_rule():
    rows = {r["key"]: r for r in patrol.rule_scan_rows(
        patrol.empty_scan_stat(), 0, {}, {},
        thresholds={"slow_scan": {"enabled": 0}})}
    assert rows["slow_scan"]["disabled"] is True
    assert rows["slow_scan"]["enabled"] is False
    assert rows["slow_scan"]["short"] is False
    assert rows["slow_bruteforce"]["disabled"] is False
    assert rows["slow_bruteforce"]["enabled"] is True


def test_api_rule_policy_roundtrip_and_catalog(client, auth_headers):
    resp = client.put(
        "/api/v1/patrols/config", headers=auth_headers,
        json={"thresholds": {"slow_scan": {"enabled": 0, "hits": 300, "rounds": 30}}},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["thresholds"]["slow_scan"] == {
        "enabled": 0, "hits": 300, "rounds": 30}
    # 未提交的其它规则保持启用与默认阈值
    assert data["thresholds"]["slow_bruteforce"]["enabled"] == 1
    assert data["thresholds"]["slow_bruteforce"]["rejects"] == 15

    rules = client.get("/api/v1/patrols/rules", headers=auth_headers).json()["data"]
    slow = next(r for r in rules["ip"] if r["key"] == "slow_scan")
    assert slow["enabled"] is False
    assert "300" in slow["threshold"] and "30" in slow["threshold"]
    bf = next(r for r in rules["ip"] if r["key"] == "slow_bruteforce")
    assert bf["enabled"] is True

    # 只改另一条规则的单个维度：不能把 slow_scan 的停用/自定义阈值冲掉
    resp = client.put(
        "/api/v1/patrols/config", headers=auth_headers,
        json={"thresholds": {"persistent_source": {"rounds": 60}}},
    )
    data = resp.json()["data"]
    assert data["thresholds"]["slow_scan"] == {
        "enabled": 0, "hits": 300, "rounds": 30}
    assert data["thresholds"]["persistent_source"]["rounds"] == 60
    assert data["thresholds"]["persistent_source"]["hits"] == 100
