"""日志巡检 P0 测试：字段归一、L1 规则、闸门预判、窗口游标与降级。

重点验证两件事：
1. **dry-run 真的什么都不写**——不产生 IOC、不产生设备任务；
2. **MCP 故障不会中断**——降级成 failed 的批次，而不是抛异常或误封。
"""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from app.database import SessionLocal, utcnow
from app.models import DeviceTask, IocIndicator, IpWhitelist, PatrolCandidate, PatrolRun
from app.services import patrol
from app.services.mcp_client import McpError


class FakeClient:
    """伪 MCP 客户端：按 stream_id 返回预置日志，或模拟连接失败。"""

    def __init__(self, payloads: dict[str, list[dict]] | None = None, error: str | None = None):
        self.payloads = payloads or {}
        self.error = error
        self.calls: list[tuple[str, dict]] = []

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        self.calls.append((name, arguments or {}))
        if self.error:
            raise McpError(self.error)
        stream = str((arguments or {}).get("stream_id") or "")
        return {"messages": self.payloads.get(stream, [])}


def patch_settings(monkeypatch, **overrides):
    base = {
        "patrol_mcp_url": "http://mcp.test/mcp",
        "patrol_mcp_token": "test-token",
        "patrol_enabled": True,
        "patrol_mode": "dry-run",
        "patrol_interval_seconds": 300,
        "patrol_overlap_seconds": 60,
        "patrol_max_records": 500,
        "patrol_repeat_hours": 24,
        "patrol_mcp_tool": "search_messages",
    }
    base.update(overrides)
    monkeypatch.setattr(patrol, "settings", replace(patrol.settings, **base))


def graylog_message(msg_id: str, ip: str, *, action: str = "alert", severity: int = 4,
                    rule: str = "sql-injection", timestamp: str | None = None,
                    extra: dict | None = None) -> dict:
    fields = {"src_ip": ip, "action": action, "severity": severity, "rule_name": rule}
    fields.update(extra or {})
    return {
        "message": {
            "_id": msg_id,
            "timestamp": timestamp or utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "source": ip,
            "message": f"{rule} from {ip}",
            "fields": fields,
        }
    }


THREE_STREAMS = (
    '[{"name": "IPS", "label": "IPS", "stream_id": "ips-1", "query": ""},'
    ' {"name": "WAF", "label": "WAF", "stream_id": "waf-1", "query": ""},'
    ' {"name": "ZTNA", "label": "ZTNA", "stream_id": "ztna-1", "query": ""}]'
)


def test_extract_records_handles_common_shapes():
    plain = [{"_id": "1", "message": "x"}]
    assert len(patrol.extract_records(plain)) == 1
    nested = {"messages": {"messages": [{"_id": "2"}]}}
    assert patrol.extract_records(nested)[0]["_id"] == "2"
    wrapped = {"data": {"records": [{"_id": "3"}]}}
    assert patrol.extract_records(wrapped)[0]["_id"] == "3"


def test_extract_records_keeps_flat_message_text():
    """扁平记录里的 message 是原始报文正文（不是 Graylog 包装壳），不能拍平丢掉：
    凭据盗用 AI 复核的脱敏样本取自 message 列，丢了就永远「没有带报文样本」。"""
    plain = [{"_id": "1", "message": "GET /a?token=abc HTTP/1.1",
              "authorization": "Bearer x"}]
    rec = patrol.extract_records(plain)[0]
    assert rec["message"] == "GET /a?token=abc HTTP/1.1"
    assert rec["authorization"] == "Bearer x"
    # 包装壳形状（message 是 dict）仍按原样拍平，内层正文保留
    wrapped = {"messages": [{"_id": "2", "message": {"message": "raw", "src_ip": "1.1.1.1"}}]}
    rec2 = patrol.extract_records(wrapped)[0]
    assert rec2["message"] == "raw" and rec2["src_ip"] == "1.1.1.1" and rec2["_id"] == "2"


@pytest.mark.parametrize("value,expected", [
    ("block", "block"), ("阻断", "block"), ("Drop", "block"),
    ("banned", "ban"), ("blacklist", "ban"),
    ("reject", "reject"), ("REJECT", "reject"),
    ("permit", "pass"), ("allow", "pass"), ("放行", "pass"),
    ("audit", "audit"),
    ("alert", "observe"), ("pass", "pass"), ("仅记录", "observe"),
    ("", "unknown"), ("weird", "unknown"),
])
def test_classify_action(value, expected):
    assert patrol.classify_action(value) == expected


def test_normalize_action_value_mapping_priority():
    """厂商数字枚举必须走 value_mapping；映射优先于关键词启发。"""
    nsfocus = {"1": "observe", "3": "block", "6": "audit", "8": "ban"}
    assert patrol.normalize_action("1", nsfocus) == "observe"
    assert patrol.normalize_action("3", nsfocus) == "block"
    assert patrol.normalize_action("8", nsfocus) == "ban"
    assert patrol.normalize_action("permit", {"permit": "observe"}) == "observe"
    # 未命中映射走启发兜底
    assert patrol.normalize_action("blocked", nsfocus) == "block"
    # 映射值不在标准词表也原样返回（规则判定自然落空，不悄悄改语义）
    assert patrol.normalize_action("9", nsfocus) == "unknown"


@pytest.mark.parametrize("value,expected", [
    ("4", 4), ("9", 5), ("high", 4), ("critical", 5), ("中", 3), ("", 0),
])
def test_parse_severity(value, expected):
    assert patrol.parse_severity(value) == expected


def test_l1_rules_and_internal_ips_ignored():
    now = utcnow()
    # WAF「放行/仅记录」按多点/高频口径判：单条不算，这里凑够 8 条（同窗高频）
    items = [
        patrol._flatten(graylog_message(f"m{i}", "45.33.20.10", action="pass",
                                        extra={"dst_port": str(8000 + i)}))
        for i in range(7)
    ]
    items.append(patrol._flatten(graylog_message("m8", "45.33.20.10", action="log",
                                                 extra={"tags": ["threat_intel"]})))
    # 内网地址不允许封禁，只计数不进候选
    items.append(patrol._flatten(graylog_message("m9", "10.1.1.5", action="pass")))
    for item in items:
        item.setdefault("_stream", "WAF")
    # 私网源不再计入"非公网噪声"，改由 proxy_unresolved 单列（C 方案降级分支）
    proxy_stats = {"count": 0, "ips": {}}
    candidates, ignored = patrol.build_candidates(items, now, proxy_stats=proxy_stats)
    assert ignored == 0
    assert proxy_stats["count"] == 1
    assert "10.1.1.5" in proxy_stats["ips"]
    assert len(candidates) == 1
    top = candidates[0]
    assert top.ip == "45.33.20.10"
    assert top.hits == 8
    assert top.rule_counts["waf_observed"] == 8
    assert top.rule_counts["intel_hit"] == 1
    assert top.rule_counts["intel_hit"] == 1


def test_access_stream_never_counts_ip_volume():
    """零信任是全量访问日志：同一 IP 同一账号刷 60 条也不该进 IP 候选。

    对照告警类：WAF 60 条每条都是一次已判定事件，high_freq 才是有效信号。
    """
    now = utcnow()
    items = [_zt("45.33.20.20", user="emp-1", i=i) for i in range(60)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates == []

    waf = [_waf("45.33.20.21", action="permit", i=i) for i in range(60)]
    candidates, _ = patrol.build_candidates(waf, now)
    assert candidates[0].rule_counts["high_freq"] == 1
    assert candidates[0].hits == 60




def _waf(ip, action="reject", url="/api/x", extra=None, i=0):
    item = patrol._flatten(graylog_message(f"w{i}", ip, action=action,
                                           extra={"r_url": url, **(extra or {})}))
    item.setdefault("_stream", "WAF")
    return item


def _zt(ip, rtype="anonymous_access", domain="h1.example.com", url="/a/b", i=0,
        user="", ua=""):
    extra = {"l7_app_request_type": rtype, "dst_domain": domain, "request_uri": url}
    if user:
        extra["username"] = user
    if ua:
        extra["ua_raw"] = ua
    item = patrol._flatten(graylog_message(f"t{i}", ip, action="pass", extra=extra))
    item.setdefault("_stream", "ZTNA")
    return item


def test_waf_reject_and_bruteforce_login():
    now = utcnow()
    # 5 次 REJECT 触发 waf_reject
    items = [_waf("45.33.20.30", i=i) for i in range(5)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates[0].rule_counts["waf_reject"] == 5
    # 10 次登录页 REJECT 同时触发登录爆破
    items = [_waf("45.33.20.31", url="/portal/login.jsp", i=i) for i in range(10)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates[0].rule_counts["waf_reject"] == 10
    assert candidates[0].rule_counts["bruteforce_login"] == 10
    # 4 次 REJECT 不触发
    candidates, _ = patrol.build_candidates([_waf("45.33.20.32", i=i) for i in range(4)], now)
    assert all("waf_reject" not in c.rule_counts for c in candidates)


def test_waf_reject_evidence_lists_url_and_target():
    """waf_reject 证据贴出被拒 URL 与目标 IP/域名，不再只给「x 次 REJECT · 无样本」。"""
    now = utcnow()
    # 同一路径换参数只算 1 个 URL；目标是同一台（IP:端口 + 域名）
    items = [
        _waf("45.33.20.40", url=f"/admin/login?u={i}",
             extra={"dst_ip": "10.0.0.8", "dst_port": "443",
                    "dst_domain": "oa.example.com"}, i=i)
        for i in range(5)
    ]
    candidates, _ = patrol.build_candidates(items, now)
    ev = candidates[0].evidence["waf_reject"]
    assert ev[0] == "窗口内 5 次 REJECT · 1 个 URL · 1 个目标"
    assert ev[1] == "/admin/login?u=0 → 10.0.0.8:443（oa.example.com）"
    assert len(ev) <= 4
    assert all("无样本" not in line for line in ev)


def test_waf_reject_evidence_distinct_counts_and_no_url_fallback():
    """不同路径/不同目标分别计数并列样本；设备不给 URL 时仍贴目标 IP / 域名。"""
    now = utcnow()
    items = [
        _waf("45.33.20.41", url="/a",
             extra={"dst_ip": "10.0.0.8", "dst_domain": "oa.example.com"}, i=i)
        for i in range(3)
    ] + [
        _waf("45.33.20.41", url="/b",
             extra={"dst_ip": "10.0.0.9", "dst_domain": "biz.example.com"}, i=10 + i)
        for i in range(2)
    ]
    candidates, _ = patrol.build_candidates(items, now)
    ev = candidates[0].evidence["waf_reject"]
    assert ev[0] == "窗口内 5 次 REJECT · 2 个 URL · 2 个目标"
    assert "/a → 10.0.0.8（oa.example.com）" in ev
    assert "/b → 10.0.0.9（biz.example.com）" in ev

    no_url = [
        _waf("45.33.20.42", url=None,
             extra={"dst_ip": "10.0.0.8", "dst_domain": "oa.example.com"}, i=i)
        for i in range(5)
    ]
    candidates, _ = patrol.build_candidates(no_url, now)
    ev = candidates[0].evidence["waf_reject"]
    assert ev[0] == "窗口内 5 次 REJECT · 1 个目标"
    assert ev[1] == "（无 URL）→ 10.0.0.8（oa.example.com）"


def test_bruteforce_login_evidence_lists_url_and_target():
    """登录爆破同样贴出登录页 URL 与目标，而不是「无样本」。"""
    now = utcnow()
    items = [
        _waf("45.33.20.43", url="/portal/login.jsp",
             extra={"dst_ip": "10.0.0.7", "dst_domain": "sso.example.com"}, i=i)
        for i in range(10)
    ]
    candidates, _ = patrol.build_candidates(items, now)
    ev = candidates[0].evidence["bruteforce_login"]
    assert ev[0] == "窗口内 10 次登录页 REJECT · 1 个 URL · 1 个目标"
    assert ev[1] == "/portal/login.jsp → 10.0.0.7（sso.example.com）"


def test_reject_evidence_keeps_target_within_note_limit():
    """超长 URL 截断后仍要保住目标：单条证据上限 120 字不能把目标截掉。"""
    now = utcnow()
    long_url = "/" + "a" * 200
    items = [
        _waf("45.33.20.44", url=long_url,
             extra={"dst_ip": "10.0.0.8", "dst_port": "8443",
                    "dst_domain": "oa.example.com"}, i=i)
        for i in range(5)
    ]
    candidates, _ = patrol.build_candidates(items, now)
    line = candidates[0].evidence["waf_reject"][1]
    assert len(line) <= 120
    assert "10.0.0.8:8443（oa.example.com）" in line


def test_derive_ip_layers():
    """三层 IP 派生：各存各的、XFF 取链尾、缺字段留空、src_ip 主判定不变。"""
    # WAF 场景：src_ip + source_ip(L3) + XFF 链并存
    rec = {"src_ip": "1.2.3.4", "source_ip": "5.6.7.8",
           "xforwardedfor": "1.2.3.4, 9.9.9.9"}
    patrol._derive_ip_layers([rec])
    assert rec["source_ip"] == "5.6.7.8"        # L3 原样保留
    assert rec["xff_raw"] == "1.2.3.4, 9.9.9.9"
    assert rec["xff_ip"] == "9.9.9.9"            # 取链尾
    assert rec["src_ip"] == "1.2.3.4"            # 主判定未被改写

    # IPS 场景：只有 source_ip（L3），派生出 source_ip 字段，src_ip 归一仍能取到
    rec2 = {"source_ip": "45.33.20.60"}
    patrol._derive_ip_layers([rec2])
    assert rec2["source_ip"] == "45.33.20.60"
    assert "xff_ip" not in rec2                  # 缺失如实留空
    assert patrol._first(rec2, patrol.FIELD_ALIASES["ip"]) == "45.33.20.60"

    # XFF 单值 + 短横线占位：占位符不写入
    rec3 = {"src_ip": "1.1.1.1", "xforwardedfor": "2.2.2.2"}
    patrol._derive_ip_layers([rec3])
    assert rec3["xff_ip"] == "2.2.2.2"
    patrol._derive_ip_layers([{"xff": "-"}])
    # 空记录不抛异常
    patrol._derive_ip_layers([{}])


def test_waf_spoofed_xff():
    now = utcnow()
    items = [_waf("45.33.20.40", action="permit",
                  extra={"r_url": "/x", "XForwardedFor": "1.2.3.4, 5.6.7.8"}, i=i)
             for i in range(2)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates[0].rule_counts.get("waf_spoofed") == 1
    # XFF 最后一个与直连一致 → 不算伪造
    ok = [_waf("45.33.20.41", action="permit",
               extra={"r_url": "/x", "XForwardedFor": "45.33.20.41"}, i=i) for i in range(2)]
    candidates, _ = patrol.build_candidates(ok, now)
    assert all("waf_spoofed" not in c.rule_counts for c in candidates)


def test_account_cross_domain_is_account_level():
    """跨域访问是账号信号，不是 IP 信号：同账号 8 个域才提示，且不产生 IP 候选。"""
    now = utcnow()
    domains = [f"h{n}.example.com" for n in range(8)]
    items = [_zt("45.33.20.50", user="emp-9", domain=d, url=f"http://{d}/x", i=n)
             for n, d in enumerate(domains)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates == []          # 访问类不进 IP 候选
    findings, stats = patrol.build_account_findings(items, now)
    assert findings[0].account == "emp-9"
    assert findings[0].rule_counts["acct_cross_domain"] == 8
    assert stats["accounts"] == 1

    # 7 个域名未达阈值（正常员工也会开多个应用）
    items = [_zt("45.33.20.51", user="emp-10", domain=f"h{n}.e.com",
                 url=f"http://h{n}.e.com/x", i=n) for n in range(7)]
    findings, _ = patrol.build_account_findings(items, now)
    assert all("acct_cross_domain" not in f.rule_counts for f in findings)


def test_access_stream_uri_volume_is_not_a_signal():
    """目录扫描口径已取消：全量访问日志里 SPA 一次操作就是几十个接口，
    按 URI 数判扫描必然误伤正常用户。"""
    now = utcnow()
    uris = [f"/app{a}/mod{b}/file" for a in range(5) for b in range(4)]
    items = [_zt("45.33.20.60", user="emp-3", url=u, i=n) for n, u in enumerate(uris)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates == []
    findings, _ = patrol.build_account_findings(items, now)
    assert all("acct_cross_domain" not in f.rule_counts for f in findings)


def test_ip_whitelist_skips_candidates():
    now = utcnow()
    items = [_waf("180.184.86.192", i=i) for i in range(5)]     # 5 次 REJECT
    candidates, ignored = patrol.build_candidates(items, now)
    assert candidates and candidates[0].rule_counts.get("waf_reject")   # 无白名单时正常触发
    candidates, ignored = patrol.build_candidates(
        items, now, ip_whitelist={"180.184.86.192"})
    assert candidates == []          # 白名单命中：不进候选
    assert ignored == 0              # 也不计入非公网（语义不同）


def test_single_ips_alert_is_not_a_candidate():
    """单条 IPS 告警**不**进候选。

    这是用户实测反馈的回归：IPS 告警本身有误报（过期签名、策略放宽、正文里
    碰巧像攻击），凭一条 action=observe 就判「未阻断」会把候选表塞满噪音。
    """
    now = utcnow()
    maps = {"IPS": {"action": {"1": "observe", "3": "block", "8": "ban"}}}
    items = [patrol._flatten(graylog_message("n0", "45.33.20.70", action="1",
             extra={"dst_ip": "10.0.0.5", "dst_port": "80"}))]
    items[0]["_stream"] = "IPS"
    candidates, _ = patrol.build_candidates(items, now, action_maps=maps)
    assert candidates == []


def test_value_mapping_drives_ips_rule():
    """绿盟 IPS：action=1 仅告警 → 多端口铺开后触发未阻断规则；action=3 阻断 → 不触发。"""
    now = utcnow()
    maps = {"IPS": {"action": {"1": "observe", "3": "block", "8": "ban"}}}
    ports = ["22", "80", "443", "3389"]
    items = [patrol._flatten(graylog_message(
                 f"n{i}", "45.33.20.70", action="1",
                 extra={"dst_ip": "10.0.0.5", "dst_port": port}))
             for i, port in enumerate(ports)]
    for item in items:
        item.setdefault("_stream", "IPS")
    candidates, _ = patrol.build_candidates(items, now, action_maps=maps)
    assert candidates[0].rule_counts["ips_observed"] == 4
    blocked = [patrol._flatten(graylog_message(f"n{i}", "45.33.20.71", action="3",
               extra={"dst_ip": "10.0.0.5", "dst_port": port}))
               for i, port in enumerate(ports)]
    for item in blocked:
        item.setdefault("_stream", "IPS")
    candidates, _ = patrol.build_candidates(blocked, now, action_maps=maps)
    assert candidates == []          # 已阻断不进候选


@pytest.mark.parametrize("dimension", ["targets", "ports", "domains", "hits"])
def test_ips_observe_triggers_on_any_spread_dimension(dimension):
    """四个维度取「或」：只要一种形状铺开就提示封禁。

    横向（多目标 IP）/ 端口扫描（多端口）/ 多站点（多域名）/ 高频持续，
    每种都是独立成立的攻击形状，不能要求同时满足。
    """
    now = utcnow()
    cases = {
        # 3 个 target，条数 3（<8）、单端口、无域名 → 只有 targets 达标
        "targets": [{"dst_ip": f"10.0.0.{n}", "dst_port": "80"} for n in range(3)],
        # 4 个端口，条数 4、单目标、无域名 → 只有 ports 达标
        "ports": [{"dst_ip": "10.0.0.5", "dst_port": p}
                  for p in ("22", "80", "443", "3389")],
        # 3 个域名，条数 3、单目标单端口 → 只有 domains 达标
        "domains": [{"dst_ip": "10.0.0.5", "dst_port": "80",
                     "dst_domain": f"site{n}.corp.example"} for n in range(3)],
        # 8 条同目标同端口，其余维度都是 1 → 只有 hits 达标
        "hits": [{"dst_ip": "10.0.0.5", "dst_port": "80"} for _ in range(8)],
    }[dimension]
    items = [dict({"src_ip": "45.33.20.80", "_stream": "IPS", "action": "observe",
                   "severity": 4, "rule_name": "SQL Injection"}, **extra)
             for extra in cases]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates, f"{dimension} 达标就该进候选"
    assert candidates[0].rule_counts["ips_observed"] == len(cases)


def test_ips_observe_below_every_threshold_is_silent():
    """差一点达标就一条规则都不记：3 条告警打在同一个目标同一个端口。

    真正的资产上正常会有零星告警，这正是误报的样子，不该进候选榜。
    """
    now = utcnow()
    items = [{"src_ip": "45.33.20.81", "_stream": "IPS", "action": "observe",
              "severity": 3, "rule_name": "Generic",
              "dst_ip": "10.0.0.5", "dst_port": "80"} for _ in range(3)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates == []


def test_single_waf_observe_is_not_a_candidate():
    """WAF「放行/仅记录」单条不判；第 4 维看不同 URL（目录扫描），不再按条数。"""
    now = utcnow()
    candidates, _ = patrol.build_candidates([_waf("45.33.21.10", action="pass")], now)
    assert candidates == []
    # 同 URL 连续放行 8 条不算：正常业务/代理的连续放行，旧口径（≥8 条）误报太多
    many = [_waf("45.33.21.10", action="pass", i=i) for i in range(8)]
    candidates, _ = patrol.build_candidates(many, now)
    assert candidates == []
    # 同源撞 3 个不同 URL（目录扫描）才成为规则
    spread = [_waf("45.33.21.10", action="pass", url=f"/admin/p{i}", i=i)
              for i in range(3)]
    candidates, _ = patrol.build_candidates(spread, now)
    assert candidates[0].rule_counts["waf_observed"] == 3


def test_shape_thresholds_come_from_config():
    """阈值可配：同一条日志在不同配置下结论不同，且未传的维度保持默认。"""
    now = utcnow()
    items = [{"src_ip": "45.33.21.20", "_stream": "IPS", "action": "observe",
              "severity": 3, "dst_ip": "10.0.0.5", "dst_port": str(port)}
             for port in ("22", "80")]      # 2 个目标端口，默认阈值 4 不达标
    assert patrol.build_candidates(items, now)[0] == []
    candidates, _ = patrol.build_candidates(
        items, now, thresholds={"ips_observed": {"ports": 2}})
    assert candidates[0].rule_counts["ips_observed"] == 2
    # 只改一个维度，其它维度仍用默认值（3 目标 / 3 域名 / 8 条）
    limit = patrol._shape("ips_observed", {"ips_observed": {"ports": 2}})
    assert limit == {"targets": 3, "ports": 2, "domains": 3, "hits": 8}


def test_ips_diag_tells_why_nothing_hit():
    """候选为 0 时页面要能说明「没达标」，否则口径收紧后就只剩一个 0。"""
    now = utcnow()
    diag: dict = {}
    items = [{"src_ip": "45.33.20.82", "_stream": "IPS", "action": "observe",
              "severity": 3, "rule_name": "Generic",
              "dst_ip": "10.0.0.5", "dst_port": "80"} for _ in range(3)]
    candidates, _ = patrol.build_candidates(items, now, shape_diag=diag)
    assert candidates == []
    ips = diag["ips_observed"]
    assert ips["records"] == 3 and ips["ips"] == 1 and ips["judged"] == 0
    near = ips["near_miss"][0]
    assert near["ip"] == "45.33.20.82"
    assert (near["targets"], near["ports"], near["domains"]) == (1, 1, 0)


def test_gates_skip_whitelist_and_existing(client, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    now = utcnow()
    with SessionLocal() as db:
        db.add(IpWhitelist(ip_value="45.33.20.31", ip_bin=b"\x00" * 16, prefix_len=32,
                           cidr_flag=0, status=1, remark="办公出口"))
        db.add(IocIndicator(ioc_type="IP", ioc_value="45.33.20.32",
                            normalized_value="45.33.20.32", status="active"))
        db.commit()

        # 每台各 5 次 WAF REJECT：闸门判定要的是「候选存在」，所以用达标的形状；
        # WAF「放行/仅记录」现在是多点/高频口径，单条不会产生候选。
        payloads = {"waf-1": [
            graylog_message(f"w{ip}{i}", ip, action="reject")
            for ip in ("45.33.20.31", "45.33.20.32", "45.33.20.33")
            for i in range(5)
        ]}
        run = patrol.run_patrol(db, trigger="manual", now=now, client=FakeClient(payloads))

        decisions = {
            c.ip_value: c.decision
            for c in db.query(PatrolCandidate).filter(PatrolCandidate.run_id == run.id)
        }
        assert decisions["45.33.20.31"] == "skipped_whitelist"
        assert decisions["45.33.20.32"] == "skipped_existing"
        assert decisions["45.33.20.33"] == "would_block"
        assert run.would_block == 1


def test_dry_run_writes_no_ioc_or_task(client, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    payloads = {"ips-1": [graylog_message("i1", "45.33.20.41", action="alert", severity=5)]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        assert run.blocked == 0
        assert run.status == "ok"
        assert run.fetched == 1
        assert db.query(IocIndicator).count() == 0
        assert db.query(DeviceTask).count() == 0
        assert "P0" in (run.summary or {}).get("note", "")


def test_window_overlaps_previous_run(client, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    t0 = utcnow()
    with SessionLocal() as db:
        first = patrol.run_patrol(db, trigger="cron", now=t0, client=FakeClient({}))
        second = patrol.run_patrol(db, trigger="cron", now=t0 + timedelta(minutes=5),
                                   client=FakeClient({}))
        assert second.window_start == first.window_end - timedelta(seconds=60)
        assert second.window_end == t0 + timedelta(minutes=5)


def test_mcp_failure_degrades_without_raising(client, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="cron", client=FakeClient(error="连接被拒绝"))
        assert run.status == "failed"
        assert run.candidate_count == 0
        assert "连接被拒绝" in (run.error or "")


def test_unconfigured_mcp_is_skipped(client, monkeypatch):
    patch_settings(monkeypatch, patrol_mcp_url="")
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="cron")
        assert run.status == "skipped"
        assert run.fetched == 0


def test_repeat_ip_marked_on_second_run(client, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    t0 = utcnow()
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    # 两轮各用各的日志时间戳：第二轮的新增区间是 (t0, t0+5min]，
    # 若沿用第一轮的时间戳会被 overlap 裁剪掉（上一轮已统计，不重复计入）。
    # 每轮 5 条 REJECT：WAF「放行/仅记录」已是多点/高频口径，单条不产生候选。
    def payloads(prefix: str, at) -> dict[str, list[dict]]:
        return {"waf-1": [
            graylog_message(f"{prefix}{i}", "45.33.20.51", action="reject",
                            timestamp=at.strftime(fmt))
            for i in range(5)
        ]}

    first_payload = payloads("r1", t0)
    second_payload = payloads("r2", t0 + timedelta(minutes=5))
    with SessionLocal() as db:
        patrol.run_patrol(db, trigger="cron", now=t0, client=FakeClient(first_payload))
        second = patrol.run_patrol(db, trigger="cron", now=t0 + timedelta(minutes=5),
                                   client=FakeClient(second_payload))
        row = db.query(PatrolCandidate).filter(PatrolCandidate.run_id == second.id).one()
        assert row.decision == "skipped_repeat"
        assert second.would_block == 0


def test_api_run_latest_and_list(client, auth_headers, monkeypatch):
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    # 5 次 REJECT 才能进候选（waf_observed 已是多点/高频口径，单条不算）
    payloads = {"waf-1": [graylog_message(f"a{i}", "45.33.20.61", action="reject")
                          for i in range(5)]}
    monkeypatch.setattr(patrol, "build_client", lambda *a, **k: FakeClient(payloads))

    run = client.post("/api/v1/patrols/run", headers=auth_headers)
    assert run.status_code == 200, run.text
    data = run.json()["data"]
    assert data["blocked"] == 0
    assert len(data["candidates"]) == 1
    assert data["candidates"][0]["ip_value"] == "45.33.20.61"

    latest = client.get("/api/v1/patrols/latest", headers=auth_headers).json()["data"]
    assert latest["id"] == data["id"]

    listing = client.get("/api/v1/patrols", headers=auth_headers).json()["data"]
    assert listing["total"] == 1
    assert listing["mode"] == "dry-run"


def test_account_domain_derived_from_url_when_dst_domain_missing():
    """真机回归：dst_domain 缺失时从 request_uri 派生域名（NameError 修复）。"""
    now = utcnow()
    items = []
    for i in range(8):
        item = _zt("45.33.20.60", user="emp-7", domain="",
                   url=f"http://oa{i}.xx.com/h/x", i=i)
        item.pop("dst_domain", None)   # 模拟该字段不存在
        items.append(item)
    findings, _ = patrol.build_account_findings(items, now)
    assert len(findings[0].domains) == 8      # 全部从 URL 派生，非 dst_domain
    assert findings[0].rule_counts["acct_cross_domain"] == 8


def test_candidates_use_verdict_client_with_trusted_proxy():
    """配可信代理白名单：巡检候选 IP 是 XFF 真实客户端，不是自家代理。"""
    from app.services import ip_verdict

    cfg = ip_verdict.IpVerdictConfig(trusted_proxy_cidrs=("10.20.30.0/24",))
    # 8 条同源记录（同窗高频）：WAF 的 observe 已是多点/高频口径，单条不产生候选
    recs = [
        {"src_ip": "10.20.30.10", "source_ip": "10.20.30.10",
         "xff_raw": "45.33.20.99, 10.20.30.10", "action": "observe", "severity": "high",
         "_stream": "WAF", "ts": "2026-12-06 10:00:00", "dst_port": str(8000 + i)}
        for i in range(8)
    ]
    ip_verdict.apply(recs, cfg)
    candidates, ignored = patrol.build_candidates(recs, utcnow(), verdict_cfg=cfg)
    assert [c.ip for c in candidates] == ["45.33.20.99"]
    assert ignored == 0
