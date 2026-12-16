"""两类日志的分流口径：告警类按 IP 计数，访问类按账号研判。

背景（2026-12-06 用户口径）：
- IPS / WAF / 态感的日志都是**告警、阻断类**，每条即一次已判定事件，
  条数就是风险强度，按 IP 计频次成立，处置是防火墙封 IP；
- 零信任是**全量访问日志**，用户以真实身份登录，大部分是正常访问，
  防的是账号被盗用。按 IP 计频次会把办公出口 NAT、SPA 多接口请求判成攻击，
  主体必须是账号，处置在账号侧（锁定 / 强制 MFA / 踢会话）。

这组测试就是防止这两类口径再次被混成一个「IP 桶」。
"""
from __future__ import annotations

from dataclasses import replace

from app.database import SessionLocal, utcnow
from app.services import patrol, patrol_settings
from app.services.mcp_client import McpError


class FakeClient:
    def __init__(self, payloads: dict[str, list[dict]] | None = None, error: str | None = None):
        self.payloads = payloads or {}
        self.error = error

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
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


def message(msg_id: str, ip: str, *, action: str = "pass", severity: int = 3,
            extra: dict | None = None) -> dict:
    fields = {"src_ip": ip, "action": action, "severity": severity}
    fields.update(extra or {})
    return {
        "message": {
            "_id": msg_id,
            "timestamp": utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "source": ip,
            "message": "access",
            "fields": fields,
        }
    }


def access_log(msg_id: str, ip: str, *, user: str, rtype: str = "anonymous_access",
               domain: str = "oa.example.com", url: str = "/a/b", ua: str = "") -> dict:
    extra = {"l7_app_request_type": rtype, "dst_domain": domain,
             "request_uri": url, "username": user}
    if ua:
        extra["ua_raw"] = ua
    item = patrol._flatten(message(msg_id, ip, extra=extra))
    item.setdefault("_stream", "ZTNA")
    return item


def alert_log(msg_id: str, ip: str, *, action: str = "reject",
              url: str = "/api/x") -> dict:
    item = patrol._flatten(message(msg_id, ip, action=action, extra={"r_url": url}))
    item.setdefault("_stream", "WAF")
    return item


# ---------------------------------------------------------------- 分流
def test_alert_stream_keeps_ip_counting():
    """告警类：50 条就是 50 次事件，high_freq 与 waf_reject 照常成立。"""
    now = utcnow()
    items = [alert_log(f"w{i}", "45.33.30.10") for i in range(50)]
    candidates, _ = patrol.build_candidates(items, now)
    assert len(candidates) == 1
    top = candidates[0]
    assert top.ip == "45.33.30.10"
    assert top.hits == 50
    assert top.rule_counts["high_freq"] == 1
    assert top.rule_counts["waf_reject"] == 50


def test_access_stream_never_becomes_ip_candidate():
    """访问类：同一出口 200 条正常访问，不能产出任何 IP 候选。"""
    now = utcnow()
    items = [access_log(f"z{i}", "45.33.30.20", user="emp-001") for i in range(200)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates == []


def test_access_stream_multi_stream_not_triggered_by_volume():
    """跨流命中要靠告警类证据；访问类的条数不能把 IP 推成「跨流攻击」。"""
    now = utcnow()
    items = [access_log(f"z{i}", "45.33.30.21", user="emp-002") for i in range(60)]
    # 3 条不同 URL 的 WAF 放行：waf_observed 第 4 维是不同 URL 数（目录扫描），
    # 这里凑够阈值只为让「候选存在」这个前提成立
    items += [alert_log(f"w{i}", "45.33.30.21", action="permit", url=f"/dir{i}/x")
              for i in range(3)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates
    # 访问类记录不参与 multi_stream 判定：只有 WAF 一条流
    assert candidates[0].streams == {"WAF"}
    assert "multi_stream" not in candidates[0].rule_counts


def test_ip_multi_account_is_the_only_ip_signal_from_access():
    """撞库特征保留在 IP 侧：一个地址对 5 个以上账号发起访问才算。"""
    now = utcnow()
    items = [access_log(f"z{i}", "45.33.30.30", user=f"emp-{i}") for i in range(5)]
    candidates, _ = patrol.build_candidates(items, now)
    assert len(candidates) == 1
    assert candidates[0].rule_counts["ip_multi_account"] == 5

    few = [access_log(f"z{i}", "45.33.30.31", user=f"emp-{i}") for i in range(4)]
    candidates, _ = patrol.build_candidates(few, now)
    assert candidates == []


# ---------------------------------------------------------------- 账号维度
def test_account_multi_ip_and_multi_ua():
    now = utcnow()
    items = [access_log(f"a{i}", f"45.33.30.{40 + i}", user="emp-100",
                        ua=f"UA-{i}") for i in range(3)]
    findings, stats = patrol.build_account_findings(items, now)
    assert findings[0].account == "emp-100"
    assert findings[0].rule_counts["acct_multi_ip"] == 3
    assert findings[0].rule_counts["acct_multi_ua"] == 3
    assert stats["accounts"] == 1
    assert stats["records"] == 3


def test_account_auth_burst_needs_redirect_auth():
    """认证爆破按 redirect_auth 计；普通访问不计（网关失败也回 200）。"""
    now = utcnow()
    few = [access_log(f"a{i}", "45.33.30.50", user="emp-200",
                      rtype="redirect_auth") for i in range(3)]
    findings, _ = patrol.build_account_findings(few, now)
    assert findings == []

    many = [access_log(f"a{i}", "45.33.30.50", user="emp-200",
                       rtype="redirect_auth") for i in range(12)]
    findings, _ = patrol.build_account_findings(many, now)
    assert findings[0].rule_counts["acct_auth_burst"] == 12


def test_account_without_username_is_counted_not_guessed():
    """匿名访问（无账号）无法归因：只计数，不编造账号。"""
    now = utcnow()
    items = [patrol._flatten(message(f"a{i}", "45.33.30.60")) for i in range(3)]
    for item in items:
        item.setdefault("_stream", "ZTNA")
    findings, stats = patrol.build_account_findings(items, now)
    assert findings == []
    assert stats["anonymous_records"] == 3
    assert stats["accounts"] == 0


def test_account_findings_never_enter_ip_candidates():
    """账号异常不进封禁闸门：处置在账号侧，ip_block 必须为空。"""
    now = utcnow()
    items = [access_log(f"a{i}", f"45.33.30.{70 + i}", user="emp-300") for i in range(3)]
    candidates, _ = patrol.build_candidates(items, now)
    assert candidates == []
    findings, _ = patrol.build_account_findings(items, now)
    payload = findings[0].to_payload()
    assert payload["ip_block"] is None
    assert "账号" in payload["action"]


# ---------------------------------------------------------------- 配置与落库
def test_stream_nature_defaults_and_override():
    """默认：ips/waf/nta=alert，ztna=access；显式值可覆盖（确有厂商把告警写进零信任流）。"""
    streams = patrol_settings.normalize_streams([
        {"name": "IPS", "stream_id": "i"},
        {"name": "ZTNA", "stream_id": "z"},
    ])
    assert streams[0]["log_nature"] == "alert"
    assert streams[1]["log_nature"] == "access"
    # 显式覆盖：确有厂商把告警写进零信任流，按告警口径判
    override = patrol_settings.normalize_streams([
        {"name": "ZTNA", "stream_id": "z", "log_nature": "alert"},
    ])
    assert override[0]["log_nature"] == "alert"
    # 非法值不让整轮巡检挂掉，退回告警类
    bad = patrol_settings.normalize_streams([{"name": "X", "log_nature": "weird"}])
    assert bad[0]["log_nature"] == "alert"


def test_stream_status_flags_truncation(client, monkeypatch):
    """取满单轮上限必须显式标记：全量访问日志最容易被截断而不自知。"""
    patch_settings(monkeypatch, patrol_streams='[{"name": "ZTNA", "stream_id": "zt-1"}]',
                   patrol_max_records=3)
    payloads = {"zt-1": [message(f"z{i}", "45.33.30.90",
                                 extra={"username": "emp-1"}) for i in range(3)]}
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        stream = (run.summary or {})["streams"][0]
        assert stream["log_nature"] == "access"
        assert stream["truncated"] is True
        assert stream["fetched"] == 3


def test_run_summary_splits_natures(client, monkeypatch):
    """一轮巡检同时取两类流：IP 候选只来自告警类，访问类走 account 清单。"""
    streams = ('[{"name": "WAF", "stream_id": "waf-1"},'
               ' {"name": "ZTNA", "stream_id": "zt-1"}]')
    patch_settings(monkeypatch, patrol_streams=streams)
    payloads = {
        "waf-1": [message(f"w{i}", "45.33.30.80", action="reject",
                          extra={"r_url": "/api/x"}) for i in range(6)],
        "zt-1": [message(f"z{i}", "45.33.30.81", extra={
            "username": "emp-400", "request_uri": "/a/b",
            "dst_domain": f"oa{i}.example.com"}) for i in range(8)],
    }
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads))
        summary = run.summary or {}
        assert summary["nature_split"]["alert"]["candidates"] == 1
        assert summary["nature_split"]["access"]["records"] == 8
        assert summary["nature_split"]["access"]["findings"] == 1
        assert summary["accounts"][0]["account"] == "emp-400"
        assert summary["accounts"][0]["ip_block"] is None
        # 候选只应有 WAF 那一个 IP，零信任出口不得进黑名单建议
        assert run.candidate_count == 1
        assert run.blocked == 0
