"""执行日志：每轮巡检要能回答「跑了哪些规则、各扫了多少条」。

背景（2026-12-12 用户诉求）：「日志巡检要有日志，扫描规则 xx、扫描多少日志，
点开才显示」。巡检一直是黑盒——页面只有「候选 8」时，没人知道 18 条规则跑没跑、
URL 规则扫了几条；「候选 0」到底是日志干净还是压根没扫到，全靠猜。

这里守三条：
1. 流水**按顺序落库**（序号连续、时间单调），失败也要留下「停在哪一步」；
2. 规则表的 ``scanned`` 是**该规则真正送进去判定的条数**，不是拉取条数——
   「拉了 3000 条只判了 40 条」必须能看出来；
3. 没取到 url / query 时 URL 规则显示「未扫到」（scanned=0），而不是看起来
   「没人访问后门」。
"""
from __future__ import annotations

from app.database import SessionLocal
from app.models import PatrolRun
from app.services import patrol
from tests.test_patrol import THREE_STREAMS, FakeClient, graylog_message, patch_settings


def _run(monkeypatch, payloads: dict[str, list[dict]] | None = None, **cfg) -> dict:
    """跑一轮并把要断言的字段拷出来：run 内部会 commit/expire，出了 with 就取不到。"""
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS, **cfg)
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient(payloads or {}))
        db.refresh(run)
        return {
            "status": run.status,
            "error": run.error,
            "fetched": run.fetched,
            "candidates": run.candidate_count,
            "steps": list(run.steps or []),
            "rule_scan": list((run.summary or {}).get("rule_scan") or []),
            "scan": (run.summary or {}).get("scan") or {},
            "run_id": run.id,
        }


def test_steps_record_each_stage_in_order(client, monkeypatch):
    payloads = {"ips-1": [
        graylog_message(f"i{i}", "45.33.70.10",
                        extra={"dst_ip": f"10.0.0.{i + 1}", "dst_port": str(80 + i)})
        for i in range(4)
    ]}
    data = _run(monkeypatch, payloads)
    steps = data["steps"]
    assert data["status"] == "ok" and steps

    msgs = [s["msg"] for s in steps]
    assert msgs[0].startswith("开始巡检（手动") and "UTC" in msgs[0]
    assert msgs[-1].startswith("完成")
    assert any("数据源 IPS" in m and "取回 4 条" in m for m in msgs)
    assert any(m.startswith("开始规则判定") and f"{len(patrol.RULES)} 条 IP 规则" in m
               for m in msgs)
    # 流水是给人顺着读的：序号跳号 / 时间倒流都会让「停在哪一步」判断错位
    assert [s["i"] for s in steps] == list(range(1, len(steps) + 1))
    assert [s["ms"] for s in steps] == sorted(s["ms"] for s in steps)
    assert all(s["msg"] for s in steps)


def test_rule_scan_covers_every_rule_and_counts_its_own_scope(client, monkeypatch):
    """规则表必须覆盖全部规则，且 scanned 按作用域分别计数。"""
    payloads = {
        "ips-1": [graylog_message("a1", "45.33.70.21",
                                  extra={"dst_ip": "10.0.0.5", "dst_port": "80",
                                         "url": "/index?id=1"})],
        "waf-1": [graylog_message("b1", "45.33.70.22", action="pass",
                                  extra={"dst_ip": "10.0.0.6", "dst_port": "443",
                                         "url": "/login"})],
        "ztna-1": [graylog_message(f"c{i}", "45.33.70.23", action="pass",
                                   extra={"username": f"u{i}"}) for i in range(2)],
    }
    data = _run(monkeypatch, payloads)
    rows = {r["key"]: r for r in data["rule_scan"]}

    assert set(rows) == set(patrol.RULES) | set(patrol.ACCOUNT_RULES)
    # 作用域：IPS 规则只看 IPS 条数，WAF 只看 WAF，账号规则只看访问类
    assert rows["ips_observed"]["scanned"] == 1
    assert rows["ips_observed"]["scope"] == "IPS 告警日志"
    assert rows["waf_observed"]["scanned"] == 1
    assert rows["high_freq"]["scanned"] == 2          # 告警类合计（IPS + WAF）
    assert rows["webshell_access"]["scanned"] == 2    # 两条告警类都带 url
    assert rows["acct_multi_ip"]["scanned"] == 2      # 访问类
    assert rows["slow_scan"]["unit"] == "个 IP"       # 跨窗规则不是按日志条数

    scan = data["scan"]
    assert (scan["records"], scan["alert"], scan["access"], scan["with_url"]) == (4, 2, 2, 2)
    assert scan["streams"]["IPS"] == 1 and scan["streams"]["ZTNA"] == 2


def test_url_rules_show_not_scanned_when_no_url_column(client, monkeypatch):
    """没有 url / query 时 URL 规则扫 0 条——这是「没取到列」，不是「没人访问后门」。"""
    payloads = {"waf-1": [
        graylog_message(f"w{i}", "45.33.70.31", action="pass") for i in range(3)
    ]}
    data = _run(monkeypatch, payloads)
    rows = {r["key"]: r for r in data["rule_scan"]}
    assert rows["webshell_access"]["scanned"] == 0
    assert rows["web_attack_payload"]["scanned"] == 0
    assert rows["waf_observed"]["scanned"] == 3
    assert data["scan"]["with_url"] == 0


def test_skipped_reasons_are_counted(client, monkeypatch):
    """私网 / 无源 IP 的条数要单列：否则「拉了 3000 判了 40」看起来像设备没数据。"""
    payloads = {
        "ips-1": [
            graylog_message("pub", "45.33.70.41"),
            graylog_message("proxy", "10.1.1.5"),       # 私网代理源：未配可信网段则不归属
            graylog_message("reserved", "192.0.2.5"),   # 保留地址：不允许封禁
            graylog_message("noip", ""),                # 无源 IP：无从归属
        ],
    }
    data = _run(monkeypatch, payloads)
    skipped = data["scan"]["skipped"]
    assert skipped["proxy"] == 1                    # 私网源未配可信代理 → 不归属
    assert skipped["non_public"] == 1               # 保留地址不允许封禁
    assert skipped["no_ip"] == 1
    assert data["scan"]["records"] == 4
    assert data["scan"]["alert"] == 1               # 只有公网那条进了判定
    assert any("跳过 3 条" in s["msg"] for s in data["steps"])


def test_unexpected_exception_is_failed_with_trace(client, monkeypatch):
    """任何一步炸了都要留下 failed + 停在哪一步，不能永远停在 running。"""
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)

    def boom(*args, **kwargs):
        raise RuntimeError("规则引擎炸了")

    monkeypatch.setattr(patrol, "build_candidates", boom)
    with SessionLocal() as db:
        run = patrol.run_patrol(db, trigger="manual", client=FakeClient({}))
        run_id = run.id
    with SessionLocal() as db:
        saved = db.get(PatrolRun, run_id)
        assert saved.status == "failed"
        assert "规则引擎炸了" in (saved.error or "")
        steps = list(saved.steps or [])
        assert steps and steps[-1]["level"] == "error"
        assert "巡检异常终止" in steps[-1]["msg"]
        # 前缀流水仍在：能看出炸在判定阶段之前还是之后
        assert any(s["phase"] == "fetch" for s in steps)


def test_api_detail_has_steps_but_list_does_not(client, auth_headers, monkeypatch):
    """详情带流水（页面展开才有内容），列表不带（20 份流水只是白占带宽）。"""
    patch_settings(monkeypatch, patrol_streams=THREE_STREAMS)
    payload = {"waf-1": [graylog_message("w1", "45.33.70.51", action="reject")
                         for _ in range(5)]}
    monkeypatch.setattr(patrol, "build_client", lambda *a, **k: FakeClient(payload))

    detail = client.post("/api/v1/patrols/run", headers=auth_headers).json()["data"]
    assert detail["steps"], "详情必须带执行流水"
    assert any("完成" in s["msg"] for s in detail["steps"])
    assert detail["summary"]["rule_scan"]

    latest = client.get("/api/v1/patrols/latest", headers=auth_headers).json()["data"]
    assert latest["steps"] and latest["id"] == detail["id"]

    listed = client.get("/api/v1/patrols", headers=auth_headers).json()["data"]["items"]
    assert listed and all("steps" not in row for row in listed)
