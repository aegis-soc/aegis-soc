"""复核字段（optional_fields）与客户端族派生。

这一组只回答一个问题：**设备给的列，平台能不能拿到、能不能在页面上看见**。
不涉及任何判定规则——规则要等真实字段确认之后再谈，否则写出来也是空转。
"""
from __future__ import annotations

from datetime import timedelta

import pytest

from app.database import utcnow
from app.services import log_sources, patrol, patrol_settings, ua_probe


class FieldClient:
    """伪 MCP 客户端：固定返回一组日志，不关心参数。"""

    def __init__(self, records: list[dict]):
        self.records = records
        self.calls: list[tuple[str, dict]] = []

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        self.calls.append((name, arguments or {}))
        return {"messages": self.records}


def msg(fields: dict, msg_id: str = "m1") -> dict:
    now = utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
    base = {"_id": msg_id, "timestamp": now, "ts": now}
    base.update(fields)
    return {"message": base}


def simple_stream(optional=("status_code", "method"),
                  required=("ts", "src_ip")) -> dict:
    """最小可用的告警类流：只保留必填与要验证的复核字段，避免别的契约干扰判定。"""
    return {"name": "WAF", "label": "WAF", "stream_id": "s1", "source_code": "waf",
            "required_fields": list(required), "optional_fields": list(optional),
            "field_mapping": {}}


def stream_of(code: str, **overrides) -> dict:
    base = next(dict(s) for s in patrol_settings.DEFAULT_STREAMS
                if s["source_code"] == code)
    base.update(overrides)
    base["stream_id"] = base.get("stream_id") or "s1"   # 空 stream_id 会被直接跳过
    return base


@pytest.fixture
def cfg() -> patrol_settings.PatrolConfig:
    return patrol_settings.PatrolConfig(
        enabled=True, url="http://mcp.test/mcp", token="t",
        streams=[stream_of("waf")],
    )


@pytest.mark.parametrize("platform,alias", [
    ("status_code", "response_status"),
    ("status_code", "sc_status"),
    ("method", "request_method"),
    ("method", "cs_method"),
    ("query", "uri_query"),
    ("query", "query_string"),
    ("dst_ip", "destination_ip"),
    ("dst_ip", "dip"),
    ("dst_port", "dpt"),
    ("out_bytes", "sc_bytes"),
    ("content_type", "mime_type"),
    ("ua_family", "client_family"),
])
def test_new_fields_have_aliases(platform, alias):
    """每个复核字段都要能从常见列名取到——别名缺失等于「设备给了也看不见」。"""
    record = {alias: "v"}
    assert patrol._first(record, patrol.FIELD_ALIASES[platform]) == "v"


def test_generic_names_are_not_aliased():
    """纯泛名（``status`` / ``bytes``）会被别的语义吸走，一律不收。

    ``method`` / ``query`` 是例外（2026-12-13 改）：它们正是复核字段默认清单里
    请求的列名，不收就是个自相矛盾的死结——向 Graylog 要了 ``query`` 列，判定
    却读不到。收，但**排在别名末位**：设备真名（``uri_query`` / ``request_method``）
    优先，泛名只做兜底。
    """
    for platform in ("status_code", "out_bytes"):
        assert "status" not in patrol.FIELD_ALIASES[platform]
        assert "bytes" not in patrol.FIELD_ALIASES[platform]
    # 末位兜底：不能抢在设备真名前面，否则同名但语义不同的列会先被读走
    assert patrol.FIELD_ALIASES["method"][-1] == "method"
    assert patrol.FIELD_ALIASES["query"][-1] == "query"

def test_request_fields_puts_required_first():
    """Graylog 限 32 列：塞满复核字段时，截断丢的必须是复核字段。"""
    required = [f"r{i}" for i in range(30)]
    stream = {"required_fields": required,
              "optional_fields": ["status_code", "method"],
              "field_mapping": {}}
    out = patrol._request_fields(stream)
    assert len(out) <= 32
    for name in required:
        assert name in out          # 必填一个都不能丢
    assert "timestamp" in out and "source" in out   # 时间列/来源列也不许被挤掉
    assert "status_code" not in out  # 只剩这些额度时，丢的是复核字段


def test_optional_missing_does_not_hurt_health(cfg):
    """复核字段缺失是查证结论，不是故障：缺失率分母只数必填。"""
    client = FieldClient([msg({"src_ip": "1.1.1.1"})])
    stream = simple_stream()
    _, status = patrol._fetch_stream(client, stream, utcnow() - timedelta(minutes=5),
                                     utcnow(), 100, cfg=cfg)
    assert status["missing_total"] == 0
    assert status["fetched"] == 1
    # 复核字段逐个报「0 条有值」，但缺失率（分母只数必填）仍是 0
    assert status["optional_present"]["status_code"] == 0
    assert log_sources._health(status, None)["missing_ratio"] == 0.0


def test_optional_present_counts(cfg):
    client = FieldClient([
        msg({"src_ip": "1.1.1.1", "response_status": "404", "request_method": "GET"}),
        msg({"src_ip": "1.1.1.2", "response_status": "200"}, msg_id="m2"),
        msg({"src_ip": "1.1.1.3"}, msg_id="m3"),
    ])
    _, status = patrol._fetch_stream(client, simple_stream(),
                                     utcnow() - timedelta(minutes=5), utcnow(), 100, cfg=cfg)
    assert status["optional_present"]["status_code"] == 2
    assert status["optional_present"]["method"] == 1


def test_ua_family_derived_from_ua_raw(cfg):
    client = FieldClient([msg({"src_ip": "1.1.1.1", "request_user_agent": "sqlmap/1.7"})])
    records, status = patrol._fetch_stream(client, simple_stream(),
                                           utcnow() - timedelta(minutes=5), utcnow(),
                                           100, cfg=cfg)
    assert records[0]["ua_family"] == "scanner"
    assert status["optional_fields"]  # 含 ua_family？不做断言，只确认没有报错


def test_device_supplied_ua_family_is_not_overwritten(cfg):
    client = FieldClient([msg({"src_ip": "1.1.1.1", "ua_raw": "curl/8.0",
                               "ua_family": "custom"})])
    records, _ = patrol._fetch_stream(client, simple_stream(),
                                      utcnow() - timedelta(minutes=5), utcnow(), 100, cfg=cfg)
    assert records[0]["ua_family"] == "custom"


@pytest.mark.parametrize("ua,family", [
    ("curl/8.4.0", "curl"),
    ("Wget/1.21", "curl"),
    ("python-requests/2.31.0", "python"),
    ("python-httpx/0.27.0", "python"),
    ("Go-http-client/1.1", "go"),
    ("aws-sdk-java/2.20.0", "sdk"),
    ("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0", "browser"),
    ("Mozilla/5.0 HeadlessChrome/120.0", "headless"),
    ("sqlmap/1.7.2#stable", "scanner"),
    ("Nuclei - Open-source project", "scanner"),
    ("", ""),
    (None, ""),
    ("SomeUnknownAgent", "other"),
])
def test_ua_family_table(ua, family):
    assert ua_probe.family_of(ua) == family


def test_empty_ua_is_not_filled_with_other():
    """空 UA 是证据本身（多数自动化工具干脆不发），不能归成 other 藏起来。"""
    assert ua_probe.family_of("") == ""
    assert patrol._derive_ua_family([{"src_ip": "1.1.1.1"}])[0].get("ua_family") is None


def test_old_config_gets_default_optional():
    """老库里的流没有 optional_fields 键，读出来按源补齐，不需要迁移脚本。"""
    old = [{"name": "WAF", "label": "WAF", "stream_id": "s1", "query": ""}]
    streams = patrol_settings.normalize_streams(old)
    waf = next(s for s in streams if s["source_code"] == "waf")
    assert waf["optional_fields"] == patrol_settings.DEFAULT_OPTIONAL["waf"]


def test_explicit_empty_optional_sticks():
    """显式清空要保住：否则关了某列，下次保存又被默认值加回来，永远关不掉。"""
    raw = [{"name": "WAF", "label": "WAF", "stream_id": "s1",
            "optional_fields": []}]
    streams = patrol_settings.normalize_streams(raw)
    waf = next(s for s in streams if s["source_code"] == "waf")
    assert waf["optional_fields"] == []


def test_optional_cannot_duplicate_required():
    raw = [{"name": "WAF", "label": "WAF", "stream_id": "s1",
            "required_fields": ["ts", "src_ip", "status_code"],
            "optional_fields": ["status_code", "method"]}]
    streams = patrol_settings.normalize_streams(raw)
    waf = next(s for s in streams if s["source_code"] == "waf")
    assert waf["optional_fields"] == ["method"]


def test_probe_reports_real_column_names(monkeypatch, cfg):
    """探测要给出**映射前**的真实列名：这才是配 field_mapping 的依据。"""
    client = FieldClient([msg({"source_ip": "1.1.1.1", "r_url": "/x",
                               "r_args": "a=1", "sc_status": 200,
                               "request_user_agent": "curl/8.0"})])
    monkeypatch.setattr(patrol, "build_client", lambda cfg=None, db=None: client)
    out = patrol.probe_stream(simple_stream(), cfg=cfg)
    assert out["fields_present"]["r_args"] == 1
    assert out["fields_present"]["sc_status"] == 1
    assert out["optional_present"]["status_code"] == 1   # 别名取到 → 平台字段填充
    assert out["optional_present"]["method"] == 0


def test_field_status_marks_probe_level():
    """数据源页要能区分「必填 / 建议 / 复核」，否则用户以为全都要补。"""
    rows = patrol_settings.field_status(stream_of("waf"))
    levels = {r["field"]: r["level"] for r in rows}
    assert levels["src_ip"] == "blocking"
    assert levels["status_code"] == "probe"
    status_row = next(r for r in rows if r["field"] == "status_code")
    assert status_row["graylog"] == "status_code"


def test_log_nature_is_writable():
    """页面「日志性质」下拉一直传 log_nature，但 schema/白名单没接——传了被静默丢弃。

    这类「保存成功却什么都没变」的失效最难查，所以用契约测试钉住：
    页面传的每个字段，schema 与 UPDATABLE 必须都能接。
    """
    from app.schemas import LogSourceUpdate
    assert "log_nature" in LogSourceUpdate.model_fields
    assert "log_nature" in log_sources.UPDATABLE
    assert "optional_fields" in LogSourceUpdate.model_fields
    assert "optional_fields" in log_sources.UPDATABLE


def test_normalize_keeps_explicit_log_nature():
    raw = [{"name": "NTA", "label": "NTA", "stream_id": "s2", "log_nature": "access"}]
    streams = patrol_settings.normalize_streams(raw)
    nta = next(s for s in streams if s["source_code"] == "nta")
    assert nta["log_nature"] == "access"


SCHEMA_WITH_FIELDS = {
    "properties": {
        "stream": {"type": "string"}, "query": {"type": "string"},
        "from": {"type": "string"}, "to": {"type": "string"},
        "limit": {"type": "integer"}, "fields": {"type": "array"},
    }
}


class PickyClient(FieldClient):
    """模拟「设备没有这一列」的服务端：字段里出现它就整次拒绝。

    必须提供 inputSchema，否则平台走「兜底参数」根本不会带 ``fields``，
    这条降级路径也就测不到——这正是线上真机与测试替身的差别。
    """

    def __init__(self, records, reject: tuple[str, ...]):
        super().__init__(records)
        self.reject = reject

    def tool_schema(self, name: str) -> dict:
        return SCHEMA_WITH_FIELDS

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        fields = (arguments or {}).get("fields") or []
        if any(f in fields for f in self.reject):
            self.calls.append((name, arguments or {}))
            raise patrol.McpError("ERROR: unknown field(s): " + ", ".join(self.reject))
        return super().call_tool(name, arguments)


def test_rejected_optional_retries_without_dropping_all_fields(cfg):
    """复核字段被拒时先摘掉它重试，不能因此退成「不指定列」。

    退成不指定列 = 每轮把全部字段拉回来，既浪费流量又让「字段契约」形同虚设；
    真正的修法是把出问题的那几个可选列摘掉，并如实告知本轮没请求它们。
    """
    client = PickyClient([msg({"src_ip": "1.1.1.1"})], reject=("status_code",))
    records, status = patrol._fetch_stream(
        client, simple_stream(), utcnow() - timedelta(minutes=5), utcnow(), 100, cfg=cfg)
    assert records and status["fetched"] == 1
    assert status["optional_fields"] == []          # 本轮确实没请求复核字段
    assert status["optional_skipped"]               # 但要说明原因，不静默
    second_fields = client.calls[-1][1].get("fields") or []
    assert second_fields and "status_code" not in second_fields   # 仍保留列过滤
    assert "src_ip" in second_fields


# ------------------------------------------------ 集团标准 v1.1 对齐（2026-12-13）
# 这组只验证「名字能认、预算排得对、端口拆得开」——
# 不验证判定效果：这些列在真机的填充率还不知道。

def test_group_standard_aliases_resolve():
    """集团标准里的字段名（event_time/source_ip/…）能直接落位到平台契约。"""
    record = {
        "event_time": "2026-12-12T08:30:00+08:00",
        "source_ip": "1.2.3.4",
        "destination_ip": "10.0.0.5",
        "destination_port": "443",
        "event_action": "block",
        "event_outcome": "blocked",
        "rule_id": "IPS-SIG-0101",
        "session_id": "sess-abc",
        "auth_result": "failure",
        "direction": "inbound",
        "protocol": "tcp",
        "bytes_in": "1024",
        "bytes_out": "2048",
        "duration": "12",
        "user_name": "alice",
        "user_id": "u-1",
        "device_id": "fw-01",
        "site_id": "总部-出口1",
        "client_type": "win10",
        "assigned_ip": "10.8.0.6",
        "resource": "ERP",
        "threat_type": "sqli",
    }

    def first(field):
        return patrol._first(record, patrol.FIELD_ALIASES[field])

    assert first("timestamp") == "2026-12-12T08:30:00+08:00"
    assert first("ip") == "1.2.3.4"
    assert first("dst_ip") == "10.0.0.5"
    assert first("dst_port") == "443"
    assert first("action") == "block"
    assert first("outcome") == "blocked"
    assert first("rule_id") == "IPS-SIG-0101"
    assert first("session_id") == "sess-abc"
    assert first("auth_result") == "failure"
    assert first("direction") == "inbound"
    assert first("protocol") == "tcp"
    assert first("in_bytes") == "1024"
    assert first("out_bytes") == "2048"
    assert first("duration") == "12"
    assert first("username") == "alice"
    assert first("user_id") == "u-1"
    assert first("device_id") == "fw-01"
    assert first("site_id") == "总部-出口1"
    assert first("client_type") == "win10"
    assert first("assigned_ip") == "10.8.0.6"
    assert first("resource") == "ERP"
    assert first("threat_type") == "sqli"


def test_outcome_does_not_steal_action_result():
    """裸 result 属于动作别名池：不许被 outcome 收走，否则「动作」变成「结果」。"""
    record = {"result": "block"}
    assert patrol._first(record, patrol.FIELD_ALIASES["action"]) == "block"
    assert patrol._first(record, patrol.FIELD_ALIASES["outcome"]) == ""


def test_optional_budget_keeps_correlation_fields_first():
    """复核字段超过预算时，先丢查证字段，保住关联必需字段与时间列。"""
    optional = ["content_type", "site_id", "session_id", "duration", "direction",
                "out_bytes", "auth_result", "device_id", "dst_ip", "resource",
                "src_port", "protocol", "method", "query", "status_code"]
    stream = simple_stream(optional=optional, required=("ts", "src_ip", "action"))
    fields = patrol._request_fields(stream)
    assert len(fields) <= 32
    assert "timestamp" in fields          # 时间列永远在
    for must in ("session_id", "auth_result", "direction", "dst_ip"):
        assert must in fields, f"{must} 被查证字段挤掉了"
    # 预算没满时不该无故丢字段：15 个可选 + 3 必填 + source 也远小于 32
    assert "duration" in fields


def test_optional_budget_truncates_low_priority_not_high():
    """塞满 40 个可选字段：留下的一定是优先级表里的，丢掉的是表尾。"""
    optional = [f"filler_{i}" for i in range(40)] + ["session_id", "content_type",
                                                     "site_id", "duration"]
    stream = simple_stream(optional=optional, required=("ts", "src_ip"))
    fields = patrol._request_fields(stream)
    assert len(fields) == 32
    assert "session_id" in fields
    assert "filler_39" not in fields       # 不在优先级表 → 排最后 → 被截掉
    assert "timestamp" in fields


def test_src_ip_with_port_is_split_not_merged():
    """1.2.3.4:5678 必须拆成 IP + 端口：带端口会让同一 IP 变成不同候选。"""
    records = [{"src_ip": "1.2.3.4:5678"}, {"src_ip": "1.2.3.4:9999"},
               {"src_ip": "1.2.3.4"}]
    patrol._split_src_ip_port(records)
    assert records[0]["src_ip"] == "1.2.3.4" and records[0]["src_port"] == "5678"
    assert records[1]["src_port"] == "9999"
    assert "src_port" not in records[2]
    # 拆完两条同 IP 的日志归到同一个候选键
    assert {r["src_ip"] for r in records} == {"1.2.3.4"}


def test_src_ip_port_split_leaves_odd_values_alone():
    """端口越界 / 非 IP / IPv6 / 设备已单列端口：一律不动。"""
    records = [
        {"src_ip": "1.2.3.4:99999"},
        {"src_ip": "not-an-ip:80"},
        {"src_ip": "2001:db8::1"},
        {"src_ip": "1.2.3.4:5678", "src_port": "1234"},   # 设备已给端口，不覆盖
    ]
    patrol._split_src_ip_port(records)
    assert records[0]["src_ip"] == "1.2.3.4:99999"
    assert records[1]["src_ip"] == "not-an-ip:80"
    assert records[2]["src_ip"] == "2001:db8::1"
    assert records[3]["src_ip"] == "1.2.3.4:5678" and records[3]["src_port"] == "1234"


def test_default_optional_carries_correlation_fields_per_source():
    """各源默认复核字段包含本源的关联关键字段——否则新部署的流默认拿不到。"""
    assert {"session_id", "auth_result"} <= set(patrol_settings.DEFAULT_OPTIONAL["ztna"])
    assert {"direction"} <= set(patrol_settings.DEFAULT_OPTIONAL["nta"])
    assert {"rule_id", "dst_ip"} <= set(patrol_settings.DEFAULT_OPTIONAL["ips"])
    assert {"session_id", "rule_id"} <= set(patrol_settings.DEFAULT_OPTIONAL["waf"])


def test_threat_type_alias_feeds_attack_cat():
    """设备叫 attack_type / rule_category 时，攻击分类也要能采信。"""
    from app.services import attack_cat
    for name in ("threat_type", "attack_type", "rule_category"):
        record = {name: "sqli"}
        value = patrol._first(record, patrol.FIELD_ALIASES["threat_type"])
        assert attack_cat.categorize("某厂商自定义名称", value) == "sqli"


def test_request_fields_always_carries_domain_column():
    """域名列按时间列同等待遇：配置里没提 ``dst_domain`` 也要请求。

    2026-12-14 真机回归：``dst_domain`` 不在请求清单里时整列静默为空，而 url 在
    零信任流里是 ``/aaa/aaa`` 纯路径、派生不出域名，用户详情的域名就只剩 ``-``。
    这不是「少一条查证信息」，而是时间线 / 多域名统计整体失效，且不报任何错。
    """
    stream = {"required_fields": ["ts", "src_ip", "url"],
              "field_mapping": {"url": "request_uri"}}
    out = patrol._request_fields(stream)
    assert "dst_domain" in out
    assert "request_uri" in out


def test_domain_fallback_follows_mapping():
    """映射指到别的列时映射列要请求，裸 dst_domain 也要请求。

    试取实测消息里就叫 dst_domain；映射填歪的话，真列也不能丢。"""
    stream = {"required_fields": ["ts", "src_ip"],
              "field_mapping": {"dst_domain": "dst_host"}}
    out = patrol._request_fields(stream)
    assert "dst_host" in out
    assert "dst_domain" in out


def test_domain_fallback_survives_crowded_optional_budget():
    """复核字段塞满时被丢的是复核字段，域名列要保住（与时间列同一优先级）。"""
    stream = {"required_fields": ["ts", "src_ip"],
              "optional_fields": ["status_code", "method", "query"]}
    out = patrol._request_fields(stream)
    assert out.index("dst_domain") < out.index("status_code")
