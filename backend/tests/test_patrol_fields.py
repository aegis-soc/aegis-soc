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
    """刻意不收的泛名：``status`` / ``bytes`` / ``method`` 会被其它语义吸走。"""
    for platform in ("status_code", "out_bytes", "method", "query"):
        assert "status" not in patrol.FIELD_ALIASES[platform]
        assert "bytes" not in patrol.FIELD_ALIASES[platform]
        assert "method" not in patrol.FIELD_ALIASES[platform]
        assert "query" not in patrol.FIELD_ALIASES[platform]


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
