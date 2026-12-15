"""数据源配置的「能保存、但会静默坏掉」提示测试。

2026-12-13 真机：ZTNA 必填被削成 ``ts/src_ip/ua_raw/dst_domain``，``username``
从此不在请求清单里——映射配得再对也不会执行（``_request_fields`` 只对
required/optional 里出现的平台字段套映射）。结果 4,927 条全判匿名、整条丢弃，
页面把一次配置事故显示成「该时段没人登录」。

而保存接口 200、试取"成功"、采集器照跑，**没有任何一处会报错**。所以这三类
判据必须在保存时就说出来，而不是等三天后回看 anon 数才发现：

1. 身份列不在请求清单（LBA 恒空）；
2. 必填里写设备列名（反写会 pop，契约假报 100% 缺失）；
3. query 里 ``_exists_`` 少冒号（条件静默失效，认证前流量混进来）。
"""
from __future__ import annotations

from app.database import SessionLocal
from app.services import patrol, patrol_settings


def _ztna(**kwargs):
    stream = {
        "name": "ZTNA",          # normalize_streams 会丢弃没有 name 的项
        "source_code": "ztna",
        "required_fields": ["ts", "src_ip", "username", "dst_domain"],
        "optional_fields": ["session_id", "user_id"],
        "field_mapping": {"username": "employee_id"},
        "query": "",
    }
    stream.update(kwargs)
    return stream


# ---------------------------------------------------------------- 身份列
def test_identity_present_no_warning():
    errors, warnings = patrol_settings.validate_stream(_ztna())
    assert errors == []
    assert not [w for w in warnings if "身份" in w or "username" in w]


def test_identity_missing_warns():
    """必填与复核里都没有 username：请求清单里没有身份列，行为分析恒空。"""
    stream = _ztna(required_fields=["ts", "src_ip", "ua_raw", "dst_domain"],
                   optional_fields=["session_id", "user_id"])
    _, warnings = patrol_settings.validate_stream(stream)
    hit = [w for w in warnings if "没有请求身份列" in w]
    assert len(hit) == 1
    # 提示要指出「映射存在也会失效」，否则人会以为配了映射就没事
    assert "employee_id" in hit[0] and "不会被执行" in hit[0]


def test_identity_only_in_optional_still_ok():
    """身份列放复核里也能被请求：判据是「在不在清单」而不是「在不在必填」。"""
    stream = _ztna(required_fields=["ts", "src_ip"],
                   optional_fields=["username"])
    _, warnings = patrol_settings.validate_stream(stream)
    assert not [w for w in warnings if "没有请求身份列" in w]


def test_identity_native_column_is_blocking_error():
    """必填写设备列名：能取到值，但反写没有对应的平台字段 → 现在是阻断错误。

    2026-12-13 之前这里是 warning（配置能存下来），真机上就是这么把 4,927 条全
    弄成匿名的：请求成功了、``username`` 永远为空。**能存下来的错误配置等于没报**，
    所以改了保存语义——清单里只允许契约字段。
    """
    stream = _ztna(required_fields=["ts", "src_ip", "employee_id"])
    errors, warnings = patrol_settings.validate_stream(stream)
    hit = [e for e in errors if "employee_id" in e]
    assert len(hit) == 1
    # 报错必须给出正确改法，否则用户只知道"非法"，还是会把设备名往清单里塞
    assert "username" in hit[0] and "映射" in hit[0]
    # 同一件事不在 warnings 里重报一遍
    assert not [w for w in warnings if "100%" in w]


def test_identity_check_only_applies_to_ztna():
    """IPS 没有用户维度，不该被身份列规则打扰。"""
    stream = _ztna(source_code="ips", required_fields=["ts", "src_ip", "action"])
    _, warnings = patrol_settings.validate_stream(stream)
    assert not [w for w in warnings if "身份" in w]


def test_identity_warning_replaces_suggested_duplicate():
    """同一件事只报一条：更强的身份提示出现时，去掉「建议补充 username」。"""
    stream = _ztna(required_fields=["ts", "src_ip"], optional_fields=[])
    _, warnings = patrol_settings.validate_stream(stream)
    assert len([w for w in warnings if "username" in w]) == 1


# ---------------------------------------------------------------- 契约层封闭集合
# 必填/复核清单只能从平台契约字段里选。自由输入（老页面的 allow-create）能写进
# 设备列名、旧版前端的野字段、拼错的名字——三者都会「请求成功、反写无门」，
# 且不产生任何错误痕迹。
def test_unknown_name_in_required_is_error():
    stream = _ztna(required_fields=["ts", "src_ip", "url_query"])
    errors, _ = patrol_settings.validate_stream(stream)
    assert [e for e in errors if "url_query" in e and "不是平台字段" in e]


def test_unknown_name_in_optional_is_error():
    stream = _ztna(optional_fields=["ua_browser"])
    errors, _ = patrol_settings.validate_stream(stream)
    assert [e for e in errors if "ua_browser" in e and "复核" in e]


def test_device_column_on_mapping_left_is_error():
    """映射左侧也必须是平台字段：左侧写设备名等于凭空造一个契约字段。"""
    stream = _ztna(field_mapping={"username": "employee_id",
                                  "employee_id": "employee_id_raw"})
    errors, _ = patrol_settings.validate_stream(stream)
    assert [e for e in errors if "employee_id" in e and "字段映射左侧" in e]


def test_value_mapping_key_must_be_contract_field():
    """值映射的键只认平台字段（规则层按 action 取），写成 waf_action 永远不生效。"""
    stream = _ztna(value_mapping={"waf_action": {"1": "block"}})
    errors, _ = patrol_settings.validate_stream(stream)
    assert [e for e in errors if "waf_action" in e and "值映射" in e]


def test_contract_error_reported_once_per_name():
    """同一个野生名字出现在必填和复核里，只报一条，别刷屏。"""
    stream = _ztna(required_fields=["ts", "src_ip", "url_query"],
                   optional_fields=["url_query"])
    errors, _ = patrol_settings.validate_stream(stream)
    assert len([e for e in errors if "url_query" in e]) == 1


def test_valid_contract_config_has_no_errors():
    """合法配置不能被新规则误伤（回归基线）。"""
    errors, _ = patrol_settings.validate_stream(_ztna())
    assert errors == []


def test_catalog_covers_every_contract_field():
    catalog = patrol_settings.field_catalog()
    names = {item["name"] for item in catalog["items"]}
    assert names == set(patrol_settings.ROLE_LABELS)
    # 这三项曾在前端硬编码清单里缺失（display_name / dst_domain / l7_app_request_type），
    # 关掉自由输入后它们就再也选不回来了——目录必须带全。
    assert {"display_name", "dst_domain", "l7_app_request_type"} <= names
    assert set(catalog["presets"]) == {"ips", "waf", "ztna", "nta"}
    assert "username" in catalog["presets"]["ztna"]["required"]


def test_catalog_never_lists_device_columns():
    """目录里不允许出现设备列名——那是映射右侧的东西。"""
    names = {item["name"] for item in patrol_settings.field_catalog()["items"]}
    assert not ({"employee_id", "employee_name", "waf_action", "r_url",
                 "xforwardedfor"} & names)


def test_catalog_marks_derived_fields():
    """派生字段（平台现算）标出来：选了不会被请求，页面要能提示。"""
    by_name = {item["name"]: item for item in patrol_settings.field_catalog()["items"]}
    assert by_name["ua_family"]["derived"] is True
    assert by_name["username"]["derived"] is False


def test_default_required_only_contains_contract_fields():
    """默认值自己也要守规矩：WAF 曾把 waf_action / r_url / xforwardedfor 写进必填。"""
    for code, fields in patrol_settings.DEFAULT_REQUIRED.items():
        bad = [f for f in fields if f not in patrol_settings.CONTRACT_FIELD_SET]
        assert not bad, f"{code} 默认必填含非契约字段：{bad}"
    for spec in patrol_settings.DEFAULT_STREAMS:
        bad = [f for f in spec["required_fields"]
               if f not in patrol_settings.CONTRACT_FIELD_SET]
        assert not bad, f"{spec['source_code']} 默认流含非契约字段：{bad}"


# ---------------------------------------------------------------- 阻断落点
def test_save_api_rejects_device_column_in_required(client, auth_headers):
    """HTTP 层必须真的 400：只在前端拦，等于换个客户端就能绕过去。"""
    resp = client.put("/api/v1/log-sources/ztna",
                      json={"required_fields": ["ts", "src_ip", "employee_id"]},
                      headers=auth_headers)
    assert resp.status_code == 400
    assert "employee_id" in resp.json()["msg"]


def test_field_catalog_api_returns_presets(client, auth_headers):
    resp = client.get("/api/v1/log-sources/field-catalog", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["items"] and data["presets"]["ztna"]["required"]


# ---------------------------------------------------------------- 单源保存 vs 全量校验
# 数据源页是 PUT /log-sources/{code}：一次只改一条源。但它底下走的是同一份「整表
# streams」写路径，最初实现里 save() 会校验**全部**启用的源——于是修好 WAF 保存时
# 被未修的 ZTNA 挡住，去修 ZTNA 又被 WAF 挡住，两条都存不进去，只剩死循环。
# 校验范围必须与提交范围一致。
def _break_two_sources(db):
    """把 ztna / waf 同时写成非法配置，模拟现场两条源都带历史脏数据。"""
    from app.models import PatrolSetting
    cfg = patrol_settings.save(db, {"streams": [dict(s) for s in patrol_settings.DEFAULT_STREAMS]},
                               operator="test")
    streams = [dict(s) for s in cfg.streams]
    for stream in streams:
        if stream["source_code"] == "ztna":
            stream["required_fields"] = ["ts", "src_ip", "employee_id"]
        if stream["source_code"] == "waf":
            stream["required_fields"] = ["ts", "src_ip", "waf_action", "r_url"]
    row = db.get(PatrolSetting, 1)
    row.streams = streams
    db.commit()


def test_single_source_save_not_blocked_by_peer(client, auth_headers):
    """修好一条就让它存进去：不能被另一条未修的源挡死。"""
    with SessionLocal() as db:
        _break_two_sources(db)

    resp = client.put("/api/v1/log-sources/waf",
                      json={"required_fields": ["ts", "src_ip", "action", "url"]},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    # 另一条源的问题要说出来，但不阻断这次保存
    others = resp.json()["data"]["other_sources"]
    assert [o["source_code"] for o in others if o["errors"]] == ["ztna"]

    resp = client.put("/api/v1/log-sources/ztna",
                      json={"required_fields": ["ts", "src_ip", "username"]},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text


def test_full_config_save_still_validates_every_source(client):
    """配置页是整表保存，仍要全量校验——否则坏配置能从另一条路径绕进来。"""
    import pytest
    from app.common import BizError

    with SessionLocal() as db:
        _break_two_sources(db)
        streams = [dict(s) for s in patrol_settings.load(db).streams]
        with pytest.raises(BizError) as exc:
            patrol_settings.save(db, {"streams": streams})
    assert "设备列名" in str(exc.value)


# ---------------------------------------------------------------- query 语法
def test_query_exists_without_colon_warns():
    stream = _ztna(query="(NOT _exists_l7_app_request_type) AND zt_policy_name:xx")
    _, warnings = patrol_settings.validate_stream(stream)
    assert [w for w in warnings if "_exists_" in w]


def test_query_exists_with_colon_ok():
    stream = _ztna(query='(NOT _exists_: l7_app_request_type) AND zt_policy_name:"xx"')
    _, warnings = patrol_settings.validate_stream(stream)
    assert not [w for w in warnings if "_exists_" in w]


def test_query_empty_ok():
    _, warnings = patrol_settings.validate_stream(_ztna(query=""))
    assert not [w for w in warnings if "_exists_" in w]


# ---------------------------------------------------------------- 输出层
def test_public_exposes_warnings_for_every_stream(client):
    """配置页/数据源页读的就是 public()：每条流都必须带 warnings 键。"""
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
    view = patrol_settings.public(cfg)
    assert view["streams"]
    assert all(isinstance(s.get("warnings"), list) for s in view["streams"])


def test_saved_broken_config_surfaces_warning(client):
    """坏配置能存（不阻断），但读回来必须带着警告——否则等于没提醒。"""
    stream = _ztna(required_fields=["ts", "src_ip"], optional_fields=[])
    with SessionLocal() as db:
        patrol_settings.save(db, {"streams": [stream]})
        cfg = patrol_settings.load(db)
    view = patrol_settings.public(cfg)
    ztna = next(s for s in view["streams"] if s["source_code"] == "ztna")
    assert [w for w in ztna["warnings"] if "没有请求身份列" in w]

# ---------------------------------------------------------------- 抢列映射
def test_stealing_mapping_warns():
    """真机 2026-12-15：dst_ip → dst_domain 把 dst_domain 列反写进 dst_ip。

    能存但不阻断，必须给明确警告：运行时该映射已被忽略，应删除这一行。
    """
    stream = _ztna(field_mapping={"username": "employee_id", "dst_ip": "dst_domain"})
    errors, warnings = patrol_settings.validate_stream(stream)
    hit = [w for w in warnings if "抢了契约字段" in w]
    assert len(hit) == 1
    assert "dst_ip" in hit[0] and "dst_domain" in hit[0] and "删除" in hit[0]
    assert not [e for e in errors if "dst_domain" in e]


def test_normal_mapping_not_flagged_as_stealing():
    """右侧是设备列名（不在契约字段里）的映射不能被误报。"""
    stream = _ztna(field_mapping={"username": "employee_id", "url": "request_uri"})
    _, warnings = patrol_settings.validate_stream(stream)
    assert not [w for w in warnings if "抢了契约字段" in w]


# ---------------------------------------------------------------- 单流取数上限
def test_stream_limit_defaults_to_inherit():
    """没配就是 0（跟随全局）：老配置读出来不能凭空多一个额度。"""
    streams = patrol_settings.normalize_streams([_ztna()])
    assert streams[0]["max_records"] == 0


def test_stream_limit_clamped():
    """乱填退回「跟随全局」，超出上界按 10000 收——这不是安全边界，不该阻断保存。"""
    for raw, want in ((6000, 6000), ("8000", 8000), (99999, 10000),
                      (-5, 0), ("abc", 0), (None, 0)):
        streams = patrol_settings.normalize_streams([_ztna(max_records=raw)])
        assert streams[0]["max_records"] == want, (raw, streams[0]["max_records"])


def test_default_streams_carry_the_key():
    """空配置回退默认流时形状要一致：缺键会让前端数字框和扫描量口径各读一套。"""
    from types import SimpleNamespace
    for stream in patrol_settings.normalize_streams([]):
        assert "max_records" in stream
    # 覆盖项优先，0 跟随全局
    cfg = SimpleNamespace(max_records=2000)
    assert patrol._stream_limit({"max_records": 6000}, cfg) == 6000
    assert patrol._stream_limit({"max_records": 0}, cfg) == 2000
    assert patrol._stream_limit({}, cfg) == 2000


def test_single_source_save_persists_max_records(client, auth_headers):
    """按流上限要能存下来，且列表接口同时给出全局值（页面用它做占位说明）。"""
    resp = client.put("/api/v1/log-sources/ztna",
                      json={"max_records": 6000}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["source"]["max_records"] == 6000

    listing = client.get("/api/v1/log-sources", headers=auth_headers).json()["data"]
    ztna = next(s for s in listing["items"] if s["source_code"] == "ztna")
    assert ztna["max_records"] == 6000
    assert listing["summary"]["max_records"] > 0

    # 清回 0 就是「跟随全局」，不能因为省略字段而保留旧值
    resp = client.put("/api/v1/log-sources/ztna",
                      json={"max_records": 0}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["source"]["max_records"] == 0
