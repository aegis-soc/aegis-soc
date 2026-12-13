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
from app.services import patrol_settings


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


def test_identity_native_column_warns_about_contract():
    """必填直接写设备列名能取到值，但反写会 pop 掉它，契约会报 100% 缺失。"""
    stream = _ztna(required_fields=["ts", "src_ip", "employee_id"])
    _, warnings = patrol_settings.validate_stream(stream)
    hit = [w for w in warnings if "employee_id" in w and "100%" in w]
    assert len(hit) == 1
    assert "username" in hit[0]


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
