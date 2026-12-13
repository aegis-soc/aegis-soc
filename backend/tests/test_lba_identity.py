"""LBA 身份解析测试：主键口径 + 必填清单。

背景（2026-12-13 真机）：零信任的真实列叫 ``employee_id``，靠 ``field_mapping``
反写成契约字段 ``username``。这里锁三件事：

1. 取不到 ``username`` 时按设备真实列名（employee_id / 工号 / account）兜底——
   这些列名语义上确实是「主体 ID」，兜底不会改变聚合主体；
2. **绝不用 ``display_name``（姓名）兜底当主键**：姓名会重名、会改、可能只出现在
   部分消息里，拿它当键会让同一个人分裂、两个同名同事合并；
3. ``display_name`` 必须留在必填清单里，否则姓名列不会被请求，用户列表永远只有
   工号（2026-12-13 现场：必填被削到 4 项，姓名一起消失）。
"""
from __future__ import annotations

from app.services import lba
from app.services.patrol_settings import DEFAULT_OPTIONAL, DEFAULT_REQUIRED


def test_username_prefers_contract_field():
    assert lba._record_username({"username": "zhang.san"}) == "zhang.san"


def test_username_falls_back_to_employee_id():
    """映射没反写时，直接认设备列名——真机最常见的形态。"""
    assert lba._record_username({"employee_id": "3f2a9c11-7b04-4e6a"}) == "3f2a9c11-7b04-4e6a"


def test_username_falls_back_to_employee_no_and_account():
    assert lba._record_username({"employee_no": "E1001"}) == "E1001"
    assert lba._record_username({"account": "lisi"}) == "lisi"


def test_username_does_not_fall_back_to_display_name():
    """姓名不是主键：只有姓名时必须判匿名，不能拿它当用户名。

    反例的代价很具体——同名同事合并成一个人、员工改名后变成两个人，
    且 ``(username, bucket)`` 唯一键再也无法保证一个主体一行。
    匿名有独立落库（``(anonymous)`` 主体），不会丢流量。
    """
    assert lba._record_username({"employee_name": "张三"}) is None
    assert lba._record_username({"display_name": "张三", "employee_name": "张三"}) is None


def test_username_ignores_placeholders():
    for value in ("-", "", "  ", "anonymous", "null", "unknown"):
        assert lba._record_username({"username": value}) is None


def test_username_none_when_nothing_usable():
    assert lba._record_username({}) is None
    assert lba._record_username({"src_ip": "10.1.2.3"}) is None


def test_username_truncated_to_column_width():
    assert len(lba._record_username({"username": "u" * 200})) == 64


def test_ztna_required_keeps_display_name():
    """姓名必须在必填清单里，否则那一列根本不会被请求。

    2026-12-13 现场：必填被削成 ``ts/src_ip/ua_raw/dst_domain``，``display_name``
    不在任何清单里 → ``_request_fields`` 从不请求 ``employee_name`` → 返回里没有
    → 反写无值可写 → 用户列表永远只有工号。姓名不参与判定，但它是用户维度的
    展示主体，漏了就等于「有工号没姓名」。
    """
    required = DEFAULT_REQUIRED["ztna"]
    assert "username" in required          # 判定主体
    assert "display_name" in required      # 展示主体，必须被请求


def test_ztna_optional_holds_contract_names_only():
    """复核字段只放契约名，设备列名交给映射——换环境只改映射，不动清单。"""
    optional = DEFAULT_OPTIONAL["ztna"]
    assert "employee_name" not in optional      # 设备列名不该出现在契约清单
    assert "session_id" in optional
