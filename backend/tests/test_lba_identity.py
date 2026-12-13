"""LBA 身份解析测试：别名链兜底 + 必填口径。

背景（2026-12-13 真机）：零信任 ``employee_id`` 是消息级字段，只有部分消息携带。
旧实现只认 ``record["username"]``，映射没覆盖时整列空 → 4,033 条全判匿名 →
预聚合表数小时不涨。这里锁两件事：
1. 取不到 ``username`` 时按设备真实列名（employee_id / 工号）逐级兜底；
2. ``display_name`` 退回复核字段——它同样只有部分消息携带，挂必填会让这条流永久 degraded。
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


def test_username_falls_back_to_employee_name():
    """最后一级兜底：工号/姓名。宁可同名合并，也不整条丢弃。"""
    assert lba._record_username({"employee_name": "张三"}) == "张三"


def test_username_ignores_placeholders():
    for value in ("-", "", "  ", "anonymous", "null", "unknown"):
        assert lba._record_username({"username": value}) is None


def test_username_none_when_nothing_usable():
    assert lba._record_username({}) is None
    assert lba._record_username({"src_ip": "10.1.2.3"}) is None


def test_username_truncated_to_column_width():
    assert len(lba._record_username({"username": "u" * 200})) == 64


def test_ztna_required_drops_display_name():
    """display_name 退复核：真机部分消息不带工号，挂必填等于让流永久 degraded。"""
    required = DEFAULT_REQUIRED["ztna"]
    assert "username" in required          # 判定主体仍在必填
    assert "display_name" not in required
    assert "employee_name" in DEFAULT_OPTIONAL["ztna"]
