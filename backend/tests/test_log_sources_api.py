"""数据源局部更新的入参契约（PUT /log-sources/{code}）。

2026-12-12 用户报「值映射加了不显示」：`LogSourceUpdate` 里没有 `value_mapping`
字段，pydantic 默认忽略未声明字段 —— 前端保存拿到 200、库里什么都没写，抽屉
重开一片空白、列表「映射」列也永远是 0。`ip_whitelist` 同病（PUT 也不接受）。
`log_nature` 之前踩过同一个坑（schema 注释里已记过），说明「漏一个字段」不是
一次性的疏忽，需要一条按 JSON 往返的测试来兜住。
"""
from __future__ import annotations


def _item(client, headers, code="ips"):
    resp = client.get("/api/v1/log-sources", headers=headers)
    assert resp.status_code == 200, resp.text
    return next(i for i in resp.json()["data"]["items"] if i["source_code"] == code)


def test_update_accepts_value_mapping(client, auth_headers):
    """值映射必须真的落库，再原样读回来。"""
    payload = {"action": {"1": "observe", "3": "block", "8": "ban"}}
    resp = client.put("/api/v1/log-sources/ips", json={"value_mapping": payload},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert _item(client, auth_headers)["value_mapping"] == payload


def test_update_accepts_ip_whitelist(client, auth_headers):
    """白名单同样不能只留在前端：探针 IP 不排除，巡检会把它当攻击源。"""
    resp = client.put("/api/v1/log-sources/ips",
                      json={"ip_whitelist": ["180.184.86.192", "203.0.113.9"]},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert _item(client, auth_headers)["ip_whitelist"] == ["180.184.86.192", "203.0.113.9"]


def test_update_accepts_field_mapping(client, auth_headers):
    """字段映射是同一份 schema 里的对照组（它一直在，之前没被漏掉）。"""
    resp = client.put("/api/v1/log-sources/ips",
                      json={"field_mapping": {"action": "waf_action"}},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert _item(client, auth_headers)["field_mapping"] == {"action": "waf_action"}


def test_partial_update_keeps_other_fields(client, auth_headers):
    """只传 value_mapping 时，别的配置不能被清空（PUT 是局部更新，不是整体覆盖）。"""
    before = _item(client, auth_headers)
    client.put("/api/v1/log-sources/ips",
               json={"value_mapping": {"action": {"1": "observe"}}},
               headers=auth_headers)
    after = _item(client, auth_headers)
    assert after["value_mapping"] == {"action": {"1": "observe"}}
    assert after["required_fields"] == before["required_fields"]
    assert after["optional_fields"] == before["optional_fields"]
    assert after["stream_id"] == before["stream_id"]


def test_schema_covers_every_updatable_field():
    """服务层「允许写」的字段，入参模型必须都接得住——否则静默丢弃。

    UPDATABLE 是 update_source 的白名单，schema 是 HTTP 层的入口。两者少一个
    字段就是「页面能填、接口收不到、库里没有」的三段静默失效，任何单侧测试都
    看不出来，只能这样对着比。
    """
    from app.schemas import LogSourceUpdate
    from app.services.log_sources import UPDATABLE

    missing = sorted(UPDATABLE - set(LogSourceUpdate.model_fields))
    assert not missing, f"LogSourceUpdate 缺字段：{missing}"
