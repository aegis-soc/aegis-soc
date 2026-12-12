"""巡检接口契约：规则清单、通知配置的保存与回读。

「配了不显示」这类问题在日志源上已经踩过一次（schema 漏字段，PUT 200 但库空），
所以通知配置同样按 JSON 往返验一遍，而不是只看保存返回码。
"""
from __future__ import annotations


def test_rule_catalog_endpoint(client, auth_headers):
    resp = client.get("/api/v1/patrols/rules", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["ip"] and data["account"]
    sample = next(r for r in data["ip"] if r["key"] == "web_attack_payload")
    assert sample["weight"] == 5
    assert sample["threshold"] and sample["desc"]


def test_notify_config_roundtrip(client, auth_headers):
    resp = client.put("/api/v1/patrols/config",
                      json={"notify": {"enabled": True,
                                       "feishu_url": "https://open.feishu.cn/open-apis/bot/v2/hook/abc123456",
                                       "min_would_block": 2, "max_items": 5}},
                      headers=auth_headers)
    assert resp.status_code == 200, resp.text
    got = client.get("/api/v1/patrols/config", headers=auth_headers).json()["data"]["notify"]
    assert got["enabled"] is True
    assert got["feishu_set"] is True
    assert got["min_would_block"] == 2
    assert got["max_items"] == 5
    # webhook 是凭据：只回提示，不回明文
    assert "abc123456" not in got["feishu_hint"]


def test_notify_keeps_webhook_when_only_toggling(client, auth_headers):
    url = "https://open.feishu.cn/open-apis/bot/v2/hook/keepme"
    client.put("/api/v1/patrols/config", json={"notify": {"feishu_url": url}},
               headers=auth_headers)
    # 只改阈值、不带 URL（页面会带掩码或空串）→ 不能把 webhook 冲掉
    client.put("/api/v1/patrols/config",
               json={"notify": {"feishu_url": "", "min_would_block": 3}},
               headers=auth_headers)
    got = client.get("/api/v1/patrols/config", headers=auth_headers).json()["data"]["notify"]
    assert got["feishu_set"] is True
    assert got["min_would_block"] == 3


def test_notify_test_requires_webhook(client, auth_headers):
    client.put("/api/v1/patrols/config",
               json={"notify": {"feishu_url": ""}, "clear_feishu": True},
               headers=auth_headers)
    resp = client.post("/api/v1/patrols/notify/test", headers=auth_headers)
    assert resp.status_code == 400
    assert "Webhook" in resp.json()["msg"]


def test_alert_list_omits_raw_payload(client, auth_headers):
    """列表不返回原始报文（体积），详情才返回——否则一页 20 条会拖出几百 KB。"""
    from app.database import SessionLocal
    from app.models import AlertEvent

    db = SessionLocal()
    try:
        db.add(AlertEvent(alert_id="patrol-1", source_system="patrol",
                          title="巡检", status="processed", raw_payload='{"items":[]}'))
        db.commit()
    finally:
        db.close()
    rows = client.get("/api/v1/alerts", headers=auth_headers).json()["data"]["items"]
    assert rows and "raw_payload" not in rows[0]
    detail = client.get(f"/api/v1/alerts/{rows[0]['id']}", headers=auth_headers).json()["data"]
    assert detail["raw_payload"] == '{"items":[]}'
