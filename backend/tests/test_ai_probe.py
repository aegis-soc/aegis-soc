"""AI 连通性测试（系统设置 → 运行配置 → 测试连接）。

这个按钮的价值不在"显示成功"，而在**失败时能说清是哪一步错了**：地址不对、
密钥不认、模型不在、网络不通，四种情况的处置完全不同。所以测的是三件事：

1. 诊断映射：能不能把 401/404/超时翻成人话；
2. 临时端点：页面还没保存的值能直接测，且绝不落库；
3. 密钥不外泄：审计、接口响应里都不能出现明文。
"""
from __future__ import annotations

import json

import pytest

from app.database import SessionLocal
from app.models import AiCallLog, OperationAudit
from app.runtime import runtime
from app.services.ai import client as ai_client
from app.services.ai import guard

GOOD_URL = "https://ark.cn-beijing.volces.com/api/v3"
GOOD_KEY = "sk-probe-0123456789abcdef"
FORM_KEY = "sk-form-9876543210zyxwvu"


@pytest.fixture()
def saved_endpoint(monkeypatch):
    """模拟「页面保存过」的地址、密钥与模型。"""
    monkeypatch.setitem(runtime._values, "ai_llm_base_url", GOOD_URL)
    monkeypatch.setitem(runtime._values, "ai_llm_api_key", GOOD_KEY)
    monkeypatch.setitem(runtime._values, "ai_llm_model", "ep-20240101-abcdef")
    monkeypatch.setitem(runtime._values, "ai_external_level", "summary")
    return GOOD_URL, GOOD_KEY


def _fake(seen, text="pong"):
    def _complete(messages, **kwargs):
        seen.append({"messages": messages, **kwargs})
        return text
    return _complete


def _fake_fail(seen, error):
    def _complete(messages, **kwargs):
        seen.append(kwargs)
        raise RuntimeError(error)
    return _complete


# ---------------------------------------------------------------- 输入校验

def test_probe_asks_for_url_when_missing(client, monkeypatch):
    monkeypatch.setitem(runtime._values, "ai_llm_base_url", "")
    monkeypatch.setitem(runtime._values, "ai_llm_api_key", GOOD_KEY)
    with SessionLocal() as db:
        result = guard.probe(db=db)
    assert result["status"] == "invalid"
    assert result["ok"] is False
    assert "地址" in result["reason"]


def test_probe_rejects_url_without_scheme(client, saved_endpoint):
    with SessionLocal() as db:
        result = guard.probe(db=db, base_url="ark.cn-beijing.volces.com/api/v3")
    assert result["status"] == "invalid"
    assert "http" in result["reason"]


def test_probe_asks_for_key_when_missing(client, monkeypatch):
    monkeypatch.setitem(runtime._values, "ai_llm_base_url", GOOD_URL)
    monkeypatch.setitem(runtime._values, "ai_llm_api_key", "")
    with SessionLocal() as db:
        result = guard.probe(db=db)
    assert result["status"] == "invalid"
    assert "Key" in result["reason"]


# ---------------------------------------------------------------- 成功路径

def test_probe_success_and_audit(client, saved_endpoint, monkeypatch):
    seen: list[dict] = []
    monkeypatch.setattr(ai_client, "complete", _fake(seen))
    with SessionLocal() as db:
        result = guard.probe(db=db)
        row = db.query(AiCallLog).filter_by(purpose="connectivity_test").one()
        assert row.status == "ok"
        assert GOOD_KEY not in str(row.__dict__)

    assert result["ok"] is True
    assert result["reply_preview"] == "pong"
    assert result["provider"] == "ark"
    assert result["model"] == "ep-20240101-abcdef"
    assert result["key_tail"] == GOOD_KEY[-4:]
    # 请求里不能带业务内容，只有固定的握手消息
    assert seen[0]["messages"] == [{"role": "user", "content": "Reply with exactly: pong"}]
    assert seen[0]["endpoint"].api_key == GOOD_KEY


# ---------------------------------------------------------------- 失败诊断

@pytest.mark.parametrize("error,fragment", [
    ('HTTP 401 {"error":"invalid api key"}', "密钥"),
    ("HTTP 403 forbidden", "权限"),
    ("HTTP 404 Not Found", "路径"),
    ("HTTP 429 rate limit exceeded", "限流"),
    ("HTTP 400 model `foo` not found", "模型"),
    ("HTTP 502 Bad Gateway", "上游"),
    ("timed out", "超时"),
    ("<urlopen error [Errno -2] Name or service not known>", "解析"),
    ("[WinError 10061] 由于目标计算机积极拒绝，无法连接。", "拒绝"),
    ("Remote end closed connection without response", "关闭了连接"),
    ("Connection reset by peer", "重置"),
    ("EOF occurred in violation of protocol", "TLS"),
    ("接口返回空内容", "没有回复"),
])
def test_probe_translates_errors(client, saved_endpoint, monkeypatch, error, fragment):
    seen: list[dict] = []
    monkeypatch.setattr(ai_client, "complete", _fake_fail(seen, error))
    with SessionLocal() as db:
        result = guard.probe(db=db)
        row = db.query(AiCallLog).filter_by(purpose="connectivity_test").one()
        assert row.status == "failed"
        assert GOOD_KEY not in str(row.__dict__)

    assert result["status"] == "failed"
    assert result["ok"] is False
    # 原因与建议是一个整体：有的情况在原因里点破，有的在建议里给出处置
    combined = f"{result['reason']} {result['advice']}"
    assert fragment in combined, combined
    assert result["advice"], "失败必须给出下一步，否则等于让人猜"
    assert error[:20] in result["raw_error"]


def test_unknown_error_still_returns_raw_text(client, saved_endpoint, monkeypatch):
    monkeypatch.setattr(ai_client, "complete", _fake_fail([], "something odd happened"))
    with SessionLocal() as db:
        result = guard.probe(db=db)
    assert result["status"] == "failed"
    assert "something odd happened" in result["raw_error"]


def test_illegal_url_characters_are_diagnosed_not_500(client, saved_endpoint, monkeypatch):
    """复制粘贴带进空格时，urllib 在发出去之前就抛 ValueError，不能冒成 500。"""
    with SessionLocal() as db:
        result = guard.probe(db=db, base_url="https://abc def.example.com/v1")
    assert result["status"] == "failed"
    assert "空格" in result["reason"]


# ---------------------------------------------------------------- 临时端点

def test_probe_can_test_unsaved_form_values(client, saved_endpoint, monkeypatch):
    seen: list[dict] = []
    monkeypatch.setattr(ai_client, "complete", _fake(seen))
    with SessionLocal() as db:
        result = guard.probe(db=db, base_url="https://api.openai.com/v1",
                             api_key=FORM_KEY, model="gpt-4o-mini", source="form")

    endpoint = seen[0]["endpoint"]
    assert endpoint.base_url == "https://api.openai.com/v1"
    assert endpoint.api_key == FORM_KEY
    assert result["source"] == "form"
    assert result["provider"] == "openai"
    # 表单值只是借道，不能悄悄改掉运行期配置
    assert runtime.ai_llm_api_key == GOOD_KEY
    assert runtime.ai_llm_base_url == GOOD_URL


def test_probe_only_key_override_keeps_saved_url(client, saved_endpoint, monkeypatch):
    seen: list[dict] = []
    monkeypatch.setattr(ai_client, "complete", _fake(seen))
    with SessionLocal() as db:
        result = guard.probe(db=db, api_key=FORM_KEY)
    assert seen[0]["endpoint"].base_url == GOOD_URL
    assert seen[0]["endpoint"].api_key == FORM_KEY
    assert result["key_tail"] == FORM_KEY[-4:]


def test_probe_endpoint_hides_query_credentials(client, saved_endpoint, monkeypatch):
    """有些网关把 token 塞在 query 里：回显地址时必须剥掉。"""
    seen: list[dict] = []
    monkeypatch.setattr(ai_client, "complete", _fake(seen))
    with SessionLocal() as db:
        result = guard.probe(db=db, base_url="https://gw.example.com/v1?token=abcd1234")
    assert "token" not in result["endpoint"]
    assert result["endpoint"] == "https://gw.example.com/v1"


# ---------------------------------------------------------------- 提示

def test_probe_warns_when_egress_disabled(client, saved_endpoint, monkeypatch):
    monkeypatch.setitem(runtime._values, "ai_external_level", "none")
    monkeypatch.setattr(ai_client, "complete", _fake([]))
    with SessionLocal() as db:
        result = guard.probe(db=db)
    assert result["ok"] is True, "档位关着也要能测连通性，否则没法排查"
    assert any("不外发" in hint for hint in result["hints"])


# ---------------------------------------------------------------- 接口

def test_api_probe_requires_login(client):
    assert client.post("/api/v1/system/config/ai/test", json={}).status_code == 401


def test_api_probe_ignores_mask_as_key(client, auth_headers, saved_endpoint, monkeypatch):
    """页面把掩码误传上来时不能当成一把真钥匙去试。"""
    seen: list[dict] = []
    monkeypatch.setattr(ai_client, "complete", _fake(seen))
    response = client.post("/api/v1/system/config/ai/test",
                           json={"api_key": "********"}, headers=auth_headers)
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["ok"] is True
    assert seen[0]["endpoint"].api_key == GOOD_KEY
    assert "sk-probe" not in response.text


def test_api_probe_audits_result_without_secrets(client, auth_headers, saved_endpoint, monkeypatch):
    monkeypatch.setattr(ai_client, "complete", _fake([]))
    client.post("/api/v1/system/config/ai/test",
                json={"api_key": FORM_KEY, "base_url": GOOD_URL}, headers=auth_headers)
    with SessionLocal() as db:
        row = db.query(OperationAudit).filter_by(op_type="AI_CONNECTION_TEST").one()
        assert FORM_KEY not in str(row.content)
        assert GOOD_KEY not in str(row.content)
        payload = json.loads(row.content)
        assert payload["ok"] is True
        assert payload["provider"] == "ark"
