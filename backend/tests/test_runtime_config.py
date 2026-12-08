"""运行期配置（系统设置 → 运行配置）的行为边界。

重点不是"能存能读"，而是三件最容易出事的地方：

1. 主密钥缺失时**绝不退回明文**——退回明文会在用户不知情的情况下把凭据写成
   可读的，比保存失败危险得多；
2. 接口回给前端的结构里不能出现密钥明文（审计表同理）；
3. 页面回填掩码后一保存，不能把已有密钥冲掉。
"""
from __future__ import annotations

import pytest

from app.database import SessionLocal
from app.models import SystemSetting
from app.runtime import RuntimeConfig
from app.services import crypto, sysconf

HEX_KEY = "00" * 32


@pytest.fixture()
def master(monkeypatch):
    monkeypatch.setenv("AEGIS_MASTER_KEY", HEX_KEY)
    return HEX_KEY


# ---------------------------------------------------------------- 加密信封

def test_encrypt_roundtrip(master):
    blob = crypto.encrypt("sk-secret-value")
    assert blob.startswith(crypto.PREFIX)
    assert "sk-secret-value" not in blob          # 密文里不能出现明文片段
    assert crypto.decrypt(blob) == "sk-secret-value"
    assert crypto.tail(blob) == "alue"


def test_same_plaintext_yields_different_ciphertext(master):
    """随机 nonce：同一个 Key 重新保存，密文不应相同（否则可比对出"没改"）。"""
    assert crypto.encrypt("same") != crypto.encrypt("same")


def test_missing_master_key_refuses_to_encrypt(monkeypatch):
    monkeypatch.delenv("AEGIS_MASTER_KEY", raising=False)
    assert crypto.configured() is False
    with pytest.raises(crypto.MasterKeyMissing):
        crypto.encrypt("x")


def test_bad_master_key_format_is_rejected(monkeypatch):
    """长度看着像、内容是乱码的密钥要报格式错，而不是当成 base64 硬解。"""
    monkeypatch.setenv("AEGIS_MASTER_KEY", "zz" * 32)
    with pytest.raises(crypto.MasterKeyMissing):
        crypto.master_key()


def test_wrong_master_key_raises_decrypt_error(master, monkeypatch):
    blob = crypto.encrypt("x")
    monkeypatch.setenv("AEGIS_MASTER_KEY", "11" * 32)
    with pytest.raises(crypto.DecryptError):
        crypto.decrypt(blob)


def test_legacy_plaintext_passes_through(master):
    """老库里的明文（patrol_setting.mcp_token）读取时不能报错，否则升级即崩。"""
    assert crypto.decrypt("legacy-plain") == "legacy-plain"
    assert crypto.is_encrypted("legacy-plain") is False


# ---------------------------------------------------------------- 落库口径

def test_secret_is_stored_as_ciphertext(client, master):
    with SessionLocal() as db:
        sysconf.write(db, {"ai_llm_api_key": "sk-abcdef123456"}, "tester")
        db.commit()
        row = db.query(SystemSetting).filter_by(skey="ai_llm_api_key").one()
        assert row.svalue.startswith(crypto.PREFIX)
        assert "sk-abcdef123456" not in row.svalue
        assert sysconf.read_raw(db)["ai_llm_api_key"] == "sk-abcdef123456"


def test_write_refuses_secret_without_master_key(client, monkeypatch):
    monkeypatch.delenv("AEGIS_MASTER_KEY", raising=False)
    with SessionLocal() as db:
        with pytest.raises(ValueError, match="AEGIS_MASTER_KEY"):
            sysconf.write(db, {"ai_llm_api_key": "sk-x"}, "tester")
        # 失败就什么都不该写：不能留下半条明文
        assert db.query(SystemSetting).filter_by(skey="ai_llm_api_key").first() is None


def test_describe_never_returns_plaintext(client, master):
    with SessionLocal() as db:
        sysconf.write(db, {"ai_llm_api_key": "sk-abcdef123456"}, "tester")
        db.commit()
        data = sysconf.describe(db)
    item = next(i for i in data["items"] if i["key"] == "ai_llm_api_key")
    assert item["set"] is True and item["source"] == "db"
    assert item["value"] == sysconf.MASK
    assert item["tail"] == "3456"
    assert "sk-abcdef123456" not in str(data)


def test_describe_distinguishes_env_fallback(client, monkeypatch):
    """库里没有、但 .env 有值：要标 source=env，否则用户会以为密钥丢了。"""
    from app.config import settings

    monkeypatch.setenv("AEGIS_MASTER_KEY", HEX_KEY)
    # settings 是 frozen dataclass，普通 setattr 会抛 FrozenInstanceError
    old = settings.ai_llm_api_key
    object.__setattr__(settings, "ai_llm_api_key", "sk-from-env")
    try:
        with SessionLocal() as db:
            item = next(i for i in sysconf.describe(db)["items"]
                        if i["key"] == "ai_llm_api_key")
        assert item["source"] == "env"
        assert item["set"] is True
        assert item["tail"] == "-env"
    finally:
        object.__setattr__(settings, "ai_llm_api_key", old)


def test_masked_or_empty_value_keeps_secret(client, master):
    with SessionLocal() as db:
        sysconf.write(db, {"ai_llm_api_key": "sk-first"}, "tester")
        db.commit()
        sysconf.write(db, {"ai_llm_api_key": sysconf.MASK}, "tester")
        sysconf.write(db, {"ai_llm_api_key": ""}, "tester")
        db.commit()
        assert sysconf.read_raw(db)["ai_llm_api_key"] == "sk-first"


def test_clear_token_actually_clears(client, master):
    with SessionLocal() as db:
        sysconf.write(db, {"ai_llm_api_key": "sk-first"}, "tester")
        db.commit()
        sysconf.write(db, {"ai_llm_api_key": sysconf.CLEAR}, "tester")
        db.commit()
        assert sysconf.read_raw(db)["ai_llm_api_key"] == ""
        # 清除后页面要显示「未配置」：若回落 .env 会让人以为清除没生效
        item = next(i for i in sysconf.describe(db)["items"]
                    if i["key"] == "ai_llm_api_key")
        assert item["set"] is False and item["value"] == ""


# ---------------------------------------------------------------- 校验

@pytest.mark.parametrize("key,value,message", [
    ("default_block_duration", "10", "不能小于"),        # 低于下限
    ("default_block_duration", "abc", "需要整数"),
    ("ai_external_level", "everything", "只接受"),
    ("no_such_key", "1", "未知配置项"),
])
def test_invalid_values_are_rejected(client, master, key, value, message):
    with SessionLocal() as db:
        with pytest.raises(ValueError, match=message):
            sysconf.write(db, {key: value}, "tester")


def test_bool_is_stored_as_1_0(client, master):
    """布尔落 1/0：存成 "True" 会在读回时被当成 False，开关静默翻转。"""
    with SessionLocal() as db:
        sysconf.write(db, {"update_check_enabled": False}, "tester")
        db.commit()
        row = db.query(SystemSetting).filter_by(skey="update_check_enabled").one()
        assert row.svalue == "0"
        assert sysconf.read_raw(db)["update_check_enabled"] == "0"


# ---------------------------------------------------------------- 热生效

def test_runtime_reads_saved_value(client, master):
    with SessionLocal() as db:
        sysconf.write(db, {"default_block_duration": 120}, "tester")
        db.commit()
        cfg = RuntimeConfig()
        cfg.refresh(db)
        assert cfg.default_block_duration == 120
        assert cfg.update_check_enabled in (True, False)   # 其余项照常可读


def test_runtime_ttl_skips_repeat_query(client):
    cfg = RuntimeConfig()
    calls: list[object] = []
    cfg.refresh = lambda db: calls.append(db)     # type: ignore[method-assign]

    class FakeDB:
        pass

    cfg.maybe_refresh(FakeDB())          # 首次：_loaded_at = -inf，必刷
    cfg.maybe_refresh(FakeDB())          # TTL 内：不刷
    assert len(calls) == 1
    cfg.maybe_refresh(FakeDB(), force=True)
    assert len(calls) == 2


def test_runtime_falls_back_to_settings_for_unknown_keys(client):
    """没纳入镜像的项（如数据库连接串）要落回 settings，不能抛 AttributeError。"""
    from app.config import settings

    cfg = RuntimeConfig()
    assert cfg.database_url == settings.database_url


# ---------------------------------------------------------------- 接口

def test_api_get_config_masks_secrets(client, auth_headers, master):
    client.put("/api/v1/system/config",
               json={"values": {"ai_llm_api_key": "sk-abcdef123456"}},
               headers=auth_headers)
    payload = client.get("/api/v1/system/config", headers=auth_headers).json()["data"]
    item = next(i for i in payload["items"] if i["key"] == "ai_llm_api_key")
    assert item["value"] == sysconf.MASK
    assert "sk-abcdef123456" not in str(payload)
    assert payload["master_key"] is True


def test_api_put_reports_missing_master_key(client, auth_headers, monkeypatch):
    monkeypatch.delenv("AEGIS_MASTER_KEY", raising=False)
    response = client.put("/api/v1/system/config",
                          json={"values": {"ai_llm_api_key": "sk-x"}},
                          headers=auth_headers)
    assert response.status_code == 400
    assert "AEGIS_MASTER_KEY" in response.json()["msg"]


def test_api_put_audit_never_records_values(client, auth_headers, master):
    """审计只记 key 名：secret 明文进审计表等于多一个泄露出口。"""
    from app.models import OperationAudit

    client.put("/api/v1/system/config",
               json={"values": {"ai_llm_api_key": "sk-abcdef123456",
                                "default_block_duration": 3600}},
               headers=auth_headers)
    with SessionLocal() as db:
        row = db.query(OperationAudit).filter_by(op_type="RUNTIME_CONFIG_UPDATE").one()
        assert "sk-abcdef123456" not in str(row.content)
        assert "ai_llm_api_key" in row.content


def test_api_config_requires_permission(client):
    assert client.get("/api/v1/system/config").status_code == 401
