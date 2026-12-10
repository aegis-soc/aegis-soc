"""主密钥能不能在页面上配——以及配完是不是真的立刻能用。

这个能力的关键不是「多一个按钮」，而是**热生效**：环境变量在进程启动时被读走，
改了必须重建容器；主密钥文件是每次调用现读，所以页面写完，下一条保存密钥类
字段就能加密。这几条测试盯的就是这个差别，以及几个会「看着成功、其实没生效」
的坑：

- ``.env`` 里已有 ``AEGIS_MASTER_KEY`` 时写文件不生效——必须报错而不是假装成功；
- 已有密文时更换主密钥 = 让旧凭据全部作废，必须显式确认；
- 文件里写了垃圾值时按「未配置」处理，不能让平台起不来。
"""
from __future__ import annotations

import os

import pytest

from app.database import SessionLocal
from app.models import SystemSetting
from app.services import crypto, sysconf

SECRET_KEY = "ai_llm_api_key"


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    """指向临时文件，并确保环境变量这一路由空（否则文件永远被忽略）。"""
    path = tmp_path / "secrets" / "master.key"
    monkeypatch.setenv(crypto.ENV_KEY_FILE, str(path))
    monkeypatch.delenv(crypto.ENV_MASTER_KEY, raising=False)
    return path


def _seed_encrypted_secret(value: str = "sk-old-key-1234") -> None:
    """造一条已加密的凭据，用于验证「换密钥会让它作废」。"""
    with SessionLocal() as db:
        db.add(SystemSetting(skey=SECRET_KEY, svalue=crypto.encrypt(value), updated_by="test"))
        db.commit()


def test_no_key_reports_unconfigured_without_file(client, key_file, auth_headers):
    data = client.get("/api/v1/system/config", headers=auth_headers).json()["data"]
    assert data["master_key"] is False
    assert data["master_key_source"] == ""
    assert data["encrypted_count"] == 0
    # 报错里要给出可执行的下一步，而不是只宣布"不行"
    with pytest.raises(crypto.MasterKeyMissing) as exc:
        crypto.master_key()
    assert "生成主密钥" in str(exc.value)


def test_generate_writes_file_and_takes_effect_immediately(client, key_file, auth_headers):
    """核心断言：写完同一个进程就能加密，**中间没有任何重启**。"""
    headers = auth_headers
    resp = client.post("/api/v1/system/master-key", json={"rotate": False}, headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["master_key"] is True
    assert data["source"] == "file"
    assert data["affected"] == 0

    assert key_file.exists()
    raw = key_file.read_text(encoding="utf-8").strip()
    assert len(raw) == 64 and all(c in "0123456789abcdef" for c in raw)
    # 落盘的同时就可用：没有重启，也没有重新登录
    assert crypto.configured() is True

    cfg = client.get("/api/v1/system/config", headers=headers).json()["data"]
    assert cfg["master_key"] is True
    assert cfg["master_key_source"] == "file"
    assert cfg["master_key_file"] == str(key_file)


def test_secret_can_be_saved_right_after_generate(client, key_file, auth_headers):
    """目标场景：没主密钥 → 点生成 → 立刻能存 AI Key（不经重启）。"""
    headers = auth_headers
    # 之前存不进去
    before = client.put("/api/v1/system/config",
                        json={"values": {SECRET_KEY: "sk-test-9999"}}, headers=headers)
    assert before.status_code == 400
    assert "主密钥" in before.json()["msg"]

    client.post("/api/v1/system/master-key", json={"rotate": False}, headers=headers)

    after = client.put("/api/v1/system/config",
                       json={"values": {SECRET_KEY: "sk-test-9999"}}, headers=headers)
    assert after.status_code == 200, after.text
    item = next(i for i in after.json()["data"]["items"] if i["key"] == SECRET_KEY)
    assert item["set"] is True
    assert item["tail"] == "9999"          # 只回尾号，明文不出库
    assert item["encrypted"] is True


def test_env_still_wins_and_writing_file_is_refused(client, key_file, monkeypatch, auth_headers):
    """env 有值时文件被忽略。此时必须拒绝写入，否则用户点了没反应还以为成了。"""
    monkeypatch.setenv(crypto.ENV_MASTER_KEY, "a" * 64)
    headers = auth_headers
    assert crypto.source() == "env"

    resp = client.post("/api/v1/system/master-key", json={"rotate": True}, headers=headers)
    assert resp.status_code == 400
    assert "环境变量" in resp.json()["msg"]
    assert not key_file.exists()


def test_rotating_with_secrets_requires_explicit_confirmation(client, key_file, auth_headers):
    """换主密钥不是升级，是作废：有密文时必须多按一次确认。"""
    headers = auth_headers
    client.post("/api/v1/system/master-key", json={"rotate": False}, headers=headers)
    _seed_encrypted_secret()

    cfg = client.get("/api/v1/system/config", headers=headers).json()["data"]
    assert cfg["encrypted_count"] == 1

    refused = client.post("/api/v1/system/master-key", json={"rotate": False}, headers=headers)
    assert refused.status_code == 400
    assert "1 条" in refused.json()["msg"]

    ok = client.post("/api/v1/system/master-key", json={"rotate": True}, headers=headers)
    assert ok.status_code == 200
    assert ok.json()["data"]["rotated"] is True

    # 旧密文确实解不开了——这就是「确认」要提示的代价，必须真实发生
    with SessionLocal() as db:
        row = db.query(SystemSetting).filter(SystemSetting.skey == SECRET_KEY).first()
        with pytest.raises(crypto.DecryptError):
            crypto.decrypt(row.svalue)


def test_corrupt_file_degrades_to_unconfigured(client, key_file, auth_headers):
    """文件里是垃圾：按未配置处理，页面照常打开，不能 500。"""
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text("not-a-real-key\n", encoding="utf-8")

    cfg = client.get("/api/v1/system/config", headers=auth_headers).json()["data"]
    assert cfg["master_key"] is False
    assert cfg["master_key_source"] == "file"      # 有文件但不可用，页面上要能看出区别
    with pytest.raises(crypto.MasterKeyMissing):
        crypto.master_key()


def test_generate_is_audited_without_the_key_itself(client, key_file, auth_headers):
    headers = auth_headers
    client.post("/api/v1/system/master-key", json={"rotate": False}, headers=headers)
    raw = key_file.read_text(encoding="utf-8").strip()

    items = client.get("/api/v1/audit", headers=headers,
                       params={"op_type": "MASTER_KEY_SET"}).json()["data"]["items"]
    assert items, "生成主密钥必须留审计"
    # 密钥本身绝不进审计表
    assert all(raw not in str(row) for row in items)


def test_generated_file_permissions_are_tight(key_file):
    """容器内是 root，文件仍收紧到 0600；Windows 上 chmod 是 no-op，跳过。"""
    crypto.write_key()
    assert key_file.exists()
    if os.name != "nt":
        assert (key_file.stat().st_mode & 0o777) == 0o600


def test_repeated_generate_replaces_atomically(key_file):
    """连续生成不留半截文件：两个 worker 进程可能正好在读。"""
    first = crypto.write_key()
    second = crypto.write_key()
    assert first == second
    assert len(key_file.read_text(encoding="utf-8").strip()) == 64
    assert not os.path.exists(first + ".tmp")

