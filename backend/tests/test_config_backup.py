"""配置备份与恢复：导出信封、校验、预览/合并/替换、快照回滚与权限。

覆盖的安全约定：
- 导出文件永不含密钥（MCP token / 飞书 webhook / AI 密钥）；
- 信封 format/version/checksum 校验，任何篡改或截断都 400；
- 预览不写库；应用前自动留快照；回滚按 replace 走同一校验路径；
- 导入有阻断错误时整份拒绝且不落任何东西；合并保留本机外部流与密钥；
- 导出只读权限（inspection:read），导入与快照需管理员（system:*）。
"""
from __future__ import annotations

import copy
import json

from app.database import SessionLocal
from app.models import (
    ConfigSnapshot, OperationAudit, PatrolRuleWhitelist, SystemRole, SystemUser,
)
from app.security import hash_password
from app.services import config_backup, patrol_settings

URL = "/api/v1/config"


# ---------------------------------------------------------------- 辅助
def _save(**data):
    with SessionLocal() as db:
        patrol_settings.save(db, data, operator="tester")


def _export(client, headers, scope: str | None = None) -> dict:
    path = f"{URL}/export" + (f"?scope={scope}" if scope else "")
    resp = client.get(path, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _resign(env: dict) -> dict:
    env["checksum"] = config_backup._checksum(env["payload"])
    return env


def _preview(client, headers, env: dict, mode: str = "merge",
             keep_mcp_url: bool = False):
    return client.post(f"{URL}/import/preview", headers=headers, json={
        "file": env, "mode": mode, "keep_mcp_url": keep_mcp_url})


def _apply(client, headers, env: dict, mode: str = "merge",
           keep_mcp_url: bool = False):
    return client.post(f"{URL}/import", headers=headers, json={
        "file": env, "mode": mode, "keep_mcp_url": keep_mcp_url})


def _db_streams() -> list[dict]:
    with SessionLocal() as db:
        return [dict(s) for s in patrol_settings.load(db).streams]


def _make_operator() -> None:
    with SessionLocal() as db:
        if db.query(SystemRole).filter(SystemRole.role_code == "operator").first() is None:
            db.add(SystemRole(
                role_code="operator", role_name="安全运营",
                permission_json=["alert:*", "inspection:read", "inspection:run"]))
            db.flush()
        if db.query(SystemUser).filter(SystemUser.username == "op-bak").first() is None:
            db.add(SystemUser(
                username="op-bak", password_hash=hash_password("Op@123456"),
                role_code="operator", status=1))
        db.commit()


def _operator_headers(client) -> dict:
    _make_operator()
    login = client.post("/api/v1/auth/login",
                        json={"username": "op-bak", "password": "Op@123456"})
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['data']['access_token']}"}


# ---------------------------------------------------------------- 导出
def test_export_envelope_has_no_secrets(client, auth_headers):
    _save(
        enabled=True, mcp_url="https://graylog.lab/api/mcp",
        mcp_token="super-secret-token-xyz",
        notify={"enabled": True,
                "feishu_url": "https://open.feishu.cn/open-apis/bot/v2/hook/secret",
                "min_would_block": 2, "max_items": 3},
        thresholds={"credential_replay": {"exclusions": [
            {"field": "rule", "match": "contains", "value": "访问控制"}]}},
    )
    with SessionLocal() as db:
        db.add(PatrolRuleWhitelist(rule_key="auth_redirect_scan",
                                   ip_value="45.33.21.77", remark="监控出口",
                                   created_by="tester"))
        db.commit()
        audit_before = db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_EXPORT").count()

    resp = client.get(f"{URL}/export", headers=auth_headers)
    assert resp.status_code == 200
    assert "attachment" in resp.headers.get("content-disposition", "")

    env = resp.json()
    assert env["format"] == "aegis-soc.config" and env["version"] == 1
    assert env["secrets_included"] is False
    assert env["scope"] == ["streams", "patrol", "rule_whitelist"]
    assert env["checksum"] == config_backup._checksum(env["payload"])

    payload = env["payload"]
    assert len(payload["streams"]) == len(_db_streams())
    assert len(payload["streams"]) >= 3
    patrol = payload["patrol"]
    assert patrol["mcp_url"] == "https://graylog.lab/api/mcp"
    assert patrol["notify"] == {"enabled": True, "min_would_block": 2, "max_items": 3}
    assert patrol["thresholds"]["credential_replay"]["exclusions"] == [
        {"field": "rule", "match": "contains", "value": "访问控制"}]
    assert payload["rule_whitelist"] == [
        {"rule_key": "auth_redirect_scan", "ip_value": "45.33.21.77",
         "remark": "监控出口"}]

    text = json.dumps(env, ensure_ascii=False)
    assert "super-secret-token-xyz" not in text
    assert "feishu" not in text.lower()
    assert "mcp_token" not in text and "feishu_url" not in text

    with SessionLocal() as db:
        assert db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_EXPORT").count() == audit_before + 1


def test_export_scope_filtering_and_unknown_scope(client, auth_headers):
    env = _export(client, auth_headers, "streams")
    assert list(env["payload"]) == ["streams"]

    env = _export(client, auth_headers, "rule_whitelist,patrol")
    assert list(env["payload"]) == ["patrol", "rule_whitelist"]

    bad = client.get(f"{URL}/export?scope=bogus", headers=auth_headers)
    assert bad.status_code == 400


# ---------------------------------------------------------------- 信封校验
def test_envelope_validation_rejects_corruption(client, auth_headers):
    env = _export(client, auth_headers)

    tampered = copy.deepcopy(env)
    tampered["payload"]["streams"][0]["stream_id"] = "hacked"
    resp = _preview(client, auth_headers, tampered)
    assert resp.status_code == 400 and "校验和" in resp.json()["msg"]

    future = copy.deepcopy(env)
    future["version"] = 99
    _resign(future)
    resp = _preview(client, auth_headers, future)
    assert resp.status_code == 400 and "更新版本" in resp.json()["msg"]

    resp = _preview(client, auth_headers, {**env, "payload": None})
    assert resp.status_code == 400 and "payload" in resp.json()["msg"]

    resp = _preview(client, auth_headers, {**env, "format": "other"})
    assert resp.status_code == 400


# ---------------------------------------------------------------- 预览 / 应用
def test_preview_roundtrip_reports_no_change_and_writes_nothing(client, auth_headers):
    env = _export(client, auth_headers)

    preview = _preview(client, auth_headers, env).json()["data"]
    assert preview["ok"] is True and preview["changed"] is False
    assert preview["errors"] == []
    assert preview["counts"]["streams_same"] == len(env["payload"]["streams"])
    with SessionLocal() as db:
        assert db.query(ConfigSnapshot).count() == 0

    applied = _apply(client, auth_headers, env).json()["data"]
    assert applied["applied"] is True and applied["no_change"] is True
    assert applied["snapshot_id"] is None
    with SessionLocal() as db:
        assert db.query(ConfigSnapshot).count() == 0


def test_preview_shows_diff_without_writing_then_apply_updates(client, auth_headers):
    env = _export(client, auth_headers)
    ips = next(s for s in env["payload"]["streams"] if s["name"] == "IPS")
    ips["stream_id"] = "ips-prod"
    ips["query"] = 'action:"block"'
    _resign(env)

    preview = _preview(client, auth_headers, env).json()["data"]
    assert preview["ok"] and preview["changed"]
    assert preview["counts"]["streams_updated"] == 1
    diff = next(d for d in preview["diff"]["streams"] if d["name"] == "IPS")
    assert diff["action"] == "update"
    assert {"stream_id", "query"} <= {c["field"] for c in diff["changes"]}
    # 预览不写库
    assert next(s for s in _db_streams() if s["name"] == "IPS")["stream_id"] == ""

    applied = _apply(client, auth_headers, env).json()["data"]
    assert applied["applied"] and not applied["no_change"]
    snap_id = applied["snapshot_id"]
    assert snap_id
    assert next(s for s in _db_streams() if s["name"] == "IPS")["stream_id"] == "ips-prod"
    with SessionLocal() as db:
        snap = db.get(ConfigSnapshot, snap_id)
        assert snap is not None and snap.source == "auto_before_import"
        before_ips = next(s for s in snap.payload["streams"] if s["name"] == "IPS")
        assert before_ips["stream_id"] == ""
        assert db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_IMPORT").count() == 1


def test_merge_keeps_local_streams_and_adds_new_replace_drops_them(client, auth_headers):
    env = _export(client, auth_headers)
    payload = env["payload"]
    ips = copy.deepcopy(next(s for s in payload["streams"] if s["name"] == "IPS"))
    custom = copy.deepcopy(ips)
    custom.update(name="CUSTOM", label="自定义 IPS", stream_id="ips-custom")
    payload["streams"] = [ips, custom]
    _resign(env)

    base_names = [s["name"] for s in _db_streams()]
    assert len(base_names) >= 3

    merge = _preview(client, auth_headers, env, mode="merge").json()["data"]
    assert merge["counts"]["streams_added"] == 1
    assert merge["counts"]["streams_same"] == 1
    assert merge["counts"]["streams_removed"] == 0
    _apply(client, auth_headers, env, mode="merge")
    assert [s["name"] for s in _db_streams()] == base_names + ["CUSTOM"]

    replace = _preview(client, auth_headers, env, mode="replace").json()["data"]
    assert replace["counts"]["streams_removed"] == len(base_names) - 1
    removed = {d["name"] for d in replace["diff"]["streams"] if d["action"] == "remove"}
    assert removed == set(base_names) - {"IPS"}
    _apply(client, auth_headers, env, mode="replace")
    assert [s["name"] for s in _db_streams()] == ["IPS", "CUSTOM"]


def test_invalid_stream_blocks_apply_and_writes_nothing(client, auth_headers):
    env = _export(client, auth_headers)
    ips = next(s for s in env["payload"]["streams"] if s["name"] == "IPS")
    ips["required_fields"] = ["src_ip", "action", "severity"]   # 缺 ts
    _resign(env)

    preview = _preview(client, auth_headers, env).json()["data"]
    assert preview["ok"] is False
    assert any("ts" in e for e in preview["errors"])

    resp = _apply(client, auth_headers, env)
    assert resp.status_code == 400 and "导入被拒绝" in resp.json()["msg"]
    with SessionLocal() as db:
        assert db.query(ConfigSnapshot).count() == 0
        assert db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_IMPORT").count() == 0
    assert all(s["stream_id"] == "" for s in _db_streams())

    bad_source = _export(client, auth_headers)
    bad_stream = bad_source["payload"]["streams"][0]
    bad_stream.update(name="CUSTOM", label="自定义", source_code="bogus")
    _resign(bad_source)
    preview = _preview(client, auth_headers, bad_source).json()["data"]
    assert preview["ok"] is False
    assert any("来源类型非法" in e for e in preview["errors"])


def test_patrol_policy_roundtrip_and_keep_mcp_url(client, auth_headers):
    _save(enabled=True, mcp_url="https://graylog.lab/api/mcp", mcp_token="tok-1",
          interval_seconds=120,
          thresholds={"credential_replay": {"exclusions": [
              {"field": "rule", "match": "contains", "value": "访问控制"}]}})
    env = _export(client, auth_headers, "patrol")

    _save(mcp_url="https://changed.lab/api/mcp", interval_seconds=600,
          thresholds={"credential_replay": {"exclusions": []}})

    preview = _preview(client, auth_headers, env).json()["data"]
    assert {"mcp_url", "interval_seconds"} <= {d["field"] for d in preview["diff"]["patrol"]}
    assert ("credential_replay", "exclusions") in {
        (d["rule"], d["dim"]) for d in preview["diff"]["thresholds"]}

    applied = _apply(client, auth_headers, env, keep_mcp_url=True).json()["data"]
    assert applied["applied"]
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
        assert cfg.url == "https://changed.lab/api/mcp"    # 本机地址保留
        assert cfg.interval == 120
        assert cfg.token == "tok-1"                         # token 不被导入清掉
        assert cfg.thresholds["credential_replay"]["exclusions"] == [
            {"field": "rule", "match": "contains", "value": "访问控制"}]
        snap = db.get(ConfigSnapshot, applied["snapshot_id"])
        assert snap.payload["patrol"]["mcp_url"] == "https://changed.lab/api/mcp"
        assert snap.payload["patrol"]["thresholds"]["credential_replay"]["exclusions"] == []


def test_whitelist_merge_upsert_and_replace(client, auth_headers):
    with SessionLocal() as db:
        db.add_all([
            PatrolRuleWhitelist(rule_key="auth_redirect_scan", ip_value="45.33.21.77",
                                remark="old"),
            PatrolRuleWhitelist(rule_key="high_freq", ip_value="45.33.21.78", remark="keep"),
        ])
        db.commit()

    env = _resign({
        "format": config_backup.FORMAT, "version": 1,
        "payload": {"rule_whitelist": [
            {"rule_key": "auth_redirect_scan", "ip_value": "45.33.21.77", "remark": "new"},
            {"rule_key": "high_freq", "ip_value": "45.33.21.79", "remark": "added"},
        ]},
    })
    preview = _preview(client, auth_headers, env, mode="merge").json()["data"]
    wl = preview["diff"]["rule_whitelist"]
    assert len(wl["added"]) == 1 and len(wl["updated"]) == 1 and wl["removed"] == []
    _apply(client, auth_headers, env, mode="merge")
    with SessionLocal() as db:
        rows = {(r.rule_key, r.ip_value): r.remark
                for r in db.query(PatrolRuleWhitelist).all()}
    assert rows == {
        ("auth_redirect_scan", "45.33.21.77"): "new",
        ("high_freq", "45.33.21.78"): "keep",
        ("high_freq", "45.33.21.79"): "added",
    }

    replace_env = copy.deepcopy(env)
    replace_env["payload"]["rule_whitelist"] = [
        {"rule_key": "high_freq", "ip_value": "45.33.21.78", "remark": "keep"}]
    _resign(replace_env)
    preview = _preview(client, auth_headers, replace_env, mode="replace").json()["data"]
    assert len(preview["diff"]["rule_whitelist"]["removed"]) == 2
    _apply(client, auth_headers, replace_env, mode="replace")
    with SessionLocal() as db:
        rows = [(r.rule_key, r.ip_value) for r in db.query(PatrolRuleWhitelist).all()]
    assert rows == [("high_freq", "45.33.21.78")]


# ---------------------------------------------------------------- 快照
def test_snapshot_create_download_restore_delete(client, auth_headers):
    _save(enabled=True, mcp_url="https://one.lab/api/mcp", mcp_token="tok-1")

    created = client.post(f"{URL}/snapshots", headers=auth_headers,
                          json={"label": "改前"})
    assert created.status_code == 200, created.text
    snap = created.json()["data"]
    assert snap["source"] == "manual" and snap["label"] == "改前"
    assert snap["summary"]["streams"] == len(_db_streams())
    assert snap["summary"]["scope"] == ["streams", "patrol", "rule_whitelist"]

    listing = client.get(f"{URL}/snapshots", headers=auth_headers).json()["data"]
    assert listing["keep"] == config_backup.SNAPSHOT_KEEP
    assert [s["id"] for s in listing["items"]] == [snap["id"]]

    dl = client.get(f"{URL}/snapshots/{snap['id']}/download", headers=auth_headers)
    assert dl.status_code == 200
    env = dl.json()
    assert env["format"] == config_backup.FORMAT
    assert env["checksum"] == config_backup._checksum(env["payload"])
    assert env["payload"]["patrol"]["mcp_url"] == "https://one.lab/api/mcp"

    # 改坏配置后回滚
    _save(mcp_url="https://two.lab/api/mcp", interval_seconds=900)
    restored = client.post(f"{URL}/snapshots/{snap['id']}/restore",
                           headers=auth_headers)
    assert restored.status_code == 200, restored.text
    data = restored.json()["data"]
    assert data["restored_snapshot_id"] == snap["id"]
    with SessionLocal() as db:
        cfg = patrol_settings.load(db)
        assert cfg.url == "https://one.lab/api/mcp"
        assert cfg.interval == 300
        assert db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_SNAPSHOT_CREATE").count() == 1
        assert db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_SNAPSHOT_RESTORE").count() == 1

    deleted = client.delete(f"{URL}/snapshots/{snap['id']}", headers=auth_headers)
    assert deleted.status_code == 200
    assert client.get(f"{URL}/snapshots/{snap['id']}/download",
                      headers=auth_headers).status_code == 404
    assert client.post(f"{URL}/snapshots/999999/restore",
                       headers=auth_headers).status_code == 404
    assert client.delete(f"{URL}/snapshots/999999",
                         headers=auth_headers).status_code == 404


def test_snapshot_trim_keeps_latest_ten(client):
    with SessionLocal() as db:
        for i in range(12):
            config_backup.create_snapshot(db, source="manual", label=f"s{i}",
                                          operator="tester")
        rows = db.query(ConfigSnapshot).order_by(ConfigSnapshot.id.asc()).all()
        assert len(rows) == config_backup.SNAPSHOT_KEEP
        assert [r.label for r in rows] == [f"s{i}" for i in range(2, 12)]


# ---------------------------------------------------------------- 权限
def test_operator_can_export_but_not_modify(client, auth_headers):
    headers = _operator_headers(client)
    assert client.get(f"{URL}/export", headers=headers).status_code == 200

    env = _export(client, auth_headers)
    assert _preview(client, headers, env).status_code == 403
    assert _apply(client, headers, env).status_code == 403
    assert client.get(f"{URL}/snapshots", headers=headers).status_code == 403
    assert client.post(f"{URL}/snapshots", headers=headers,
                       json={"label": "x"}).status_code == 403
    assert client.post(f"{URL}/snapshots/1/restore", headers=headers).status_code == 403
    assert client.delete(f"{URL}/snapshots/1", headers=headers).status_code == 403
    assert client.get(f"{URL}/snapshots/1/download", headers=headers).status_code == 403

    with SessionLocal() as db:
        assert db.query(ConfigSnapshot).count() == 0
        assert db.query(OperationAudit).filter(
            OperationAudit.op_type == "CONFIG_IMPORT").count() == 0
