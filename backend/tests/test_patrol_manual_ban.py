"""巡检候选单 IP 手动封禁（POST /api/v1/patrols/candidates/ban）。

覆盖：只允许 ``would_block`` / ``skipped_repeat`` 单 IP（24h 重复仅是自动去重，
人工确认可覆盖）；白名单优先 403；内网/网段/非候选拒绝；
已在生效黑名单不重复建流水；封禁写入 patrol 来源 IOC + BLOCK 任务 + 审计，
且不改写巡检历史判定；永久/定时长；需要 ``ioc:*`` 权限。
"""
from __future__ import annotations

import ipaddress
from datetime import timedelta

from app.database import SessionLocal, utcnow
from app.models import (
    DeviceTask,
    IocIndicator,
    IocIpDetail,
    IpWhitelist,
    OperationAudit,
    PatrolCandidate,
    PatrolRun,
    SystemRole,
    SystemUser,
)
from app.security import hash_password

IP = "45.83.220.10"
IP_WL = "45.83.220.60"
IP_PERM = "45.83.220.30"
IP_PERM2 = "45.83.220.31"


def _seed_candidate(ip: str = IP, decision: str = "would_block") -> tuple[int, int]:
    now = utcnow()
    with SessionLocal() as db:
        run = PatrolRun(
            trigger="manual", mode="dry-run", status="ok",
            window_start=now - timedelta(minutes=5), window_end=now,
            fetched=12, candidate_count=1,
            would_block=1 if decision == "would_block" else 0,
            blocked=0, summary={}, steps=None, created_by="admin", created_at=now,
        )
        db.add(run)
        db.flush()
        cand = PatrolCandidate(
            run_id=run.id, ip_value=ip, streams="WAF", hits=3, severity=3,
            rules=[{"key": "waf_reject", "name": "WAF 拒绝高频", "count": 3}],
            decision=decision, decision_reason="测试",
            first_seen=now, last_seen=now, created_at=now,
        )
        db.add(cand)
        db.commit()
        return run.id, cand.id


def _iocs(ip: str) -> list[IocIndicator]:
    with SessionLocal() as db:
        return (
            db.query(IocIndicator)
            .filter(IocIndicator.ioc_type == "IP", IocIndicator.normalized_value == ip)
            .all()
        )


def test_ban_would_block_candidate_creates_ioc_tasks_and_audit(client, auth_headers):
    run_id, cand_id = _seed_candidate(IP)

    resp = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": IP, "run_id": run_id},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["ip"] == IP
    assert data["run_id"] == run_id and data["candidate_id"] == cand_id
    assert data["task_count"] >= 1
    assert data["expire_at"] is not None
    assert data["duration_seconds"] == 86400

    with SessionLocal() as db:
        rows = (
            db.query(IocIndicator)
            .filter(IocIndicator.normalized_value == IP)
            .all()
        )
        assert len(rows) == 1
        ioc = rows[0]
        assert ioc.status == "active" and ioc.ioc_type == "IP"
        assert ioc.source_type == "PATROL"
        assert ioc.source_detail.startswith(f"patrol:{run_id}:")
        assert f"批次 #{run_id}" in (ioc.remark or "")
        assert ioc.created_by == "admin"
        assert ioc.confidence == 80 and ioc.risk_level == "high"
        assert ioc.expire_at is not None
        delta = (ioc.expire_at - utcnow()).total_seconds()
        assert 23 * 3600 < delta <= 24 * 3600

        detail = db.query(IocIpDetail).filter(IocIpDetail.ioc_id == ioc.id).first()
        assert detail is not None
        assert detail.ip_bin == ipaddress.ip_address(IP).packed.ljust(16, b"\x00")
        assert detail.prefix_len == 32 and detail.address_family == 4

        tasks = db.query(DeviceTask).filter(DeviceTask.ioc_id == ioc.id).all()
        assert len(tasks) == data["task_count"]
        assert all(t.operation == "BLOCK" and t.ioc_value == IP for t in tasks)

        audits = db.query(OperationAudit).filter(OperationAudit.op_type == "PATROL_MANUAL_BAN").all()
        assert len(audits) == 1
        assert audits[0].operator == "admin"
        assert audits[0].target_type == "IP" and audits[0].target_id == str(ioc.id)
        assert IP in (audits[0].content or "") and str(run_id) in (audits[0].content or "")
        assert db.query(OperationAudit).filter(OperationAudit.op_type == "IOC_MANUAL_DISPATCH").count() == 1

        # 不改写巡检历史判定：下一轮由闸门自然改成 skipped_existing / ban_ineffective
        cand = db.get(PatrolCandidate, cand_id)
        assert cand.decision == "would_block"

    # 同一 IP 再次封禁：已在生效黑名单，拒绝且不新增流水
    again = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": IP, "run_id": run_id},
    )
    assert again.status_code == 400
    assert "已在生效黑名单" in again.json()["msg"]
    assert len(_iocs(IP)) == 1


def test_ban_skipped_repeat_candidate_allowed(client, auth_headers):
    """「24h 内已标记」只是自动 dry-run 去重：IP 通过了全部闸门且未进黑名单，
    人工确认应能覆盖去重直接封禁（2026-12-28 反馈：历史轮出现过的 IP 只有加白没有封禁）。"""
    ip = "45.83.220.50"
    run_id, cand_id = _seed_candidate(ip, decision="skipped_repeat")

    resp = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": ip, "run_id": run_id},
    )
    assert resp.status_code == 200, resp.text
    rows = _iocs(ip)
    assert len(rows) == 1 and rows[0].status == "active"
    assert rows[0].source_type == "PATROL"

    with SessionLocal() as db:
        # 历史判定同样不改写：下一轮由闸门自然改成 skipped_existing
        cand = db.get(PatrolCandidate, cand_id)
        assert cand.decision == "skipped_repeat"


def test_ban_rejects_skipped_existing(client, auth_headers):
    """已在黑名单的候选不需要再封：判定校验先行拒绝（不产生新流水）。"""
    ip = "45.83.220.51"
    run_id, _ = _seed_candidate(ip, decision="skipped_existing")
    resp = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": ip, "run_id": run_id},
    )
    assert resp.status_code == 400
    assert "已在黑名单" in resp.json()["msg"]
    assert _iocs(ip) == []


def test_ban_rejects_non_blockable_and_invalid_requests(client, auth_headers):
    run_id, _ = _seed_candidate(IP, decision="skipped_whitelist")
    bad = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": IP, "run_id": run_id},
    )
    assert bad.status_code == 400
    assert "白名单豁免" in bad.json()["msg"]
    assert _iocs(IP) == []

    # 网段、内网 IP、非候选 IP 都拒绝
    for value in ("45.83.220.0/24", "10.0.0.5", "45.83.220.99"):
        resp = client.post(
            "/api/v1/patrols/candidates/ban",
            headers=auth_headers,
            json={"ip": value},
        )
        assert resp.status_code == 400, value
    assert _iocs("45.83.220.0/24") == [] and _iocs("10.0.0.5") == []

    # 指定批次不含该 IP：不能跨批次误用旧判定
    other_run, _ = _seed_candidate("45.83.220.88", decision="would_block")
    wrong = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": "45.83.220.88", "run_id": other_run + 999},
    )
    assert wrong.status_code == 400
    assert "不在巡检候选中" in wrong.json()["msg"]


def test_ban_whitelist_checked_before_creation(client, auth_headers):
    _seed_candidate(IP_WL, decision="would_block")
    network = ipaddress.ip_network("45.83.220.0/24")
    with SessionLocal() as db:
        db.add(
            IpWhitelist(
                ip_value="45.83.220.0", cidr=str(network),
                ip_bin=network.network_address.packed.ljust(16, b"\x00"),
                prefix_len=24, cidr_flag=1, remark="测试白名单", status=1,
            )
        )
        db.commit()

    resp = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": IP_WL},
    )
    assert resp.status_code == 403
    assert "白名单" in resp.json()["msg"]
    assert _iocs(IP_WL) == []


def test_ban_duration_permanent_and_custom(client, auth_headers):
    _seed_candidate(IP_PERM)

    forever = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": IP_PERM, "duration_seconds": 0},
    )
    assert forever.status_code == 200, forever.text
    assert forever.json()["data"]["expire_at"] is None
    rows = _iocs(IP_PERM)
    assert len(rows) == 1 and rows[0].expire_at is None

    _seed_candidate(IP_PERM2)
    custom = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=auth_headers,
        json={"ip": IP_PERM2, "duration_seconds": 7200, "remark": "手工备注"},
    )
    assert custom.status_code == 200, custom.text
    assert custom.json()["data"]["duration_seconds"] == 7200
    rows = _iocs(IP_PERM2)
    assert len(rows) == 1
    assert rows[0].remark == "手工备注"
    assert rows[0].expire_at is not None
    delta = (rows[0].expire_at - utcnow()).total_seconds()
    assert 7000 < delta <= 7200


def test_ban_requires_ioc_permission(client, auth_headers):
    _seed_candidate("45.83.220.40")

    with SessionLocal() as db:
        if db.query(SystemRole).filter(SystemRole.role_code == "patrol_viewer").first() is None:
            db.add(SystemRole(
                role_code="patrol_viewer", role_name="巡检只读",
                permission_json=["inspection:read"],
            ))
            db.flush()
        if db.query(SystemUser).filter(SystemUser.username == "patrol_viewer").first() is None:
            db.add(SystemUser(
                username="patrol_viewer",
                password_hash=hash_password("Viewer@123456"),
                role_code="patrol_viewer", status=1,
            ))
        db.commit()

    login = client.post(
        "/api/v1/auth/login",
        json={"username": "patrol_viewer", "password": "Viewer@123456"},
    )
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['data']['access_token']}"}
    denied = client.post(
        "/api/v1/patrols/candidates/ban",
        headers=headers,
        json={"ip": "45.83.220.40"},
    )
    assert denied.status_code == 403
    assert _iocs("45.83.220.40") == []
