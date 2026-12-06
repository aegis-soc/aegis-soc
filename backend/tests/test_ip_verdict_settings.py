"""IP 真伪研判的页面配置（system_setting）。

重点验四件事：
1. 配置落库后，判定与聚合立刻按新配置走（不再依赖 .env、不用重启）；
2. 脏输入（非法 CIDR / 未知枚举）在保存阶段就被拒绝，不静默丢弃；
3. **可信代理不是放行名单**：来自代理的攻击报文照常进候选，攻击源换成 XFF 客户端；
4. 升级时 .env 只导入一次，且不覆盖用户已经保存过的页面配置。
"""
from __future__ import annotations

from datetime import datetime

from app.config import settings
from app.database import SessionLocal
from app.services import ip_verdict, patrol, sysconf


def _save(client, auth_headers, **overrides):
    body = {
        "enabled": True,
        "trusted_proxies": "10.32.252.0/24",
        "spoofed_ranges": "",
        "xff_chain_policy": "skip_trusted",
        "on_unresolved": "observe_only",
    }
    body.update(overrides)
    return client.put("/api/v1/system/ip-verdict", headers=auth_headers, json=body)


def _proxy_record(ip: str = "10.32.252.138", xff: str = "45.33.20.99") -> dict:
    return {
        "src_ip": ip, "source_ip": ip, "xff_raw": xff,
        "action": "block", "severity": "high", "_stream": "WAF",
        "ts": "2026-12-06 10:00:00",
    }


def test_default_settings_safe(client, auth_headers):
    """默认：研判开、可信代理空、伪造段走内置、取链 skip_trusted。"""
    data = client.get("/api/v1/system/ip-verdict", headers=auth_headers).json()["data"]
    assert data["enabled"] is True
    assert data["trusted_count"] == 0
    assert data["trusted_entries"] == []
    # 伪造段留空 = 使用内置 RFC 标准段，页面要能看出这一点
    assert data["spoofed_builtin"] is True
    assert data["xff_chain_policy"] == "skip_trusted"
    assert data["on_unresolved"] == "observe_only"


def test_save_normalizes_dedupes_and_ignores_comments(client, auth_headers):
    saved = _save(
        client, auth_headers,
        trusted_proxies="10.32.252.0/24\n# 注释行\n10.32.252.5/24\n10.32.253.0/24",
    )
    assert saved.status_code == 200
    entries = saved.json()["data"]["trusted_entries"]
    # 10.32.252.5/24 归一成 10.32.252.0/24，与第一条重复 → 去重
    assert entries == ["10.32.252.0/24", "10.32.253.0/24"]


def test_save_rejects_invalid_cidr(client, auth_headers):
    response = _save(client, auth_headers, trusted_proxies="10.0.0.0/8\nnot-a-cidr")
    assert response.status_code == 400
    assert "not-a-cidr" in response.json()["msg"]
    # 失败不能写库：仍是默认空
    data = client.get("/api/v1/system/ip-verdict", headers=auth_headers).json()["data"]
    assert data["trusted_count"] == 0


def test_save_rejects_unknown_policy(client, auth_headers):
    assert _save(client, auth_headers, xff_chain_policy="most_reliable").status_code == 400
    assert _save(client, auth_headers, on_unresolved="block").status_code == 400


def test_saved_settings_drive_judgement(client, auth_headers):
    """保存后，load_config(db) 立刻用库里的可信代理，判定出真实客户端。"""
    assert _save(client, auth_headers).status_code == 200

    with SessionLocal() as db:
        cfg = ip_verdict.load_config(db=db)
        assert cfg.trusted_proxy_cidrs == ("10.32.252.0/24",)
        rec = _proxy_record()
        ip_verdict.judge_ip(rec, cfg)
        assert rec["ip_verdict"] == "real_client"
        assert rec["src_ip_source"] == "xff"
        assert rec["verdict_client_ip"] == "45.33.20.99"
        # 事实字段未被改写，封禁主键也保持原样
        assert rec["source_ip"] == "10.32.252.138"
        assert rec["src_ip"] == "10.32.252.138"


def test_trusted_proxy_is_not_an_allowlist(client, auth_headers):
    """核心语义：配了可信代理，攻击报文仍被判定并进候选，只是攻击源换成 XFF 客户端。

    这正是「可信代理 ≠ 加白」的回归测试：候选必须存在，且 IP 是真实客户端。
    """
    assert _save(client, auth_headers).status_code == 200

    with SessionLocal() as db:
        cfg = ip_verdict.load_config(db=db)
        records = [_proxy_record()]
        ip_verdict.apply(records, cfg)                      # 模拟采集时的派生
        proxy_stats: dict = {"count": 0, "ips": {}}
        candidates, _ = patrol.build_candidates(
            records, datetime(2026, 12, 6, 11, 0),
            verdict_cfg=cfg, proxy_stats=proxy_stats)

    assert [c.ip for c in candidates] == ["45.33.20.99"]   # 攻击照常成立
    assert proxy_stats["count"] == 0                       # 没有被塞进「待还原」


def test_unconfigured_proxy_goes_to_pending_list(client):
    """没配可信代理时同一报文不会被丢，而是进「待还原」单列。"""
    with SessionLocal() as db:
        cfg = ip_verdict.load_config(db=db)
        records = [_proxy_record()]
        ip_verdict.apply(records, cfg)
        proxy_stats: dict = {"count": 0, "ips": {}}
        candidates, _ = patrol.build_candidates(
            records, datetime(2026, 12, 6, 11, 0),
            verdict_cfg=cfg, proxy_stats=proxy_stats)

    assert candidates == []
    assert proxy_stats["count"] == 1
    assert proxy_stats["ips"] == {"10.32.252.138": 1}


def test_db_config_overrides_env(client, auth_headers):
    """.env 侧没有网段（默认 []）时，库里的配置依然生效（DB 是权威来源）。"""
    assert settings.ip_verdict_trusted_proxies in ("[]", "")
    assert _save(client, auth_headers).status_code == 200
    with SessionLocal() as db:
        cfg = ip_verdict.load_config(db=db)
        assert cfg.trusted_proxy_cidrs == ("10.32.252.0/24",)


def test_seed_from_env_only_once(client):
    """升级过渡：.env 旧值导入一次；已有 key 不被覆盖。"""
    with SessionLocal() as db:
        first = sysconf.seed_ip_verdict(db, trusted_proxies="10.32.252.0/24")
        db.commit()
        assert first >= 1
        assert sysconf.ip_verdict_public(db)["trusted_entries"] == ["10.32.252.0/24"]

        # 第二次带着另一个 `.env` 值再来：已存在的 key 必须保留原值
        second = sysconf.seed_ip_verdict(db, trusted_proxies="192.0.2.0/24")
        db.commit()
        assert second == 0
        assert sysconf.ip_verdict_public(db)["trusted_entries"] == ["10.32.252.0/24"]


def test_seed_accepts_env_json_format(client):
    """`.env` 里是 JSON 数组，导入时要能解析成页面文本格式。"""
    with SessionLocal() as db:
        sysconf.seed_ip_verdict(db, trusted_proxies='["10.32.252.0/24","172.20.1.0/24"]')
        db.commit()
        assert sysconf.ip_verdict_public(db)["trusted_entries"] == [
            "10.32.252.0/24", "172.20.1.0/24"]


def test_recalc_clears_buckets_and_watermarks(client, auth_headers):
    """重算历史：清空预聚合桶与水位，让下一轮按新配置回填。"""
    from app.models import EdgeCollectState, EdgeEventHourly

    stamp = datetime(2026, 12, 6, 10, 0)
    with SessionLocal() as db:
        db.add(EdgeEventHourly(source_code="waf", bucket=stamp, requests=3,
                               src_ips='{"10.32.252.138": 3}', proxy_ips="{}",
                               event_keys="[]", last_active=stamp))
        db.add(EdgeCollectState(source_code="waf", watermark=stamp))
        db.commit()

    response = client.post("/api/v1/system/ip-verdict/recalc", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["deleted_buckets"] == 1
    assert data["deleted_states"] == 1

    with SessionLocal() as db:
        assert db.query(EdgeEventHourly).count() == 0
        assert db.query(EdgeCollectState).count() == 0


def test_recalc_requires_admin(client):
    assert client.post("/api/v1/system/ip-verdict/recalc").status_code == 401


def test_requires_admin(client):
    assert client.get("/api/v1/system/ip-verdict").status_code == 401
    assert client.put("/api/v1/system/ip-verdict", json={
        "enabled": True, "trusted_proxies": "10.0.0.0/8",
    }).status_code == 401
