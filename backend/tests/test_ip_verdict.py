"""通用 IP 真伪判定：决策树、可配置、伪造标记、允许缺失、不改封禁主键。"""
from __future__ import annotations

from app.services import ip_verdict
from app.services.ip_verdict import IpVerdictConfig, judge_ip, load_config


def test_config_env_and_defaults():
    cfg = load_config()
    assert cfg.enabled is True
    assert cfg.xff_chain_policy in {"skip_trusted", "rightmost", "leftmost"}
    assert "10.0.0.0/8" in cfg.spoofed_ranges
    assert "127.0.0.0/8" in cfg.spoofed_ranges

    # 坏值丢弃、strict=False 归一带主机位的网段、策略非法回退默认
    from types import SimpleNamespace

    base = SimpleNamespace(
        ip_verdict_enabled=True,
        ip_verdict_trusted_proxies='["10.32.252.5/24", "bad-cidr"]',
        ip_verdict_spoofed_ranges="",
        ip_verdict_xff_chain_policy="bogus",
        ip_verdict_on_unresolved="bogus",
    )
    c2 = load_config(base)
    assert "10.32.252.0/24" in c2.trusted_proxy_cidrs
    assert "bad-cidr" not in c2.trusted_proxy_cidrs
    assert c2.xff_chain_policy == "skip_trusted"
    assert c2.on_unresolved == "observe_only"
    assert c2.spoofed_ranges == ip_verdict.DEFAULT_SPOOFED_RANGES


def test_public_l3_is_real_client_high():
    """决策树①：L3 直连公网 → real_client/high，src_ip 不被改写。"""
    cfg = IpVerdictConfig()
    rec = {"src_ip": "45.33.20.60", "source_ip": "45.33.20.60"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "real_client"
    assert rec["src_ip_source"] == "l3"
    assert rec["src_ip_confidence"] == "high"
    assert rec["spoof_reason"] == ""
    assert rec["src_ip"] == "45.33.20.60"


def test_only_src_ip_record_falls_back_to_l3():
    """只有 src_ip、没有 source_ip 的流也应判 real_client，而不是全部 unresolved。"""
    cfg = IpVerdictConfig()
    rec = {"src_ip": "45.33.20.61"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "real_client"
    assert rec["src_ip_source"] == "l3"
    assert rec["src_ip_confidence"] == "high"
    assert rec["verdict_client_ip"] == "45.33.20.61"
    assert rec["src_ip"] == "45.33.20.61"


def test_on_unresolved_mark_suspicious_appends_reason():
    """不可判定时按配置追加标记；仍不封禁、不改主键。"""
    cfg = IpVerdictConfig(on_unresolved="mark_suspicious")
    rec = {"src_ip": "192.168.1.10", "source_ip": "192.168.1.10"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "unresolved"
    assert "unresolved_suspicious" in rec["spoof_reason"]
    assert rec["src_ip"] == "192.168.1.10"

    # 默认 observe_only 不追加：保持研判字段干净
    plain = {"src_ip": "192.168.1.10", "source_ip": "192.168.1.10"}
    judge_ip(plain, IpVerdictConfig())
    assert "unresolved_suspicious" not in plain["spoof_reason"]


def test_public_l3_with_xff_conflict_is_suspicious():
    """L3 是公网客户端，XFF 又声明另一公网 IP → 头注入/伪造候选。"""
    cfg = IpVerdictConfig()
    rec = {"src_ip": "45.33.20.60", "source_ip": "45.33.20.60",
           "xff_raw": "8.8.8.8, 45.33.20.60"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "spoofed_candidate"
    assert rec["src_ip_confidence"] == "low"
    assert "xff_conflict" in rec["spoof_reason"]
    assert rec["src_ip"] == "45.33.20.60"  # 主键稳定


def test_trusted_proxy_with_public_xff_is_real_client_medium():
    """决策树②③：L3 命中可信代理 + XFF 有公网 → real_client/medium，source=xff。"""
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.32.252.0/24",))
    rec = {"src_ip": "10.32.252.138", "source_ip": "10.32.252.138",
           "xff_raw": "203.0.113.7, 10.32.252.138"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "real_client"
    assert rec["src_ip_source"] == "xff"
    assert rec["src_ip_confidence"] == "medium"
    # 链中的 10.32.252.138 是可信代理自己追加的，不算 xff_private 伪造
    assert "xff_private" not in rec["spoof_reason"]
    # skip_trusted：从右往左跳过可信代理，取 203.0.113.7
    assert ip_verdict.client_from_xff(("203.0.113.7", "10.32.252.138"), cfg) == "203.0.113.7"


def test_private_xff_marked_and_no_client():
    """XFF 私网（伪造/占位）→ 标 xff_private；无可信代理时 L3 私网判 unresolved。"""
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.32.252.0/24",))
    rec = {"src_ip": "10.32.252.138", "source_ip": "10.32.252.138",
           "xff_raw": "127.0.0.1"}
    judge_ip(rec, cfg)
    assert "xff_private" in rec["spoof_reason"]
    assert rec["ip_verdict"] == "unresolved"
    assert "no_public_xff" in rec["spoof_reason"]
    assert rec["src_ip_confidence"] == "none"


def test_trusted_proxy_hop_in_xff_not_flagged():
    """XFF 里出现白名单内的私网跳（代理追加自己）不算 xff_private。"""
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.32.252.0/24",))
    rec = {"src_ip": "10.32.252.138", "source_ip": "10.32.252.138",
           "xff_raw": "203.0.113.7, 10.32.252.200, 10.32.252.138"}
    judge_ip(rec, cfg)
    assert "xff_private" not in rec["spoof_reason"]
    assert rec["ip_verdict"] == "real_client"


def test_private_l3_not_in_whitelist_unresolved():
    """L3 私网且不在白名单 → 无法还原，不封禁。"""
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.32.252.0/24",))
    rec = {"src_ip": "192.168.1.10", "source_ip": "192.168.1.10"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "unresolved"
    assert "l3_untrusted" in rec["spoof_reason"]
    assert rec["src_ip_confidence"] == "none"


def test_multiple_xff_headers_and_chain_order():
    """多 XFF 头/链顺序异常：以 xff_raw 为准，私网跳被标记。"""
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.32.252.0/24",))
    rec = {"src_ip": "10.32.252.138", "source_ip": "10.32.252.138",
           "xff_raw": "198.51.100.9, 172.16.0.5, 10.32.252.138"}
    judge_ip(rec, cfg)
    assert "xff_private" in rec["spoof_reason"]  # 172.16.0.5 私网
    assert rec["ip_verdict"] == "real_client"    # 仍从链里取到 198.51.100.9
    assert ip_verdict.client_from_xff(("198.51.100.9", "172.16.0.5", "10.32.252.138"), cfg) == "198.51.100.9"


def test_chain_policies():
    chain = ("1.2.3.4", "10.0.0.1", "9.9.9.9")
    assert ip_verdict.client_from_xff(chain, IpVerdictConfig(xff_chain_policy="leftmost")) == "1.2.3.4"
    assert ip_verdict.client_from_xff(chain, IpVerdictConfig(xff_chain_policy="rightmost")) == "9.9.9.9"
    assert ip_verdict.client_from_xff(chain, IpVerdictConfig(xff_chain_policy="skip_trusted")) == "9.9.9.9"


def test_all_chain_policies_skip_spoofed_ranges():
    """rightmost/leftmost 也必须跳过私网/保留段——否则会把自家代理当客户端。"""
    chain = ("10.1.2.3", "203.0.113.7", "192.168.1.5")
    # 两端都是伪造段，只有中间的 203.0.113.7 是公网 → 两种策略都应取到它
    for policy in ("rightmost", "leftmost"):
        assert ip_verdict.client_from_xff(
            chain, IpVerdictConfig(xff_chain_policy=policy)) == "203.0.113.7"
    # 全是伪造段时返回空，不把私网当客户端
    assert ip_verdict.client_from_xff(
        ("10.0.0.1", "192.168.1.5"), IpVerdictConfig(xff_chain_policy="rightmost")) == ""


def test_xff_vendor_headers_recognized():
    """设备原生头名（XForwardedFor2 / Graylog 规则派生的 src_ip_xff）也要能取到。"""
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.32.252.0/24",))
    rec = {"source_ip": "10.32.252.138", "XForwardedFor2": "203.0.113.8"}
    judge_ip(rec, cfg)
    assert rec["ip_verdict"] == "real_client"
    assert rec["verdict_client_ip"] == "203.0.113.8"

    rec2 = {"source_ip": "10.32.252.138", "src_ip_xff": "203.0.113.9"}
    judge_ip(rec2, cfg)
    assert rec2["verdict_client_ip"] == "203.0.113.9"
    # 别名清单以 patrol 为主、补充契约字段，不能丢 vendor 头
    assert "xff_raw" in ip_verdict.xff_aliases()
    assert "xforwardedfor" in ip_verdict.xff_aliases()


def test_missing_fields_allowed():
    """缺字段不抛异常，如实标 unresolved；src_ip 主判定不变。"""
    cfg = IpVerdictConfig()
    for rec in ({}, {"xff_raw": "-"}, {"src_ip": "8.8.8.8"}, {"source_ip": "203.0.113.1"}):
        judge_ip(rec, cfg)
        assert rec["ip_verdict"] in {"real_client", "unresolved"}
        assert "ip_verdict" in rec and "spoof_reason" in rec
    no_l3 = {"xff_raw": "1.2.3.4"}
    judge_ip(no_l3, cfg)
    assert "no_l3" in no_l3["spoof_reason"]


def test_disabled_config_is_noop():
    cfg = IpVerdictConfig(enabled=False)
    rec = {"src_ip": "1.2.3.4", "source_ip": "1.2.3.4"}
    judge_ip(rec, cfg)
    assert "ip_verdict" not in rec  # 关闭时完全不写研判字段


def test_apply_never_raises():
    """批量判定：单条结构异常不应拖垮链路。"""
    out = ip_verdict.apply([{"source_ip": object()}, {"xff_raw": []}, {"src_ip": "8.8.8.8"}])
    assert len(out) == 3
    assert all("ip_verdict" in r for r in out)


def test_derive_ip_layers_integrates_verdict():
    """挂到 patrol 派生链路后，研判字段随三层 IP 一起产出。"""
    from app.services import patrol

    rec = {"src_ip": "45.33.20.60", "source_ip": "45.33.20.60"}
    patrol._derive_ip_layers([rec])
    assert rec["ip_verdict"] == "real_client"
    assert rec["src_ip"] == "45.33.20.60"


def test_verdict_client_ip_and_display_ip_c_scheme():
    """C 方案统一口径：配白名单取真实客户端；没配时私网代理单列；公网直连不变。"""
    display_ip = ip_verdict.display_ip

    # ① 配白名单：L3 是自家代理，XFF 有公网客户端 → 用推导客户端
    cfg = IpVerdictConfig(trusted_proxy_cidrs=("10.20.30.0/24",))
    rec = {"src_ip": "10.20.30.10", "source_ip": "10.20.30.10",
           "xff_raw": "203.0.113.77, 10.20.30.10"}
    judge_ip(rec, cfg)
    assert rec["verdict_client_ip"] == "203.0.113.77"
    assert display_ip(rec, cfg, raw_ip="10.20.30.10") == ("203.0.113.77", False)

    # ② 没配白名单：同一份日志 → 代理源单列，不进攻击榜
    plain = IpVerdictConfig()
    rec2 = {"src_ip": "10.20.30.10", "source_ip": "10.20.30.10",
            "xff_raw": "203.0.113.77, 10.20.30.10"}
    judge_ip(rec2, plain)
    assert rec2["verdict_client_ip"] == ""
    assert display_ip(rec2, plain, raw_ip="10.20.30.10") == ("10.20.30.10", True)

    # ③ 公网直连：原值 + 不单列
    rec3 = {"src_ip": "198.51.100.9", "source_ip": "198.51.100.9"}
    judge_ip(rec3, plain)
    assert rec3["verdict_client_ip"] == "198.51.100.9"
    assert display_ip(rec3, plain, raw_ip="198.51.100.9") == ("198.51.100.9", False)

    # ④ 头注入伪造候选不产出聚合 IP
    rec4 = {"src_ip": "198.51.100.9", "source_ip": "198.51.100.9",
            "xff_raw": "8.8.8.8, 198.51.100.9"}
    judge_ip(rec4, plain)
    assert rec4["ip_verdict"] == "spoofed_candidate"
    assert rec4["verdict_client_ip"] == ""


def test_display_ip_disabled_is_noop():
    """关闭研判时完全保持旧行为：原值、不单列。"""
    cfg = IpVerdictConfig(enabled=False)
    rec = {"src_ip": "192.168.1.10"}
    assert ip_verdict.display_ip(rec, cfg, raw_ip="192.168.1.10") == ("192.168.1.10", False)
