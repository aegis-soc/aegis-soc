"""日志巡检的运行时配置：数据库优先，环境变量兜底。

为什么需要这一层：MCP 地址、API Token、三流 stream_id 都属于日常运维会变的东西，
只放在 ``.env`` 里意味着每改一次就得重启后端；放到库里以后页面即可维护，
定时任务每轮读一次（一次主键查询，成本可忽略），配置改了下一轮就生效。

约定：
- 表里只有一行（``id=1``），没有行时全部取环境变量，``source`` 标 ``env``；
- **token 只出掩码**：``public()`` 返回 ``token_set`` 与尾号，绝不回明文；
- 保存时 token 留空 = 保持原值，显式 ``clear_token`` 才清空，避免"改个 URL 把 token 冲掉"。
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.common import BizError
from app.config import settings as default_settings
from app.database import SessionLocal, utcnow
from app.models import PatrolSetting
from app.services.mcp_client import mask_token

logger = logging.getLogger("aegis")

AUTH_CHOICES = {"token", "bearer", "basic", "none", "raw"}
MODES = {"dry-run", "assist", "auto"}
TOKEN_MASK = "********"

# 巡检整数型参数的合法区间（字段名 → (中文名, 下限, 上限)）。
# 保存与「配置备份导入预览」共用同一份，避免两处边界各写一遍漂移。
PATROL_INT_BOUNDS: dict[str, tuple[str, int, int]] = {
    "interval_seconds": ("巡检间隔", 60, 3600),
    "overlap_seconds": ("窗口重叠", 0, 600),
    "max_records": ("单轮上限", 1, 10000),
    "timeout_seconds": ("超时时间", 5, 120),
    "repeat_hours": ("重复标记窗口", 1, 720),
    "ineffective_hits": ("封禁失效判定阈值", 1, 1000),
}

# 通知（默认关闭）：巡检结果进告警页 + 飞书卡片。
# 为什么默认关：5 分钟一轮 × 24h = 288 条，没人主动打开就等于制造噪音；打开后
# 也只在「有真正待处置 IP」时才发（见 min_would_block），不是每轮都发。
DEFAULT_NOTIFY: dict[str, Any] = {
    "enabled": False,
    "feishu_url": "",        # 飞书自定义机器人 webhook
    "min_would_block": 1,    # 待封 IP 少于这个数就不通知（0 = 只要跑完就发）
    "max_items": 10,         # 卡片/告警里最多列几个 IP
}
NOTIFY_MASK = "********"

# 零信任流「真机实测」字段映射（2026-11-26 真机 Fields 面板）：
#   request_method / request_uri / request_user_agent / response_status /
#   source_ip + src_ip(双份同值) / timestamp / ua_is_pc(布尔)，
#   employee_id(UUID) / employee_name(工号) 仅部分消息携带。
# 配了这条映射后契约字段全部落位；norm 流（pipeline 已归一）不受影响——
# 归一流里契约字段本就同名直传，映射不触发。
# WAF 真机字段映射（2026-11-27 用户口径：waf_action 承载动作枚举，r_url 为请求路径）
WAF_DEFAULT_MAPPING: dict[str, str] = {
    "url": "r_url",
    "action": "waf_action",
    # 完整 XFF 链：设备列 xforwardedfor。以前这列被直接写进必填（写的是设备名），
    # 现在回到契约字段 xff_raw + 映射，位置才对。
    "xff_raw": "xforwardedfor",
}

ZTNA_DEFAULT_MAPPING: dict[str, str] = {
    "url": "request_uri",
    "status_code": "response_status",
    "ua_raw": "request_user_agent",
    "ua_class": "ua_is_pc",
    "username": "employee_id",
    "display_name": "employee_name",
}

# 按源预置的设备实测映射。零信任与 WAF 的共同点是：设备列名与平台契约**天生不同名**，
# 所以「没配映射」不等于「用同名就能取到」，而是**一个字段都取不到**。
DEFAULT_FIELD_MAPPING: dict[str, dict[str, str]] = {
    "ztna": ZTNA_DEFAULT_MAPPING,
    "waf": WAF_DEFAULT_MAPPING,
}

# 复核字段（optional_fields）：**只请求、不算契约**。
# 为什么单列一组：Graylog 只回请求过的列，不写进请求清单就永远拿不到，于是
# 「设备没给」和「我们没要」在页面上长得一样。塞进 required_fields 又会让
# 缺失率分母变大、把整条流判成 degraded——那是把查证信息当故障。
# 所以：必填决定这条流合不合格，复核字段只回答「这个设备到底给不给这一列」。
#
# 分组（2026-12-13，对齐集团标准 v1.1）：关联必需 → 行为判定 → 查证。
# 排序本身不用手写，``patrol.OPTIONAL_PRIORITY`` 会在 32 列预算里重新排队；
# 这里只决定「向这些源要什么」，不决定「谁先被丢」。
DEFAULT_OPTIONAL: dict[str, list[str]] = {
    # IPS：告警本身就是已判定事件，缺的是「打谁、什么协议、进还是出」。
    # url 放进来是为了载荷规则（web_attack_payload）——设备给了 URL 才判得了；
    # 列名不叫 url（如 request_uri）时，在字段映射里指到 url。
    "ips": ["direction", "rule_id", "dst_ip", "dst_port", "dst_domain", "protocol",
            "src_port", "url", "method", "query", "status_code", "content_type",
            "in_bytes", "out_bytes", "device_id", "site_id",
            # 凭据盗用（credential_replay）：设备给了才判得了，不给只是少一条线索
            "authorization", "cookie", "headers", "token"],
    # WAF：方向与协议价值低（天生 inbound/http），会话与请求 ID 才是关联关键。
    # dst_domain 是 waf_observed「多域名」维度的唯一来源：一台 WAF 后面挂多个
    # 站点时，同一个源打多个 Host 才是「多站点探测」的形状。
    "waf": ["session_id", "rule_id", "method", "query", "status_code", "xff_raw",
            "dst_ip", "dst_port", "dst_domain", "protocol", "in_bytes", "out_bytes",
            "content_type", "src_port", "device_id", "site_id",
            # 凭据盗用：WAF 是最常带 Authorization/Cookie 的源。设备列名不同
            # （http_cookie / request_header）时在 field_mapping 里指过来。
            "authorization", "cookie", "headers", "token"],
    # 零信任：关联主战场——会话、认证结果、分配地址、授权资源全在这里。
    # 这里只放**契约字段名**，设备真实列名（如 ``employee_name``）由
    # ``field_mapping`` 吸收——换环境只改映射，不动这份清单。曾经把设备列名
    # ``employee_name`` 直接写进复核字段，结果反写时它被 ``pop`` 掉，契约页
    # 按这个键统计恒为 0，看起来像「设备不给姓名」。
    "ztna": ["session_id", "auth_result", "outcome", "method", "query",
             "status_code", "dst_ip", "dst_port", "assigned_ip", "client_type",
             "resource", "user_id", "user_type", "duration",
             "in_bytes", "out_bytes", "content_type", "device_id"],
    # 态感/全流量：唯一能给外联方向的源，direction 与 proto 优先级最高。
    # url 同 IPS：给了才判得了载荷，不给只是少一条线索。
    "nta": ["direction", "session_id", "protocol", "dst_ip", "dst_port",
            "src_port", "url", "query", "in_bytes", "out_bytes", "status_code",
            "method", "app_protocol", "duration", "device_id",
            # 凭据盗用：态感/全流量同样会还原 HTTP 头，给了就判
            "authorization", "cookie", "headers", "token"],
}

DEFAULT_STREAMS: list[dict[str, Any]] = [
    {"name": "IPS", "label": "IPS 入侵防御", "stream_id": "", "query": "",
     "source_code": "ips", "purpose": ["patrol", "edge"], "schema_version": "1.0",
     "required_fields": ["ts", "src_ip", "action", "severity"],
     "optional_fields": list(DEFAULT_OPTIONAL["ips"]), "enabled": True,
     "log_nature": "alert"},
    {"name": "WAF", "label": "WAF 应用防火墙", "stream_id": "", "query": "",
     "source_code": "waf", "purpose": ["patrol", "edge"], "schema_version": "1.0",
     "required_fields": ["ts", "src_ip", "action", "severity", "url"],
     "optional_fields": list(DEFAULT_OPTIONAL["waf"]),
     "field_mapping": dict(WAF_DEFAULT_MAPPING), "enabled": True,
     "log_nature": "alert"},
    {"name": "ZTNA", "label": "零信任接入", "stream_id": "", "query": "",
     "source_code": "ztna", "purpose": ["lba", "patrol"], "schema_version": "1.0",
     "required_fields": ["ts", "src_ip", "url", "status_code", "ua_raw", "ua_class",
                         "username", "display_name", "l7_app_request_type", "dst_domain"],
     "optional_fields": list(DEFAULT_OPTIONAL["ztna"]),
     "field_mapping": dict(ZTNA_DEFAULT_MAPPING),
     "enabled": True, "log_nature": "access"},
    {"name": "NTA", "label": "态势感知 / 全流量", "stream_id": "", "query": "",
     "source_code": "nta", "purpose": ["patrol", "edge"], "schema_version": "1.0",
     "required_fields": ["ts", "src_ip"],
     "optional_fields": list(DEFAULT_OPTIONAL["nta"]), "enabled": True,
     "log_nature": "alert"},
]

# ---------------------------------------------------------------- 日志性质
# 决定「巡检用什么主体判定、产出什么处置」，跟流名无关，跟日志本身的语义有关：
# - alert（告警类）：IPS / WAF / 态感。每条日志都是一次已判定事件（告警/阻断/放行），
#   条数本身即风险强度，按 IP 计数成立，处置是防火墙封 IP。
# - access（访问类）：零信任等全量访问日志。每条是正常业务访问，条数只反映活跃度，
#   按 IP 计频次必然误伤（办公出口 NAT、SPA 多接口）；主体是账号，处置是账号侧。
# 默认按 source_code 推导，页面/配置可覆盖（确有厂商把告警写进零信任流）。
LOG_NATURES: tuple[str, ...] = ("alert", "access")
DEFAULT_NATURE: dict[str, str] = {
    "ips": "alert", "waf": "alert", "nta": "alert", "ztna": "access",
}
NATURE_LABELS: dict[str, str] = {"alert": "告警类", "access": "访问类"}

# name / 中文名 → source_code：旧配置只有 name，靠这张表推导（规范化后写回）
SOURCE_CODE_BY_NAME = {
    "IPS": "ips", "WAF": "waf", "ZTNA": "ztna", "NTA": "nta",
    "零信任": "ztna", "态感": "nta", "态势感知": "nta",
}
SOURCE_CODES = {"ips", "waf", "ztna", "nta"}

# 流名字里的关键词 → 归属的源。只放**不会误伤**的词：数据源页拿它给配置建议，
# 三流覆盖拿它把没写 source_code 的老配置/自定义命名认出来。
# 「http」「web」「接入」这类通用词故意不放——一条叫「接入层WAF」的流会同时
# 像两路，宁可判成未识别让人去确认类型，也不要悄悄归错源。
SOURCE_HINTS: dict[str, tuple[str, ...]] = {
    "IPS": ("ips", "入侵", "intrusion", "ids"),
    "WAF": ("waf", "应用防火墙"),
    "ZTNA": ("ztna", "零信任", "vpn", "sase"),
}
# 未声明 required_fields 时按源给默认值，避免页面出现空契约
DEFAULT_REQUIRED = {
    "ips": ["ts", "src_ip", "action", "severity"],
    "waf": ["ts", "src_ip", "action", "severity", "url"],
    "ztna": ["ts", "src_ip", "url", "status_code", "ua_raw", "ua_class",
             "username", "display_name", "l7_app_request_type", "dst_domain"],
    "nta": ["ts", "src_ip"],
}
DEFAULT_PURPOSE = {
    "ztna": ["lba", "patrol"],
    # 老配置/env 默认流没有 purpose 字段时，边界源默认带 edge——新部署开箱
    # 即采集并出菜单；用户在数据源页显式取消「边界分析」勾选即停用。
    "ips": ["patrol", "edge"],
    "waf": ["patrol", "edge"],
    "nta": ["patrol", "edge"],
}

# ---------------------------------------------------------------- 字段契约校验
# 平台契约字段的用途说明（数据源页展示，让「为什么必填」有据可查）
ROLE_LABELS: dict[str, str] = {
    "ts": "日志时间——巡检窗口、LBA 时间范围全依赖它",
    "src_ip": "来源IP——候选判定与用户/IP 聚合的主键",
    "source_ip": "三层头IP——TCP 包头源地址，经代理时为直连代理；独立保留供溯源（可选）",
    "xff_ip": "XFF客户端IP——代理链最后一个地址，可伪造，仅研判不封禁（可选）",
    "xff_raw": "XFF原始链——完整代理链，供伪造检测与溯源（可选）",
    "ip_verdict": "IP真伪判定——real_client/spoofed_candidate/unresolved，仅研判不改封禁主键",
    "src_ip_confidence": "IP可信度——high/medium/low/none，封禁分流依据",
    "src_ip_source": "真实源层次——l3直连/xff透传/none，配合可信度看",
    "spoof_reason": "伪造标记——xff_private/xff_conflict/l3_untrusted 等，逗号分隔",
    "action": "动作——规则判定（封禁/告警）的依据",
    "severity": "级别——候选排序与权重",
    "url": "请求路径——URL 类规则与时间线展示",
    "status_code": "状态码——请求成败（复核字段；枚举成功与否的分水岭）",
    "ua_raw": "User-Agent——浏览器/系统识别",
    "ua_class": "设备类型——PC/移动/飞书 分类",
    "ua_family": "客户端族——浏览器/curl/python/扫描器（由 UA 现算，不参与判定）",
    "method": "请求方法——GET 刷路径 / POST 只打接口（复核字段）",
    "query": "查询串——参数枚举与变异（复核字段）",
    "dst_ip": "目标地址——一个源打了几个资产（复核字段）",
    "dst_port": "目标端口——多端口探测（复核字段）",
    "out_bytes": "响应字节——数据量偏离基线（复核字段）",
    "content_type": "内容类型——上传与 API 探测（复核字段）",
    # ---- 凭据载体（2026-12-30）：凭据盗用规则 credential_replay 的原料 ----
    # 四列都只用于判定，**值不落库**：证据只写「载体名 + 类型 + ***」。
    "authorization": "Authorization头——凭据盗用判定（Basic/Bearer/Digest/JWT）；值只判定不落库（复核字段）",
    "cookie": "Cookie头——会话凭据盗用判定；只认身份/会话类Cookie，分析类不算，值脱敏（复核字段）",
    "headers": "请求头原文——设备没有独立凭据列时从这里解析Authorization/Cookie/令牌头（复核字段）",
    "token": "令牌列——设备单列的token/access_token/api_key/jwt（复核字段）",
    # ---- 关联字段（2026-12-13，集团标准 v1.1）----
    "session_id": "会话/请求ID——关联分析第一优先线索；缺了只能按 IP+时间窗模糊关联并标待确认",
    "auth_result": "认证结果——登录爆破的正解（现状用 WAF 对登录页 REJECT 次数代判）",
    "outcome": "事件结果——与动作不同：动作是设备做了什么，结果是做成了没有",
    "direction": "流量方向——分不清南北向/东西向就写不出外联（C2 回连）规则",
    "rule_id": "规则ID——规则追溯与跨源归并；名称会改，ID 不会",
    "src_port": "来源端口——单源大量短连接（扫描/爆破）判定",
    "protocol": "网络协议——ICMP/UDP 洪水与 TCP 混算会让阈值失真",
    "app_protocol": "应用层协议——tls/dns/http 分流（复核字段）",
    "in_bytes": "请求字节——与响应字节配对才能算上传/外带比例（复核字段）",
    "duration": "时长——长连接与心跳判定；单位以设备为准，平台不折算（复核字段）",
    "device_id": "设备标识——同一型号多台时定位是哪台报的（复核字段）",
    "site_id": "站点/出口——多基地多出口归位（复核字段）",
    "client_type": "终端类型——设备指纹类别，ua_class 只能分 PC/移动（复核字段）",
    "assigned_ip": "分配地址——VPN/零信任隧道内地址，还原远程接入终端（复核字段）",
    "resource": "访问资源——授权范围与越权横向判定（复核字段）",
    "user_id": "用户ID——账号改名后靠它续上关联（与 username 分开存）",
    "user_type": "账号类型——员工/外包/服务账号/管理员，处置强度分档（复核字段）",
    "threat_type": "攻击类型——设备直给即采信，否则由规则名归 8 类（复核字段）",
    "username": "账号——LBA 用户维度聚合（匿名不进统计）",
    "display_name": "显示名——LBA 用户列表第二列",
    "l7_app_request_type": "请求类型——零信任爆破判定口径（redirect_auth）",
    "dst_domain": "目标域名——多域名扫描规则与时间线展示",
}
# ---------------------------------------------------------------- 契约层封闭集合
# 必填/复核清单的每一项**必须是平台契约字段**，不能是设备列名、不能是自造名字。
# 为什么要把集合封死（2026-12-13 真机事故的直接教训）：
#   页面原来给的是 `allow-create` 自由输入，把设备列名 ``employee_id`` 写进必填后，
#   ``_request_fields`` 会把它当「未知列原样请求」——取得到值，但反写阶段没有对应的
#   平台字段可写，``username`` 仍然是空 → 整条流判匿名 → 4,927 条全丢，且不报任何错。
#   「名字写错」和「设备不给」在页面上长得一模一样，这条口子必须焊死。
# 设备真实列名只有一个合法位置：``field_mapping`` 的**右侧**。
DERIVED_FIELDS: frozenset[str] = frozenset({
    # 平台自己算出来的列：向设备请求它们没有意义（设备不产这些列），
    # 但允许留在清单里（老配置可能已选），只在目录里标注，不阻断。
    "ua_family", "ip_verdict", "src_ip_confidence", "src_ip_source", "spoof_reason",
})
# 唯一真源：所有可选字段名 = ROLE_LABELS 的键。加字段只改这一处，
# 前端下拉从 ``GET /log-sources/field-catalog`` 取，不再各自硬编码一份。
CONTRACT_FIELDS: tuple[str, ...] = tuple(ROLE_LABELS)
CONTRACT_FIELD_SET: frozenset[str] = frozenset(CONTRACT_FIELDS)


def mapping_steals_contract(platform_key: str, graylog_name: str) -> bool:
    """映射右侧是不是「另一条契约字段自己的设备列」。

    真机事故（2026-12-15）：零信任流配了 ``dst_ip → dst_domain``，请求列里
    dst_domain 一直有、服务端也回了，但 ``_apply_field_mapping`` 反写时先
    ``pop`` 掉 ``dst_domain`` 塞进 ``dst_ip``，契约字段 ``dst_domain`` 永远是空，
    页面域名全是 ``-``，且采集状态只报 ``domain=0/N`` 看不出谁偷的。
    右侧若是契约字段名（``dst_domain`` / ``source_ip`` …），该列天生属于它
    自己那个平台字段，任何别的左侧去映射都是抢列；反写层与校验层共用此判据。
    """
    return bool(graylog_name) and graylog_name in CONTRACT_FIELD_SET \
        and graylog_name != platform_key


def _tier_of(name: str) -> str:
    """字段在该源的默认档位：required（默认必填）/ optional（默认复核）/ extra。"""
    if any(name in fields for fields in DEFAULT_REQUIRED.values()):
        return "required"
    if any(name in fields for fields in DEFAULT_OPTIONAL.values()):
        return "optional"
    return "extra"


def field_catalog() -> dict[str, Any]:
    """平台契约字段目录——前端「必填 / 复核」下拉的唯一数据来源。

    返回顺序即下拉顺序：先默认必填、再默认复核、最后其余，同一档内按定义顺序。
    带 ``derived`` 标记的字段平台自己算，选进清单不会被请求（只提示，不阻断）。
    ``presets`` 按源给出推荐清单，页面上的「填入推荐值」直接用它——接入新产品时
    用户不需要知道有哪些字段，先拿一份能跑通的，再把设备真名填到映射右侧。
    """
    order = {"required": 0, "optional": 1, "extra": 2}
    items: list[dict[str, Any]] = []
    for name, label in ROLE_LABELS.items():
        tier = _tier_of(name)
        sources = [
            code for code, fields in DEFAULT_REQUIRED.items() if name in fields
        ] + [
            code for code, fields in DEFAULT_OPTIONAL.items()
            if name in fields and name not in DEFAULT_REQUIRED.get(code, ())
        ]
        items.append({
            "name": name,
            "label": label,
            "tier": tier,
            "derived": name in DERIVED_FIELDS,
            "sources": sources,
        })
    items.sort(key=lambda item: order.get(item["tier"], 9))
    presets = {
        code: {
            "required": list(DEFAULT_REQUIRED.get(code, ["ts", "src_ip"])),
            "optional": list(DEFAULT_OPTIONAL.get(code, [])),
        }
        for code in (spec["source_code"] for spec in DEFAULT_STREAMS)
    }
    return {"items": items, "presets": presets}


# 阻断项：任何源缺了它们巡检/LBA 直接失效，保存数据源时 400 阻断
BLOCKING_ROLES: tuple[str, ...] = ("ts", "src_ip")
# 建议项：缺失不阻断，但按源给出明确提示（LBA/规则会降级）
SOURCE_SUGGESTED_ROLES: dict[str, tuple[str, ...]] = {
    "ips": ("action", "severity"),
    "waf": ("action", "url"),
    "ztna": ("username", "display_name", "ua_class", "dst_domain", "l7_app_request_type"),
}

# 身份列：LBA 的唯一聚合主体。缺了不是「少一条查证信息」，而是行为分析**恒空**，
# 且整条链路不报任何错——2026-12-13 真机就是必填只剩 ts/src_ip/ua_raw/dst_domain，
# username 从此不在请求清单里，映射配得再全也没用（``_request_fields`` 只对
# required/optional 里出现的平台字段套映射），4,927 条全判匿名、整条丢弃，
# 页面把一次配置事故显示成「该时段没人登录」。
IDENTITY_FIELD = "username"
IDENTITY_SOURCES: tuple[str, ...] = ("ztna",)

# `_exists_` 的字段存在判断必须写成 `_exists_: 字段名`。少了冒号（真机写成
# `_exists_l7_app_request_type`）时 Graylog 不把它当字段判断，这半段条件静默失效：
# 想排除「302 重定向认证 / 匿名访问」，实际一条都没排除，认证前的请求全混进来
# （它们天然没有工号），于是「全匿名」看起来又像设备故障。
_EXISTS_TYPO = re.compile(r"_exists_(?!\s*:)")


def _contract_errors(stream: dict[str, Any]) -> list[str]:
    """清单里出现非契约字段直接阻断保存。

    和设备列名写错有关的三种位置都查：必填、复核、字段映射左侧、值映射的键。
    右侧永远是设备列名，不做限制（那是唯一能自由写设备名的地方）。
    """
    mapping = stream.get("field_mapping") or {}
    # 设备列名 → 平台字段，用来把「写了 employee_id」翻译成「改成 username」
    reverse = {str(v).strip(): str(k).strip() for k, v in mapping.items()}
    slots: list[tuple[str, str]] = []
    for name in stream.get("required_fields") or []:
        slots.append((str(name).strip(), "必填"))
    for name in stream.get("optional_fields") or []:
        slots.append((str(name).strip(), "复核"))
    for name in mapping:
        slots.append((str(name).strip(), "字段映射左侧"))
    for name in (stream.get("value_mapping") or {}):
        slots.append((str(name).strip(), "值映射"))

    errors: list[str] = []
    seen: set[str] = set()
    for name, where in slots:
        if not name or name in CONTRACT_FIELD_SET or name in seen:
            continue
        seen.add(name)
        target = reverse.get(name)
        if target:
            errors.append(
                f"{where}里的「{name}」是设备列名（{target} 的映射目标），"
                f"请改成契约字段 {target}，映射 {target} → {name} 保留")
        else:
            errors.append(
                f"{where}里的「{name}」不是平台字段；设备真实列名只能写在"
                f"字段映射右侧（形如 username → {name}），左侧必须用契约字段名")
    return errors


def _identity_warnings(stream: dict[str, Any]) -> list[str]:
    """零信任流的身份列是否真的会被请求。

    判据只看请求清单：``_request_fields`` 遍历的是 required/optional 里的**平台
    字段名**，再套 ``field_mapping`` 换成设备列名。所以映射存在 ≠ 会被请求——
    平台字段不在清单里，映射根本轮不到执行。
    """
    code = str(stream.get("source_code") or "").strip().lower()
    if code not in IDENTITY_SOURCES:
        return []
    declared = [str(f).strip() for f in (stream.get("required_fields") or [])]
    declared += [str(f).strip() for f in (stream.get("optional_fields") or [])]
    target = str((stream.get("field_mapping") or {}).get(IDENTITY_FIELD) or "").strip()
    if IDENTITY_FIELD in declared:
        return []
    if target and target in declared:
        # 直接把设备列名当平台字段写进清单：能取到值，但反写会 pop 掉它，
        # 字段契约按 required 统计时这一列恒缺失，页面上会假报 100%。
        return [f"必填里写的是设备列名 {target}，建议改成 {IDENTITY_FIELD} 并保留映射"
                f" {IDENTITY_FIELD} → {target}：反写会把 {target} 移出记录，"
                f"字段契约会把它算成 100% 缺失。"]
    return [f"没有请求身份列：{IDENTITY_FIELD}"
            + (f"（映射已指向 {target}，但平台字段不在必填/复核里，映射不会被执行）" if target else "")
            + f" 不在必填/复核字段中，行为分析会把全部访问记为匿名。"
            f"把 {IDENTITY_FIELD} 加回必填即可，请求哪个设备列由映射决定。"]


def _query_warnings(query: Any) -> list[str]:
    """query 的语法提示：只报会让条件静默失效的写法，不改写用户的查询。"""
    text = str(query or "")
    if not text.strip():
        return []
    hits = _EXISTS_TYPO.findall(text)
    if not hits:
        return []
    return [f"query 里有 {len(hits)} 处 `_exists_` 没有跟冒号：字段存在判断要写成 "
            f"`_exists_: 字段名`，否则这半段条件不会生效"
            f"（例如想排除 302 认证与匿名访问，实际一条都没排除）。"]


# 平台字段 → Graylog 原生列（与 patrol.REQUEST_FIELD_ALIASES 同步维护；
# 本文件不反向 import patrol，避免循环依赖）
REQUEST_FIELD_ALIASES: dict[str, str] = {"ts": "timestamp", "src": "source"}


def resolve_field(platform_field: str, field_mapping: dict[str, str] | None) -> dict[str, str]:
    """一个平台契约字段最终会向 Graylog 请求哪个列、以什么方式解析。"""
    mapping = field_mapping or {}
    if platform_field in mapping and mapping[platform_field]:
        return {"field": platform_field, "graylog": mapping[platform_field], "how": "mapping"}
    graylog = REQUEST_FIELD_ALIASES.get(platform_field, platform_field)
    how = "alias" if platform_field in REQUEST_FIELD_ALIASES else "same"
    return {"field": platform_field, "graylog": graylog, "how": how}


def validate_required_fields(source_code: str, required_fields: list[str],
                             field_mapping: dict[str, str] | None = None) -> tuple[list[str], list[str]]:
    """必填字段校验：返回 (阻断错误, 建议提示)。

    - 阻断：``ts``/``src_ip`` 不在 required_fields——没有时间列时间窗静默失效、
      没有来源 IP 候选与聚合全空，这两个无论如何不能省；
    - 建议：按源给出缺失的影响说明（如零信任流缺 username → 行为分析恒空）。
    """
    fields = [str(f).strip() for f in (required_fields or []) if str(f).strip()]
    errors: list[str] = []
    for role in BLOCKING_ROLES:
        if role not in fields:
            errors.append(f"缺少必填字段 {role}（{ROLE_LABELS[role]}）")
    warnings: list[str] = []
    for role in SOURCE_SUGGESTED_ROLES.get(source_code, ()):
        if role not in fields:
            warnings.append(f"建议补充 {role}：{ROLE_LABELS.get(role, role)}")
    return errors, warnings


def _is_preauth_ztna(stream: dict[str, Any]) -> bool:
    """是否「零信任认证前流」：来源是 ztna 且日志性质设成告警类。

    这类流走告警类规则按 IP 封禁（认证前 302 爆破/路径扫描），记录本就没有账号，
    身份列校验与访问类建议对它不适用。
    """
    return (str(stream.get("source_code") or "").strip().lower() == "ztna"
            and str(stream.get("log_nature") or "").strip().lower() == "alert")


def validate_stream(stream: dict[str, Any]) -> tuple[list[str], list[str]]:
    """整条流的校验：阻断错误 + 提示（必填建议 / 身份列 / query 语法）。

    与 ``validate_required_fields`` 分开：那个函数只认「清单缺不缺」，而
    「映射存不存在」和「条件写没写对」同样会让一次采集静默失效，且都只能从
    整条流（含 mapping 与 query）才看得出来。
    """
    code = str(stream.get("source_code") or "")
    errors, warnings = validate_required_fields(
        code, stream.get("required_fields") or [], stream.get("field_mapping"))
    preauth = _is_preauth_ztna(stream)
    if preauth:
        # 认证前流（零信任 + 告警类）按 IP 判定、天然没有工号：不能按访问类的
        # 「缺 username」去建议补身份列，只建议认证前扫描真正依赖的字段。
        warnings = [w for w in warnings if not w.startswith("建议补充 ")]
        declared = set(stream.get("required_fields") or [])
        for role in ("l7_app_request_type", "dst_domain", "url"):
            if role not in declared:
                warnings.append(f"建议补充 {role}：{ROLE_LABELS.get(role, role)}")
    # 非契约字段：写设备列名/自造名字的一律阻断（设备列名只有一个合法位置——
    # 映射右侧），否则请求会成功、反写无门、整条流静默失效。
    contract = _contract_errors(stream)
    errors.extend(contract)
    identity = [] if preauth else _identity_warnings(stream)
    if identity:
        # 身份列单独报一条就够了：suggested 里那条「建议补充 username」是同一件事，
        # 两条并排只会稀释重点。
        warnings = [w for w in warnings if IDENTITY_FIELD not in w]
        # 「必填里写的是设备列名」与契约错误说的是同一件事，别报两遍。
        if contract and any("必填里写的是设备列名" in item for item in identity):
            identity = [item for item in identity if "必填里写的是设备列名" not in item]
        warnings = identity + warnings
    warnings.extend(_query_warnings(stream.get("query")))
    # 抢列映射：右侧是别的契约字段同名设备列。运行时反写已忽略，但配置里留着
    # 会让人误以为 dst_ip 有值，数据源页必须点名让人删掉。
    mapping = stream.get("field_mapping") or {}
    for platform_key, graylog_name in mapping.items():
        if mapping_steals_contract(str(platform_key), str(graylog_name).strip()):
            warnings.append(
                f"字段映射 {platform_key} → {graylog_name} 抢了契约字段 {graylog_name} "
                f"的列：反写会把 {graylog_name} 搬进 {platform_key}，导致 {graylog_name} "
                f"永远为空；该映射已被忽略（{graylog_name} 同名直取），请删除这行")
    return errors, warnings


def field_status(stream: dict[str, Any]) -> list[dict[str, Any]]:
    """数据源页展示用：每个字段的解析结果与状态。

    ``level`` 三档：``blocking``（缺了流不可用）、``suggested``（按源建议）、
    ``probe``（复核字段，只用来查证设备给不给这一列）。复核字段同样要解析出
    Graylog 列名，否则「填了 uri_query 却没被请求」这类错配看不出来。
    """
    mapping = stream.get("field_mapping") or {}
    required = stream.get("required_fields") or []
    suggested = SOURCE_SUGGESTED_ROLES.get(stream.get("source_code") or "", ())
    out: list[dict[str, Any]] = []
    for name in required:
        info = resolve_field(name, mapping)
        info["role"] = ROLE_LABELS.get(name, "")
        info["level"] = "blocking" if name in BLOCKING_ROLES else (
            "suggested" if name in suggested else "optional")
        out.append(info)
    for name in stream.get("optional_fields") or []:
        if name in required:
            continue
        info = resolve_field(name, mapping)
        info["role"] = ROLE_LABELS.get(name, "")
        info["level"] = "probe"
        out.append(info)
    return out


# ---------------------------------------------------------------- 规则策略 / 形状阈值
# 「单条告警不判、要看铺开多大」的两条规则共用同一组维度。阈值必须可配：
# 不同环境的资产密度差别太大——一台对外只开 443 的 DMZ 网关，源打 4 个端口
# 就已经是扫描；而一个多站点托管区，3 个目标域名可能只是正常巡检。
# 默认值偏保守（宁可少报），现场按真实数据调；页面在「巡检设置 → 规则开关与阈值」。
SHAPE_RULES: tuple[str, ...] = ("ips_observed", "waf_observed")
# 前三维两条规则共用；第 4 维不同：
# - IPS：同窗条数（hits，默认 8）——多条未阻断告警说明设备持续误判/攻击持续；
# - WAF：不同 URL 数（urls，默认 3）——按条数 >8 判高频会误伤正常用户/代理
#   的连续放行；同源命中 3 个以上不同 URL（目录扫描）才是扫描器/探测特征。
SHAPE_DIMENSIONS: dict[str, tuple[str, ...]] = {
    "ips_observed": ("targets", "ports", "domains", "hits"),
    "waf_observed": ("targets", "ports", "domains", "urls"),
}
DEFAULT_SHAPE: dict[str, int] = {
    "targets": 3, "ports": 4, "domains": 3, "hits": 8, "urls": 3,
}
SHAPE_LIMITS: dict[str, tuple[int, int]] = {
    "targets": (2, 50), "ports": (2, 200), "domains": (2, 50),
    "hits": (2, 1000), "urls": (2, 200),
}

# 全部规则（IP 规则 + 账号规则）的独立开关与可调阈值。默认值必须与
# ``patrol.py`` 顶部常量一致（两端各自服务于不同调用路径：直接调用判定函数
# 时用常量，跑巡检时用配置；有测试锁定两边一致）。
# 结构：{规则key: {enabled: 0/1, 维度: 数值, ...}}
# - enabled = 0 表示该规则不参与判定：不产生候选、不计账号异常、不参与跨窗补建；
# - 规则相互独立：关掉 slow_scan 不影响 slow_bruteforce / persistent_source；
# - 老配置里没有 enabled（或整个规则缺失）→ 按启用 + 默认阈值补全，无需迁移。
DEFAULT_RULE_POLICY: dict[str, dict[str, Any]] = {
    "ips_observed": {"enabled": 1, "targets": 3, "ports": 4, "domains": 3, "hits": 8},
    "waf_observed": {"enabled": 1, "targets": 3, "ports": 4, "domains": 3, "urls": 3},
    "waf_spoofed": {"enabled": 1},
    "intel_hit": {"enabled": 1},
    "waf_reject": {"enabled": 1, "hits": 5},
    "bruteforce_login": {"enabled": 1, "hits": 10},
    "high_freq": {"enabled": 1, "hits": 50},
    "multi_stream": {"enabled": 1, "streams": 2},
    "scan_sensitive_file": {"enabled": 1},
    "scan_multi_vector": {"enabled": 1, "categories": 3},
    "scan_dir_bruteforce": {"enabled": 1, "paths": 6},
    "scan_db_panel": {"enabled": 1, "panels": 2},
    "auth_redirect_scan": {"enabled": 1, "paths": 6},
    "web_attack_payload": {"enabled": 1},
    "webshell_access": {"enabled": 1},
    "nemesiis_exploit": {"enabled": 1},
    # 凭据盗用：hits=1（单条即判）、severity=5（命中后严重度提到「严重」）。
    # exclusions=日志级排除条件（访问控制类拦截等误报），默认空，页面可配，
    # 见 RULE_EXCLUSION_FIELDS 注释。现场若正常用户被 WAF 误拦且都带会话
    # Cookie，优先配排除条件按告警性质过滤；调高 hits 压噪或整条关掉是兜底。
    "credential_replay": {"enabled": 1, "hits": 1, "severity": 5, "exclusions": []},
    "slow_scan": {"enabled": 1, "hits": 200, "rounds": 24},
    "slow_bruteforce": {"enabled": 1, "rejects": 15},
    "persistent_source": {"enabled": 1, "rounds": 48, "hits": 100},
    "ip_multi_account": {"enabled": 1, "accounts": 5},
    "acct_multi_ip": {"enabled": 1, "ips": 3},
    "acct_multi_ua": {"enabled": 1, "uas": 3},
    "acct_auth_burst": {"enabled": 1, "hits": 10},
    "acct_cross_domain": {"enabled": 1, "domains": 8},
}
# 每个可调维度的上下限：越界/非法值回退原值（默认值），不会变成 0 让规则「全判」。
RULE_DIM_LIMITS: dict[tuple[str, str], tuple[int, int]] = {
    ("ips_observed", "targets"): (2, 50),
    ("ips_observed", "ports"): (2, 200),
    ("ips_observed", "domains"): (2, 50),
    ("ips_observed", "hits"): (2, 1000),
    ("waf_observed", "targets"): (2, 50),
    ("waf_observed", "ports"): (2, 200),
    ("waf_observed", "domains"): (2, 50),
    ("waf_observed", "urls"): (2, 200),
    ("waf_reject", "hits"): (1, 1000),
    ("bruteforce_login", "hits"): (1, 1000),
    ("high_freq", "hits"): (2, 10000),
    ("multi_stream", "streams"): (2, 10),
    ("scan_multi_vector", "categories"): (2, 20),
    ("scan_dir_bruteforce", "paths"): (2, 200),
    ("scan_db_panel", "panels"): (2, 20),
    ("auth_redirect_scan", "paths"): (2, 200),
    ("slow_scan", "hits"): (10, 100000),
    ("slow_scan", "rounds"): (2, 288),
    ("slow_bruteforce", "rejects"): (1, 100000),
    ("persistent_source", "rounds"): (2, 288),
    ("persistent_source", "hits"): (10, 100000),
    ("ip_multi_account", "accounts"): (2, 100),
    ("credential_replay", "hits"): (1, 1000),
    # 严重度档位与平台 1–5 口径一致（5=严重 → 告警 risk=critical）
    ("credential_replay", "severity"): (1, 5),
    ("acct_multi_ip", "ips"): (2, 50),
    ("acct_multi_ua", "uas"): (2, 50),
    ("acct_auth_burst", "hits"): (2, 1000),
    ("acct_cross_domain", "domains"): (2, 100),
}
DEFAULT_THRESHOLDS: dict[str, dict[str, Any]] = {
    key: dict(dims) for key, dims in DEFAULT_RULE_POLICY.items()
}

# ---- 凭据盗用排除条件（2026-12-31）----
# WAF 访问控制类拦截（URL 禁访策略）动作同样是 block，员工正常请求天然带
# Cookie/Authorization——不区分「策略拦的」和「攻击拦的」，credential_replay
# 会把员工正常点击升成严重告警。排除条件按「告警性质 / 策略 / 目标」做日志级
# 过滤，只作用于挂它的规则（当前仅 credential_replay），其它规则与扫描量口径
# 不受影响。机制通用：挂在规则策略下，将来别的规则要复用直接接。
# 纪律：**不按账号或源 IP 排除**——盗凭据攻击恰恰骑着员工身份来，按人加白
# 会让规则对真攻击失明。可选字段因此只有性质/策略/目标类，没有 username/ip。
RULE_EXCLUSION_FIELDS: tuple[str, ...] = (
    "threat_type",   # 攻击类型（别名含 attack_type / rule_category），首选区分轴
    "rule",          # 告警名 / 策略名
    "rule_id",       # 策略 / 签名 ID
    "dst_ip",        # 目标 IP（唯一支持 cidr 网段匹配的字段）
    "domain",        # 目标域名
    "url",           # 请求路径
)
RULE_EXCLUSION_MATCHES: tuple[str, ...] = ("eq", "contains", "cidr")
RULE_EXCLUSION_MAX = 20          # 条件行数上限，行之间 OR
RULE_EXCLUSION_VALUE_MAX = 200   # 单个值长度上限


def _default_thresholds() -> dict[str, dict[str, Any]]:
    """出厂策略的可变副本：exclusions 是列表，必须换新对象，避免调用方
    原地 append 把 DEFAULT_RULE_POLICY 常量污染了（数值维度浅拷贝即够）。"""
    out = {key: dict(dims) for key, dims in DEFAULT_THRESHOLDS.items()}
    for dims in out.values():
        if isinstance(dims.get("exclusions"), list):
            dims["exclusions"] = list(dims["exclusions"])
    return out


def _flag(value: Any) -> int:
    """开关值收敛成 0/1：兼容 bool / 数字 / 字符串（False / 0 / off 都算关闭）。"""
    if isinstance(value, str):
        return 0 if value.strip().lower() in {"", "0", "false", "off", "no"} else 1
    return 1 if value else 0


@dataclass
class PatrolConfig:
    """一次巡检/一次连通性测试所需的全部有效配置。"""

    enabled: bool = False
    url: str = ""
    token: str = ""
    auth: str = "token"
    tool: str = "search_messages"
    stream_tool: str = "list_streams"
    args: str = ""
    streams: list[dict[str, Any]] = field(default_factory=lambda: [dict(s) for s in DEFAULT_STREAMS])
    interval: int = 300
    overlap: int = 60
    max_records: int = 2000
    timeout: float = 30.0
    repeat_hours: int = 24
    # 已封仍命中：窗口内命中达到这个次数才判定「封禁未生效」，避免零星误报
    ineffective_hits: int = 3
    mode: str = "dry-run"
    notify: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_NOTIFY))
    # 形状阈值：{规则key: {targets, ports, domains, hits, exclusions}}，页面可配。
    # 深拷贝默认值（exclusions 列表换新对象），避免调用方改一份把常量污染了。
    thresholds: dict[str, dict[str, Any]] = field(
        default_factory=_default_thresholds)
    source: str = "env"             # env / db
    updated_by: str | None = None
    updated_at: Any = None

    @property
    def configured(self) -> bool:
        return bool(self.url.strip())


def _source_code(item: dict[str, Any]) -> str:
    """source_code 优先取显式值，其次按 name 推导——旧配置只有 name 也能升级。"""
    raw = str(item.get("source_code") or "").strip().lower()
    if raw in SOURCE_CODES:
        return raw
    name = str(item.get("name") or "").strip()
    mapped = SOURCE_CODE_BY_NAME.get(name.upper()) or SOURCE_CODE_BY_NAME.get(name)
    if mapped:
        return mapped
    lowered = name.lower()
    return lowered if lowered in SOURCE_CODES else lowered[:16] or "unknown"


def _string_list(value: Any, limit: int = 16) -> list[str]:
    if isinstance(value, str):
        value = [part.strip() for part in value.split(",")]
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    for part in value:
        text = str(part).strip()[:64]
        if text and text not in out:
            out.append(text)
    return out[:limit]


def _nature_of(item: dict[str, Any], code: str) -> str:
    """日志性质：显式值优先，其次按 source_code 推导，非法值退回告警类。

    老配置没有这个字段，读出来即按源补默认，不需要迁移脚本；显式传了非法值
    也不报错——分流是判定口径，不能让一条脏配置把整轮巡检拦下来。
    """
    raw = str(item.get("log_nature") or "").strip().lower()
    if raw in LOG_NATURES:
        return raw
    return DEFAULT_NATURE.get(code, "alert")


def normalize_streams(raw: Any) -> list[dict[str, Any]]:
    """把任意来源的流配置收敛成固定形状；非法项丢弃，空列表回退默认。

    兼容性：老配置只有 ``name/label/stream_id/query``，这里按 name 推导
    ``source_code`` 并补齐用途与字段契约，读出来即是新结构，不需要迁移脚本。
    """
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "[]")
        except json.JSONDecodeError:
            raw = []
    streams: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        code = _source_code(item)
        name = str(item.get("name")).strip().upper()[:16]
        if not name or name in seen:
            # 按**流名**去重而不是按源：同一 source_code 允许再开一条过滤流
            # （如 ZTNA 主流 + ZTNA-AUTH 认证前流），来源类型仍决定字段契约。
            continue
        seen.add(name)
        nature = _nature_of(item, code)
        purpose = _string_list(item.get("purpose"))
        if not purpose:
            purpose = list(DEFAULT_PURPOSE.get(code, ["patrol"]))
        required = _string_list(item.get("required_fields"))
        if not required:
            if code == "ztna" and nature == "alert":
                # 认证前流（零信任按告警类判定）天然没有工号，默认契约不要求身份列
                required = ["ts", "src_ip", "url", "l7_app_request_type", "dst_domain"]
            else:
                required = list(DEFAULT_REQUIRED.get(code, ["ts", "src_ip"]))
        # 复核字段：老配置里没有这个键 → 按源补默认（不迁移，读时补齐）；
        # 显式给 [] 视为「用户清空过」，不回填——否则关掉某一列，下次保存又
        # 被默认值加回来，永远关不掉。
        # 上限取 32 而不是 _string_list 的默认 16：请求列预算就是 32
        # （patrol._request_fields），清单长度不该比预算还小。原来卡在 16 时
        # IPS 默认清单正好 16 项，**再加任何一列都会在保存时被静默截掉**
        # （2026-12-30 加凭据四列即触发：局部更新只改 value_mapping，
        # 复核字段却少了 4 项，规则从此空转且不报错）。超出预算的列由
        # _request_fields 按 OPTIONAL_PRIORITY 显式排队丢弃，不在这里暗截。
        if "optional_fields" in item:
            optional = _string_list(item.get("optional_fields"), limit=32)
        else:
            optional = list(DEFAULT_OPTIONAL.get(code, []))
        optional = [f for f in optional if f not in required]
        # 映射：**用户配置优先，缺的补设备实测默认**。
        # 旧语义是「没这个键才预填，显式 {} 视为用户清空、不覆盖」。真机证明这条
        # 语义会自毁（2026-12-13）：页面保存过一次空表单就把 `{}` 写进库，而零信任
        # 设备根本没有 `username` 这一列——于是请求清单去要一个不存在的字段，返回
        # 里没有任何身份数据，采集器判全匿名、整条丢弃，表几小时不涨。更糟的是
        # 「映射为空」不产生任何错误可报，页面看起来一切正常，只有数据悄悄没了。
        # 因此零信任 / WAF 改成合并：配一条就只覆盖那一条，其余仍按设备实测值。
        # 代价是无法单独删掉某条默认映射——对这两类源，删掉它本就等于该字段不可用，
        # 不值得为它保留一个静默失效的口子。
        parsed_mapping = _field_mapping(item.get("field_mapping"))
        preset = DEFAULT_FIELD_MAPPING.get(code)
        if preset:
            parsed_mapping = {**preset, **parsed_mapping}
        streams.append({
            "name": name,
            # 单流取数上限：0 = 跟随全局（巡检设置页 max_records）。
            # 存在的唯一理由：访问类流（零信任全量日志）每轮都能打满全局上限，
            # 而告警类流（IPS/WAF）几千条就到顶——共用一个值时，想给零信任多点
            # 额度就只能全局调大，代价是每轮把所有流都拉一遍，白等。
            "max_records": _stream_limit(item.get("max_records")),
            "label": str(item.get("label") or item.get("name"))[:64],
            "stream_id": str(item.get("stream_id") or "").strip()[:64],
            "query": str(item.get("query") or "").strip()[:255],
            "source_code": code,
            "purpose": [p for p in purpose if p in {"lba", "patrol", "soar", "edge"}][:4] or ["patrol"],
            "schema_version": str(item.get("schema_version") or "1.0").strip()[:16],
            "required_fields": required,
            "optional_fields": optional,
            "field_mapping": parsed_mapping,
            "value_mapping": _value_mapping(item.get("value_mapping")),
            "ip_whitelist": _string_list(item.get("ip_whitelist"), limit=64),
            "enabled": bool(item.get("enabled", True)),
            # 日志性质：显式配置优先，否则按源类型推导（零信任=全量访问，其余=告警）
            "log_nature": nature,
        })
    # 空配置回退默认流：默认流走同一条归一化，保证形状一致（缺 max_records
    # 的键会让前端数字框和扫描量口径各读一套）
    return streams or normalize_streams([dict(s) for s in DEFAULT_STREAMS])


def _field_mapping(raw: Any) -> dict[str, str]:
    """收敛字段映射：``平台字段 → Graylog 实际字段``。

    真实设备的字段名（如零信任网关的 ``employee_id``）和平台契约（``username``）
    对不上时，在这里配一条映射；取数按 Graylog 名请求列，取回后反写回平台名，
    分析层永远只见契约字段。非法项（空键、空值、非 dict）丢弃。
    """
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in raw.items():
        k = str(key).strip()[:64]
        v = str(value).strip()[:64]
        if k and v and k != v:
            out[k] = v
    return dict(list(out.items())[:24])


def _stream_limit(raw: Any) -> int:
    """单流取数上限：``0`` 表示跟随全局配置。

    上限区间与全局一致（0–10000）：给 0 就是「不覆盖」，给负数/乱填也回 0
    （退回全局），不报错——这里不是安全边界，少一条配额不该阻断保存。
    """
    try:
        value = int(raw or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, min(value, 10000))


def _value_mapping(raw: Any) -> dict[str, dict[str, str]]:
    """收敛值映射：``平台字段 → {原始值 → 标准词表}``。

    厂商的动作枚举（绿盟 IPS 的 1/3/6/8、某 WAF 的 permit/drop/block）在
    这里翻成平台标准词表（observe/audit/block/ban/pass/reject）；规则层
    只认标准词表，换厂商只改这份配置。非法项（空键/空值/非 dict）丢弃。
    """
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for field_name, values in raw.items():
        if not isinstance(values, dict):
            continue
        key = str(field_name).strip()[:64]
        inner: dict[str, str] = {}
        for raw_value, canon in values.items():
            k = str(raw_value).strip()[:64]
            v = str(canon).strip()[:24]
            if k and v and k != v:
                inner[k] = v
        if key and inner:
            out[key] = inner
    return dict(list(out.items())[:8])


def _safe_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if low <= parsed <= high else default


def _notify(raw: Any, fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    """收敛通知配置：非法值一律回默认，不让一条脏配置把巡检拦下来。

    通知只是「跑完之后的事」，任何配置错误都不该影响判定与落库——所以这里
    不像必填字段那样抛 BizError，只做保守归位。
    """
    base = dict(DEFAULT_NOTIFY)
    if isinstance(fallback, dict):
        base.update({k: v for k, v in fallback.items() if k in base})
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except json.JSONDecodeError:
            raw = {}
    if not isinstance(raw, dict):
        return base
    return {
        "enabled": bool(raw.get("enabled", base["enabled"])),
        "feishu_url": str(raw.get("feishu_url", base["feishu_url"]) or "").strip()[:512],
        "min_would_block": _safe_int(raw.get("min_would_block", base["min_would_block"]),
                                     0, 200, 1),
        "max_items": _safe_int(raw.get("max_items", base["max_items"]), 1, 50, 10),
    }


def _exclusions(raw: Any, fallback: list | None = None) -> list[dict[str, str]]:
    """收敛排除条件：合法行保留、非法行丢弃（fail-safe），结构与默认一致。

    与数值阈值「越界回默认」不同，非法排除行是**丢弃**而不是回退：丢弃 =
    不排除 = 宁多报不漏报——一条配错的排除若悄悄生效，会把真攻击静默放掉，
    那比多几条误报危险得多。前端保存前逐行校验并提示，这里只做防御性收敛，
    保证库里的脏数据 / 直接调接口不会污染判定。

    校验口径：字段必须在 RULE_EXCLUSION_FIELDS；匹配方式 eq/contains/cidr；
    cidr 仅 dst_ip 且值必须能解析成网段；值非空、长度受限；同 (field,match,
    value) 去重；行数上限 RULE_EXCLUSION_MAX。提交的是完整新列表（整体替换，
    不与旧值合并）；raw 不是列表时保留 fallback（局部保存未提交该键）。
    """
    source = raw if isinstance(raw, list) else (fallback or [])
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in source:
        if not isinstance(item, dict):
            continue
        field = str(item.get("field") or "").strip()
        match = str(item.get("match") or "").strip().lower()
        value = str(item.get("value") or "").strip()[:RULE_EXCLUSION_VALUE_MAX]
        if field not in RULE_EXCLUSION_FIELDS or match not in RULE_EXCLUSION_MATCHES:
            continue
        if not value:
            continue
        if match == "cidr":
            if field != "dst_ip":
                continue
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
        key = (field, match, value.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({"field": field, "match": match, "value": value})
        if len(out) >= RULE_EXCLUSION_MAX:
            break
    return out


def _thresholds(raw: Any, fallback: dict[str, dict[str, Any]] | None = None
                ) -> dict[str, dict[str, Any]]:
    """收敛全部规则的开关与阈值：缺项补默认、越界回原值，结构与默认永远一致。

    为什么不像 backend 其它字段那样抛 BizError：阈值只影响「判不判」，配错一
    个数字最多是这轮少报或略多报，不该把整轮巡检拦下来。页面上的输入框本身
    有 min/max，接口层只需要保证不出现 0 或负数——那才会让规则变成「全判」。
    ``enabled`` 单独走布尔收敛（0/1），不套数值区间。

    两轮来源顺序：先出厂默认，再 fallback（库里的原值，局部保存时保留未提交
    的维度），最后 raw（本次提交）。
    """
    out = _default_thresholds()
    for source in (fallback or {}, raw if isinstance(raw, dict) else {}):
        if not isinstance(source, dict):
            continue
        for key, dims in source.items():
            if key not in out or not isinstance(dims, dict):
                continue
            for dim, value in dims.items():
                if dim not in out[key]:
                    continue
                if dim == "enabled":
                    out[key][dim] = _flag(value)
                    continue
                if dim == "exclusions":
                    out[key][dim] = _exclusions(value, out[key].get(dim))
                    continue
                low, high = RULE_DIM_LIMITS[(key, dim)]
                out[key][dim] = _safe_int(value, low, high, out[key][dim])
    return out


def env_defaults(base: Any = None) -> PatrolConfig:
    """环境变量给出的默认值（也是老部署的兼容路径）。"""
    base = base or default_settings
    return PatrolConfig(
        enabled=bool(getattr(base, "patrol_enabled", False)),
        url=(getattr(base, "patrol_mcp_url", "") or "").strip(),
        token=(getattr(base, "patrol_mcp_token", "") or "").strip(),
        auth=(getattr(base, "patrol_mcp_auth", "token") or "token").strip().lower(),
        tool=(getattr(base, "patrol_mcp_tool", "search_messages") or "search_messages").strip(),
        stream_tool=(getattr(base, "patrol_mcp_stream_tool", "list_streams") or "list_streams").strip(),
        args=(getattr(base, "patrol_mcp_args", "") or "").strip(),
        streams=normalize_streams(getattr(base, "patrol_streams", "[]")),
        interval=int(getattr(base, "patrol_interval_seconds", 300) or 300),
        overlap=int(getattr(base, "patrol_overlap_seconds", 60) or 0),
        max_records=int(getattr(base, "patrol_max_records", 2000) or 2000),
        timeout=float(getattr(base, "patrol_mcp_timeout", 30) or 30),
        repeat_hours=int(getattr(base, "patrol_repeat_hours", 24) or 24),
        ineffective_hits=int(getattr(base, "patrol_ineffective_hits", 3) or 3),
        mode=(getattr(base, "patrol_mode", "dry-run") or "dry-run").strip().lower(),
        notify=_notify({
            "enabled": bool(getattr(base, "patrol_notify_enabled", False)),
            "feishu_url": getattr(base, "patrol_notify_feishu_url", "") or "",
            "min_would_block": getattr(base, "patrol_notify_min_would_block", 1),
            "max_items": getattr(base, "patrol_notify_max_items", 10),
        }),
        thresholds=_thresholds(None),
        source="env",
    )


def load(db: Session | None = None, base: Any = None) -> PatrolConfig:
    """读有效配置：有库行就用库，没有则用环境变量。

    ``base`` 允许调用方传入被 monkeypatch 过的 settings（测试用），
    默认取应用配置。
    """
    fallback = env_defaults(base)
    own_session = db is None
    if own_session:
        db = SessionLocal()
    try:
        row = db.get(PatrolSetting, 1)
        if row is None:
            return fallback
        return PatrolConfig(
            enabled=bool(row.enabled),
            url=(row.mcp_url or "").strip(),
            token=(row.mcp_token or "").strip(),
            auth=(row.mcp_auth or fallback.auth).strip().lower(),
            tool=(row.mcp_tool or fallback.tool).strip(),
            stream_tool=(row.mcp_stream_tool or fallback.stream_tool).strip(),
            args=(row.mcp_args or "").strip(),
            streams=normalize_streams(row.streams),
            interval=int(row.interval_seconds or fallback.interval),
            overlap=int(row.overlap_seconds or 0),
            max_records=int(row.max_records or fallback.max_records),
            timeout=float(row.timeout_seconds or fallback.timeout),
            repeat_hours=int(row.repeat_hours or fallback.repeat_hours),
            ineffective_hits=int(row.ineffective_hits or fallback.ineffective_hits),
            mode=(row.mode or fallback.mode).strip().lower(),
            notify=_notify(row.notify, fallback.notify),
            thresholds=_thresholds(getattr(row, "thresholds", None), fallback.thresholds),
            source="db",
            updated_by=row.updated_by,
            updated_at=row.updated_at,
        )
    finally:
        if own_session:
            db.close()


def mask_webhook(url: str) -> str:
    """webhook 只回「主机 + 尾 6 位」：URL 里的 token 等同凭据，不能明文回页面。"""
    url = (url or "").strip()
    if not url:
        return ""
    host = urllib.parse.urlparse(url).netloc
    tail = url[-6:]
    return f"{host}…{tail}" if host else f"…{tail}"


def public(cfg: PatrolConfig) -> dict[str, Any]:
    """给前端的配置视图：不含明文 token，只给「是否已设置 + 尾号」。"""
    return {
        "enabled": cfg.enabled,
        "mcp_url": cfg.url,
        "mcp_auth": cfg.auth,
        "mcp_tool": cfg.tool,
        "mcp_stream_tool": cfg.stream_tool,
        "mcp_args": cfg.args,
        "streams": [dict(s, field_status=field_status(s), warnings=validate_stream(s)[1])
                    for s in cfg.streams],
        "interval_seconds": cfg.interval,
        "overlap_seconds": cfg.overlap,
        "max_records": cfg.max_records,
        "timeout_seconds": cfg.timeout,
        "repeat_hours": cfg.repeat_hours,
        "ineffective_hits": cfg.ineffective_hits,
        "mode": cfg.mode,
        # 形状阈值：页面「判定阈值」区直接回填这四个维度，省一次请求
        "thresholds": {key: dict(dims) for key, dims in cfg.thresholds.items()},
        "notify": {
            "enabled": bool(cfg.notify.get("enabled")),
            "feishu_set": bool(cfg.notify.get("feishu_url")),
            "feishu_hint": mask_webhook(cfg.notify.get("feishu_url", "")),
            "min_would_block": _safe_int(cfg.notify.get("min_would_block"), 0, 200, 1),
            "max_items": _safe_int(cfg.notify.get("max_items"), 1, 50, 10),
        },
        "source": cfg.source,
        "token_set": bool(cfg.token),
        "token_hint": mask_token(cfg.token),
        "updated_by": cfg.updated_by,
        "updated_at": cfg.updated_at.isoformat() if cfg.updated_at else None,
    }


def _clamp(value: Any, low: int, high: int, name: str, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    if not low <= parsed <= high:
        raise BizError(f"{name} 需在 {low}~{high} 之间", 400, 400)
    return parsed


def save(db: Session, data: dict[str, Any], operator: str = "system",
         base: Any = None, validate_source: str | None = None,
         validate_name: str | None = None) -> PatrolConfig:
    """保存配置（单行 upsert）；字段缺失则保留原值，token 留空表示不修改。

    ``validate_source`` 为空时校验全部启用的源（配置页整表保存）；
    传源代码时只校验该源（兼容旧调用）；``validate_name`` 按流名只校验该条流
    （同源多流后数据源页单条保存用这个）——校验范围必须与提交范围一致，
    否则修 A 时被未修的 B 挡住，两条都存不进去。
    """
    current = load(db, base)
    row = db.get(PatrolSetting, 1) or PatrolSetting(id=1)

    url = str(data.get("mcp_url", current.url) or "").strip()
    if url and not url.startswith(("http://", "https://")):
        raise BizError("MCP 地址需以 http:// 或 https:// 开头", 400, 400)

    auth = str(data.get("mcp_auth", current.auth) or "token").strip().lower()
    if auth not in AUTH_CHOICES:
        raise BizError(f"鉴权方式需为 {'/'.join(sorted(AUTH_CHOICES))}", 400, 400)

    mode = str(data.get("mode", current.mode) or "dry-run").strip().lower()
    if mode not in MODES:
        raise BizError("模式需为 dry-run / assist / auto", 400, 400)

    tool = str(data.get("mcp_tool", current.tool) or "search_messages").strip()
    stream_tool = str(data.get("mcp_stream_tool", current.stream_tool) or "list_streams").strip()
    if not tool or not stream_tool:
        raise BizError("工具名不能为空", 400, 400)

    # token：留空/掩码占位符 = 保持原值；clear_token=true 才清空
    token = current.token
    if data.get("clear_token"):
        token = ""
    else:
        incoming = str(data.get("mcp_token") or "").strip()
        if incoming and incoming != TOKEN_MASK:
            token = incoming

    row.enabled = 1 if bool(data.get("enabled", current.enabled)) else 0
    row.mcp_url = url
    row.mcp_token = token
    row.mcp_auth = auth
    row.mcp_tool = tool
    row.mcp_stream_tool = stream_tool
    row.mcp_args = str(data.get("mcp_args", current.args) or "").strip()
    row.streams = normalize_streams(data.get("streams", current.streams))
    # 必填字段校验：ts / src_ip 缺失会让时间窗与 IP 聚合静默失效，保存即阻断；
    # 建议项缺失不阻断，但在返回的 streams.field_status 里带 level 提示。
    #
    # ``validate_source``：只对这一条源报错，其余源不参与。
    # 为什么需要（2026-12-13 真机死循环）：数据源页是 PUT /log-sources/{code}——
    # 一次只改一条源，但底层走的是同一份「整表 streams」写路径。若仍全量校验，
    # 用户修好 WAF 保存时会被未修的 ZTNA 挡住，去修 ZTNA 又被 WAF 挡住，
    # **任何一条都存不进去**，只剩循环。校验范围必须与提交范围一致：
    # 单源提交只校验该源；配置页整表提交（不带此参数）仍校验全部。
    for stream in row.streams:
        if not stream.get("enabled", True):
            continue
        if validate_name:
            # 同源多流后必须按流名定位：按 source_code 会把同一源的另一条流也拉进来校验
            if str(stream.get("name") or "").upper() != str(validate_name).strip().upper():
                continue
        elif validate_source and str(stream.get("source_code") or "") != validate_source:
            continue
        errors, _warnings = validate_stream(stream)
        if errors:
            raise BizError(f"数据源「{stream.get('label') or stream.get('name')}」："
                           + "；".join(errors), 400, 400)
    current_ints = {
        "interval_seconds": current.interval,
        "overlap_seconds": current.overlap,
        "max_records": current.max_records,
        "timeout_seconds": current.timeout,
        "repeat_hours": current.repeat_hours,
        "ineffective_hits": current.ineffective_hits,
    }
    for key, (name, low, high) in PATROL_INT_BOUNDS.items():
        setattr(row, key, _clamp(data.get(key, current_ints[key]), low, high,
                                 name, current_ints[key]))
    row.mode = mode
    # 通知：整体不传就保持原值；传了就合并。webhook 留空/掩码 = 不修改，
    # 与 token 同一套约定，避免「改个阈值把 webhook 冲掉」。
    incoming_notify = data.get("notify")
    current_notify = dict(current.notify)
    merged_notify = {**current_notify,
                     **(incoming_notify if isinstance(incoming_notify, dict) else {})}
    if data.get("clear_feishu"):
        merged_notify["feishu_url"] = ""
    elif isinstance(incoming_notify, dict):
        incoming_url = str(incoming_notify.get("feishu_url") or "").strip()
        if incoming_url in ("", NOTIFY_MASK):
            merged_notify["feishu_url"] = current_notify.get("feishu_url", "")
    notify_url = str(merged_notify.get("feishu_url") or "").strip()
    if notify_url and not notify_url.startswith(("http://", "https://")):
        raise BizError("飞书 Webhook 需以 http:// 或 https:// 开头", 400, 400)
    row.notify = _notify(merged_notify)
    # 阈值：整体不传就保持原值；传了按规则深合并（只改某条规则的 enabled 时，
    # 该规则原有阈值不能被冲回默认，其它规则也不受影响）
    incoming_thresholds = data.get("thresholds")
    if isinstance(incoming_thresholds, dict):
        merged_thresholds: dict[str, dict[str, Any]] = {
            key: dict(dims) for key, dims in (current.thresholds or {}).items()
        }
        for key, dims in incoming_thresholds.items():
            if isinstance(dims, dict):
                merged_thresholds.setdefault(key, {}).update(dims)
        row.thresholds = _thresholds(merged_thresholds)
    else:
        row.thresholds = _thresholds(current.thresholds or {})
    row.updated_by = operator
    row.updated_at = utcnow()
    db.add(row)
    db.commit()
    db.refresh(row)
    logger.info("日志巡检配置已更新（by %s）：url=%s enabled=%s", operator, url, bool(row.enabled))
    return load(db, base)
