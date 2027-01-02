"""日志巡检（P0）：通过 MCP 读 Graylog 三流日志，找 Graylog 规则漏掉的攻击源。

与「平台自检」（``inspector.py``）的分工：

* 平台自检回答"平台自己是否健康"——设备、任务、黑名单、策略，日频；
* 日志巡检回答"有没有攻击被放过"——直接读 Graylog 日志，5 分钟一轮。

P0 的边界（刻意收窄，先把"看得见"做出来）：

1. **只读**：不进封禁链路，不建 IOC、不建任务，``blocked`` 恒为 0；
2. **L1 规则**：确定性特征，便宜、可解释，先用它把日志压到少量候选；
3. **闸门预判**：白名单、已封、重复命中都会算出"如果执行会怎样"，写进报告，
   让上线前就能看清 auto 模式的真实行为；
4. **可降级**：MCP 抖动只让本轮 ``degraded / failed``，绝不抛出、绝不误封。

L2（LLM 研判）与真正下发在 P1/P2 接，接的时候复用这里已经产出的候选与摘要。
"""
from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.error
import uuid
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.cache import cache
from app.common import BizError
from app.config import settings
from app.database import utcnow
from app.engines.validation import check_whitelist, validate_ioc
from app.models import (AlertEvent, IocIndicator, PatrolCandidate, PatrolIpRound,
                        PatrolRuleWhitelist, PatrolRun)
from app.services import (credential_probe, ip_verdict, patrol_ai, patrol_credential_ai,
                          patrol_notify, patrol_settings, ua_probe, url_exploit,
                          url_payload, url_probe)
from app.services.mcp_client import McpError, McpHttpClient, mask_url, parse_tool_result
from app.services.ai import redact
from app.services.patrol_settings import (PatrolConfig, SOURCE_HINTS, DEFAULT_THRESHOLDS,
                                          RULE_EXCLUSION_FIELDS, RULE_EXCLUSION_MATCHES,
                                          RULE_EXCLUSION_MAX, mapping_steals_contract)

logger = logging.getLogger("aegis")

# ---------------------------------------------------------------- 字段归一
# 三流厂商字段名差异极大，这里按"常见候选名"匹配；命中优先级即列表顺序。
# 需要适配新设备时只改这里，不动规则逻辑。
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    # 主判定 IP：src_ip 优先，source_ip 兜底（IPS/黑名单流只有 source_ip，删了会取不到 IP）。
    # 注意这里 source_ip 是"src_ip 的候选名"，与下面独立契约字段 source_ip（L3 三层头）语义不同：
    # 前者是归一取值顺序，后者是原样保留的网络层地址。两者并存，互不覆盖。
    "ip": (
        "src_ip", "source_ip", "client_ip", "remote_addr", "srcaddr", "attacker_ip",
        "source_address", "sip", "src", "ip",
    ),
    # L3 三层头 IP（TCP 包头源地址）：独立保留，不参与 src_ip 判定。
    "ip_l3": ("source_ip", "l3_src_ip", "src_addr", "srcaddr", "sip", "src"),
    # L7 XFF 客户端 IP：取代理链最后一个；可伪造，仅研判。xff_raw 保留整条链。
    "xff": ("xforwardedfor", "x_forwarded_for", "xff", "client_ip_forwarded", "x-forwarded-for"),
    "action": (
        "action", "act", "disposition", "action_type", "event_action", "verdict", "result",
        "waf_action", "ips_action", "firewall_action",
    ),
    "severity": (
        "severity", "event_severity", "priority", "level", "risk_level", "threat_level",
    ),
    "rule": (
        "rule_name", "signature", "event_name", "alert_name", "threat_name",
        "rule", "title", "event_definition_title", "message",
    ),
    "message_id": ("_id", "message_id", "id", "gl2_message_id", "event_id"),
    # 原始报文：仅 credential_replay 启用时随告警流请求（见 build_search_arguments），
    # 供凭据盗用专属 AI 复核看上下文。**只以脱敏样本形式落库**（credential_probe.
    # mask_packet + redact.scrub_text），凭据原文不落库不外发。
    "message": ("message", "raw_message", "msg", "log_message", "event_message"),
    "timestamp": ("timestamp", "event_time", "time", "@timestamp", "created_at"),
    "url": ("url", "r_url", "request_uri", "uri", "http_url", "cs_uri_stem"),
    "request_type": ("l7_app_request_type", "request_type", "access_type", "auth_type"),
    "domain": ("dst_domain", "domain", "hostname", "host"),
    # 账号：访问类日志（零信任）的真实身份，判定主体。映射表把 employee_id 反写成
    # username 后这里取得到；缺账号的消息只计数，不进账号研判（匿名访问无法归因）。
    "username": ("username", "user_name", "employee_id", "employee_no", "account",
                 "account_name", "userid", "user_id"),
    "display_name": ("display_name", "employee_name", "real_name", "displayname"),
    "ua_raw": ("ua_raw", "request_user_agent", "user_agent", "http_user_agent"),
    "ua_class": ("ua_class", "device_class"),
    # ---- 复核字段（2026-12-11）：只抽取，暂不参与任何判定 ----
    # 加这一组的唯一目的，是把「设备到底给了什么」摆到数据源页上，
    # 以后写判定时不必靠猜列名（query 到底叫 uri_query 还是 r_args）。
    # 只收精确名：``status`` / ``bytes`` 这类泛名会被任务状态、流量字节吸走，
    # 宁可漏认也不要错认。``method`` / ``query`` 例外——它们本身就在请求清单里，
    # 见下。
    # 裸 ``query`` 原先按同样理由被排除（怕与巡检自身的检索参数同名），但
    # 复核字段的默认清单里就有 ``query``——请求了这一列、别名池却不认，
    # 是「配了不生效」的第三种形态（2026-12-13 实测：记录里 ``query`` 带
    # 注入载荷，载荷规则毫无反应，换成 ``uri_query`` 才命中）。检索参数被
    # 回显成记录字段只在工具把入参原样塞进 payload 时发生，而
    # ``extract_records`` 只取 messages/fields/_id 这类记录形状，风险远小于
    # 静默失效；故收在末位，优先级低于真正的设备列名。
    "status_code": (
        "status_code", "response_status", "http_status", "sc_status",
        "resp_code", "statuscode",
    ),
    "method": ("request_method", "http_method", "cs_method", "req_method", "method"),
    "query": (
        "uri_query", "query_string", "request_query", "cs_uri_query",
        "url_query", "args", "query",
    ),
    "dst_ip": (
        "dst_ip", "destination_ip", "dest_ip", "dip", "server_ip",
        "dstaddr", "dest_address", "target_ip",
    ),
    "dst_port": (
        "dst_port", "destination_port", "dpt", "dport", "server_port",
        "dest_port",
    ),
    "out_bytes": (
        "response_body_size", "resp_body_size", "sc_bytes", "bytes_out",
        "sent_bytes", "out_bytes",
    ),
    "content_type": ("content_type", "mime_type", "cs_content_type"),
    # ---- 凭据载体（2026-12-30）：凭据盗用规则 credential_replay 的唯一原料 ----
    # 只收「明确指向请求凭据」的列名，泛名（value / data / auth）不收：错认一列
    # 就会把业务字段当凭据，把普通拦截升级成严重告警。裸 headers / header 放末位
    # 兜底——设备没有独立凭据列时，整段请求头原文里也能解析出 Authorization。
    # **值只用于判定与脱敏证据**：credential_probe 不返回凭据原文，平台不留副本。
    "authorization": (
        "authorization", "http_authorization", "request_authorization",
        "authorization_header", "auth_header", "proxy_authorization",
    ),
    "cookie": (
        "cookie", "http_cookie", "request_cookie", "req_cookie", "cookies",
        "cookie_raw", "http_cookie_raw",
    ),
    "headers": (
        "request_header", "request_headers", "http_header", "http_headers",
        "req_header", "req_headers", "headers_raw", "raw_header", "headers", "header",
    ),
    "token": (
        "token", "access_token", "auth_token", "x_auth_token", "x_access_token",
        "id_token", "api_key", "apikey", "jwt",
    ),
    # ---- 集团标准 v1.1 对齐（2026-12-13）：语义唯一的名字才收 ----
    # 取舍见 docs/log-standard-align.md：这 14 个字段是标准里我们真缺的，
    # 名字取「集团字段名 + 常见厂商叫法」，泛名（result / type / host）一律不进，
    # 理由同上——错认一列，判定就跟着错，而漏认只是回归到旧行为。
    #
    # 会话/请求主键：关联分析的第一优先线索。flow_id / trace_id 语义上等价
    #（同一会话或同一请求的全局标识），收进来即可用于关联，不需要再加字段。
    "session_id": (
        "session_id", "request_id", "flow_id", "trace_id", "sessionid",
        "conn_id", "connection_id", "transaction_id", "x_request_id",
    ),
    # 认证结果（访问类必备）：登录爆破的正解。现状用「WAF 对登录页 REJECT 次数」
    # 代判，设备一旦不给 REJECT 就判不出来。
    "auth_result": (
        "auth_result", "auth_status", "login_result", "login_status",
        "authentication_result", "authn_result", "auth_result_code",
    ),
    # 事件结果：与 action 不同——action 是「设备做了什么」，outcome 是「结果如何」。
    # 裸 result 不收（已被 action 的别名池占用，收进来会把动作当结果）。
    "outcome": (
        "event_outcome", "outcome", "event_status", "result_status",
        "action_result", "execution_result",
    ),
    # 流量方向：外联（C2 回连）判定的唯一前提，没有它 outbound 规则写不出来。
    "direction": (
        "direction", "flow_direction", "traffic_direction", "session_direction",
        "net_direction",
    ),
    "rule_id": ("rule_id", "signature_id", "sig_id", "sid", "ruleid", "sensor_rule_id"),
    "src_port": ("src_port", "source_port", "spt", "sport", "client_port"),
    "protocol": ("protocol", "proto", "ip_protocol", "network_protocol", "l4_protocol"),
    "app_protocol": (
        "application_protocol", "app_protocol", "l7_protocol", "alpn",
    ),
    # 入向字节：与 out_bytes 配对才能算「小请求大响应」（数据外带）与
    # 「大包上传」（webshell）。只收明确指向请求体的名字，不收裸 bytes。
    "in_bytes": (
        "request_body_size", "req_body_size", "cs_bytes", "bytes_in",
        "received_bytes", "in_bytes", "upload_bytes",
    ),
    # 时长：**单位以设备为准，平台不折算**（有的给秒、有的给毫秒）。
    # 只用于「长连接 / 心跳」这类量级判断，不参与跨设备的精确比较。
    "duration": (
        "duration", "duration_ms", "elapsed", "elapsed_ms", "session_duration",
        "time_taken", "cost_ms",
    ),
    "device_id": ("device_id", "device_name", "device", "sensor_id", "sensor_name"),
    "site_id": ("site_id", "site", "site_name", "branch_id", "location_id", "export_id"),
    "client_type": (
        "client_type", "client_os", "terminal_type", "client_device_type",
    ),
    "assigned_ip": ("assigned_ip", "vpn_ip", "tunnel_ip", "virtual_ip", "ztna_ip"),
    "resource": (
        "resource", "app_name", "application_name", "resource_name", "target_host",
    ),
    # user_id 独立于 username：标准要求两者分开（改账号名后靠 user_id 续上）。
    # 注意 username 的别名池末位仍有 user_id 兜底——只在没有 user_name 时生效，
    # 那时用 UUID 归因也好过算成匿名。
    "user_id": ("user_id", "userid", "uid", "user_uuid", "identity_id"),
    "user_type": (
        "user_type", "account_type", "identity_type", "user_category",
    ),
    # 攻击类型：设备直给就采信（attack_cat 不再按规则名猜）。
    "threat_type": (
        "threat_type", "attack_type", "attack_category", "rule_category",
        "threat_category",
    ),

    # 派生字段：由 ``ua_raw`` 现算（见 ua_probe），设备直接给值时也不覆盖
    "ua_family": ("ua_family", "client_family"),
}

# 复核字段的排队顺序（32 列预算满时，排在后面的先丢）。
# 三档：关联必需 → 行为判定 → 查证。依据见 docs/log-standard-align.md §2。
# 放在这里而不是写进每个源的默认清单：默认清单可以按源不同，但「谁更该留下」
# 是全局判断，不该随源漂移。
OPTIONAL_PRIORITY: tuple[str, ...] = (
    # ① 关联必需：丢了这个，"同源同窗"就只能靠 IP 猜
    "session_id", "auth_result", "outcome", "direction", "rule_id",
    # ② 行为判定：决定能不能写参数级 / 横向 / 外联规则
    # dst_domain 进这一档是因为 ips_observed 的多域名维度要读它——丢了这一列，
    # 「一个源打了多个站点」这条形状就判不出来。
    # 凭据四列同理：credential_replay 只能从它们判「拦截日志里带着盗来的凭据」，
    # 丢了就整条规则空转（与 dst_domain 一样是「功能整体失效」，不是少条线索）。
    "dst_ip", "dst_port", "dst_domain", "src_port", "protocol", "method", "query",
    "authorization", "cookie", "token", "headers",
    "status_code", "in_bytes", "out_bytes", "content_type",
    # ③ 只查证：提升研判质量，丢了不影响判定
    "app_protocol", "duration", "device_id", "site_id", "client_type",
    "assigned_ip", "resource", "user_id", "user_type", "threat_type",
)

# 平台标准动作词表：巡检规则只认这六个值，厂商差异由两级机制抹平——
# ① 数据源级 value_mapping（显式配置，如绿盟 IPS 的 1/3/6/8）；
# ② 关键词启发兜底（无配置时按字面推断）。任何一边都不得写死厂商语义。
ACTION_VOCABULARY = {"observe", "audit", "block", "ban", "pass", "reject", "unknown"}

BAN_WORDS = {
    "ban", "banned", "blacklist", "blacklisted", "black_list", "封禁", "拉黑", "黑名单",
}
BLOCK_WORDS = {
    "block", "blocked", "deny", "denied", "drop", "dropped", "reset", "close", "closed",
    "阻断", "拦截", "丢弃",
}
REJECT_WORDS = {"reject", "rejected", "refuse", "refused", "拒绝"}
PASS_WORDS = {
    "allow", "allowed", "pass", "passed", "permit", "permitted", "放行", "允许",
}
AUDIT_WORDS = {"audit", "审计"}
OBSERVE_WORDS = {
    "alert", "alerted", "log", "logged", "monitor", "monitored", "detect", "detected",
    "report", "observe", "告警", "记录", "监控", "检测", "观察",
}


def normalize_action(value: str, value_map: dict[str, str] | None = None) -> str:
    """原始动作值 → 平台标准词表。

    优先查数据源级 ``value_mapping``（厂商枚举如 1/3/6/8 必须显式配置），
    未命中走 ``classify_action`` 关键词启发；映射值不在标准词表里也原样返回，
    让规则判定自然落空而不是悄悄改语义。
    """
    if value_map:
        hit = value_map.get(str(value).strip())
        if hit:
            return hit
    return classify_action(value)

# L1 规则表：key -> (中文名, 权重, 说明)
# 全部是「告警类」规则：每条日志本身就是一次已判定事件，条数即风险强度。
RULES: dict[str, tuple[str, int, str]] = {
    "ips_observed": ("IPS 告警未阻断（多点/高频）", 3, "IPS 只告警未阻断，且攻击已铺开（多目标 IP / 多端口 / 多域名）或高频持续。单条告警不算——IPS 本身有误报"),
    "waf_observed": ("WAF 放行/仅记录（多点/多目录）", 2, "WAF 对攻击请求放行或仅记录，且已铺开（多目标 IP / 多端口 / 多域名 / 多个不同 URL——目录扫描）。单条不算——WAF 同样有误报"),
    "waf_reject": ("WAF 拒绝高频", 3, "同一 IP 窗口内被 WAF 多次 REJECT；证据列出被拒 URL 与目标 IP/域名，确认是持续攻击再封禁"),
    "bruteforce_login": ("登录爆破", 3, "同一 IP 高频访问登录页被 WAF 拒绝"),
    "waf_spoofed": ("WAF 伪造源 IP", 2, "XForwardedFor 与来源 IP 不一致，疑似伪造"),
    "high_freq": ("高频访问", 2, "窗口内同源日志条数超过阈值"),
    "multi_stream": ("跨流命中", 2, "同一 IP 同时出现在两条以上告警类流（访问类流不计）"),
    "intel_hit": ("情报命中", 4, "日志字段显示威胁情报 / 网监清单命中"),
    # URL 扫描特征（IPS/WAF/态感都有 url 字段）。三条规则判的都是「形状」，
    # 不是单条路径——正常管理员会访问 /admin，运维会看 /phpinfo.php，单条命中
    # 就判会误封自己人。分类与强特征库见 app/services/url_probe.py。
    "scan_sensitive_file": ("敏感文件探测", 4, "请求 .env / .git / 整站备份包等正常业务不会访问的路径"),
    "scan_multi_vector": ("多向量扫描", 4, "同一源 IP 探测多个类别（后台/配置/备份/框架探针…），典型扫描器行为"),
    "scan_dir_bruteforce": ("目录爆破", 4, "同一源 IP 对同一类别探测大量不同路径"),
    "scan_db_panel": ("数据库面板扫描", 4, "同一源 IP 探测多个不同数据库管理面板（phpMyAdmin / Adminer / phpPgAdmin…）"),
    # 认证重定向路径扫描：只吃带 url 的告警类 redirect_auth 日志（如 ZTNA-AUTH）。
    # 零信任认证前会话对每个未认证请求都回 302（redirect_auth），同一公网 IP 在
    # 窗口内请求多个不同路径 = 未认证下的路径爆破/扫描；不要求路径落入已知特征
    # 库，随机路径（/x8f2…）也抓。忽略 favicon.ico / robots.txt，不排除
    # .js / .css / .png（AI 扫描器会扫 js 文件）。
    "auth_redirect_scan": ("认证重定向扫描", 4, "同一公网源 IP 在窗口内反复收到零信任认证重定向（redirect_auth），且请求的不同 URL 路径达到门槛——未认证状态下的路径爆破/扫描。不要求路径落入已知特征库；只统计告警类流（如 ZTNA-AUTH），忽略任意路径下的 favicon.ico / robots.txt（如 /xx/favicon.ico），不排除 .js / .css / .png"),
    # 载荷与形状的分界：上面四条要「一批请求的整体形状」，这条**单条即判**——
    # union select / <script> / ${jndi: 出现在参数里，没有任何正常业务解释。
    # 代价是误报面更大，所以特征走组合匹配 + 两次解码，见 url_payload.py。
    "web_attack_payload": ("URL 攻击载荷", 5, "参数里出现 SQL 注入 / XSS / 命令执行等载荷，单条即事件（设备可能放行了）。前提是这条流真的取到了 URL（或查询串）列——没取到就无从判起"),
    # 后门文件名：比载荷更硬的一档。参数里的载荷可能是试探（扫描器乱打），访问
    # ``shell.php`` 只有两种解释——在找后门入口，或这台机器已经被留过后门。
    # 与 scan_* 的分工：那四条看「探了多少」，这条看「请求的是不是后门本体」，
    # 一条就够；与 STRONG_PATHS（.env / .git）也分开，处置含义不同。
    "webshell_access": ("WebShell 访问", 5, "请求已知后门文件名（shell.php / cmd.jsp / c99.php / 1.php…），单条即判。文件名+后缀双条件，泛名只认站点根"),
    # CVE-2026-142748（NemesIIS）：IIS + ASP.NET 未授权 RCE，载荷在**路径**里。
    # 与上面两条 URL 规则不同，这条**同时扫访问类**（零信任全量日志同样
    # 看得到利用请求）——见 build_candidates 里早退之前的那段判定。
    "nemesiis_exploit": ("NemesIIS 漏洞利用（CVE-2026-142748）", 5, "URL 路径带 WinSxS/aspnet_webadmin 载具页、VB 注入标记（#ExternalSource / Shared Sub New）、三点穿越或反斜杠穿越，单条即判。匹配 WAF / IPS / 零信任三流"),
    # 凭据盗用：与上面三条「单条即判」同档，但判的不是载荷而是**身份**。
    # 匿名扫描器没有凭据；一条已被 WAF/IPS/态感拦下的攻击请求还挂着
    # Authorization: Basic/Bearer、JWT、会话 Cookie 或 token=，最合理的解释是
    # 攻击者拿着盗来的凭据在打。处置不只是封 IP，还要吊销凭据/改口令/踢会话。
    "credential_replay": ("凭据盗用攻击", 5, "告警类产品（WAF / IPS / 态势感知）已拦截（block/ban/reject）的日志里，请求仍带着身份凭据——Authorization: Basic/Bearer/Digest、JWT、身份/会话类 Cookie、token/api-key 请求头或 URL 参数。单条即判，命中后严重度提升到 5（严重）。前提是数据源复核字段请求了 authorization / cookie / headers / token 列（列名不同做字段映射）；只认已拦截的告警类日志，访问类与放行/仅记录不计；分析类 Cookie、Set-Cookie、CSRF 令牌不算凭据；凭据原文一律脱敏，不落库、不外发、不进通知"),
    # 跨窗规则：单窗永远不达标，靠 patrol_ip_round 的 1h/24h 累计才看得见。
    # 这三条是「慢速攻击」的唯一出口——把攻击速率压到每窗 4 条即可躲过全部单窗阈值。
    "slow_scan": ("慢速扫描（跨窗）", 5, "24 小时内在多个窗口持续低频命中，累计条数超阈值"),
    "slow_bruteforce": ("慢速爆破（跨窗）", 4, "1 小时内 WAF REJECT 累计超阈值，单窗始终不达标"),
    "persistent_source": ("长驻攻击源（跨窗）", 4, "24 小时内过半窗口都有命中，疑似心跳/回连"),
    # 访问类（全量日志）唯一保留的 IP 侧信号：一个源 IP 对多个账号发起认证，
    # 这是撞库/喷洒的特征——风险在 IP，可封。其余访问类规则全部移到账号维度。
    "ip_multi_account": ("同源多账号", 4, "一个源 IP 窗口内对多个账号发起访问，疑似撞库/账号喷洒"),
}

# 账号维度规则（访问类日志）：key -> (中文名, 权重, 说明)。
# 主体是账号，不是 IP——账号被盗用的正确处置是锁账号/强制 MFA/踢会话，
# 封 IP 既封不住（攻击者走代理池）又会打断整个办公出口。
ACCOUNT_RULES: dict[str, tuple[str, int, str]] = {
    "acct_multi_ip": ("账号多地登录", 3, "同账号窗口内来自多个源 IP，疑似账号共享或已被盗用"),
    "acct_multi_ua": ("账号多设备", 2, "同账号窗口内多个 User-Agent，疑似会话劫持或多处登录"),
    "acct_auth_burst": ("账号认证爆发", 3, "同账号认证重定向次数超过阈值，疑似密码爆破；任意路径下的 favicon.ico / robots.txt 自动请求不计"),
    "acct_cross_domain": ("账号跨域访问", 2, "同账号访问多个目标域，疑似越权横向"),
}

# 黑名单来源 → 展示名：说明「已封」是谁封的（第一层规则 / 第二层巡检 / 人工）
SOURCE_LABELS: dict[str, str] = {
    "GRAYLOG": "Graylog 规则（第一层）",
    "PATROL": "AI 巡检（第二层）",
    "IPS": "IPS 阻断",
    "WAF": "WAF 阻断",
    "ZTNA": "零信任",
    "TI": "威胁情报",
    "MANUAL": "人工添加",
    "API": "外部 API",
}

# 规则 → 它到底「扫的是哪一批日志」。这张表让「命中 0」可解释：
# 三条 URL 规则扫 0 条，说明本轮没取到 url / query 列（字段映射问题），
# 不是「没人访问后门」；ip_multi_account 扫 0 条说明没有访问类数据源。
# 没有这层对应关系，页面上只能看到一排 0，人会把「没扫到」误读成「很干净」。
RULE_SCOPE: dict[str, tuple[str, str]] = {
    "ips_observed": ("stream:IPS", "IPS 告警日志"),
    "waf_observed": ("stream:WAF", "WAF 日志"),
    "waf_reject": ("stream:WAF", "WAF 日志"),
    "bruteforce_login": ("stream:WAF", "WAF 日志"),
    "waf_spoofed": ("stream:WAF", "WAF 日志"),
    "high_freq": ("alert", "告警类日志"),
    "multi_stream": ("alert", "告警类日志"),
    "intel_hit": ("alert", "告警类日志"),
    "scan_sensitive_file": ("with_url_alert", "带 URL 的告警日志"),
    "scan_multi_vector": ("with_url_alert", "带 URL 的告警日志"),
    "scan_dir_bruteforce": ("with_url_alert", "带 URL 的告警日志"),
    "scan_db_panel": ("with_url_alert", "带 URL 的告警日志"),
    "auth_redirect_scan": ("auth_redirect", "带 URL 的 redirect_auth 告警日志"),
    "webshell_access": ("with_url_alert", "带 URL 的告警日志"),
    "web_attack_payload": ("with_url_alert", "带 URL 的告警日志"),
    # 唯一一条吃访问类的 URL 规则：零信任全量日志里也有利用请求
    "nemesiis_exploit": ("with_url", "带 URL 的日志（含访问类）"),
    # 凭据盗用：原料是「已拦截 + 取到凭据列」的告警日志。两个数分开记，
    # 「拦截 120 条但凭据列 0 条」才能被读成「没请求那几列」而不是「没人盗凭据」。
    "credential_replay": ("with_credential", "带凭据列的已拦截告警日志"),
    # 跨窗规则的原料是每轮留痕（IP 快照），不是日志条数——量纲不同，单位单列
    "slow_scan": ("ledger", "24h 留痕 IP"),
    "slow_bruteforce": ("ledger", "24h 留痕 IP"),
    "persistent_source": ("ledger", "24h 留痕 IP"),
    "ip_multi_account": ("access", "访问类日志"),
}
ACCOUNT_SCOPE_LABEL = "访问类日志"

HIGH_FREQ_THRESHOLD = 50   # 同一 IP 在本窗口内的日志条数
WAF_REJECT_THRESHOLD = 5   # 同一 IP 窗口内 WAF REJECT 次数
BRUTE_LOGIN_THRESHOLD = 10 # 同一 IP 窗口内登录页 REJECT 次数
# ---- 凭据盗用（credential_replay）：单条即判 + 严重度提升 ----
# 门槛默认 1：一条「已拦截且带身份凭据」的告警就够——凭据不是形状，不需要铺开。
# 现场若发现大量正常用户被 WAF 误拦且都带会话 Cookie，把 hits 调高即可压噪。
CREDENTIAL_REPLAY_HITS = 1
# 命中后候选严重度提升到的档位（5=严重 → 通知/告警页 risk=critical）。
# 取 max 而不是覆盖：设备本来就报 critical 时不该被降下来。
CREDENTIAL_SEVERITY = 5
# 「已拦截」的标准动作：与 ACTION_VOCABULARY 同口径，厂商数字枚举先经
# value_mapping / classify_action 翻译。observe/pass/audit/unknown 不算拦截。
INTERCEPT_ACTIONS = frozenset({"ban", "block", "reject"})
# 单条规则留几条 REJECT 样本（url → 目标）。多了页面也不是给人看的，样本
# 只用于值班员判断「打的是不是同一处、要不要封」。
REJECT_SAMPLE_LIMIT = 6
MAX_CANDIDATES = 200       # 单轮最多落库的候选 IP，防止异常日志把表撑爆

# ---- URL 扫描特征阈值：判「形状」而不是判单条路径 ----
# 误报边界：管理员点 /admin/login、运维看 /phpinfo.php、值班开 /grafana 都是
# 正常操作。所以要 ①跨类别且含敏感类（配置/备份），或 ②同类大量不同路径，
# 或 ③命中正常业务永不访问的文件，或 ④一次出现多个不同数据库面板产品。
SCAN_CATEGORIES_MIN = 3    # 窗口内命中的探测器类别数（且必须含 config / backup）
SCAN_PATHS_MIN = 6         # 同一类别内的不同路径数（目录爆破特征）
SCAN_DB_PANELS_MIN = 2     # 不同数据库面板产品数（同一产品的子路径算一族）

# ---- 认证重定向扫描（零信任认证前流 ZTNA-AUTH 等 redirect_auth 日志）----
# 为什么独立一条：认证前流（l7_app_request_type=redirect_auth）里 URL 是攻击者
# 请求的原始路径；同一公网源 IP 窗口内请求多个不同路径 = 未认证下的路径爆破/
# 扫描。现有 URL 规则都要求路径落入已知类别或强特征库，随机路径永远分类不到，
# 必须有一条只看「路径多样性」的规则承接（2026-12-20 用户确认）。
# 误报控制：浏览器/爬虫自动请求的 favicon.ico / robots.txt 是噪音路径——
# 按路径末段匹配，**不限根目录**（/xx/favicon.ico、/static/robots.txt 这类
# 子路径下同名文件同样忽略）。所有 URL 扫描规则统一不计它们：认证重定向路径数、
# 探测器类别、目录爆破路径、数据库面板、WebShell、强特征与候选样本。
# 仍**不排除** .js / .css / .png——当前 AI 扫描器会主动抓取并扫描 js 文件，
# 排除掉会漏掉这类扫描；query 里的攻击特征也不受忽略影响（照常归类/判载荷）。
AUTH_REDIRECT_PATHS_MIN = 6
SCAN_IGNORE_NAMES = frozenset({"favicon.ico", "robots.txt"})


def _is_scan_ignored(path: str) -> bool:
    """URL 扫描的噪音路径：路径末段是 favicon.ico / robots.txt（任意目录）。"""
    return path.rsplit("/", 1)[-1] in SCAN_IGNORE_NAMES


def _is_ignored_url(url: str) -> bool:
    """日志里的原始 URL 是否属于噪音路径（先归一路径再按末段判断）。"""
    path = url_probe.normalize_path(url)
    return bool(path) and _is_scan_ignored(path)


def _is_noise_redirect(record: dict[str, Any], url_value: str,
                       preauth_streams: set[str] | None = None) -> bool:
    """告警类流里的认证重定向噪音日志（favicon.ico / robots.txt 自动请求）。

    零信任认证前流（ZTNA-AUTH 等）配置为告警类时，每条未认证请求都会产生一条
    ``redirect_auth`` 日志；浏览器的 favicon / 爬虫的 robots 自动请求重复下发
    就能把同一 IP 顶到 ``high_freq``（如 58 次），却没有任何攻击意义。
    这类记录不计入告警频次 / 跨流 / 样本 / 留痕，仅保留 query 攻击特征判定。

    认证类型的判定：日志带 ``request_type`` 列时以值为准（``redirect_auth``）；
    该列未被请求/缺失时，若记录来自「ztna + 告警类」认证前流，同样按认证重定向
    处理——不能因为少取一列就把噪音全放回高频规则。
    """
    if not url_value or not _is_ignored_url(url_value):
        return False
    rtype = str(_first(record, FIELD_ALIASES["request_type"]) or "").strip().lower()
    if rtype:
        return rtype == "redirect_auth"
    if not preauth_streams:
        return False
    stream = str(record.get("_stream") or record.get("stream") or "").upper()
    return stream in preauth_streams


def _preauth_stream_names(streams: list[dict[str, Any]]) -> set[str]:
    """「零信任 + 告警类」认证前流名单（与 patrol_settings._is_preauth_ztna 同口径）。"""
    return {
        str(s.get("name") or "").upper()
        for s in streams or []
        if str(s.get("source_code") or "").strip().lower() == "ztna"
        and str(s.get("log_nature") or "").strip().lower() == "alert"
    }

# ---- IPS 告警未阻断 / WAF 放行：判「铺开了多大」，不判「响了一声」----
# 为什么要这样判（2026-12-12 实测反馈）：IPS / WAF 的「仅告警、未阻断」本身
# 就是误报密集区——特征库里一条过期签名、设备策略放宽一次、HTTP 正文里恰好
# 出现一段像攻击的字符，都会产出这种日志。凭「有告警且未拦截」就判封禁，会让
# 候选表被误报塞满，真正该封的多点攻击反而排在后面，值班员第一屏全是噪音。
#
# 新口径：单条不构成信号，必须**至少一个维度铺开**才提示封禁——
#   ① 打了多个目标 IP（横向/网段扫描）
#   ② 打了多个目标端口（端口扫描）
#   ③ 打了多个目标域名（多站点探测/爬取）
#   ④ 窗口内条数很多（高频持续打）
# 四个条件取「或」：任一达标即算，因为四种攻击形状本来就不同。
# 阈值（DEFAULT_SHAPE）与四条规则的维度集合见 patrol_settings，页面可配。
# 代价：单条高置信告警（如明确命中 getshell 特征）不再进候选——那是第一层
# Graylog 规则与 web_attack_payload / webshell_access 的职责（单条即判在那边）。

# ---- 跨窗留痕与多尺度阈值：解决「每 5 分钟只判这 5 分钟」的漏检 ----
# 攻击者把速率压到每窗 4 条，就同时躲过 HIGH_FREQ(50) / WAF_REJECT(5) / BRUTE(10)，
# 8 小时累计 384 条也不会触发任何一条。留痕表把「规则阈值之前的计数」存下来，
# 判定再加 1h / 24h 两个尺度，慢速攻击才暴露。
LEDGER_MIN_HITS = 3        # 本轮新增区间命中达到这个数才留痕（低于任何规则阈值）
HISTORY_24H = 24           # 跨窗聚合最长尺度（小时）；留痕表保留 2 倍用于排查
SLOW_SCAN_HITS = 200       # 24h 累计条数门槛
SLOW_SCAN_ROUNDS = 24      # 24h 内出现轮次门槛（24 轮 × 5 分钟 ≈ 持续 2 小时）
SLOW_BF_REJECTS_1H = 15    # 1h 内 WAF REJECT 累计（单窗阈值只有 5）
PERSIST_ROUNDS = 48        # 24h 内出现轮次（≈ 持续 4 小时）
PERSIST_HITS = 100         # 长驻门槛：条数不必很高，但必须一直有
ACTIVE_ROUNDS_24H = 288    # 5 分钟一轮的满值（24h ÷ 5min），用于算持续性比例

# ---- 访问类（全量日志）阈值：主体是账号，量级与告警类完全不同 ----
ACCT_MULTI_IP_THRESHOLD = 3      # 同账号窗口内不同源 IP 数（多地登录/账号共享）
ACCT_MULTI_UA_THRESHOLD = 3      # 同账号窗口内不同 UA 数（多设备/会话劫持）
ACCT_AUTH_BURST_THRESHOLD = 10   # 同账号认证重定向次数（密码爆破）
ACCT_CROSS_DOMAIN_THRESHOLD = 8  # 同账号不同目标域数（正常员工会开多个应用，阈值放宽）
IP_MULTI_ACCOUNT_THRESHOLD = 5   # 同源 IP 窗口内不同账号数（撞库/账号喷洒）
ACCOUNT_MAX_FINDINGS = 50        # 单轮最多输出的账号异常条数

# ---- 规则口径说明：给人看的一行门槛，不参与判定 ----
# 页面上的「×12」不带门槛，人分不清「刚好达标」和「远超阈值」，也就排不出
# 处置优先级。数字全部取自上方的常量，改阈值时这里跟着改一处即可。
RULE_THRESHOLDS: dict[str, str] = {
    # 形状规则的文案由 _shape_threshold_text 现算（阈值页面可配，不能写死）
    "waf_reject": f"窗口内 ≥{WAF_REJECT_THRESHOLD} 次 REJECT",
    "bruteforce_login": f"登录页 REJECT ≥{BRUTE_LOGIN_THRESHOLD} 次",
    "waf_spoofed": "XFF 链尾 ≠ 直连源 IP",
    "high_freq": f"窗口内 ≥{HIGH_FREQ_THRESHOLD} 条",
    "multi_stream": "同 IP 出现在 ≥2 条日志流",
    "intel_hit": "情报分 ≥60 或命中标记",
    "scan_sensitive_file": "命中 .env / .git / 备份包等 1 条即算",
    "scan_multi_vector": f"≥{SCAN_CATEGORIES_MIN} 类且含配置/备份类",
    "scan_dir_bruteforce": f"同类 ≥{SCAN_PATHS_MIN} 条不同路径",
    "scan_db_panel": f"≥{SCAN_DB_PANELS_MIN} 个不同数据库面板",
    "auth_redirect_scan": f"同源 ≥{AUTH_REDIRECT_PATHS_MIN} 个不同 URL 路径",
    "web_attack_payload": "命中 1 条载荷特征即算",
    "webshell_access": "请求 1 个别名为已知后门的文件即算",
    "nemesiis_exploit": "命中 1 条 CVE-2026-142748 特征即算",
    "credential_replay": (f"已拦截告警带凭据 ≥{CREDENTIAL_REPLAY_HITS} 条即算，"
                          f"严重度提升到 {CREDENTIAL_SEVERITY}"),
    "slow_scan": f"24h 累计 ≥{SLOW_SCAN_HITS} 条且 ≥{SLOW_SCAN_ROUNDS} 轮",
    "slow_bruteforce": f"1h 内 REJECT 累计 ≥{SLOW_BF_REJECTS_1H}",
    "persistent_source": f"24h 出现 ≥{PERSIST_ROUNDS} 轮且 ≥{PERSIST_HITS} 条",
    "ip_multi_account": f"同 IP 访问 ≥{IP_MULTI_ACCOUNT_THRESHOLD} 个账号",
}
ACCOUNT_THRESHOLDS: dict[str, str] = {
    "acct_multi_ip": f"≥{ACCT_MULTI_IP_THRESHOLD} 个源 IP",
    "acct_multi_ua": f"≥{ACCT_MULTI_UA_THRESHOLD} 个 UA",
    "acct_auth_burst": f"认证重定向 ≥{ACCT_AUTH_BURST_THRESHOLD} 次",
    "acct_cross_domain": f"≥{ACCT_CROSS_DOMAIN_THRESHOLD} 个目标域",
}


def _rule_enabled(key: str,
                  thresholds: dict[str, dict[str, int]] | None = None) -> bool:
    """规则是否启用：缺省或老配置没有 ``enabled`` 键一律按启用。

    显式 ``enabled=0``（页面关闭）才停用；规则之间相互独立，例如关掉
    ``slow_scan`` 只关这一条跨窗规则，不连带 ``slow_bruteforce`` /
    ``persistent_source``。
    """
    policy = (thresholds or {}).get(key)
    if not isinstance(policy, dict) or "enabled" not in policy:
        return True
    value = policy.get("enabled")
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "false", "off", "no"}
    return bool(value)


def _rule_dim(key: str, dim: str,
              thresholds: dict[str, dict[str, int]] | None = None) -> int:
    """某条规则某个维度的生效阈值：页面配置优先，缺省/非法回默认。"""
    default = int((DEFAULT_THRESHOLDS.get(key) or {}).get(dim, 1))
    policy = (thresholds or {}).get(key)
    if not isinstance(policy, dict) or dim not in policy:
        return default
    try:
        value = int(policy[dim])
    except (TypeError, ValueError):
        return default
    return value if value >= 1 else default


def _rule_exclusions(key: str,
                     thresholds: dict[str, dict[str, Any]] | None) -> list[dict[str, Any]]:
    """读某条规则的排除条件（当前仅 credential_replay 接线）。

    防御性读取：只收 dict 行，非法行由匹配器自然跳过（fail-safe：宁多报
    不漏报）。归一化校验是保存时 patrol_settings._exclusions 的职责，这里
    不信任库里的内容——直接改库 / 老配置脏数据都不该让判定崩或悄悄放行。
    """
    policy = (thresholds or {}).get(key)
    if not isinstance(policy, dict):
        return []
    raw = policy.get("exclusions")
    if not isinstance(raw, list):
        return []
    return [row for row in raw if isinstance(row, dict)]


def _exclusion_hit(values: dict[str, str], exclusions: list[dict[str, Any]]) -> bool:
    """任一排除条件命中即 True（行之间 OR）。纯函数：只吃契约字段值。

    eq=忽略大小写全等；contains=忽略大小写子串；cidr=网段（仅 dst_ip）。
    空值 / 未知字段 / 解析不了的 CIDR 一律跳过——配错的条件不能把日志
    静默排除掉，那会放掉真攻击。
    """
    for row in exclusions:
        field = str(row.get("field") or "")
        match = str(row.get("match") or "").strip().lower()
        expect = str(row.get("value") or "").strip()
        actual = str(values.get(field) or "").strip()
        if not expect or not actual:
            continue
        if match == "eq":
            if actual.lower() == expect.lower():
                return True
        elif match == "contains":
            if expect.lower() in actual.lower():
                return True
        elif match == "cidr" and field == "dst_ip":
            try:
                if ipaddress.ip_address(actual) in ipaddress.ip_network(expect, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _shape(key: str, thresholds: dict[str, dict[str, int]] | None = None
           ) -> dict[str, int]:
    """取某条形状规则的有效阈值：页面配置优先，缺项/非法值回默认。

    与 ``patrol_settings._thresholds`` 是两个层次：那边负责「落库前收敛」，
    这里负责「判定时取值」——测试与脚本直接调用 ``build_candidates`` 时没有
    cfg，必须还能拿到默认值，不能因为少传一个 dict 就全部空转。
    """
    base = {dim: int(DEFAULT_THRESHOLDS[key][dim])
            for dim in (DEFAULT_THRESHOLDS.get(key) or {}) if dim != "enabled"}
    dims = (thresholds or {}).get(key)
    if isinstance(dims, dict):
        for name, value in dims.items():
            if name in base:
                try:
                    base[name] = max(1, int(value))
                except (TypeError, ValueError):
                    pass
    return base


def _shape_threshold_text(t: dict[str, int]) -> str:
    # WAF 第 4 维是「不同 URL 数」（目录扫描），IPS 仍是「同窗条数」
    last = (f"≥{t.get('urls')} 个不同 URL" if "urls" in t
            else f"≥{t.get('hits')} 条")
    return (f"≥{t.get('targets')} 目标 IP / ≥{t.get('ports')} 端口"
            f" / ≥{t.get('domains')} 域名 / {last}，任一满足")


def _rule_threshold_text(key: str,
                         thresholds: dict[str, dict[str, int]] | None = None) -> str:
    """单条规则的门槛文案，数字取当前生效配置（不是写死的默认值）。"""
    if key in ("ips_observed", "waf_observed"):
        return _shape_threshold_text(_shape(key, thresholds))
    if key == "waf_reject":
        return f"窗口内 ≥{_rule_dim(key, 'hits', thresholds)} 次 REJECT"
    if key == "bruteforce_login":
        return f"登录页 REJECT ≥{_rule_dim(key, 'hits', thresholds)} 次"
    if key == "high_freq":
        return f"窗口内 ≥{_rule_dim(key, 'hits', thresholds)} 条"
    if key == "multi_stream":
        return f"同 IP 出现在 ≥{_rule_dim(key, 'streams', thresholds)} 条告警类流"
    if key == "scan_multi_vector":
        return f"≥{_rule_dim(key, 'categories', thresholds)} 类且含配置/备份类"
    if key == "scan_dir_bruteforce":
        return f"同类 ≥{_rule_dim(key, 'paths', thresholds)} 条不同路径"
    if key == "scan_db_panel":
        return f"≥{_rule_dim(key, 'panels', thresholds)} 个不同数据库面板"
    if key == "auth_redirect_scan":
        return f"同源 ≥{_rule_dim(key, 'paths', thresholds)} 个不同 URL 路径"
    if key == "slow_scan":
        return (f"24h 累计 ≥{_rule_dim(key, 'hits', thresholds)} 条且 "
                f"≥{_rule_dim(key, 'rounds', thresholds)} 轮")
    if key == "slow_bruteforce":
        return f"1h 内 REJECT 累计 ≥{_rule_dim(key, 'rejects', thresholds)}"
    if key == "persistent_source":
        return (f"24h 出现 ≥{_rule_dim(key, 'rounds', thresholds)} 轮且 "
                f"≥{_rule_dim(key, 'hits', thresholds)} 条")
    if key == "ip_multi_account":
        return f"同 IP 访问 ≥{_rule_dim(key, 'accounts', thresholds)} 个账号"
    if key == "credential_replay":
        return (f"已拦截告警带凭据 ≥{_rule_dim(key, 'hits', thresholds)} 条，"
                f"严重度提升到 {_rule_dim(key, 'severity', thresholds)}")
    if key == "acct_multi_ip":
        return f"≥{_rule_dim(key, 'ips', thresholds)} 个源 IP"
    if key == "acct_multi_ua":
        return f"≥{_rule_dim(key, 'uas', thresholds)} 个 UA"
    if key == "acct_auth_burst":
        return f"认证重定向 ≥{_rule_dim(key, 'hits', thresholds)} 次"
    if key == "acct_cross_domain":
        return f"≥{_rule_dim(key, 'domains', thresholds)} 个目标域"
    if key in ACCOUNT_RULES:
        return ACCOUNT_THRESHOLDS.get(key, "")
    return RULE_THRESHOLDS.get(key, "")


def rule_meta(key: str, thresholds: dict[str, dict[str, int]] | None = None
              ) -> dict[str, Any]:
    """单条规则的展示元数据：名称、权重、说明、门槛与启停状态。

    ``thresholds`` 传当前配置时，全部门槛与 ``enabled`` 按页面设置现算——
    否则运营把阈值调了/规则关了，规则说明弹层里还是出厂数字与「启用」。
    """
    table = ACCOUNT_RULES if key in ACCOUNT_RULES else RULES
    name, weight, desc = table[key]
    meta: dict[str, Any] = {
        "key": key, "name": name, "weight": weight, "desc": desc,
        "threshold": _rule_threshold_text(key, thresholds),
        "enabled": _rule_enabled(key, thresholds),
        # 扫的是哪批日志：五条 WAF 规则共用同一批数据，说明里不写清楚，
        # 运营看到「各扫 1 条」会以为是五条规则各拉了一次。
        "scope": (ACCOUNT_SCOPE_LABEL if key in ACCOUNT_RULES
                  else RULE_SCOPE.get(key, ("alert", "告警类日志"))[1]),
    }
    if key == "credential_replay":
        # 排除条件的可选项由后端唯一来源下发，前端下拉不复制一份字典——
        # 与规则名 / 阈值文案同一纪律：后端改了页面跟着改。
        meta["exclusion_options"] = {
            "fields": list(RULE_EXCLUSION_FIELDS),
            "matches": list(RULE_EXCLUSION_MATCHES),
            "max": RULE_EXCLUSION_MAX,
        }
    return meta


def rule_catalog(thresholds: dict[str, dict[str, int]] | None = None
                 ) -> dict[str, list[dict[str, Any]]]:
    """全部规则清单：页面「规则说明」弹层直接渲染，不必在前端复制一份字典。

    前端复制字典是更糟的选择——规则改了页面不跟着改，运营看到的就是过期的
    解释，比没有解释更误导。阈值同理：规则说明里的数字必须是当前生效值。
    """
    return {
        "ip": [rule_meta(key, thresholds) for key in RULES],
        "account": [rule_meta(key, thresholds) for key in ACCOUNT_RULES],
    }


def empty_scan_stat() -> dict[str, Any]:
    """本轮「扫了什么、扫了多少」的计数器。只统计，**不参与判定**。

    与 ``fetched``（拉取条数）的区别：这里数的是**过了地址校验、真正送进规则**
    的记录；无源 IP / 私网代理 / 非公网 / 白名单那些在 ``skipped`` 里单列。
    「拉了 3000 条但只判了 40 条」是最容易被误读的状态，必须能拆开看。
    """
    return {
        "records": 0,      # 参与判定的日志条数（已裁剪到新增区间）
        "alert": 0,        # 其中告警类
        "access": 0,       # 其中访问类
        # 带 url / query 的必须分两类记：URL 规则只在告警类上跑，访问类在
        # 队列前面就 continue 了。只记总数会让「六条 URL 规则扫 1,638 命中 0」
        # 看起来像「全站路径都干净」，实际那 1,638 条一条都没进过 URL 规则。
        "with_url": 0,        # 合计（展示用）
        "with_url_alert": 0,  # 其中告警类：URL 规则真正的原料
        # redirect_auth 告警日志条数（已排除忽略的静态路径）：认证重定向扫描的原料
        "auth_redirect": 0,
        # 凭据盗用规则的原料，两个数必须分开：
        # blocked_alert = 告警类里「已拦截」（block/ban/reject）的条数；
        # with_credential = 其中真取到凭据原料的条数：四列（authorization /
        # cookie / headers / token）任一有值，或四列全空时原始报文 message 里
        # 能解析出请求头凭据。前者有量后者为 0，说明数据源没请求那几列（或设备
        # 根本不给、报文里也没有），规则无从判起——与「没人盗凭据」是两回事。
        "blocked_alert": 0,
        "with_credential": 0,
        # 被 credential_replay 排除条件过滤掉的已拦截告警条数（访问控制类
        # 拦截等）：不计凭据盗用，但上面两个数与其它规则不受影响。执行流水
        # 单独报一行，让「命中少」与「被过滤」分得开。
        "credential_excluded": 0,
        # 被忽略的认证重定向噪音日志（favicon.ico / robots.txt 自动 302）：
        # 不计入 alert / 高频 / 跨流，单列供核对「记录 N 条为何告警是 0」
        "noise_redirect": 0,
        "streams": {},     # 按流分：IPS / WAF / ZTNA / NTA ...
        "skipped": {"no_ip": 0, "proxy": 0, "non_public": 0, "whitelist": 0},
        # 口径自证：窗口多长、每流上限多少、哪些流被打断——「为何只扫了 3 条」
        # 这三个数不写出来，就只能靠人记得配置。
        "window_seconds": 0,
        "per_stream_limit": 0,
        "stream_limits": {},   # 覆盖了全局上限的流：{流名: 上限}
        "streams_truncated": [],
    }


def _rule_scanned(scope: str, scan: dict[str, Any], ledger_ips: int) -> tuple[int, str]:
    """规则作用域的扫描量：(数量, 单位)。"""
    if scope.startswith("stream:"):
        return int(scan["streams"].get(scope.split(":", 1)[1], 0)), "条"
    if scope in {"alert", "access", "with_url", "with_url_alert", "auth_redirect",
                 "blocked_alert", "with_credential"}:
        return int(scan.get(scope, 0)), "条"
    if scope == "ledger":
        return ledger_ips, "个 IP"
    return int(scan.get("records", 0)), "条"


# 每条规则**至少多少条原料**才可能命中：key -> (下限, 人话)。形状规则按页面
# 阈值现算，不在这里写死。这张表存在的唯一目的，是让「命中 0」能自证——
# 5 分钟窗口里只有 4 条告警、规则要 50 条，命中必然是 0，这不是「日志干净」，
# 也不代表规则坏了。把门槛和原料并排摆出来，值班员不用记住常量就能判断。
RULE_FLOOR: dict[str, tuple[int, str]] = {
    "waf_reject": (WAF_REJECT_THRESHOLD, f"同源 ≥{WAF_REJECT_THRESHOLD} 次 REJECT"),
    "bruteforce_login": (BRUTE_LOGIN_THRESHOLD,
                         f"同源登录页 REJECT ≥{BRUTE_LOGIN_THRESHOLD} 次"),
    "high_freq": (HIGH_FREQ_THRESHOLD, f"同源 ≥{HIGH_FREQ_THRESHOLD} 条"),
    "multi_stream": (2, "同 IP 跨 ≥2 条流"),
    "intel_hit": (1, "单条命中情报即可"),
    "waf_spoofed": (1, "单条 XFF 冲突即可"),
    "scan_sensitive_file": (1, "单条命中敏感文件即可"),
    "scan_multi_vector": (SCAN_CATEGORIES_MIN, f"≥{SCAN_CATEGORIES_MIN} 类探测器"),
    "scan_dir_bruteforce": (SCAN_PATHS_MIN, f"同类 ≥{SCAN_PATHS_MIN} 条不同路径"),
    "scan_db_panel": (SCAN_DB_PANELS_MIN, f"≥{SCAN_DB_PANELS_MIN} 个面板产品"),
    "auth_redirect_scan": (AUTH_REDIRECT_PATHS_MIN,
                           f"同源 ≥{AUTH_REDIRECT_PATHS_MIN} 个不同 redirect_auth 路径"),
    "web_attack_payload": (1, "单条命中载荷特征即可"),
    "webshell_access": (1, "单条后门文件名即可"),
    "nemesiis_exploit": (1, "单条命中 NemesIIS 利用特征即可"),
    "credential_replay": (CREDENTIAL_REPLAY_HITS, "单条已拦截且带身份凭据即可"),
    # 跨窗规则的原料是留痕 IP：一条都算，门槛在 24h 累计上
    "slow_scan": (1, "24h 累计判定，单 IP 即可"),
    "slow_bruteforce": (1, "1h REJECT 累计，单 IP 即可"),
    "persistent_source": (1, "24h 轮次累计，单 IP 即可"),
    "ip_multi_account": (IP_MULTI_ACCOUNT_THRESHOLD,
                         f"同 IP ≥{IP_MULTI_ACCOUNT_THRESHOLD} 个账号"),
}
ACCOUNT_FLOOR: dict[str, tuple[int, str]] = {
    "acct_multi_ip": (ACCT_MULTI_IP_THRESHOLD, f"≥{ACCT_MULTI_IP_THRESHOLD} 个源 IP"),
    "acct_multi_ua": (ACCT_MULTI_UA_THRESHOLD, f"≥{ACCT_MULTI_UA_THRESHOLD} 个 UA"),
    "acct_auth_burst": (ACCT_AUTH_BURST_THRESHOLD,
                        f"认证重定向 ≥{ACCT_AUTH_BURST_THRESHOLD} 次"),
    "acct_cross_domain": (ACCT_CROSS_DOMAIN_THRESHOLD,
                          f"≥{ACCT_CROSS_DOMAIN_THRESHOLD} 个目标域"),
}


def _rule_floor(key: str, thresholds: dict[str, dict[str, int]] | None = None
                ) -> tuple[int, str]:
    """规则本轮所需的最低原料量 ``(条数下限, 人话)``；阈值按生效配置现算。"""
    if key in ("ips_observed", "waf_observed"):
        shape = _shape(key, thresholds)
        # 四维取「或」：一条日志最多贡献 1 个目标 / 端口 / 域名 / URL，所以条数
        # 下限就是四个维度门槛里最小的那个（维度之间可以叠加，不会更高）。
        floor = min(shape.values())
        last = (f"同源 ≥{shape['urls']} 个不同 URL" if "urls" in shape
                else f"同源 {shape['hits']} 条")
        return floor, (f"需铺开：{shape['targets']} 目标 / {shape['ports']} 端口 / "
                       f"{shape['domains']} 域名 / {last}")
    # 跨窗规则的原料是留痕 IP：一条都算，门槛在 24h/1h 累计上
    if key in ("slow_scan", "slow_bruteforce", "persistent_source"):
        return 1, RULE_FLOOR[key][1]
    spec: dict[str, tuple[str, str]] = {
        "waf_reject": ("hits", "同源 ≥{n} 次 REJECT"),
        "bruteforce_login": ("hits", "同源登录页 REJECT ≥{n} 次"),
        "high_freq": ("hits", "同源 ≥{n} 条"),
        "multi_stream": ("streams", "同 IP 跨 ≥{n} 条告警类流"),
        "scan_multi_vector": ("categories", "≥{n} 类探测器"),
        "scan_dir_bruteforce": ("paths", "同类 ≥{n} 条不同路径"),
        "scan_db_panel": ("panels", "≥{n} 个面板产品"),
        "auth_redirect_scan": ("paths", "同源 ≥{n} 个不同 redirect_auth 路径"),
        "ip_multi_account": ("accounts", "同 IP ≥{n} 个账号"),
        "credential_replay": ("hits", "同源已拦截且带凭据 ≥{n} 条"),
        "acct_multi_ip": ("ips", "≥{n} 个源 IP"),
        "acct_multi_ua": ("uas", "≥{n} 个 UA"),
        "acct_auth_burst": ("hits", "认证重定向 ≥{n} 次"),
        "acct_cross_domain": ("domains", "≥{n} 个目标域"),
    }
    if key in spec:
        dim, text = spec[key]
        n = _rule_dim(key, dim, thresholds)
        return n, text.format(n=n)
    table = ACCOUNT_FLOOR if key in ACCOUNT_RULES else RULE_FLOOR
    return table.get(key, (1, ""))


def rule_scan_rows(scan: dict[str, Any], ledger_ips: int,
                   rule_hits: dict[str, int],
                   account_rule_hits: dict[str, int],
                   thresholds: dict[str, dict[str, int]] | None = None
                   ) -> list[dict[str, Any]]:
    """逐条规则「扫了多少条、命中几个」——页面执行日志里的规则表。

    命中 0 也保留：**这正是这张表的价值**。看到「WebShell 访问：扫 0 条」就
    知道本轮没取到 url 列，而不是真的没人访问后门；看到「扫 1200 条、命中 0」
    才说明规则没问题、是日志干净。两者处置完全不同。

    ``short``（原料不足）是第三种状态，必须单列：扫到了、但条数低于规则门槛，
    命中 0 是**算术必然**。没有这一列，「高频访问：扫 4 条、命中 0」会被读成
    「没有高频攻击」，实际是这条规则本轮根本没机会开口。
    """
    rows: list[dict[str, Any]] = []
    truncated = {str(name).upper() for name in (scan.get("streams_truncated") or [])}
    for key, (name, weight, _desc) in RULES.items():
        enabled = _rule_enabled(key, thresholds)
        scope, scope_label = RULE_SCOPE.get(key, ("alert", "告警类日志"))
        scanned, unit = _rule_scanned(scope, scan, ledger_ips)
        floor, floor_text = _rule_floor(key, thresholds)
        hit = int(rule_hits.get(key, 0))
        rows.append({"key": key, "name": name, "weight": weight, "kind": "ip",
                     "scope": scope_label, "scanned": scanned, "unit": unit,
                     "hits": hit, "floor": floor, "floor_text": floor_text,
                     "enabled": enabled, "disabled": not enabled,
                     # 没扫到（scanned=0）/ 已停用另有一种含义，不重复标「原料不足」
                     "short": bool(enabled and scanned and hit == 0 and scanned < floor),
                     "truncated": scope.split(":", 1)[1] in truncated
                     if scope.startswith("stream:") else False})
    for key, (name, weight, _desc) in ACCOUNT_RULES.items():
        enabled = _rule_enabled(key, thresholds)
        scanned, unit = _rule_scanned("access", scan, ledger_ips)
        floor, floor_text = _rule_floor(key, thresholds)
        hit = int(account_rule_hits.get(key, 0))
        rows.append({"key": key, "name": name, "weight": weight, "kind": "account",
                     "scope": ACCOUNT_SCOPE_LABEL, "scanned": scanned, "unit": unit,
                     "hits": hit, "floor": floor, "floor_text": floor_text,
                     "enabled": enabled, "disabled": not enabled,
                     "short": bool(enabled and scanned and hit == 0 and scanned < floor),
                     "truncated": False})
    # 命中的排前面（同分保持规则表原序）：值班员第一屏只看「这轮到底中了什么」
    rows.sort(key=lambda r: (1 if r["disabled"] else 0, 0 if r["hits"] else 1))
    return rows


DEFAULT_STREAMS: list[dict[str, str]] = [
    {"name": "IPS", "label": "IPS 入侵防御", "stream_id": "", "query": ""},
    {"name": "WAF", "label": "WAF 应用防火墙", "stream_id": "", "query": ""},
    {"name": "ZTNA", "label": "零信任接入", "stream_id": "", "query": ""},
]


# ---------------------------------------------------------------- 配置解析
def load_config(db=None) -> PatrolConfig:
    """有效配置：库里的页面配置优先，环境变量兜底。

    ``base=settings`` 而不是让 patrol_settings 自己取默认配置，是为了让测试里
    ``monkeypatch.setattr(patrol, "settings", replace(...))`` 依然生效。
    """
    return patrol_settings.load(db, base=settings)


def load_streams(cfg: PatrolConfig | None = None, db=None) -> list[dict[str, str]]:
    """三流配置；坏配置不要让巡检整体挂掉，退回内置三流。"""
    cfg = cfg or load_config(db)
    return [dict(s) for s in cfg.streams] or [dict(s) for s in DEFAULT_STREAMS]


def build_client(cfg: PatrolConfig | None = None, db=None) -> McpHttpClient:
    cfg = cfg or load_config(db)
    return McpHttpClient(
        cfg.url,
        token=cfg.token,
        timeout=cfg.timeout,
        auth=cfg.auth,
    )


# 参数角色 → 常见字段名。工具 inputSchema 里出现哪个就用哪个，
# 这样 Graylog 升级换了参数名也不用改代码。
ARG_ALIASES: dict[str, tuple[str, ...]] = {
    "query": ("query", "search_query", "query_string", "q", "search", "filter"),
    "stream": ("stream_id", "stream_ids", "streams", "stream", "streamId"),
    "from": ("from", "start", "start_time", "from_time", "since", "timerange_start"),
    "to": ("to", "end", "end_time", "to_time", "until", "timerange_end"),
    "limit": ("limit", "size", "per_page", "page_size", "count", "max_results"),
    # 有些实现（含 Graylog 风格）用「过去多少秒」代替绝对时间戳：
    # 只声明 range/interval 时，发绝对时间戳会被忽略，窗口就悄悄变成服务端默认值。
    "range": ("range_seconds", "range", "interval", "time_range", "time_range_seconds",
              "last_seconds", "seconds", "last"),
    # 只取这些列。不传时 Graylog 只回 source/timestamp 两列，字段契约统计会全判缺失。
    "fields": ("fields", "columns", "select_fields"),
}

# 平台内部字段名 → Graylog 原生字段名。配置里按规范写 `ts`，但真正的消息字段叫
# `timestamp`；拼 `fields` 时不换名会请求一个不存在的列。
REQUEST_FIELD_ALIASES: dict[str, str] = {"ts": "timestamp", "src": "source"}


def map_arguments(schema: dict[str, Any] | None, *, stream_id: str, query: str,
                  start: datetime, end: datetime, limit: int,
                  fields: list[str] | None = None) -> dict[str, Any] | None:
    """按工具 inputSchema 自动拼参数；无法映射时返回 None（由调用方走模板兜底）。

    只放 schema 声明过的字段——多传未知参数会被严格实现直接拒绝。
    """
    properties = (schema or {}).get("properties")
    if not isinstance(properties, dict) or not properties:
        return None

    values: dict[str, Any] = {
        "query": query,
        "stream": stream_id,
        "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limit": limit,
        "range": max(1, int((end - start).total_seconds())),
        "fields": list(fields or []),
    }
    arguments: dict[str, Any] = {}
    absolute: set[str] = set()
    for role, aliases in ARG_ALIASES.items():
        name = next((a for a in aliases if a in properties), None)
        if name is None:
            continue
        value = values[role]
        if isinstance(value, str) and not value.strip():
            continue          # 空查询/空流 id 不传，避免服务端当成精确过滤条件
        if isinstance(value, list) and not value:
            continue          # 没声明必填字段时不要发空 fields，否则可能一列都不回
        declared = properties.get(name) or {}
        kind = declared.get("type") if isinstance(declared, dict) else None
        if role == "stream" and kind == "array":
            arguments[name] = [value]
        elif role in ("limit", "range") and kind == "string":
            arguments[name] = str(value)
        else:
            arguments[name] = value
        if role in ("from", "to"):
            absolute.add(name)
    # 同时给了绝对时间窗和「过去 N 秒」时，以绝对时间窗为准，避免两个窗口互相打架
    if len(absolute) == 2:
        for name in ARG_ALIASES["range"]:
            arguments.pop(name, None)
    # query 是必填项而配置为空时补 "*"（匹配全部）：
    # 少传必填参数有些实现不报错、直接回空结果，最难排查。
    if "query" in (schema.get("required") or []):
        query_name = next((a for a in ARG_ALIASES["query"] if a in properties), None)
        if query_name and not str(arguments.get(query_name) or "").strip():
            arguments[query_name] = "*"
    return arguments or None


def render_args(template: str, *, stream_id: str, query: str, start: datetime,
                end: datetime, limit: int) -> dict[str, Any]:
    """把模板里的占位符替换成实际值，再解析为 dict。

    ``${limit}`` 按数字替换，其余按字符串替换（因此模板里字符串占位符必须自带引号）。
    模板非法时退回最朴素的参数形状，保证不同 MCP 实现都能被调到。
    """
    values = {
        "stream_id": stream_id,
        "stream": stream_id,
        "query": query,
        "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limit": limit,
    }
    text = template or "{}"
    for key, value in values.items():
        placeholder = "${" + key + "}"
        if placeholder not in text:
            continue
        if isinstance(value, int):
            text = text.replace(placeholder, str(value))
        else:
            # 用 JSON 转义后的内容替换，避免引号/换行把模板破坏
            text = text.replace(placeholder, json.dumps(str(value), ensure_ascii=False)[1:-1])
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("PATROL_MCP_ARGS 渲染后不是合法 JSON，退回默认参数")
        return {
            "stream_id": stream_id, "query": query,
            "from": values["from"], "to": values["to"], "limit": limit,
        }
    return parsed if isinstance(parsed, dict) else {"value": parsed}


# ---------------------------------------------------------------- 记录归一
def _first(record: dict[str, Any], keys: tuple[str, ...]) -> str:
    """按候选名顺序取第一个非空标量；list 取首元素，dict 跳过。"""
    for key in keys:
        value = record.get(key)
        if isinstance(value, (list, tuple)) and value:
            value = value[0]
        if isinstance(value, dict):
            continue
        if value is None:
            continue
        text = str(value).strip()
        if text and text.lower() not in {"-", "none", "null", "n/a"}:
            return text
    return ""


def _flatten(item: Any) -> dict[str, Any]:
    """Graylog 的 message 可能是 ``{"message": {...}}`` 包装，统一拍平。"""
    if not isinstance(item, dict):
        return {}
    inner = item.get("message")
    merged: dict[str, Any] = {}
    if isinstance(inner, dict):
        merged.update(inner)
        fields = inner.get("fields")
        if isinstance(fields, dict):
            merged.update(fields)
        # 外层 message 是包装壳（消息体在 inner 里），不把壳本身合并回来
        merged.update({k: v for k, v in item.items() if k != "message"})
    else:
        # message 是标量字符串＝原始报文正文（扁平 / 列式记录常见形状），必须保留：
        # 凭据盗用 AI 复核的脱敏样本取自 message 列，以前无条件排除 message 键会把
        # 正文整个丢掉，候选命中却永远「没有带报文样本」。
        merged.update(item)
    fields = merged.get("fields")
    if isinstance(fields, dict):
        merged.update(fields)
    return {str(k).lower(): v for k, v in merged.items()}


def _records_from_columns(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """把「列定义 + 行数组」还原成 dict 列表。

    Graylog 的 MCP ``search_messages`` 有一种返回是列式的::

        {"schema":  [{"field": "source", ...}, {"field": "timestamp", ...}],
         "datarows": [["10.46.255.138", "2026-11-25T15:25:00.683Z"], ...],
         "metadata": {"keys": ["effective_timerange"]}}

    消息本身在 ``datarows`` 里，按 ``schema`` 的列顺序对应取值。不认这种包法的话
    会「明明回了 20 行、平台判成 0 条」——真机上就是这么踩的。
    """
    rows = None
    for key in ("datarows", "data_rows", "rows"):
        value = payload.get(key)
        if isinstance(value, list):
            rows = value
            break
    if rows is None:
        return []
    names: list[str] = []
    columns = payload.get("schema")
    if not isinstance(columns, list):
        columns = payload.get("columns")      # 有些实现把列定义叫 columns
    if isinstance(columns, list):
        for column in columns:
            if isinstance(column, str):
                names.append(column.strip().lower())
                continue
            if not isinstance(column, dict):
                continue
            # 有的实现把列名放在 name 里、写成 "field: source"
            name = str(column.get("field") or column.get("name") or "").strip().lower()
            if name.startswith("field:"):
                name = name.split(":", 1)[1].strip()
            names.append(name)
    records: list[dict[str, Any]] = []
    for row in rows:
        if isinstance(row, dict):
            records.append(_flatten(row))
        elif isinstance(row, (list, tuple)):
            item = {names[i]: value for i, value in enumerate(row)
                    if i < len(names) and names[i]}
            if item:
                records.append(item)
    return records


def extract_records(payload: Any, _depth: int = 0) -> list[dict[str, Any]]:
    """从 MCP 工具返回里取出消息列表，兼容常见几种包法（最多递归 3 层）。"""
    if payload is None or _depth > 3:
        return []
    if isinstance(payload, str):
        try:
            return extract_records(json.loads(payload), _depth + 1)
        except json.JSONDecodeError:
            return []
    if isinstance(payload, list):
        return [_flatten(x) for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        columns = _records_from_columns(payload)
        if columns:
            return columns
        for key in ("messages", "data", "records", "items", "results", "hits", "documents"):
            value = payload.get(key)
            if isinstance(value, list):
                return [_flatten(x) for x in value if isinstance(x, dict)]
            if isinstance(value, dict):
                nested = extract_records(value, _depth + 1)
                if nested:
                    return nested
        # 单个 message 对象
        if any(k in payload for k in ("_id", "message", "fields", "timestamp")):
            return [_flatten(payload)]
    return []


def classify_action(value: str) -> str:
    """关键词启发：原始动作字符串 → 标准词表（无 value_mapping 时的兜底）。"""
    text = (value or "").strip().lower()
    if not text:
        return "unknown"
    for words, canon in (
        (BAN_WORDS, "ban"), (BLOCK_WORDS, "block"), (REJECT_WORDS, "reject"),
        (PASS_WORDS, "pass"), (AUDIT_WORDS, "audit"), (OBSERVE_WORDS, "observe"),
    ):
        for word in words:
            if word in text:
                return canon
    return "unknown"


def parse_severity(value: str) -> int:
    """把 1-10 数字或 low/medium/high 文本统一成 1-5。"""
    text = (value or "").strip().lower()
    if not text:
        return 0
    if text.isdigit():
        number = int(text)
        if number <= 0:
            return 0
        if number <= 5:
            return number
        return min(5, max(1, (number + 1) // 2))
    table = {
        "info": 1, "informational": 1, "debug": 1, "低": 2, "low": 2,
        "medium": 3, "moderate": 3, "warn": 3, "warning": 3, "中": 3,
        "high": 4, "高": 4, "critical": 5, "severe": 5, "emergency": 5,
        "严重": 5, "紧急": 5, "致命": 5,
    }
    for key, level in table.items():
        if key in text:
            return level
    return 0


def _parse_time(value: str, fallback: datetime) -> datetime:
    """日志时间戳尽力解析；失败用窗口时间兜底，绝不让一条脏数据毁掉整轮。"""
    text = (value or "").strip()
    if not text:
        return fallback
    candidates = [
        text.replace("Z", "+00:00"),
        text.replace("/", "-"),
        text[:19].replace("T", " "),
    ]
    for candidate in candidates:
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            # 统一换算成 UTC naive，与 utcnow() 同一坐标，避免 +08:00 造成的时间漂移
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    return fallback


def has_intel_signal(record: dict[str, Any]) -> bool:
    """情报命中：看标签/字段名与数值，不做精确判定（那是 L2 的事）。"""
    for key, value in record.items():
        if key in {"tags", "tag"}:
            text = str(value).lower()
            if any(k in text for k in ("intel", "malicious", "netpolice", "blacklist", "情报")):
                return True
        if key in {"ti_score", "intel_score", "threat_score", "reputation"}:
            try:
                if float(value) >= 60:
                    return True
            except (TypeError, ValueError):
                pass
        if key in {"threat_intel", "intel_hit", "blacklisted", "malicious"}:
            if str(value).strip().lower() in {"1", "true", "yes", "hit", "命中"}:
                return True
    return False


# ---------------------------------------------------------------- 候选聚合
@dataclass
class Candidate:
    ip: str
    hits: int = 0           # 窗口内「告警类」日志条数（访问类不计数，见 AccountFinding）
    streams: set[str] = field(default_factory=set)
    # 只记「告警类」流名（按 log_nature 判定）：跨流命中 multi_stream 只能用
    # 告警类流计数。访问类流（零信任 ZTNA 主流）与告警类认证前流 ZTNA-AUTH
    # 同源，若把访问类流也算进来，两条流凑数就会误报跨流。
    alert_streams: set[str] = field(default_factory=set)
    # 跨流命中的展示证据：告警类流 → 该流上出现过的 URL 路径样本（去 query）。
    # 只用于页面「跨流命中」证据里列出各流打了哪些 URL，不参与判定。
    alert_stream_urls: dict[str, list[str]] = field(default_factory=dict)
    rule_counts: dict[str, int] = field(default_factory=dict)
    waf_rejects: int = 0     # WAF REJECT 计数
    brute_logins: int = 0    # 登录页 REJECT 计数
    spoofed: bool = False    # XFF 与来源 IP 不一致
    # ---- 「有告警但没拦」的两条规则（IPS / WAF）：多维度聚合，循环后才判 ----
    # 为什么不逐条 add_rule：单条 observe/pass 是误报的常态，必须看「铺开的形状」
    # 才判。这些计数器就是形状本身，阈值见 patrol_settings.DEFAULT_SHAPE。
    ips_observes: int = 0                                     # IPS 未阻断告警条数
    ips_targets: set[str] = field(default_factory=set)        # 不同目标 IP
    ips_ports: set[str] = field(default_factory=set)          # 不同目标端口
    ips_domains: set[str] = field(default_factory=set)        # 不同目标域名
    waf_observes: int = 0                                     # WAF 放行/仅记录条数
    waf_targets: set[str] = field(default_factory=set)
    waf_ports: set[str] = field(default_factory=set)
    waf_domains: set[str] = field(default_factory=set)
    waf_urls: set[str] = field(default_factory=set)           # 不同 URL 路径（目录扫描）
    # 生效的形状阈值（由 run_patrol 注入），让规则说明里的门槛与页面配置一致。
    # 只用于展示，不参与判定（判定时阈值已按这份配置算完）。
    thresholds: dict[str, dict[str, int]] = field(default_factory=dict)
    # ---- URL 扫描特征（只对告警类流累计；访问类 URL 是正常业务，不参与）----
    scan_categories: set[str] = field(default_factory=set)          # 命中的探测器类别
    scan_paths: dict[str, set[str]] = field(default_factory=dict)   # 类别 → 不同路径
    scan_strong: set[str] = field(default_factory=set)              # 强特征路径（证据串）
    scan_db_panels: set[str] = field(default_factory=set)           # 数据库面板产品族
    # 已知 WebShell 文件名（url_probe.webshell_of 命中）：单条即判，独立一条规则。
    webshell_paths: set[str] = field(default_factory=set)
    # 认证重定向路径（redirect_auth 告警类日志，归一路径）：只看路径多样性，
    # 不要求落入已知类别；结算见 auth_redirect_scan。
    auth_redirect_paths: set[str] = field(default_factory=set)
    severity: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # 窗口内每条命中日志的时间（仅内存判定用）：封禁未生效必须按「封禁下发时刻」
    # 切分，只看严格晚于 banned_at 的命中；只留 first/last 会把封前记录算进命中。
    hit_times: list[datetime] = field(default_factory=list)
    samples: list[str] = field(default_factory=list)
    # 规则 → 证据（命中的路径 / 载荷片段 / 账号名 / XFF 原值…），每条规则最多 3 条。
    # 为什么按规则分桶而不是只留一个 samples：运营看到「多向量扫描」需要知道
    # 具体探了哪几类，看到「URL 攻击载荷」需要看到打的是什么，否则规则名只是
    # 一个无法核对的结论。
    evidence: dict[str, list[str]] = field(default_factory=dict)
    # URL 载荷命中（url_payload.PayloadHit）：单条即判，标签去重后最多留 10 条。
    payload_hits: list[Any] = field(default_factory=list)
    # CVE 专属利用特征命中（url_exploit.ExploitHit）：单条即判，同样去重留 10 条。
    exploit_hits: list[Any] = field(default_factory=list)
    # 凭据盗用（credential_probe.CredentialHit）：只存**已脱敏**的载体与类型，
    # 凭据原文不进这个对象（也就不会落库/进告警/外发）。按 (kind, carrier) 去重留 10 条。
    credential_hits: list[Any] = field(default_factory=list)
    # 「已拦截且带身份凭据」的告警条数：规则计数原料（一条日志最多计 1 次，
    # 不随命中载体个数放大——一个请求挂 3 个 Cookie 仍是一次凭据盗用事件）。
    credential_blocked: int = 0
    # 凭据盗用专属 AI 复核的报文样本（最多 3 条）：{message_id, ts, stream, text}。
    # text 是**采集阶段就脱敏**的报文（凭据值→方括号记法、内网 IP 等→占位符），
    # 落库与外发都不含凭据原文；复检仍有命中的样本直接丢弃（fail-closed）。
    credential_samples: list[dict[str, str]] = field(default_factory=list)
    # WAF REJECT 证据（waf_reject / bruteforce_login 达阈值才成规则，循环里先攒）：
    # 原来只留一个「首次 URL」，设备没带 URL 就只剩「无样本」——值班员看不到打的
    # 是哪个 URL、落到哪台目标，没法判断该不该封。现在记去重 URL 数、去重目标数
    # 和样本「URL → 目标 IP:端口（域名）」。
    waf_reject_urls: set[str] = field(default_factory=set)
    waf_reject_targets: set[str] = field(default_factory=set)
    waf_reject_samples: list[tuple[str, str, str]] = field(default_factory=list)
    brute_login_urls: set[str] = field(default_factory=set)
    brute_login_targets: set[str] = field(default_factory=set)
    brute_login_samples: list[tuple[str, str, str]] = field(default_factory=list)
    decision: str = "would_block"
    decision_reason: str = ""
    # 「已封仍命中」时要能对比时间：封禁什么时候下发、封后日志什么时候又出现。
    # 只在闸门判定为 ban_ineffective 时填充，其余决策留空。
    banned_at: datetime | None = None
    banned_source: str = ""
    # 封后命中证据（只统计严格晚于 banned_at 的日志）：判定阈值、时间线、落库都用它
    after_ban_hits: int | None = None
    after_ban_first_seen: datetime | None = None
    after_ban_last_seen: datetime | None = None
    # 该 IP 在黑名单流水里的记录条数：与列表页逐条对得上，避免用户拿
    # 「窗口内命中 3 条」去对「黑名单 1 条」以为算错了。
    ban_records: int = 0
    # ---- 跨窗统计（来自 patrol_ip_round 的 1h/24h 聚合，单窗判定看不见）----
    hist_hits_1h: int = 0
    hist_hits_24h: int = 0
    hist_rounds_1h: int = 0
    hist_rounds_24h: int = 0
    hist_waf_1h: int = 0
    hist_first: datetime | None = None
    hist_last: datetime | None = None
    from_history: bool = False     # 本轮单窗未进候选、由跨窗累计补建
    from_access: bool = False      # 唯一证据是访问类的「同源多账号」，不留痕到告警桶

    @property
    def persist_ratio(self) -> float:
        """24h 内出现轮次占比：0.33 = 大约三分之一的 5 分钟窗口都有它。"""
        return round(self.hist_rounds_24h / ACTIVE_ROUNDS_24H, 3)

    def history_payload(self) -> dict[str, Any]:
        """跨窗明细；没有历史数据时返回空 dict，前端据此不渲染该块。"""
        if not self.hist_rounds_24h and not self.hist_hits_24h:
            return {}
        return {
            "hits_1h": self.hist_hits_1h, "hits_24h": self.hist_hits_24h,
            "rounds_1h": self.hist_rounds_1h, "rounds_24h": self.hist_rounds_24h,
            "persist_ratio": self.persist_ratio, "waf_rejects_1h": self.hist_waf_1h,
            "first_seen": (self.hist_first.isoformat() + "Z") if self.hist_first else None,
            "last_seen": (self.hist_last.isoformat() + "Z") if self.hist_last else None,
            "from_history": self.from_history,
        }

    @property
    def weight(self) -> int:
        return sum(RULES[k][1] * n for k, n in self.rule_counts.items() if k in RULES)

    def add_rule(self, key: str) -> None:
        if key in RULES:
            self.rule_counts[key] = self.rule_counts.get(key, 0) + 1

    def note(self, key: str, text: Any, limit: int = 3) -> None:
        """给某条规则记一条证据；同一条文字不重复记，每条规则最多 ``limit`` 条。

        证据只在页面展示，**不参与判定**：记不下就丢掉，绝不让它影响决策。
        """
        if not text:
            return
        item = str(text).strip()
        if not item:
            return
        bucket = self.evidence.setdefault(key, [])
        if len(bucket) >= limit or item in bucket:
            return
        bucket.append(item[:120])

    def rules_payload(self, thresholds: dict[str, dict[str, int]] | None = None
                      ) -> list[dict[str, Any]]:
        """命中规则 + 计数 + 证据。门槛取生效配置（候选自带），保证与页面一致。"""
        eff = thresholds if thresholds is not None else self.thresholds
        return [
            {**rule_meta(key, eff), "count": count,
             "evidence": self.evidence.get(key, [])}
            for key, count in sorted(self.rule_counts.items(), key=lambda kv: -kv[1])
            if key in RULES
        ]


def _natures(stream_nature: dict[str, str] | None = None) -> dict[str, str]:
    """流名 → 日志性质。显式配置优先，否则按内置三流取值，未知流按告警类处理。

    未知流退告警类是有意的：告警类规则要求「动作/频次」等证据，落空时不会产出
    候选；反过来把未知流当访问类，会让真实告警静默消失。
    """
    base = {
        str(s.get("name") or "").upper(): str(s.get("log_nature") or "alert")
        for s in patrol_settings.DEFAULT_STREAMS
    }
    for key, value in (stream_nature or {}).items():
        name = str(key).upper()
        base[name] = value if value in patrol_settings.LOG_NATURES else "alert"
    return base


def _nature_of_stream(stream: str, natures: dict[str, str]) -> str:
    return natures.get(str(stream or "").upper(), "alert")


def _stream_limit(stream: dict[str, Any], cfg: Any) -> int:
    """单轮取数上限：流自己配了就用它，没配（0/空）跟随全局。

    为什么需要按流覆盖（2026-12-14 真机）：访问类流（零信任全量日志）每轮
    都能把全局 2,000 打满，而 IPS/WAF 几千条就到顶。共用一个值时，想给零信任
    更多样本只能把全局调大，代价是每轮把所有流都拉一遍——慢的那条拖住整轮，
    且告警类流多拉的份额毫无用处。按流覆盖是「只给需要的那条加额度」。
    """
    try:
        own = int(stream.get("max_records") or 0)
    except (TypeError, ValueError):
        own = 0
    if own > 0:
        return own
    try:
        return int(getattr(cfg, "max_records", 0) or 0)
    except (TypeError, ValueError):
        return 0


@dataclass
class AccountFinding:
    """访问类日志（零信任等）的账号异常：一条 = 某轮对某个账号的研判。

    与 :class:`Candidate` 的根本差别是**主体**：这里是账号，IP 只是证据。
    处置在账号侧（锁定 / 强制 MFA / 踢会话），**不产生 IP 封禁**——封 IP 对
    盗用者无效（代理池、移动网络），却会打断同一出口下的所有正常用户。
    """

    account: str
    display_name: str = ""
    hits: int = 0
    auth_count: int = 0     # redirect_auth（一次认证尝试）计数
    ips: dict[str, int] = field(default_factory=dict)
    uas: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    rule_counts: dict[str, int] = field(default_factory=dict)
    severity: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    @property
    def weight(self) -> int:
        return sum(ACCOUNT_RULES[k][1] * n for k, n in self.rule_counts.items()
                   if k in ACCOUNT_RULES)

    def add_rule(self, key: str, count: int = 1) -> None:
        if key in ACCOUNT_RULES:
            self.rule_counts[key] = count

    def evidence_for(self, key: str, limit: int = 3) -> list[str]:
        """账号侧证据：直接取自聚合结果，不需要另外记录。

        与 IP 候选的 ``evidence`` 分开写，是因为账号的判定原料就是这几个集合
        （IP / UA / 域），取前几条即可核对，不存在「聚合后丢了原始值」的问题。
        """
        if key == "acct_multi_ip":
            items = [f"{ip} ×{n}" for ip, n in
                     sorted(self.ips.items(), key=lambda kv: -kv[1])]
        elif key == "acct_multi_ua":
            items = sorted(self.uas)
        elif key == "acct_cross_domain":
            items = sorted(self.domains)
        elif key == "acct_auth_burst":
            items = [f"认证重定向 {self.auth_count} 次"]
        else:
            items = []
        return [str(i)[:120] for i in items[:limit]]

    def rules_payload(self, thresholds: dict[str, dict[str, int]] | None = None
                      ) -> list[dict[str, Any]]:
        return [
            {**rule_meta(key, thresholds), "count": count,
             "evidence": self.evidence_for(key)}
            for key, count in sorted(self.rule_counts.items(), key=lambda kv: -kv[1])
            if key in ACCOUNT_RULES
        ]

    def to_payload(self, thresholds: dict[str, dict[str, int]] | None = None
                   ) -> dict[str, Any]:
        top_ips = [
            {"ip": ip, "hits": hits}
            for ip, hits in sorted(self.ips.items(), key=lambda kv: -kv[1])[:5]
        ]
        return {
            "account": self.account,
            "display_name": self.display_name,
            "hits": self.hits,
            "auth_count": self.auth_count,
            "ip_count": len(self.ips),
            "top_ips": top_ips,
            "ua_count": len(self.uas),
            "domain_count": len(self.domains),
            "rules": self.rules_payload(thresholds),
            "risk": self.weight,
            "severity": self.severity,
            "first_seen": self.first_seen.isoformat() + "Z" if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() + "Z" if self.last_seen else None,
            # 明确写出来，避免运营把它当成"另一种待封 IP"：处置在账号侧
            "action": "账号处置（锁定 / 强制 MFA / 踢下线）",
            "ip_block": None,
        }


def _url_prefix(url: str) -> str:
    """路径前缀（前两段）：/a/b/c/d?x=1 -> /a/b。

    保留给后续目录型规则的路径聚合；当前 L1 不按 URI 数量判扫描——
    全量访问日志里 SPA 一次操作就是几十个接口，按 URI 计数必然误伤。
    """
    path = (url or "").split("?", 1)[0].split("#", 1)[0]
    segs = [seg for seg in path.split("/") if seg]
    return "/" + "/".join(segs[:2]) if segs else "/"


SHAPE_SET_CAP = 64   # 单维度集合上限：越过阈值即够判，不必把整轮存下来


def _remember(bucket: set[str], value: str, cap: int = SHAPE_SET_CAP) -> None:
    """把目标维度值收进集合，超过 ``cap`` 就不再增长。

    越过阈值之后再多记已经没有判定价值，而未封顶的集合在一条打满整网段的
    扫描流里会白占内存——判定要的是「有没有铺开」，不是「铺了多大」。
    """
    if value and len(bucket) < cap:
        bucket.add(value)


# 形状规则 → Candidate 上的四个计数器属性名。用一张表而不是两个分支，
# 是为了让「采集 / 结算 / 诊断」三处永远用同一组字段——漏一个属性名
# 就是一条静默失效的规则（配了阈值却永远不触发）。
# 第 5 项是该规则用于第 4 维的 URL 集合字段（只有 WAF 用；IPS 第 4 维仍是条数）。
SHAPE_FIELDS: dict[str, tuple[str, str, str, str, str]] = {
    "ips_observed": ("ips_observes", "ips_targets", "ips_ports", "ips_domains", ""),
    "waf_observed": ("waf_observes", "waf_targets", "waf_ports", "waf_domains",
                     "waf_urls"),
}


def _collect_shape(candidate: Candidate, key: str, record: dict[str, Any],
                   rule_name: str, action: str) -> None:
    """采集一条「有告警但没拦」的日志：计数 + 四维目标值 + 一条样本。

    只采集，不判定——判定在循环后由 :func:`_settle_shape` 统一做。
    """
    count_attr, targets_attr, ports_attr, domains_attr, urls_attr = SHAPE_FIELDS[key]
    setattr(candidate, count_attr, getattr(candidate, count_attr) + 1)
    dst_ip = str(_first(record, FIELD_ALIASES["dst_ip"]) or "").strip()
    dst_port = str(_first(record, FIELD_ALIASES["dst_port"]) or "").strip()
    domain = str(_first(record, FIELD_ALIASES["domain"]) or "").strip().lower()
    _remember(getattr(candidate, targets_attr), dst_ip)
    _remember(getattr(candidate, ports_attr), dst_port)
    _remember(getattr(candidate, domains_attr), domain)
    if urls_attr:
        # 不同 URL（归一为路径：去 query / fragment / 尾斜杠、小写）——
        # 同一接口带不同参数只算 1 个，扫描器换目录才算多个。
        url_path = url_probe.normalize_path(
            str(_first(record, FIELD_ALIASES["url"]) or ""))
        _remember(getattr(candidate, urls_attr), url_path)
    bucket = candidate.evidence.get(key, [])
    if len(bucket) < 3:
        target = f"{dst_ip}:{dst_port}" if dst_ip and dst_port else (
            dst_ip or dst_port or "未给目标")
        candidate.note(key, f"{rule_name or '未给规则名'} · action={action} · {target}")


def _reject_dest(record: dict[str, Any]) -> tuple[str, str]:
    """取一条 WAF REJECT 的目标：``(目标 IP[:端口], 域名)``，缺就给空串。"""
    dst_ip = str(_first(record, FIELD_ALIASES["dst_ip"]) or "").strip()
    dst_port = str(_first(record, FIELD_ALIASES["dst_port"]) or "").strip()
    target = f"{dst_ip}:{dst_port}" if dst_ip and dst_port else dst_ip
    domain = str(_first(record, FIELD_ALIASES["domain"]) or "").strip().lower()
    return target[:48], domain[:64]


def _collect_reject(candidate: Candidate, key: str, url: str,
                    record: dict[str, Any]) -> None:
    """攒一条 WAF REJECT 的证据：去重 URL 数、去重目标数、样本（URL → 目标）。

    按「归一化路径 + 目标 + 域名」去重：同一路径换参数不占多个样本位；
    样本最多 ``REJECT_SAMPLE_LIMIT`` 条，超出只计数。
    """
    dest, domain = _reject_dest(record)
    if key == "waf_reject":
        urls, targets, samples = (candidate.waf_reject_urls,
                                  candidate.waf_reject_targets,
                                  candidate.waf_reject_samples)
    else:
        urls, targets, samples = (candidate.brute_login_urls,
                                  candidate.brute_login_targets,
                                  candidate.brute_login_samples)
    shown = " ".join(str(url or "").split())[:160]
    path = url_probe.normalize_path(shown) if shown else ""
    if path:
        urls.add(path)
    if dest or domain:
        targets.add(f"{dest}|{domain}")
    if len(samples) >= REJECT_SAMPLE_LIMIT:
        return
    for old_url, old_dest, old_domain in samples:
        old_path = url_probe.normalize_path(old_url) if old_url else ""
        if old_path == path and old_dest == dest and old_domain == domain:
            return
    samples.append((shown, dest, domain))


def _reject_sample_text(url: str, dest: str, domain: str, limit: int = 120) -> str:
    """一条 REJECT 证据的展示串：``URL → 目标 IP:端口（域名）``，总长不超 120。

    单条证据被 ``Candidate.note`` 截断到 120 字，URL 一长就会把目标截掉——
    所以这里按预算先缩 URL / 域名，保证「URL + 目标」两段都留得住。
    """
    shown_url = url if len(url) <= 56 else url[:55] + "…"
    shown_target = dest if len(dest) <= 24 else dest[:23] + "…"
    shown_domain = domain if len(domain) <= 30 else domain[:29] + "…"
    where = shown_target
    if shown_domain:
        where = f"{where}（{shown_domain}）" if where else f"域名 {shown_domain}"
    if shown_url and where:
        text = f"{shown_url} → {where}"
    elif shown_url:
        text = shown_url
    elif where:
        text = f"（无 URL）→ {where}"
    else:
        text = "（该条日志未带 URL / 目标 IP / 域名）"
    return text[:limit]


def _reject_evidence(total: int, label: str, urls: set[str], targets: set[str],
                     samples: list[tuple[str, str, str]]) -> list[str]:
    """REJECT 规则的整组证据：首行次数与铺开程度，其后逐条 URL → 目标。"""
    head = f"窗口内 {total} 次{label}"
    if urls:
        head += f" · {len(urls)} 个 URL"
    if targets:
        head += f" · {len(targets)} 个目标"
    lines = [head]
    lines.extend(_reject_sample_text(u, d, dom) for u, d, dom in samples)
    if len(lines) == 1:
        lines.append("日志未带 URL / 目标 IP / 域名（设备缺列或字段映射没接上）")
    return lines


def _settle_shape(candidate: Candidate, key: str,
                  thresholds: dict[str, dict[str, int]] | None = None) -> None:
    """循环后结算形状规则：四个维度取「或」，任一铺开才成为规则。

    WAF 的第 4 维是「不同 URL 数」（目录扫描），IPS 的第 4 维仍是同窗条数。

    **都不达标就不记任何东西**：候选会在上层消失（留痕仍然发生，慢速累计还能
    把它捞回来）。证据第一行写达标维度，值班员第一眼就能看出「凭什么判封」。
    """
    count_attr, targets_attr, ports_attr, domains_attr, urls_attr = SHAPE_FIELDS[key]
    if not _rule_enabled(key, thresholds):
        return
    observes = getattr(candidate, count_attr)
    if not observes:
        return
    limit = _shape(key, thresholds)
    targets = getattr(candidate, targets_attr)
    ports = getattr(candidate, ports_attr)
    domains = getattr(candidate, domains_attr)
    reasons: list[str] = []
    if len(targets) >= limit["targets"]:
        reasons.append(f"多目标 IP：{len(targets)} 个 · "
                       + " / ".join(sorted(targets)[:3]))
    if len(ports) >= limit["ports"]:
        ordered = sorted(ports, key=lambda p: (0, int(p)) if p.isdigit() else (1, p))
        reasons.append(f"多端口：{len(ports)} 个 · " + ", ".join(ordered[:6]))
    if len(domains) >= limit["domains"]:
        reasons.append(f"多域名：{len(domains)} 个 · "
                       + " / ".join(sorted(domains)[:3]))
    if urls_attr:
        urls = getattr(candidate, urls_attr)
        if len(urls) >= limit["urls"]:
            reasons.append(f"多 URL（目录扫描）：{len(urls)} 个不同路径 · "
                           + " / ".join(sorted(urls)[:3]))
    elif observes >= limit["hits"]:
        reasons.append(f"高频：窗口内 {observes} 条")
    if not reasons:
        return
    candidate.rule_counts[key] = observes
    samples = [e for e in candidate.evidence.get(key, []) if e not in reasons]
    candidate.evidence[key] = (reasons + samples)[:3]


ALERT_STREAM_URL_LIMIT = 3        # 每条告警流最多留 3 个不同 URL 路径
MULTI_STREAM_EVIDENCE_STREAMS = 3  # 与 note() 默认每条规则最多 3 条证据一致
MULTI_STREAM_EVIDENCE_URLS = 2     # 每条流证据最多列 2 个 URL，避免一行被截断


def _settle_multi_stream_evidence(candidate: Candidate) -> None:
    """跨流命中的证据：每条告警类流一行「流名 · URL 路径…」。

    只写流名（如「WAF / ZTNA-AUTH」）看不出为什么算跨流：值班员没法判断是
    同一次扫描打到了多个设备，还是两条流各自的噪音。带上各流命中的 URL
    路径即可一目了然；路径已归一（小写、去 query / fragment），不含参数值。
    该流日志没带 URL 时仍保留流名并标注「无 URL」，不隐藏这条流。
    """
    for stream in sorted(candidate.alert_streams)[:MULTI_STREAM_EVIDENCE_STREAMS]:
        paths = candidate.alert_stream_urls.get(stream) or []
        if paths:
            candidate.note(
                "multi_stream",
                f"{stream} · " + ", ".join(paths[:MULTI_STREAM_EVIDENCE_URLS]),
            )
        else:
            candidate.note("multi_stream", f"{stream} · 无 URL")


def build_candidates(items: list[dict[str, Any]], window_end: datetime,
                     action_maps: dict[str, dict[str, dict[str, str]]] | None = None,
                     ip_whitelist: set[str] | None = None,
                     verdict_cfg: ip_verdict.IpVerdictConfig | None = None,
                     proxy_stats: dict[str, Any] | None = None,
                     stream_nature: dict[str, str] | None = None,
                     ledger: dict[str, dict[str, Any]] | None = None,
                     thresholds: dict[str, dict[str, int]] | None = None,
                     shape_diag: dict[str, Any] | None = None,
                     scan: dict[str, Any] | None = None,
                     preauth_streams: set[str] | None = None,
                     ) -> tuple[list[Candidate], int]:
    """把「告警类」日志压成「IP -> 原因」；返回 (候选列表, 被忽略的非公网条数)。

    ``action_maps``：流名 → 数据源级值映射（``{"action": {"1": "observe"}}``），
    供厂商数字枚举翻译成标准词表；``ip_whitelist``：全流共享的 IP 白名单
    （如监控探针），命中的地址不进候选。两者都是巡检设置里的可配置项。

    ``stream_nature``：流名 → 日志性质（alert / access）。**访问类流（零信任等
    全量访问日志）不参与 IP 计数规则**：那里的条数只反映业务活跃度，办公出口
    NAT、SPA 的多接口请求都能轻松越过「高频/多域名/多 URI」阈值。访问类唯一
    保留的 IP 侧信号是 ``ip_multi_account``（一个源 IP 对多个账号发起访问，
    撞库特征，风险确实在 IP）；账号维度的研判交给
    :func:`build_account_findings`，主体不同，不能合流。

    IP 口径走 ``ip_verdict.display_ip``（C 方案）：配可信代理网段时用判定
    推导的真实客户端做候选；没配时私网代理源不进候选，写入 ``proxy_stats``
    单列统计。返回签名不变，兼容既有调用与测试。

    ``ledger``：跨窗留痕的输出字典（IP → 本轮计数）。**在规则过滤之前写入**——
    慢速攻击每窗的条数低于任何规则阈值，若等到「进候选」才留痕，跨窗累计连
    原料都没有，这正是单窗模型看不见慢速的根因。访问类候选（唯一证据是
    ``ip_multi_account``）不写入：那是访问条数不是告警事件，混进来会让 24h
    累计失去语义。

    ``thresholds``：形状规则（IPS 未阻断 / WAF 放行）的页面配置阈值；不传则用
    默认值，脚本与测试直接调用也能正常判定。``shape_diag``：形状规则的诊断输出
    （看到多少条、多少源达标、谁差在哪个维度），只用于页面展示与调参。

    ``scan``：本轮扫描量计数器（见 :func:`empty_scan_stat`）。**跳过原因也要数**：
    「拉了 3000 条、只判了 40 条」和「只拉了 40 条」是完全不同的两种状况，
    不拆开看就会把「白名单/内网刷屏」误当成「设备没数据」。
    """
    natures = _natures(stream_nature)
    bucket: dict[str, Candidate] = {}
    access_ip: dict[str, dict[str, Any]] = {}
    ignored_non_public = 0
    whitelist = ip_whitelist or set()
    # 凭据盗用排除条件：整轮读一次（配置本轮内不变），逐条日志只做匹配。
    cred_exclusions = _rule_exclusions("credential_replay", thresholds)
    verdict_cfg = verdict_cfg or ip_verdict.load_config()

    for record in items:
        if scan is not None:
            scan["records"] += 1
            _sname = str(record.get("_stream") or record.get("stream") or "").upper()
            if _sname:
                scan["streams"][_sname] = scan["streams"].get(_sname, 0) + 1
        raw_ip = str(_first(record, FIELD_ALIASES["ip"]) or "").strip()
        if not raw_ip:
            if scan is not None:
                scan["skipped"]["no_ip"] += 1
            continue
        ip_value, is_proxy = ip_verdict.display_ip(record, verdict_cfg, raw_ip=raw_ip)
        if not ip_value:
            continue
        if is_proxy:
            # 未配白名单：私网代理源无法还原，单列统计，不进攻击候选榜
            if proxy_stats is not None:
                proxy_stats["count"] += 1
                proxy_stats["ips"][ip_value] = proxy_stats["ips"].get(ip_value, 0) + 1
            if scan is not None:
                scan["skipped"]["proxy"] += 1
            continue
        check = validate_ioc("IP", ip_value)
        if not check.ok:
            # 内网/环回/保留地址在三流日志里占比很高（内部扫描、健康检查），
            # 它们不允许被封禁，计入摘要即可，不占候选列表。
            ignored_non_public += 1
            if scan is not None:
                scan["skipped"]["non_public"] += 1
            continue

        ip = check.normalized or ip_value
        if raw_ip in whitelist or ip in whitelist:
            if scan is not None:
                scan["skipped"]["whitelist"] += 1
            continue    # 白名单（监控探针等）：既不进候选也不计非公网数
        stream = str(record.get("_stream") or record.get("stream") or "").upper()
        severity = parse_severity(_first(record, FIELD_ALIASES["severity"]))
        vmap = (action_maps or {}).get(stream) or {}
        action = normalize_action(_first(record, FIELD_ALIASES["action"]),
                                  (vmap or {}).get("action"))
        rule_name = _first(record, FIELD_ALIASES["rule"])
        seen_at = _parse_time(_first(record, FIELD_ALIASES["timestamp"]), window_end)
        # url 一次取出：扫描特征与登录页爆破判定共用（三流都有 url / r_url / request_uri）
        url_value = str(_first(record, FIELD_ALIASES["url"]) or "").strip()
        # 查询串单独取：WAF 的 r_url 实测常常只有路径，注入载荷在 query 列里；
        # 只判 url 会让载荷检测在 WAF 流上永远空转。
        query_value = str(_first(record, FIELD_ALIASES["query"]) or "").strip()
        # 三处统一用「路径 + 查询串」：载荷扫描、扫描归类、强特征证据。原先扫描
        # 归类只吃 url_value，注释写着「路径 + query 一起归类」但根本没拼——参数
        # 里的探针（?s=/index/\think\app）既进不了类别，也留不下证据。
        full_url = url_payload.join_url(url_value, query_value)
        is_access = _nature_of_stream(stream, natures) == "access"
        # 认证重定向噪音：告警类流（如 ZTNA-AUTH）里 favicon.ico / robots.txt 的
        # 自动 302 请求。整条不计扫描量/频次/跨流/留痕，只保留 query 攻击特征。
        noise_redirect = (not is_access) and _is_noise_redirect(
            record, url_value, preauth_streams)
        # CVE-2026-142748（NemesIIS）：单条即判的**漏洞利用**，必须在访问类分流
        # 之前判——零信任（访问类）里的利用请求同样要能进候选、能封。放在
        # is_access 之后 continue 的那边就永远扫不到访问类。
        hits = url_exploit.scan(url_value, query_value)
        if hits:
            candidate = bucket.get(ip)
            if candidate is None:
                candidate = Candidate(ip=ip, first_seen=seen_at, last_seen=seen_at)
                bucket[ip] = candidate
            if is_access:
                # 访问类主路径马上 continue，计数在这里补；告警类在下面主路径里加
                candidate.hits += 1
                candidate.hit_times.append(seen_at)
                candidate.severity = max(candidate.severity, severity)
                candidate.first_seen = min(candidate.first_seen or seen_at, seen_at)
                candidate.last_seen = max(candidate.last_seen or seen_at, seen_at)
                if stream:
                    candidate.streams.add(stream)
            for hit in hits:
                if len(candidate.exploit_hits) < 10 and all(
                        h.label != hit.label for h in candidate.exploit_hits):
                    candidate.exploit_hits.append(hit)
        if scan is not None and (url_value or query_value) and not noise_redirect:
            scan["with_url"] += 1
            # 访问类带 URL 不等于「URL 规则扫过」——它们在下面立刻 continue，
            # 一条都不会进入扫描/载荷判定。混在一起计会把 ZTNA 的全量访问日志
            # 算成 URL 规则的扫描量，让「命中 0」看起来像「路径都干净」。
            if not is_access:
                scan["with_url_alert"] += 1

        if is_access:
            # 访问类（全量访问日志）：不按 IP 计数、不进 IP 候选，只记
            # 「源 IP → 账号集合」供撞库判定；账号研判在 build_account_findings。
            if scan is not None:
                scan["access"] += 1
            if _is_ignored_url(url_value):
                # 浏览器/爬虫自动请求的 favicon.ico / robots.txt 不是一次主动访问：
                # 不进源 IP 的账号集合（否则同出口多人会被凑成「多账号」），
                # 也不进账号规则（build_account_findings 同样跳过）。
                continue
            stat = access_ip.get(ip)
            if stat is None:
                stat = access_ip[ip] = {
                    "hits": 0, "accounts": set(), "streams": set(),
                    "severity": 0, "first": seen_at, "last": seen_at,
                }
            stat["hits"] += 1
            if stream:
                stat["streams"].add(stream)
            stat["severity"] = max(stat["severity"], severity)
            stat["first"] = min(stat["first"] or seen_at, seen_at)
            stat["last"] = max(stat["last"] or seen_at, seen_at)
            account = str(_first(record, FIELD_ALIASES["username"]) or "").strip()
            if account:
                stat["accounts"].add(account)
            continue

        # 认证重定向噪音日志：告警类流（如 ZTNA-AUTH）里 favicon.ico / robots.txt
        # 的自动 302 请求不是攻击事件——不计频次（high_freq）、跨流、样本与跨窗
        # 留痕，也不参与 URL 路径规则；只保留 query 里的攻击特征/载荷单条判定。
        if noise_redirect:
            if scan is not None:
                scan["noise_redirect"] += 1
            path = url_probe.normalize_path(url_value)
            qcats = url_probe.classify_query(full_url)
            strong = url_probe.strong_path(path, full_url)
            noise_payload = url_payload.scan(url_value, query_value)
            if qcats or strong or noise_payload:
                candidate = bucket.get(ip)
                if candidate is None:
                    candidate = Candidate(ip=ip, first_seen=seen_at, last_seen=seen_at)
                    bucket[ip] = candidate
                candidate.scan_categories.update(qcats)
                if strong:
                    candidate.scan_strong.add(strong)
                for hit in noise_payload:
                    if len(candidate.payload_hits) < 10 and all(
                            h.label != hit.label for h in candidate.payload_hits):
                        candidate.payload_hits.append(hit)
            continue
        if scan is not None:
            scan["alert"] += 1
        candidate = bucket.get(ip)
        if candidate is None:
            candidate = Candidate(ip=ip, first_seen=seen_at, last_seen=seen_at)
            bucket[ip] = candidate
        candidate.hits += 1
        candidate.hit_times.append(seen_at)
        candidate.severity = max(candidate.severity, severity)
        candidate.first_seen = min(candidate.first_seen or seen_at, seen_at)
        candidate.last_seen = max(candidate.last_seen or seen_at, seen_at)
        if stream:
            candidate.streams.add(stream)
            candidate.alert_streams.add(stream)
            # 跨流命中证据要能看出各告警流打的是哪些 URL：按流存归一化路径，
            # 噪音路径（favicon.ico / robots.txt）与 query 参数不记。
            if url_value and not _is_ignored_url(url_value):
                path = url_probe.normalize_path(url_value)
                stream_urls = candidate.alert_stream_urls.setdefault(stream, [])
                if (path and path not in stream_urls
                        and len(stream_urls) < ALERT_STREAM_URL_LIMIT):
                    stream_urls.append(path)
        if rule_name and len(candidate.samples) < 3 and rule_name not in candidate.samples:
            candidate.samples.append(rule_name[:80])

        # 凭据盗用（credential_replay）：告警类 + **已拦截** + 请求带身份凭据。
        # 这里只采集，判定与严重度提升放到循环后（与 waf_reject 同口径）。
        # 访问类在上面已 continue——零信任每条正常请求都带 Cookie，按 IP 判必然
        # 误伤整个办公出口；放行/仅记录的攻击也不在本规则口径内（用户要的是
        # 「拦截日志里还带着凭据」这一种形状）。
        if action in INTERCEPT_ACTIONS:
            if scan is not None:
                scan["blocked_alert"] += 1
            cred_fields = {
                "authorization": _first(record, FIELD_ALIASES["authorization"]),
                "cookie": _first(record, FIELD_ALIASES["cookie"]),
                "headers": _first(record, FIELD_ALIASES["headers"]),
                "token": _first(record, FIELD_ALIASES["token"]),
                "query": query_value,
                "url": url_value,
            }
            # message 兜底（2027-01-01）：设备没有独立凭据列（四列全空）、凭据只
            # 留在原始报文里时，从 message 解析请求头（Authorization / Cookie /
            # 令牌头，与 credential_probe._header_hits 同口径）。先预检确实解析
            # 得出凭据才启用，避免把普通描述（"sql-injection from 1.2.3.4"）当成
            # 凭据原料计入 with_credential；只读不写回 record——脱敏样本仍从同一
            # 份 message 取，不会被消费掉。
            if not any(cred_fields[k] for k in
                       ("authorization", "cookie", "headers", "token")):
                raw_packet = _first(record, FIELD_ALIASES["message"])
                if raw_packet and credential_probe.scan({"headers": raw_packet}):
                    cred_fields["headers"] = raw_packet
            # 「取到凭据」与「识别出凭据」分开计：列有值但全是分析类 Cookie 时
            # with_credential 有量、命中 0，那是规则口径，不是取数故障。凭据
            # 来自报文兜底时同样计入——规则确实有「原料」可判。
            if scan is not None and any(cred_fields[k] for k in
                                        ("authorization", "cookie", "headers", "token")):
                scan["with_credential"] += 1
            if _rule_enabled("credential_replay", thresholds):
                # 排除闸门：按告警性质 / 策略 / 目标过滤（如 WAF 访问控制类
                # 拦截——员工正常点击也带 Cookie，不是盗凭据）。只作用于本
                # 规则；上面 blocked_alert / with_credential 是取数口径，照常计。
                excluded = False
                if cred_exclusions:
                    domain_value = str(_first(record, FIELD_ALIASES["domain"]) or "").strip()
                    if not domain_value and url_value:
                        domain_value = urllib.parse.urlparse(url_value).hostname or ""
                    excluded = _exclusion_hit({
                        "threat_type": str(_first(record, FIELD_ALIASES["threat_type"]) or ""),
                        "rule": str(rule_name or ""),
                        "rule_id": str(_first(record, FIELD_ALIASES["rule_id"]) or ""),
                        "dst_ip": str(_first(record, FIELD_ALIASES["dst_ip"]) or ""),
                        "domain": domain_value,
                        "url": url_value,
                    }, cred_exclusions)
                if excluded:
                    if scan is not None:
                        scan["credential_excluded"] += 1
                else:
                    cred_hits = credential_probe.scan(cred_fields)
                    if cred_hits:
                        candidate.credential_blocked += 1
                        for hit in cred_hits:
                            if len(candidate.credential_hits) < 10 and all(
                                    (h.kind, h.carrier) != (hit.kind, hit.carrier)
                                    for h in candidate.credential_hits):
                                candidate.credential_hits.append(hit)
                        # 报文样本（供凭据专属 AI 复核与人工核对）：采集阶段即
                        # 脱敏——凭据值抹掉留载体，内网 IP/邮箱等换占位符；复检
                        # 仍命中就丢弃（fail-closed），绝不把原文落库。每候选≤3条。
                        if len(candidate.credential_samples) < 3:
                            raw_message = _first(record, FIELD_ALIASES["message"])
                            masked, _cn = credential_probe.mask_packet(raw_message)
                            if masked:
                                scrubbed, _sn = redact.scrub_text(masked)
                                if not redact.scan_sensitive(scrubbed):
                                    sample = {
                                        "message_id": str(
                                            _first(record, FIELD_ALIASES["message_id"])
                                            or "")[:64],
                                        "ts": seen_at.isoformat() if seen_at else "",
                                        "stream": stream,
                                        "text": scrubbed,
                                    }
                                    # 凭据画像（2027-01-02）：服务端解码 Basic/JWT/
                                    # Cookie/令牌后的**非机密**派生事实（长度、格式、
                                    # 弱口令/默认账号/占位符、JWT alg 与过期、会话
                                    # Cookie 是否自动生成），随样本给 AI 复核；值
                                    # 本身已在 text 里抹掉，画像也从不含原文。
                                    profile = credential_probe.profile_fields(
                                        cred_fields, raw_message)
                                    if profile:
                                        sample["cred"] = profile
                                    candidate.credential_samples.append(sample)

        # 「有告警但没拦」的两条规则只做**采集**，判定放到循环后：单条可能是
        # 设备误报，必须看多目标 / 多端口 / 多域名 / 高频这四种形状才判。
        # IPS 低危（severity 1/2 = info/low）不计：设备自己都说不是事。
        if (stream == "IPS" and action in {"observe", "audit"}
                and severity not in (1, 2)
                and _rule_enabled("ips_observed", thresholds)):
            _collect_shape(candidate, "ips_observed", record, rule_name, action)
        if stream == "WAF":
            if (action in {"observe", "pass"}
                    and _rule_enabled("waf_observed", thresholds)):
                _collect_shape(candidate, "waf_observed", record, rule_name, action)
            elif action == "reject":
                candidate.waf_rejects += 1
                _collect_reject(candidate, "waf_reject", full_url, record)
                if "login" in url_value.lower():
                    candidate.brute_logins += 1
                    _collect_reject(candidate, "bruteforce_login", full_url, record)
            xff = _first(record, ip_verdict.xff_aliases())
            # 伪造判定统一到研判层：ip_verdict 已给出 xff_conflict（L3 公网 + XFF
            # 声明了别的公网 IP）时直接采信；没有研判字段（旧记录/未跑判定）才
            # 回退到「XFF 链尾 ≠ 原始 L3」的历史启发式。
            if "xff_conflict" in str(record.get("spoof_reason") or ""):
                candidate.spoofed = True
                candidate.note("waf_spoofed", f"XFF 冲突 · {str(record.get('spoof_reason'))[:80]}")
            elif xff and not candidate.spoofed:
                last_hop = str(xff).split(",")[-1].strip()
                # 与原始 L3 直连源比较：配白名单后 ip_value 已是 XFF 推导客户端，
                # 拿它比会把代理自己追加的那一跳误判成伪造。
                l3_value = str(record.get("source_ip") or raw_ip)
                if last_hop and last_hop != l3_value:
                    candidate.spoofed = True   # XFF 链最后一个 ≠ 直连 L3 → 疑似伪造
                    candidate.note("waf_spoofed", f"XFF 链尾 {last_hop} / 直连 {l3_value}")
        if has_intel_signal(record) and _rule_enabled("intel_hit", thresholds):
            candidate.add_rule("intel_hit")
            candidate.note("intel_hit", rule_name or "情报字段命中")
        # URL 扫描特征：这里只收集证据，判定放到循环后统一做（要看整体形状，
        # 单条 /admin 不能判）。访问类流在上面的分支已 continue，不会走到这里。
        if url_value:
            path = url_probe.normalize_path(url_value)
            ignored = _is_scan_ignored(path)
            # 认证重定向扫描：只认 redirect_auth 告警类日志；噪音路径不计路径数，
            # 不排除 js/css/png（AI 扫描器会主动扫 js 文件）。
            if (path and not ignored
                    and str(_first(record, FIELD_ALIASES["request_type"]) or ""
                            ).strip().lower() == "redirect_auth"):
                candidate.auth_redirect_paths.add(path)
                if scan is not None:
                    scan["auth_redirect"] += 1
            if ignored:
                # 噪音路径（任意目录的 favicon.ico / robots.txt）：不归类、不记路径，
                # 否则 /admin/favicon.ico 会被归进 admin 类、计入目录爆破与候选样本，
                # 把浏览器/爬虫自动请求算成扫描；但 query 里的攻击特征仍要抓。
                for category in url_probe.classify_query(full_url):
                    candidate.scan_categories.add(category)
                strong = url_probe.strong_path(path, full_url)
                if strong:
                    candidate.scan_strong.add(strong)
            else:
                # 归类吃拼好的串：RCE 探针的参数（?s=/index/\think\app）在 query 里，
                # 只给路径时这条长年被漏；classify_url 自己会把 path 与 query 分开算。
                for category in url_probe.classify_url(full_url):
                    candidate.scan_categories.add(category)
                    candidate.scan_paths.setdefault(category, set()).add(path)
                panel = url_probe.db_panel_of(path)
                if panel:
                    candidate.scan_db_panels.add(panel)
                shell = url_probe.webshell_of(path)
                if shell:
                    candidate.webshell_paths.add(shell)
                    candidate.note("webshell_access", f"{shell} · {path}")
                strong = url_probe.strong_path(path, full_url)
                if strong:
                    candidate.scan_strong.add(strong)
        # 载荷特征：与上面的「形状」判定相反——**单条即事件**。
        # 只对告警类流跑（访问类已在上面 continue），只读 URL/query，不改其他判定。
        for hit in url_payload.scan(url_value, query_value):
            if len(candidate.payload_hits) < 10 and all(
                    h.label != hit.label for h in candidate.payload_hits):
                candidate.payload_hits.append(hit)

    # 访问类唯一的 IP 侧信号：一个源 IP 对多个账号发起访问（撞库/账号喷洒）。
    # 风险在 IP，可交给封禁链路；同一 IP 若有告警类命中则合并，不另开一条。
    multi_account_items = (access_ip.items()
                           if _rule_enabled("ip_multi_account", thresholds) else ())
    for ip, stat in multi_account_items:
        account_count = len(stat["accounts"])
        if account_count < _rule_dim("ip_multi_account", "accounts", thresholds):
            continue
        candidate = bucket.get(ip)
        if candidate is None:
            candidate = Candidate(ip=ip, hits=stat["hits"],
                                  first_seen=stat["first"], last_seen=stat["last"],
                                  from_access=True)
            bucket[ip] = candidate
        else:
            candidate.first_seen = min(candidate.first_seen or stat["first"], stat["first"])
            candidate.last_seen = max(candidate.last_seen or stat["last"], stat["last"])
        candidate.streams.update(stat["streams"])
        candidate.severity = max(candidate.severity, stat["severity"])
        candidate.rule_counts["ip_multi_account"] = account_count
        if len(candidate.samples) < 3:
            candidate.samples.append(f"{account_count} 个账号")
        for account in sorted(stat["accounts"])[:3]:
            candidate.note("ip_multi_account", account)

    candidates: list[Candidate] = []
    for candidate in bucket.values():
        if (_rule_enabled("high_freq", thresholds)
                and candidate.hits >= _rule_dim("high_freq", "hits", thresholds)):
            candidate.add_rule("high_freq")
            candidate.note("high_freq", f"窗口内 {candidate.hits} 条 / 流 {','.join(sorted(candidate.streams))}")
        if (_rule_enabled("multi_stream", thresholds)
                and len(candidate.alert_streams) >= _rule_dim("multi_stream", "streams", thresholds)):
            candidate.add_rule("multi_stream")
            _settle_multi_stream_evidence(candidate)
        # 计数型规则：达阈值才升级，计数值写进 rule_counts 供告警详情展示
        if (_rule_enabled("waf_reject", thresholds)
                and candidate.waf_rejects >= _rule_dim("waf_reject", "hits", thresholds)):
            candidate.rule_counts["waf_reject"] = candidate.waf_rejects
            for line in _reject_evidence(
                    candidate.waf_rejects, " REJECT",
                    candidate.waf_reject_urls, candidate.waf_reject_targets,
                    candidate.waf_reject_samples):
                candidate.note("waf_reject", line, limit=4)
        if (_rule_enabled("bruteforce_login", thresholds)
                and candidate.brute_logins >= _rule_dim("bruteforce_login", "hits", thresholds)):
            candidate.rule_counts["bruteforce_login"] = candidate.brute_logins
            for line in _reject_evidence(
                    candidate.brute_logins, "登录页 REJECT",
                    candidate.brute_login_urls, candidate.brute_login_targets,
                    candidate.brute_login_samples):
                candidate.note("bruteforce_login", line, limit=4)
        if candidate.spoofed and _rule_enabled("waf_spoofed", thresholds):
            candidate.add_rule("waf_spoofed")
        # IPS / WAF「有告警但没拦」：四个维度取「或」——横向、端口扫描、多站点、
        # 高频是四种不同的攻击形状，任一铺开就够判。**都不达标就一条规则都不记**，
        # 候选在这里消失（留痕仍然发生，慢速累计还能把它捞回来），这正是
        # 「单条 IPS/WAF 告警不进候选」的落点。
        _settle_shape(candidate, "ips_observed", thresholds)
        _settle_shape(candidate, "waf_observed", thresholds)
        # URL 扫描特征：判「形状」，不判单条路径。四个条件各自独立：
        # ① 命中正常业务永不访问的文件（.env / .git/config / www.zip）；
        # ② 跨 ≥3 个类别且含敏感类。运维会点 /admin 和 /phpinfo.php，但不会去
        #    拉 .env —— 敏感类正是把扫描器与人工排查分开的那条线；
        # ③ 同一类别 ≥6 个不同路径：目录爆破，人手不会点 6 个不同后台路径；
        # ④ ≥2 个不同数据库面板产品：正常只用自己那一个，扫描器才挨个试。
        if candidate.scan_strong and _rule_enabled("scan_sensitive_file", thresholds):
            candidate.rule_counts["scan_sensitive_file"] = len(candidate.scan_strong)
            for path in sorted(candidate.scan_strong):
                candidate.note("scan_sensitive_file", path)
        if (_rule_enabled("scan_multi_vector", thresholds)
                and len(candidate.scan_categories) >= _rule_dim(
                    "scan_multi_vector", "categories", thresholds)
                and candidate.scan_categories & url_probe.SENSITIVE_CATEGORIES):
            candidate.rule_counts["scan_multi_vector"] = len(candidate.scan_categories)
            candidate.note("scan_multi_vector", " / ".join(sorted(candidate.scan_categories)))
        if _rule_enabled("scan_dir_bruteforce", thresholds):
            for category, paths in candidate.scan_paths.items():
                if len(paths) >= _rule_dim("scan_dir_bruteforce", "paths", thresholds):
                    candidate.rule_counts["scan_dir_bruteforce"] = max(
                        candidate.rule_counts.get("scan_dir_bruteforce", 0), len(paths))
                    for path in sorted(paths)[:3]:
                        candidate.note("scan_dir_bruteforce", f"{category} · {path}")
        if (_rule_enabled("scan_db_panel", thresholds)
                and len(candidate.scan_db_panels) >= _rule_dim(
                    "scan_db_panel", "panels", thresholds)):
            candidate.rule_counts["scan_db_panel"] = len(candidate.scan_db_panels)
            for panel in sorted(candidate.scan_db_panels):
                candidate.note("scan_db_panel", panel)
        # 认证重定向扫描：只看不同路径数（不要求路径分类命中）；计数值=路径数，
        # 与 scan_dir_bruteforce 同口径，证据列出最多 3 条去重路径。
        if (_rule_enabled("auth_redirect_scan", thresholds)
                and len(candidate.auth_redirect_paths) >= _rule_dim(
                    "auth_redirect_scan", "paths", thresholds)):
            candidate.rule_counts["auth_redirect_scan"] = len(
                candidate.auth_redirect_paths)
            for path in sorted(candidate.auth_redirect_paths)[:3]:
                candidate.note("auth_redirect_scan", path)
        # 后门文件名：命中数即计数值。证据在循环里按「文件名 · 路径」记（带目录
        # 才看得出是上传目录还是站点根），这里只结算计数，不重复记一遍。
        if candidate.webshell_paths and _rule_enabled("webshell_access", thresholds):
            candidate.rule_counts["webshell_access"] = len(candidate.webshell_paths)
        # 载荷规则：命中数即计数值（单条已足够，不要求频次）
        if candidate.payload_hits and _rule_enabled("web_attack_payload", thresholds):
            candidate.rule_counts["web_attack_payload"] = len(candidate.payload_hits)
            for hit in candidate.payload_hits:
                candidate.note("web_attack_payload", f"{hit.category}/{hit.evidence}")
            if len(candidate.samples) < 3:
                candidate.samples.append(candidate.payload_hits[0].evidence[:80])
        # NemesIIS（CVE-2026-142748）：命中数即计数值（单条即足够，不要求频次）
        if candidate.exploit_hits and _rule_enabled("nemesiis_exploit", thresholds):
            candidate.rule_counts["nemesiis_exploit"] = len(candidate.exploit_hits)
            for hit in candidate.exploit_hits:
                candidate.note("nemesiis_exploit", hit.evidence)
            if len(candidate.samples) < 3:
                candidate.samples.append(candidate.exploit_hits[0].evidence[:80])
        # 凭据盗用：已拦截 + 带身份凭据 → 单条即判，并把严重度提到「严重」。
        # **提升必须写在留痕之前**：patrol_ip_round.severity 与跨窗补建都读它，
        # 慢速盗用（每窗 1 条、单窗不达其它阈值）补建出来的候选同样要是严重档。
        # 取 max 不覆盖：设备本来就报 critical 时不该被降下来。
        if (_rule_enabled("credential_replay", thresholds)
                and candidate.credential_blocked
                >= _rule_dim("credential_replay", "hits", thresholds)):
            candidate.rule_counts["credential_replay"] = candidate.credential_blocked
            for hit in candidate.credential_hits:
                candidate.note("credential_replay", hit.evidence, limit=4)
            candidate.severity = max(
                candidate.severity,
                _rule_dim("credential_replay", "severity", thresholds))
            if candidate.credential_hits and len(candidate.samples) < 3:
                candidate.samples.append(candidate.credential_hits[0].evidence[:80])
        # 证据样本：命中的路径写进 samples，运营能直接看到扫了哪些文件
        if (candidate.scan_categories or candidate.scan_strong
                or candidate.auth_redirect_paths) and len(candidate.samples) < 3:
            evidence = (sorted(candidate.scan_strong)
                        or sorted(p for paths in candidate.scan_paths.values()
                                  for p in paths)
                        or sorted(candidate.auth_redirect_paths))
            for path in evidence:
                if len(candidate.samples) >= 3:
                    break
                if path not in candidate.samples:
                    candidate.samples.append(path[:80])
        # 留痕发生在规则过滤之前：没命中任何规则的慢速 IP 也要留下本轮计数，
        # 否则 24h 累计无从谈起。访问类候选不是告警事件，不进告警桶。
        if ledger is not None and not candidate.from_access \
                and candidate.hits >= LEDGER_MIN_HITS:
            ledger[candidate.ip] = {
                "hits": candidate.hits,
                "waf_rejects": candidate.waf_rejects,
                "brute_logins": candidate.brute_logins,
                "streams": sorted(candidate.streams),
                "severity": candidate.severity,
                "first_seen": candidate.first_seen,
                "last_seen": candidate.last_seen,
            }
        # 一条规则都没命中（如 IPS 已阻断、单次低危访问）就不进候选，避免噪音
        if not candidate.rule_counts:
            continue
        candidates.append(candidate)

    if shape_diag is not None:
        shape_diag.update(_shape_diag_of(bucket))
    candidates.sort(key=lambda c: (c.severity, c.weight, c.hits), reverse=True)
    return candidates[:MAX_CANDIDATES], ignored_non_public


def _shape_diag_of(bucket: dict[str, Candidate]) -> dict[str, Any]:
    """形状规则的诊断：每条规则看到了多少条、多少源达标、谁差在哪个维度。

    只用于页面提示与调阈值，**不参与判定**。没达标的那几个还要带上是哪个维度
    差一点——「3 条 / 1 目标 / 1 端口」和「7 条 / 1 目标」是两种完全不同的调参
    方向（前者要做多目标规则，后者只差一条）。
    """
    out: dict[str, Any] = {}
    for key, attrs in SHAPE_FIELDS.items():
        count_attr, targets_attr, ports_attr, domains_attr, urls_attr = attrs
        entries = []
        for candidate in bucket.values():
            observed = getattr(candidate, count_attr)
            if not observed:
                continue
            entries.append({
                "ip": candidate.ip,
                "observed": observed,
                "targets": len(getattr(candidate, targets_attr)),
                "ports": len(getattr(candidate, ports_attr)),
                "domains": len(getattr(candidate, domains_attr)),
                "urls": len(getattr(candidate, urls_attr)) if urls_attr else 0,
                "judged": key in candidate.rule_counts,
            })
        out[key] = {
            "name": RULES[key][0],
            "records": sum(e["observed"] for e in entries),
            "ips": len(entries),
            "judged": sum(1 for e in entries if e["judged"]),
            "near_miss": sorted(
                (e for e in entries if not e["judged"]),
                key=lambda e: (-e["observed"], -e["targets"], -e["ports"],
                               -e.get("urls", 0)),
            )[:5],
        }
    return out


def build_account_findings(items: list[dict[str, Any]], window_end: datetime,
                            stream_nature: dict[str, str] | None = None,
                            thresholds: dict[str, dict[str, int]] | None = None,
                            ) -> tuple[list[AccountFinding], dict[str, Any]]:
    """把「访问类」日志按账号聚合，输出异常账号清单（主体是账号，不封 IP）。

    为什么不能按 IP：零信任日志是全量访问记录，一个办公出口 NAT 后面几十个人，
    按 IP 计频次只会定位到「出口」——既不是攻击者也不是受害者；反过来同一个
    账号从多个出口、多个设备登录，才是账号被盗用的特征。

    只读、只提示：这里不产出 :class:`Candidate`，因此不会进入封禁闸门。真正要
    处置时走账号侧（锁定 / 强制 MFA / 踢会话），不是防火墙下发。

    返回 ``(异常账号, 统计)``；统计含访问记录数、可归因账号数、无账号记录数
    （匿名访问无法归因，单列说明，不算缺陷）。
    """
    natures = _natures(stream_nature)
    bucket: dict[str, AccountFinding] = {}
    total = 0
    anonymous = 0
    ignored = 0
    for record in items:
        stream = str(record.get("_stream") or record.get("stream") or "").upper()
        if _nature_of_stream(stream, natures) != "access":
            continue
        total += 1
        url_value = str(_first(record, FIELD_ALIASES["url"]) or "").strip()
        if _is_ignored_url(url_value):
            # favicon.ico / robots.txt 的自动请求不是一次主动访问：不计认证
            # 重定向次数（acct_auth_burst）、域名 / IP / UA 与访问量，避免被
            # 顶成「认证爆发」。仍计入 records（访问类日志总数），只另记
            # ignored_records 供口径核对。
            ignored += 1
            continue
        account = str(_first(record, FIELD_ALIASES["username"]) or "").strip()
        if not account:
            anonymous += 1
            continue
        finding = bucket.get(account)
        if finding is None:
            finding = bucket[account] = AccountFinding(account=account[:64])
        finding.hits += 1
        display = str(_first(record, FIELD_ALIASES["display_name"]) or "").strip()
        if display and not finding.display_name:
            finding.display_name = display[:64]
        raw_ip = str(_first(record, FIELD_ALIASES["ip"]) or "").strip()
        if raw_ip:
            finding.ips[raw_ip] = finding.ips.get(raw_ip, 0) + 1
        ua = str(_first(record, FIELD_ALIASES["ua_raw"]) or "").strip()
        if ua:
            finding.uas.add(ua[:200])
        domain = str(_first(record, FIELD_ALIASES["domain"]) or "").strip().lower()
        if not domain and url_value:      # dst_domain 缺失时从 URL 派生
            domain = (urllib.parse.urlparse(url_value).hostname or "").lower()
        if domain:
            finding.domains.add(domain)
        rtype = str(_first(record, FIELD_ALIASES["request_type"]) or "").strip().lower()
        if rtype == "redirect_auth":
            # 认证重定向才是「一次认证尝试」；网关对失败也回 200，
            # status_code 区不了成败（2026-11-26 真机确认），这里不用它
            finding.auth_count += 1
        seen_at = _parse_time(_first(record, FIELD_ALIASES["timestamp"]), window_end)
        finding.first_seen = min(finding.first_seen or seen_at, seen_at)
        finding.last_seen = max(finding.last_seen or seen_at, seen_at)
        finding.severity = max(
            finding.severity, parse_severity(_first(record, FIELD_ALIASES["severity"])))

    findings: list[AccountFinding] = []
    for finding in bucket.values():
        if (_rule_enabled("acct_multi_ip", thresholds)
                and len(finding.ips) >= _rule_dim("acct_multi_ip", "ips", thresholds)):
            finding.add_rule("acct_multi_ip", len(finding.ips))
        if (_rule_enabled("acct_multi_ua", thresholds)
                and len(finding.uas) >= _rule_dim("acct_multi_ua", "uas", thresholds)):
            finding.add_rule("acct_multi_ua", len(finding.uas))
        if (_rule_enabled("acct_auth_burst", thresholds)
                and finding.auth_count >= _rule_dim("acct_auth_burst", "hits", thresholds)):
            finding.add_rule("acct_auth_burst", finding.auth_count)
        if (_rule_enabled("acct_cross_domain", thresholds)
                and len(finding.domains) >= _rule_dim(
                    "acct_cross_domain", "domains", thresholds)):
            finding.add_rule("acct_cross_domain", len(finding.domains))
        if not finding.rule_counts:
            continue
        findings.append(finding)
    findings.sort(key=lambda f: (f.weight, f.hits, f.auth_count), reverse=True)
    stats = {
        "records": total,
        "accounts": len(bucket),
        "anonymous_records": anonymous,
        "ignored_records": ignored,
        "findings": len(findings),
    }
    return findings[:ACCOUNT_MAX_FINDINGS], stats


# ---------------------------------------------------------------- 跨窗聚合
@dataclass
class HistoryStat:
    """一个 IP 在 1h / 24h 两个尺度上的累计结果（来自 ``patrol_ip_round``）。"""

    ip: str
    hits_1h: int = 0
    hits_24h: int = 0
    rounds_1h: int = 0
    rounds_24h: int = 0
    waf_1h: int = 0
    severity: int = 0
    first: datetime | None = None
    last: datetime | None = None

    @property
    def persist_ratio(self) -> float:
        return round(self.rounds_24h / ACTIVE_ROUNDS_24H, 3)


def load_history(db: Session, now: datetime, hours: int = HISTORY_24H
                 ) -> dict[str, HistoryStat]:
    """一次查询取出近 24h 每个 IP 的累计与 1h 切片。

    为什么用条件聚合而不是查两次：24h 的行数（留痕 IP × 288 轮）是这里的主要
    成本，扫两遍等于翻倍；``CASE WHEN`` 让 1h 口径在同一次扫描里算出来。

    ``rounds_24h`` 是「出现过几轮」，不是「有多少条」——这是慢速攻击最有效的
    形状特征：每轮 4 条但连续 96 轮都在，与一次性 200 条爆发完全不同性质。
    """
    since1 = now - timedelta(hours=1)
    since24 = now - timedelta(hours=max(1, hours))
    in_1h = PatrolIpRound.agg_end >= since1
    rows = (
        db.query(
            PatrolIpRound.ip_value.label("ip"),
            func.sum(PatrolIpRound.hits).label("hits_24h"),
            func.count(PatrolIpRound.id).label("rounds_24h"),
            func.sum(case((in_1h, PatrolIpRound.hits), else_=0)).label("hits_1h"),
            func.sum(case((in_1h, PatrolIpRound.waf_rejects), else_=0)).label("waf_1h"),
            func.sum(case((in_1h, 1), else_=0)).label("rounds_1h"),
            func.max(PatrolIpRound.severity).label("severity"),
            func.min(PatrolIpRound.first_seen).label("first_seen"),
            func.max(PatrolIpRound.last_seen).label("last_seen"),
        )
        .filter(PatrolIpRound.agg_end >= since24, PatrolIpRound.agg_end <= now)
        .group_by(PatrolIpRound.ip_value)
        .all()
    )
    out: dict[str, HistoryStat] = {}
    for row in rows:
        out[str(row.ip)] = HistoryStat(
            ip=str(row.ip),
            hits_1h=int(row.hits_1h or 0),
            hits_24h=int(row.hits_24h or 0),
            rounds_1h=int(row.rounds_1h or 0),
            rounds_24h=int(row.rounds_24h or 0),
            waf_1h=int(row.waf_1h or 0),
            severity=int(row.severity or 0),
            first=row.first_seen,
            last=row.last_seen,
        )
    return out


def history_qualifies(stat: HistoryStat,
                      thresholds: dict[str, dict[str, int]] | None = None) -> bool:
    """跨窗三条规则的阈值判定；供「补建候选」与「已在本轮候选」共用。

    三条规则各自独立受开关与阈值约束：关闭其中一条（如 ``slow_scan``）
    只停用该条，另两条仍按各自阈值判定。
    """
    return any((
        (_rule_enabled("slow_scan", thresholds)
         and stat.hits_24h >= _rule_dim("slow_scan", "hits", thresholds)
         and stat.rounds_24h >= _rule_dim("slow_scan", "rounds", thresholds)),
        (_rule_enabled("slow_bruteforce", thresholds)
         and stat.waf_1h >= _rule_dim("slow_bruteforce", "rejects", thresholds)),
        (_rule_enabled("persistent_source", thresholds)
         and stat.rounds_24h >= _rule_dim("persistent_source", "rounds", thresholds)
         and stat.hits_24h >= _rule_dim("persistent_source", "hits", thresholds)),
    ))


def _apply_history_rules(candidate: Candidate, stat: HistoryStat,
                         thresholds: dict[str, dict[str, int]] | None = None
                         ) -> None:
    """把跨窗命中写进 ``rule_counts``；count 用轮次/次数，前端直接展示形状。"""
    if (_rule_enabled("slow_scan", thresholds)
            and stat.hits_24h >= _rule_dim("slow_scan", "hits", thresholds)
            and stat.rounds_24h >= _rule_dim("slow_scan", "rounds", thresholds)):
        candidate.rule_counts["slow_scan"] = stat.rounds_24h
        candidate.note("slow_scan", f"24h {stat.hits_24h} 条 / {stat.rounds_24h} 轮")
    if (_rule_enabled("slow_bruteforce", thresholds)
            and stat.waf_1h >= _rule_dim("slow_bruteforce", "rejects", thresholds)):
        candidate.rule_counts["slow_bruteforce"] = stat.waf_1h
        candidate.note("slow_bruteforce", f"1h 内 REJECT {stat.waf_1h} 次")
    if (_rule_enabled("persistent_source", thresholds)
            and stat.rounds_24h >= _rule_dim("persistent_source", "rounds", thresholds)
            and stat.hits_24h >= _rule_dim("persistent_source", "hits", thresholds)):
        candidate.rule_counts["persistent_source"] = stat.rounds_24h
        candidate.note("persistent_source",
                       f"24h 出现 {stat.rounds_24h} 轮 / {stat.hits_24h} 条")


def apply_history(db: Session, candidates: list[Candidate], now: datetime,
                  hours: int = HISTORY_24H,
                  thresholds: dict[str, dict[str, int]] | None = None
                  ) -> tuple[list[Candidate], int]:
    """把跨窗累计合并进候选，并**补建**本轮单窗看不见的慢速 IP。

    补建是这套方案的关键：慢速 IP 本轮可能只命中 2~4 条，一条规则都不达标，
    根本不在 ``candidates`` 里。若只给已有候选「附加统计」，它们永远进不来。
    返回 ``(合并后的候选, 补建条数)``。``thresholds`` 控制三条跨窗规则的
    独立开关与阈值（关掉某条后既不叠加也不因它补建）。
    """
    stats = load_history(db, now, hours)
    by_ip = {c.ip: c for c in candidates}
    extra: list[Candidate] = []
    for ip, stat in stats.items():
        target = by_ip.get(ip)
        if target is None:
            if not history_qualifies(stat, thresholds):
                continue
            target = Candidate(
                ip=ip, hits=stat.hits_1h, severity=stat.severity,
                first_seen=stat.first, last_seen=stat.last, from_history=True,
            )
            extra.append(target)
            by_ip[ip] = target
        target.hist_hits_1h = stat.hits_1h
        target.hist_hits_24h = stat.hits_24h
        target.hist_rounds_1h = stat.rounds_1h
        target.hist_rounds_24h = stat.rounds_24h
        target.hist_waf_1h = stat.waf_1h
        target.hist_first = stat.first
        target.hist_last = stat.last
        _apply_history_rules(target, stat, thresholds)
    merged = candidates + extra
    merged.sort(key=lambda c: (c.severity, c.weight, c.hits), reverse=True)
    return merged[:MAX_CANDIDATES], len(extra)


def load_rule_whitelist(db: Session) -> dict[str, set[str]]:
    """读取「规则 → IP」白名单；无数据返回空（不影响巡检主流程）。"""
    rows = db.query(PatrolRuleWhitelist.rule_key, PatrolRuleWhitelist.ip_value).all()
    out: dict[str, set[str]] = {}
    for rule_key, ip_value in rows:
        key = str(rule_key or "").strip()
        ip = str(ip_value or "").strip()
        if key and ip:
            out.setdefault(key, set()).add(ip)
    return out


def apply_rule_whitelist(candidates: list[Candidate],
                         rule_whitelist: dict[str, set[str]] | None
                         ) -> list[Candidate]:
    """按规则级白名单剔除命中：某 IP 在某规则下加白后，该规则不再计入候选。

    只删被加白的那条规则，不动同一 IP 命中的其它规则；删完一条规则都不剩的
    候选整行移除（不再出现在候选表，也不进可封禁计数）。调用方放在跨窗补建
    之后，慢速规则同样受白名单约束；告警留痕（ledger）不在这里处理。
    """
    if not rule_whitelist:
        return candidates
    kept: list[Candidate] = []
    for candidate in candidates:
        for key in list(candidate.rule_counts):
            ips = rule_whitelist.get(key)
            if ips and candidate.ip in ips:
                candidate.rule_counts.pop(key, None)
                candidate.evidence.pop(key, None)
        if candidate.rule_counts:
            kept.append(candidate)
    return kept


def _clip_to_new(items: list[dict[str, Any]], agg_start: datetime, fallback: datetime
                 ) -> tuple[list[dict[str, Any]], int]:
    """只保留 ``seen_at >= agg_start`` 的记录，去掉取数重叠段。

    重叠是为了「不漏读边界日志」，不是「重复计数」：上一轮已经统计过的 60 秒
    若在本轮再算一次，24h 累计会虚增 20%，把阈值 50 变成实际 42 就触发——
    误封比漏封更难收拾。时间戳解析失败的记录按 ``fallback``（= 窗口终点）
    处理，即保留：宁可多算一条，也不让脏时间戳把真实攻击丢掉。
    """
    kept: list[dict[str, Any]] = []
    dropped = 0
    for record in items:
        seen_at = _parse_time(_first(record, FIELD_ALIASES["timestamp"]), fallback)
        if seen_at < agg_start:
            dropped += 1
            continue
        kept.append(record)
    return kept, dropped


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


def _after_ban_window(candidate: Candidate, ban_at: datetime | None
                      ) -> tuple[int, datetime | None, datetime | None]:
    """按封禁下发时刻切分本轮命中：返回 ``(封后命中数, 封后首次, 封后末次)``。

    封前记录（告警先到、封禁后到，本轮窗口必然读到）不算「仍命中」，也不能
    用来凑失效阈值。优先按逐条日志时间精确切分；没有逐条时间的旧调用/跨窗
    补建候选按 first/last 保守兜底（整轮都早于下发 → 0 条；时间缺失 → 按全量）。
    """
    times = [t for t in candidate.hit_times if t is not None]
    if ban_at is not None and times:
        after = [t for t in times if t > ban_at]
        if not after:
            return 0, None, None
        return len(after), min(after), max(after)
    if ban_at is not None and candidate.last_seen is not None and candidate.last_seen <= ban_at:
        return 0, None, None
    if candidate.from_access and not times:
        # 访问类只按账号研判，不参与 IP 封禁失效判定
        return 0, None, None
    first = (candidate.first_seen
             if candidate.first_seen and (ban_at is None or candidate.first_seen > ban_at)
             else None)
    return candidate.hits, first, candidate.last_seen


def apply_gates(db: Session, candidates: list[Candidate], now: datetime,
                cfg: PatrolConfig | None = None) -> None:
    """闸门预判：把"如果 auto 会怎样"算清楚，P0 只写报告不执行。

    顺序即优先级：白名单 > 已封仍命中 > 已封 > 重复标记 > 可封。

    「已封仍命中」（``ban_ineffective``）是第二层巡检的独有价值：一个 IP 已经在
    生效黑名单里，本轮窗口内却继续产生日志，说明封禁没有落到产生日志的那台设备
    （封错设备 / 规则未覆盖 / 设备侧仍为观察模式）。这类不是"要不要封"，而是
    "封了为什么没挡住"，必须与 ``skipped_existing`` 分开呈现，否则会被静默吞掉。
    """
    cfg = cfg or load_config(db)
    repeat_since = now - timedelta(hours=max(cfg.repeat_hours, 1))
    ineffective_hits = max(1, int(cfg.ineffective_hits or 1))
    for candidate in candidates:
        in_whitelist, matched = check_whitelist(db, candidate.ip)
        if in_whitelist:
            candidate.decision = "skipped_whitelist"
            candidate.decision_reason = f"命中白名单 {matched}"
            continue
        existing = (
            db.query(IocIndicator)
            .filter(
                IocIndicator.ioc_type == "IP",
                IocIndicator.normalized_value == candidate.ip,
                IocIndicator.status == "active",
            )
            # 与展示口径一致：同一 IP 多条 active 流水时取最近一次下发（旧代码
            # 不排序，可能拿到更早一条，于是日志都在最新封禁之前却判了未生效）
            .order_by(IocIndicator.created_at.desc(), IocIndicator.id.desc())
            .first()
        )
        if existing is not None:
            source = (existing.source_type or "UNKNOWN").upper()
            ban_at = existing.created_at
            after_hits, after_first, after_last = _after_ban_window(candidate, ban_at)
            candidate.banned_at = ban_at
            candidate.banned_source = source
            candidate.after_ban_hits = after_hits
            candidate.after_ban_first_seen = after_first
            candidate.after_ban_last_seen = after_last
            if after_hits >= ineffective_hits:
                candidate.ban_records = int(db.query(func.count(IocIndicator.id)).filter(
                    IocIndicator.ioc_type == "IP",
                    IocIndicator.normalized_value == candidate.ip,
                ).scalar() or 0)
                candidate.decision = "ban_ineffective"
                candidate.decision_reason = (
                    f"已由{SOURCE_LABELS.get(source, source)}封禁，"
                    f"封后仍命中 {after_hits} 次：封禁未生效"
                )
            else:
                candidate.decision = "skipped_existing"
                if after_hits > 0:
                    candidate.decision_reason = (
                        f"该 IP 已在生效黑名单，封后仅命中 {after_hits} 次"
                        f"（未达失效阈值 {ineffective_hits} 次），其余为封前记录"
                    )
                elif candidate.hits:
                    candidate.decision_reason = (
                        "该 IP 已在生效黑名单，本轮日志均早于封禁下发时间（封前记录）"
                    )
                else:
                    candidate.decision_reason = "该 IP 已在生效黑名单中"
            continue
        repeated = (
            db.query(PatrolCandidate)
            .filter(
                PatrolCandidate.ip_value == candidate.ip,
                PatrolCandidate.decision == "would_block",
                PatrolCandidate.created_at >= repeat_since,
            )
            .first()
        )
        if repeated is not None:
            candidate.decision = "skipped_repeat"
            candidate.decision_reason = f"{cfg.repeat_hours}h 内已被巡检标记过"
            continue
        candidate.decision = "would_block"
        candidate.decision_reason = "通过全部闸门，dry-run 未下发"


# ---------------------------------------------------------------- 主入口
def _ineffective_payload(c: Candidate) -> dict[str, Any]:
    """「已封仍命中」的时间线：封禁下发时间 vs 日志再次出现时间。

    只报一个命中数没法判断是封禁没生效，还是这一轮取数早于下发时间（封前就在打）。
    把 ``banned_at`` / ``first_seen`` / ``last_seen`` 一起给出来，前端才能并排比较。
    """
    first = c.after_ban_first_seen or c.first_seen or c.hist_first
    last = c.after_ban_last_seen or c.last_seen or c.hist_last
    hits = c.after_ban_hits if c.after_ban_hits is not None else c.hits
    after_seconds = None
    if first is not None and c.banned_at is not None:
        after_seconds = int((first - c.banned_at).total_seconds())
    reason = c.decision_reason
    if c.banned_source:
        # 时间不进文本：封禁下发有独立列（UTC+Z 由前端转本地），文本里再塞一个
        # 未带时区的时间会出现同一行两个相差 8 小时的钟面，直接被当成数据错误。
        reason = (f"已由{SOURCE_LABELS.get(c.banned_source, c.banned_source)}封禁，"
                  f"封后仍命中 {hits} 次：封禁未生效")
    return {
        "ip": c.ip, "hits": hits, "hits_window": c.hits, "severity": c.severity,
        "streams": sorted(c.streams), "rules": c.rules_payload(),
        "reason": reason, "history": c.history_payload(),
        "banned_at": _iso(c.banned_at),
        "banned_source": c.banned_source or None,
        "banned_source_label": (SOURCE_LABELS.get(c.banned_source, c.banned_source)
                                if c.banned_source else None),
        "ban_records": c.ban_records,
        "first_seen": _iso(first),
        "last_seen": _iso(last),
        "after_ban_seconds": after_seconds,
        "after_ban_minutes": (
            round(after_seconds / 60) if after_seconds is not None else None
        ),
    }


def _window(db: Session, now: datetime, cfg: PatrolConfig
            ) -> tuple[datetime, datetime, datetime, int]:
    """返回 ``(取数起点, 终点, 统计起点)``。

    - **取数起点** = 上一轮成功巡检的终点 - 重叠秒数：重叠是为了兜住 Graylog
      迟到写入与窗口边界切割，宁可多读 60 秒；
    - **统计起点** = 上一轮成功巡检的终点（不带重叠）：相邻两轮的新增区间首尾
      相接、互不重叠，跨窗 ``SUM`` 不会因为重叠段虚增。

    两者必须成对使用：只取数不裁剪会让每轮重复计 60 秒，只裁剪不回看会让
    边界记录永久丢失。上一轮失败时，``last`` 仍是更早的成功轮，取数会自然
    回补失败区间，而统计起点同样回到那里，回补的数据也会被计入。

    兜底：断流或历史窗口异常时最多回看 6 小时，避免一次拉爆日志平台；被
    截断的区间由返回的 ``gap_seconds`` 显式报告，不再静默跳过。

    返回 ``(取数起点, 终点, 统计起点, 缺口秒数)``。
    """
    interval = max(cfg.interval, 30)
    overlap = max(cfg.overlap, 0)
    last = (
        db.query(PatrolRun)
        .filter(PatrolRun.status.in_(("ok", "degraded")))
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .first()
    )
    gap = 0
    if last is not None and last.window_end is not None:
        wanted = last.window_end - timedelta(seconds=overlap)
        start = last.window_end - timedelta(seconds=overlap)
        agg_start = last.window_end
    else:
        wanted = now - timedelta(seconds=interval + overlap)
        start = wanted
        agg_start = start        # 首轮没有重叠段可裁
    floor = now - timedelta(hours=6)
    start = max(start, floor)
    # 被 6h 下限截断时，统计起点不能早于取数起点（读不到的数据不能算进累计）
    agg_start = max(agg_start, start)
    # 缺口 = 本该覆盖却因 6h 上限放弃的区间（首轮不算缺口：那是系统尚未上线）
    if last is not None and last.window_end is not None:
        gap = max(0, int((start - wanted).total_seconds()))
    if start >= now:
        start = now - timedelta(seconds=interval)
        agg_start = start
    return start, now, agg_start, gap


def build_search_arguments(client: McpHttpClient, stream: dict[str, Any], start: datetime,
                           end: datetime, limit: int, cfg: PatrolConfig | None = None,
                           schema: dict[str, Any] | None = None,
                           with_fields: bool = True) -> dict[str, Any] | None:
    """拼「取一批日志」的调用参数。

    两个来源：``cfg.args`` 显式模板优先（现场适配用），否则按工具 inputSchema
    自动映射，都映射不到才退回最常见的字段形状。抽成独立函数是为了让巡检和
    「试取」诊断共用同一条拼参逻辑——诊断里看到的参数，必须就是巡检真正发出去的。

    ``with_fields=False`` 用于重试：带了 ``fields`` 被服务端拒时，退回不指定列。
    """
    cfg = cfg or load_config()
    stream_id = str(stream.get("stream_id") or "")
    query = str(stream.get("query") or "")
    template = (cfg.args or "").strip()
    if template:
        return render_args(template, stream_id=stream_id, query=query,
                           start=start, end=end, limit=limit)
    # 凭据盗用专属 AI 复核要看原始报文：规则启用且是告警流时附加请求 message
    # 列（访问类不请求——零信任报文不进这条规则，也不该把员工报文拉回来）。
    extra: list[str] = []
    if (str(stream.get("log_nature") or "alert") == "alert"
            and _rule_enabled("credential_replay", cfg.thresholds)):
        extra.append("message")
    wanted = _request_fields(stream, extra=extra) if with_fields else []
    return map_arguments(
        schema if schema is not None else _tool_schema(client, cfg.tool),
        stream_id=stream_id, query=query, start=start, end=end, limit=limit,
        fields=wanted,
    ) or render_args(
        '{"stream_id": "${stream_id}", "query": "${query}", "from": "${from}", '
        '"to": "${to}", "limit": ${limit}}',
        stream_id=stream_id, query=query, start=start, end=end, limit=limit,
    )


def _request_fields(stream: dict[str, Any],
                    extra: list[str] | None = None) -> list[str]:
    """把配置翻成要向 Graylog 请求的列名。

    顺序：``field_mapping`` 显式映射 > 内置别名（``ts``→``timestamp``）> 同名直传。
    最后强制补上时间列和来源列——真机不指定列时只回 ``source``/``timestamp``，
    而指定列后服务端就只回请求的列；漏了时间列，巡检窗口、24h 时间线、
    「最近活跃」全部失效，且不报任何错。若配置把 ``ts`` 映射到了别的列（如
    ``occurred_at``），以映射为准、不再追加 ``timestamp``。

    **32 列预算的分配顺序**：必填 + 时间列 + 来源列先占位，剩下的额度才给
    复核字段，复核字段内部再按 ``OPTIONAL_PRIORITY`` 排队（关联必需 → 行为
    判定 → 查证）。反过来做（先拼完再截断）会把 ``timestamp`` 截掉——那正是
    「静默失效且不报错」的来源，加一列可选字段代价不该是丢掉时间窗。

    **为什么可选字段要按固定优先级排，而不是按页面勾选顺序**：勾选顺序是人顺手
    点的，可预算满的时候丢哪一列不该由点击顺序决定。``session_id`` 被挤掉的
    代价是关联退化成 IP 猜，``content_type`` 被挤掉只是少一条查证信息。
    """
    mapping = stream.get("field_mapping") or {}
    required = [str(f).strip() for f in (stream.get("required_fields") or [])
                if str(f).strip()]
    optional = [str(f).strip() for f in (stream.get("optional_fields") or [])
                if str(f).strip() and str(f).strip() not in required]

    def _graylog(name: str) -> str:
        return mapping.get(name) or REQUEST_FIELD_ALIASES.get(name, name)

    out: list[str] = []
    has_time_col = False
    for text in required:
        if text == "ts":                  # 平台的时间字段，无论映射到哪个列都算「有时间列」
            has_time_col = True
        graylog = _graylog(text)
        if graylog and graylog not in out:
            out.append(graylog)
    # 时间列兜底：配置里没有任何时间字段时补 timestamp——真机指定列后只回请求的列，
    # 漏时间列时巡检窗口、24h 时间线、「最近活跃」全部静默失效。
    if not has_time_col:
        out.append("timestamp")
    if "source" not in out and "src" not in out:
        out.append("source")
    # 域名列兜底（2026-12-14 真机回归）：``dst_domain`` 是 LBA 时间线、多域名统计、
    # 边界「一台 WAF 挂多个站点」的共同来源，它漏进请求清单时**整列静默为空**，
    # 而 url 是 ``/aaa/aaa`` 纯路径、派生不出域名，页面就只剩 ``-``。
    # 这和「漏时间列导致窗口失效」是同一类错：不是少一条查证信息，是让一个功能
    # 整体失效且不报错。所以按时间列同等待遇——配置里没提也补上。
    # 映射指到别的列（``dst_domain → dst_host``）时先补映射列；**裸 dst_domain 也补**：
    # 试取实测零信任消息里就叫 ``dst_domain``，即使映射填歪也不会连真列都不请求。
    for domain_col in (mapping.get("dst_domain") or mapping.get("domain"),
                       "dst_domain"):
        if domain_col and domain_col not in out:
            out.append(domain_col)
    # 功能附加列（如凭据复核要的原始报文 message）：排在复核字段之前、时间/
    # 来源/域名兜底之后——它服务一条具体规则，比通用复核字段更不该被挤掉。
    for name in extra or []:
        if len(out) >= 32:
            break
        graylog = _graylog(name)
        if graylog and graylog not in out:
            out.append(graylog)
    # 只剩「32 列 - 已占」的额度给复核字段，占满即止；缺了它们只是少几条查证信息。
    # 排序是稳定排序：不在优先级表里的字段保持配置原顺序，排在已知字段之后。
    ranked = {name: i for i, name in enumerate(OPTIONAL_PRIORITY)}
    for text in sorted(optional, key=lambda f: ranked.get(f, len(ranked))):
        if len(out) >= 32:
            break
        graylog = _graylog(text)
        if graylog and graylog not in out:
            out.append(graylog)
    return out[:32]


# 「没有值」的字面量：空串 + 设备惯用的缺失占位符。判空要判**平台字段的值**，
# 不能只判键存在——归一流会预置空列，键在而值为空的情形极常见。
BLANK_VALUES = frozenset({"", "-", "null", "none", "n/a"})


def _blank(value: Any) -> bool:
    """字段值是否等于「没给」：None / 空串 / 占位符。"""
    return value is None or str(value).strip().lower() in BLANK_VALUES


def _apply_field_mapping(records: list[dict[str, Any]],
                         stream: dict[str, Any]) -> list[dict[str, Any]]:
    """把按 ``field_mapping`` 取回的 Graylog 字段名反写回平台契约字段名。

    何时反写：平台字段**没有有效值**时。Graylog 侧缺列或值为 ``-``/空串则不动，
    让缺失统计如实反映。

    2026-12-13 真机修复：原判断是 ``platform_key in record``（键存在就跳过），
    但归一流（``norm-ztna``）会**预置空列**——``username: ""`` 在、``employee_id``
    也有值，反写却被这个空列挡住，于是 ``username`` 永远是空，采集器判全匿名、
    整条丢弃，而契约健康度看到「键存在」还以为字段齐全、连黄条都不出。
    一次采集事故因此伪装成「字段都给了，只是没人登录」。

    所以判据改成**值**：平台字段已有有效值才跳过（不覆盖服务端标准字段），
    是空占位就用映射值填上。

    ``ua_class`` 特殊：真机网关（2026-11-26 实测）给的是 ``ua_is_pc`` 布尔
    而非词表单值，映射 ``ua_class → ua_is_pc`` 取回时按 true/false 换算成
    词表 ``pc`` / ``other``——不猜 mobile（布尔只声明「是不是 PC」）。
    """
    mapping = stream.get("field_mapping") or {}
    if not mapping:
        return records
    for record in records:
        for platform_key, graylog_name in mapping.items():
            if platform_key == graylog_name:
                continue
            # 抢列映射（真机 2026-12-15）：dst_ip → dst_domain 会在反写时把
            # dst_domain 列 pop 到 dst_ip，契约字段 dst_domain 恒空、页面全 '-'。
            # 契约字段同名的设备列只属于该契约字段本身，别的左侧一律不执行。
            if mapping_steals_contract(str(platform_key), str(graylog_name).strip()):
                continue
            if graylog_name not in record:
                continue
            if _blank(record[graylog_name]):
                continue
            if not _blank(record.get(platform_key)):
                continue          # 平台字段已有有效值：不覆盖
            value = record.pop(graylog_name)
            if platform_key == "ua_class":
                text = str(value).strip().lower()
                if text in {"true", "1", "yes"}:
                    value = "pc"
                elif text in {"false", "0", "no"}:
                    # false 只声明「不是 PC」：可能是手机/平板/终端未识别，
                    # 写 other 会把设备类型全部压平；留空交给 UA 文本派生
                    # （ua_class_of 会从 ua_raw 识别 mobile/feishu）。
                    continue
            record[platform_key] = value
    return records


def _derive_ua_family(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """从 ``ua_raw`` 派生 ``ua_family``（浏览器 / curl / python / 扫描器…）。

    为什么在归一阶段派生、而不是写进 ``field_mapping``：映射表是「平台字段 ←
    Graylog 列名」的反写，而这里是从一个已有字段**算**出来的第二个字段，
    二者混在一起会让"设备少给一列"和"我们没算"看起来一样。

    设备若自己给出了 ``ua_family``（pipeline 已清洗）就不覆盖——真机管道
    可能比这份正则更懂自家客户端。
    """
    for record in records:
        if str(_first(record, FIELD_ALIASES["ua_family"]) or "").strip():
            continue
        family = ua_probe.family_of(_first(record, FIELD_ALIASES["ua_raw"]))
        if family:
            record["ua_family"] = family
    return records


def _split_src_ip_port(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把 ``1.2.3.4:5678`` 拆成 ``src_ip`` + ``src_port``。

    必须拆：封禁主键要求单值 IP（规范 §3.3.1、集团标准 D5）。带端口的
    ``1.2.3.4:5678`` 会让同一个 IP 的每条日志变成不同候选——去重失效、Top 榜
    被端口拆散，真正下发封禁时 ``validate_ioc`` 直接拒，整条链路**静默失效**
    （页面不报错，只是永远封不掉）。设备已单列 ``src_port`` 时不覆盖，只补空缺。

    IPv6 不动：``[::1]:80`` 这类在设备日志里罕见，而猜错的代价（把地址截断）
    比漏拆大得多。
    """
    for record in records:
        if str(record.get("src_port") or "").strip():
            continue
        raw = _first(record, FIELD_ALIASES["ip"])
        if raw.count(":") != 1 or "." not in raw:
            continue
        host, port = raw.split(":", 1)
        if not port.isdigit() or not 0 < int(port) <= 65535:
            continue
        if ip_verdict.parse_ip(host) is None:
            continue
        record["src_ip"] = host
        record["src_port"] = port
    return records


def _optional_stats(records: list[dict[str, Any]],
                    stream: dict[str, Any]) -> tuple[list[str], dict[str, int]]:
    """复核字段的填充情况：每个字段在多少条记录里有值。

    与必填缺失率分开算：必填决定「这条流合不合格」，复核字段只回答
    「这个设备到底给不给这一列」——后者是查证结论，不该拉低健康度。
    """
    required = stream.get("required_fields") or []
    optional = [f for f in (stream.get("optional_fields") or []) if f not in required]
    present = {f: 0 for f in optional}
    for record in records:
        for f in optional:
            # 用别名取值而不是 record.get：三流设备各叫各的名字（response_status /
            # sc_status），字段映射只覆盖设备特有列，通用别名仍要在这里生效，
            # 否则「设备给了但列名不同」会被误报成「没给」。
            if str(_first(record, FIELD_ALIASES.get(f, (f,))) or "").strip():
                present[f] += 1
    return optional, present


def _field_census(records: list[dict[str, Any]], limit: int = 40) -> dict[str, int]:
    """样本里真实出现过哪些列、各出现在多少条里。

    在字段映射**之前**统计，所以给的是 Graylog 侧的原列名——这才是配置
    ``field_mapping`` 时需要的答案（``r_args`` 还是 ``uri_query``）。内部
    字段（``_stream`` 等）与空值不计，否则会冒出一堆 0 次列。
    """
    counts: dict[str, int] = {}
    for record in records:
        for key, value in record.items():
            if key.startswith("_") or value in (None, ""):
                continue
            counts[key] = counts.get(key, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return dict(ranked[:limit])


def _derive_ip_layers(records: list[dict[str, Any]], verdict_cfg=None) -> list[dict[str, Any]]:
    """派生三层 IP 契约字段，供展示 / 溯源 / 研判；**不改 src_ip 主判定**。

    - ``source_ip``（L3 三层头）：从 ``FIELD_ALIASES['ip_l3']`` 取原样地址。
      IPS / 黑名单流常只有它，这里独立保留一份，避免被 src_ip 归一吞掉。
    - ``xff_raw``：XFF 整条链原文（如 ``1.2.3.4, 5.6.7.8``）。
    - ``xff_ip``：XFF 链**最后一个**地址——真实客户端的常见位置，但可伪造，
      仅用于 waf_spoofed 一致性检测和详情页展示，不作为封禁主键。

    只在字段缺失时写入（不覆盖设备原生给出的同名契约字段）；三个字段都允许缺失，
    缺失时如实留空，由各环节的健康度统计呈现，不影响主判定。
    """
    for record in records:
        if not record.get("source_ip"):
            l3 = _first(record, FIELD_ALIASES["ip_l3"])
            if l3:
                record["source_ip"] = l3
        xff_raw = _first(record, ip_verdict.xff_aliases())
        if xff_raw:
            record.setdefault("xff_raw", xff_raw)
            last_hop = xff_raw.split(",")[-1].strip()
            if last_hop:
                record.setdefault("xff_ip", last_hop)
    # IP 真伪研判：只写研判字段，不改上面四个事实/契约字段，也不动 src_ip。
    # 判定永不抛异常，失败只在 record 上标 judge_error。
    ip_verdict.apply(records, verdict_cfg)
    return records


# 「试取」默认回看 30 分钟：比巡检窗口宽，用来区分「本轮恰好没消息」与「根本取不到」
PROBE_WINDOW_MINUTES = 30
PROBE_SAMPLE_FIELDS = ("timestamp", "ts", "source", "src_ip", "source_ip", "xff_ip",
                       "xff_raw", "src_port", "dst_ip", "dst_port", "username", "user_id",
                       "action", "outcome", "severity", "url", "query", "method",
                       "status_code", "content_type", "in_bytes", "out_bytes",
                       "ua_raw", "ua_family", "session_id", "auth_result", "direction",
                       "protocol", "rule_id", "device_id", "site_id",
                       "stream", "ip_verdict", "src_ip_source",
                       "src_ip_confidence", "spoof_reason",
                       # 域名：访问路径图、域名维度、跨域规则全指着它。样本表一直没列它，
                       # 只能在「服务端原始返回」里翻（还会被 1500 字符截断），
                       # 所以「值是 '-'」和「没回这列」在页面上分不清（2026-12-14 卡了一轮）。
                       # display_name 同理：姓名出问题时只能靠猜。
                       "dst_domain", "display_name")


def _raw_preview(payload: Any, limit: int = 1500) -> str:
    """返回体摘要：顶层键、列表长度、首两条元素。

    直接 dump 整个包会被字段表吃掉——Graylog 的 search 返回首项是 ``schema`` 数组，
    每个字段一条，1200 字符全花在上面，真正想看的 ``messages`` / ``total`` 被截掉。
    """
    if isinstance(payload, dict):
        brief: dict[str, Any] = {}
        for key, value in payload.items():
            if isinstance(value, list):
                brief[key] = {"count": len(value), "first": value[:2]}
            elif isinstance(value, dict):
                brief[key] = {"keys": list(value)[:12]}
            else:
                brief[key] = value
        try:
            return json.dumps(brief, ensure_ascii=False)[:limit]
        except (TypeError, ValueError):
            return str(brief)[:limit]
    if isinstance(payload, str):
        return payload[:limit]
    try:
        return json.dumps(payload, ensure_ascii=False)[:limit]
    except (TypeError, ValueError):
        return str(payload)[:limit]


def probe_stream(stream: dict[str, Any], *, cfg: PatrolConfig | None = None, db=None,
                 minutes: int = PROBE_WINDOW_MINUTES, limit: int = 20) -> dict[str, Any]:
    """对单个源跑一次真实取数，把「发了什么参数、服务端回了什么」原样带出来。

    数据源页显示「无数据」时最需要回答两件事：参数是不是按工具真实 schema 拼的、
    服务端到底回了什么。所以这里同时跑一次**不带流过滤**的对照组：对照组有数、
    带过滤没有，说明是过滤参数名或 stream id 的问题，而不是这条流断流。
    """
    cfg = cfg or load_config(db)
    verdict_cfg = ip_verdict.load_config(db=db)   # 试取也按页面配置判定，样本才真实
    end = utcnow()
    start = end - timedelta(minutes=max(1, minutes))
    out: dict[str, Any] = {
        "tool": cfg.tool,
        "stream": {"name": stream.get("name") or "", "stream_id": stream.get("stream_id") or "",
                   "query": stream.get("query") or "",
                   "field_mapping": dict(stream.get("field_mapping") or {})},
        "window": {"minutes": minutes,
                   "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "to": end.strftime("%Y-%m-%dT%H:%M:%SZ")},
        "schema": {}, "arguments": {}, "fetched": 0, "sample": [],
        "raw": "", "error": "", "control": {"arguments": {}, "fetched": 0, "error": ""},
    }
    try:
        client = build_client(cfg)
    except Exception as exc:  # 配置缺 URL/Token 时 build_client 可能抛
        out["error"] = f"构建 MCP 客户端失败：{exc}"[:300]
        return out

    schema = _tool_schema(client, cfg.tool)
    props = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(props, dict):
        out["schema"] = {
            "properties": {str(k): str((v or {}).get("type") or "") for k, v in props.items()},
            "required": [str(x) for x in (schema.get("required") or [])],
        }

    def _run(stream_id: str) -> tuple[list[dict[str, Any]], str, dict[str, Any], str,
                                      dict[str, int]]:
        probe = dict(stream)
        probe["stream_id"] = stream_id
        args = build_search_arguments(client, probe, start, end, limit, cfg=cfg, schema=schema)
        try:
            payload = parse_tool_result(client.call_tool(cfg.tool, args or {}))
        except McpError as exc:
            if not (args or {}).get("fields"):
                return [], "", args or {}, str(exc)[:300], {}
            args = build_search_arguments(client, probe, start, end, limit,
                                          cfg=cfg, schema=schema, with_fields=False)
            try:
                payload = parse_tool_result(client.call_tool(cfg.tool, args or {}))
            except McpError as retry_exc:
                return [], "", args or {}, str(retry_exc)[:300], {}
        raw_records = extract_records(payload)
        # 列名普查必须在映射之前：映射会把 Graylog 列名 pop 掉换成平台名，
        # 之后就再也看不出「设备原本把这列叫什么」了。
        census = _field_census(raw_records)
        records = _derive_ip_layers(_split_src_ip_port(
            _derive_ua_family(_apply_field_mapping(raw_records, stream))), verdict_cfg)
        return records, _raw_preview(payload), args or {}, "", census

    records, raw, args, error, census = _run(str(stream.get("stream_id") or ""))
    out.update({"fetched": len(records), "raw": raw, "error": error, "arguments": args,
                "fields_present": census})
    optional, optional_present = _optional_stats(records, stream)
    out["optional_fields"] = optional
    out["optional_present"] = optional_present
    out["sample"] = [
        {k: rec.get(k) for k in PROBE_SAMPLE_FIELDS if rec.get(k) not in (None, "")}
        for rec in records[:3]
    ]
    if not error:
        c_records, c_raw, c_args, c_error, _c_census = _run("")
        out["control"] = {"arguments": c_args, "fetched": len(c_records),
                          "error": c_error, "raw": c_raw}
    return out


def _fetch_stream(client: McpHttpClient, stream: dict[str, Any], start: datetime,
                  end: datetime, limit: int,
                  cfg: PatrolConfig | None = None,
                  verdict_cfg: "ip_verdict.IpVerdictConfig | None" = None,
                  ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    status: dict[str, Any] = {
        "name": stream["name"], "label": stream.get("label") or stream["name"],
        "stream_id": stream.get("stream_id", ""), "fetched": 0, "error": "",
        "skipped": "", "source_code": stream.get("source_code") or "",
        "schema_version": stream.get("schema_version") or "",
        "log_nature": stream.get("log_nature") or "alert",
    }
    if stream.get("enabled") is False:
        status["skipped"] = "数据源已禁用"
        return [], status
    if not stream.get("stream_id") and not stream.get("query"):
        status["skipped"] = "未配置 stream_id / query"
        return [], status
    cfg = cfg or load_config()
    schema = _tool_schema(client, cfg.tool)
    arguments = build_search_arguments(client, stream, start, end, limit, cfg=cfg, schema=schema)
    try:
        result = client.call_tool(cfg.tool, arguments)
    except McpError as exc:
        # 指定列被服务端拒（列名不在该流里、实现不认 fields 等）。三级降级：
        # ① 先只摘掉复核字段重试——拒绝多半来自设备没有那一列，不该因此把
        #    整份列过滤丢掉（丢了每轮要传回全部字段，既浪费又难排查）；
        # ② 仍失败再退回不指定列，少几列好过整批取不到；
        # ③ 都不行才是 error，让页面看见。
        if not (arguments or {}).get("fields"):
            status["error"] = str(exc)[:300]
            return [], status
        trimmed = dict(stream, optional_fields=[])
        retry_args = build_search_arguments(client, trimmed, start, end, limit,
                                            cfg=cfg, schema=schema)
        if retry_args and retry_args.get("fields"):
            logger.info("源 %s 指定列被拒，先去掉复核字段重试：%s", stream["name"], exc)
            try:
                result = client.call_tool(cfg.tool, retry_args)
                arguments = retry_args
                stream = trimmed
                status["optional_skipped"] = "服务端拒收复核字段，本轮未请求"
            except McpError:
                result = None
        else:
            result = None
        if result is None:
            logger.info("源 %s 指定 fields 仍被拒，改为不指定列重试：%s", stream["name"], exc)
            arguments = build_search_arguments(client, stream, start, end, limit,
                                               cfg=cfg, schema=schema, with_fields=False)
            try:
                result = client.call_tool(cfg.tool, arguments)
            except McpError as retry_exc:
                status["error"] = str(retry_exc)[:300]
                return [], status
    records = extract_records(parse_tool_result(result))
    _apply_field_mapping(records, stream)
    _derive_ua_family(records)
    _split_src_ip_port(records)
    # 判定必须用调用方的配置（页面数据库配置），不能在这里回退 .env——
    # 否则配了可信代理却判不出 verdict_client_ip，后续 display_ip 拿不到真实客户端。
    _derive_ip_layers(records, verdict_cfg)
    for record in records:
        record.setdefault("_stream", stream["name"])
    status["fetched"] = len(records)
    # 达到单轮上限说明后面的日志没读：全量访问日志（零信任）最容易打满，
    # 此时条数类判定只覆盖窗口的一部分，必须让页面看得见，而不是静默截断。
    status["truncated"] = bool(limit and len(records) >= limit)
    # 字段契约健康度：巡检顺手统计，前端「数据源」页直接读，不必再单独扫一遍日志
    required = stream.get("required_fields") or []
    missing: dict[str, int] = {}
    schema_ok = 0
    ts_fallback = 0
    for record in records:
        for field in required:
            value = record.get(field)
            if value is None or value == "":
                missing[field] = missing.get(field, 0) + 1
        if str(record.get("_schema_ok", "")).lower() == "true":
            schema_ok += 1
        if str(record.get("_ts_from_ingest", "")).lower() == "true":
            ts_fallback += 1
    status["required_fields"] = list(required)
    status["missing"] = missing
    status["missing_total"] = sum(missing.values())
    # 复核字段单独统计，**不进 missing_total**：它们本来就是「有则更好」，
    # 若与必填同分母，加一个设备没有的列就会把整条流判成 degraded，
    # 看起来像故障，实际是查证信息——健康度只该反映契约，不该反映探针。
    optional, optional_present = _optional_stats(records, stream)
    status["optional_fields"] = optional
    status["optional_present"] = optional_present
    status["schema_ok"] = schema_ok
    status["schema_bad"] = max(0, len(records) - schema_ok) if records else 0
    status["ts_fallback"] = ts_fallback
    return records, status


def _tool_schema(client: McpHttpClient, name: str) -> dict[str, Any]:
    """取工具 inputSchema；测试替身或旧客户端没有这个方法时返回空（走兜底参数）。"""
    getter = getattr(client, "tool_schema", None)
    if not callable(getter):
        return {}
    try:
        return getter(name) or {}
    except McpError as exc:
        logger.debug("读取 %s 的 schema 失败：%s", name, exc)
        return {}


# 流标题里出现这些关键词，就建议把它配成对应角色（只做提示，不自动改配置）
# 与三流覆盖共用一张表：这里多出来的只是"建议"用途，覆盖判定只认严格子集，
# 两处各写一份迟早会漂成两套口径。
STREAM_HINTS: dict[str, tuple[str, ...]] = SOURCE_HINTS


# GRN = Graylog Resource Name，流资源的形如 `grn:graylog:stream:<stream_id>`
_GRN_PREFIX = "grn:graylog:stream:"
_GRN_LIMIT = 50              # describe_resource 逐条补全的上限，防止流过多拖垮测试连接


def _stream_id_from_grn(grn: str) -> str:
    """从 `grn:graylog:stream:<id>` 里取 stream id；非流 GRN 返回空串。"""
    grn = str(grn or "").strip()
    return grn.rsplit(":", 1)[-1] if grn.startswith(_GRN_PREFIX) else ""


def _collect_stream_grns(payload: Any, _depth: int = 0) -> list[str]:
    """在任意嵌套结构里收集 ``grn:graylog:stream:...`` 字符串。

    ``list_resource(type=stream)`` 与部分 ``list_streams`` 包法返回的是 GRN
    列表而不是流对象，此时 id 只能从 GRN 里解析。
    """
    if payload is None or _depth > 4:
        return []
    if isinstance(payload, str):
        if payload.strip().startswith(_GRN_PREFIX):
            return [payload.strip()]
        try:
            return _collect_stream_grns(json.loads(payload), _depth + 1)
        except json.JSONDecodeError:
            return []
    if isinstance(payload, list):
        out: list[str] = []
        for item in payload:
            out.extend(_collect_stream_grns(item, _depth + 1))
        return out
    if isinstance(payload, dict):
        out = []
        for value in payload.values():
            out.extend(_collect_stream_grns(value, _depth + 1))
        return out
    return []


def _find_stream_list(payload: Any, _depth: int = 0) -> list[dict[str, Any]]:
    """在任意嵌套结构里找出「流清单」。

    ``extract_records`` 是按消息语义写的（认 messages/data/records…），不认
    ``streams`` 这个键，所以 ``{"data": {"streams": [...]}}`` 这类包法会漏。
    这里改成结构无关的找法：递归找「元素带 id/stream_id/grn 的 dict 列表」，
    以及「GRN 字符串列表」（真实 Graylog 的一种返回形态），怎么包都能捞出来。
    """
    if payload is None or _depth > 4:
        return []
    if isinstance(payload, str):
        try:
            return _find_stream_list(json.loads(payload), _depth + 1)
        except json.JSONDecodeError:
            return []
    if isinstance(payload, list):
        hits = [x for x in payload
                if isinstance(x, dict) and (x.get("id") or x.get("stream_id") or x.get("grn"))]
        grn_items = [{"grn": s} for s in payload
                     if isinstance(s, str) and _stream_id_from_grn(s)]
        if hits or grn_items:
            return hits + grn_items
        for item in payload:
            found = _find_stream_list(item, _depth + 1)
            if found:
                return found
        return []
    if isinstance(payload, dict):
        # 先看已知包法，再看自身是不是单个流对象
        for key in ("streams", "data", "result", "items", "records", "resources"):
            if key in payload:
                found = _find_stream_list(payload[key], _depth + 1)
                if found:
                    return found
        if payload.get("id") or payload.get("stream_id") or payload.get("grn"):
            return [payload]
    return []


def _describe_grns(client: McpHttpClient, grns: list[str]) -> list[dict[str, Any]]:
    """逐个 ``describe_resource(grn)`` 补全流定义；单条失败只影响该条。"""
    items: list[dict[str, Any]] = []
    for grn in grns[:_GRN_LIMIT]:
        entry: dict[str, Any] = {"grn": grn}
        try:
            desc = parse_tool_result(client.call_tool("describe_resource", {"grn": grn}))
            if isinstance(desc, dict):
                if desc.get("id"):
                    entry["id"] = str(desc["id"])
                entry["title"] = str(desc.get("title") or "")
                entry["description"] = str(desc.get("description") or "")
        except McpError as exc:
            logger.debug("describe_resource(%s) 失败：%s", grn, exc)
        items.append(entry)
    return items


def _discover_via_grn(client: McpHttpClient) -> list[dict[str, Any]]:
    """``list_streams`` 拿不到时的兜底：MCP 标准资源接口。

    ``list_resource(type=stream)`` 返回 GRN 列表（``grn:graylog:stream:<id>``），
    再逐个 ``describe_resource(grn)`` 补 title / description 等完整定义。
    上限 :data:`_GRN_LIMIT` 条；工具不存在（老版本服务端）或单条失败都只记日志。
    """
    try:
        payload = parse_tool_result(client.call_tool("list_resource", {"type": "stream"}))
    except McpError as exc:
        logger.warning("list_resource 拿流清单失败：%s", exc)
        return []
    grns = _collect_stream_grns(payload)
    if not grns:
        return []
    logger.info("list_streams 为空，经 list_resource 拿到 %d 条流 GRN", len(grns))
    return _describe_grns(client, grns)


def _snippet(payload: Any, limit: int = 600) -> str:
    """把返回压成一段单行片段，供页面排错（超长截断）。"""
    if payload is None:
        return ""
    if isinstance(payload, str):
        text = payload
    else:
        try:
            text = json.dumps(payload, ensure_ascii=False)
        except (TypeError, ValueError):
            text = str(payload)
    return " ".join(text.split())[:limit]


def _rest_streams_url(url: str) -> str:
    """从 MCP 地址派生 Graylog REST 流清单地址。

    ``https://graylog:9000/api/mcp`` → ``https://graylog:9000/api/streams``；
    未带 ``/api/mcp`` 后缀时直接在末尾拼 ``/api/streams``。
    """
    base = str(url or "").strip().rstrip("/")
    for suffix in ("/api/mcp", "/mcp"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base.rstrip("/") + "/api/streams"


def _discover_via_rest(cfg: PatrolConfig) -> tuple[list[dict[str, Any]], str]:
    """最后一级兜底：直接打 Graylog REST ``GET /api/streams``。

    MCP 的 ``list_streams`` / ``list_resource`` 都可能因版本、MCP 开关或权限拿不到
    清单，但 REST API 一直存在，且鉴权与 MCP 完全同一套（Basic ``<token>:token``）。
    返回 ``(流列表, 失败说明)``，成功时说明为空串。
    """
    url = _rest_streams_url(cfg.url)
    headers = {"Accept": "application/json"}
    headers.update(McpHttpClient(cfg.url, token=cfg.token,
                                 timeout=cfg.timeout, auth=cfg.auth).auth_headers())
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=cfg.timeout) as response:
            data = json.loads(response.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
        except Exception:      # 读错误体失败不影响主流程
            pass
        hint = "（需要 Streams:read 权限）" if exc.code in (401, 403) else ""
        return [], f"HTTP {exc.code} {url}{hint} {detail}".strip()
    except Exception as exc:   # 连接失败 / 证书 / 超时
        return [], f"{type(exc).__name__}: {exc} ({url})"
    items = data.get("streams") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return [], f"返回结构不认识：{_snippet(data, 200)}"
    return [x for x in items if isinstance(x, dict)], ""


def _build_streams(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把各种形态的流条目统一成 ``{id,title,description,suggested}``。"""
    streams: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        stream_id = str(item.get("id") or item.get("stream_id") or "").strip()
        if not stream_id:
            stream_id = _stream_id_from_grn(item.get("grn"))
        if not stream_id:
            continue
        title = str(item.get("title") or item.get("name") or stream_id).strip()
        lowered = title.lower()
        suggested = next(
            (role for role, words in STREAM_HINTS.items()
             if any(w in lowered for w in words)), ""
        )
        streams.append({
            "id": stream_id,
            "title": title,
            "description": str(item.get("description") or "")[:120],
            "suggested": suggested,
        })
    return streams


def discover_streams_detailed(client: McpHttpClient | None = None,
                              cfg: PatrolConfig | None = None,
                              db=None) -> dict[str, Any]:
    """拿流清单，并把每一级尝试的结果一并返回，供页面排错。

    四级尝试（前面有结果就不再往下走）：

    1. MCP ``list_streams``（工具名可配）——流对象 / GRN 列表都认；
    2. 拿到的是 GRN-only 清单 → 逐条 ``describe_resource`` 补 title；
    3. 仍为空 → MCP ``list_resource(type=stream)`` → 再 describe；
    4. 仍为空 → Graylog REST ``GET /api/streams``（**不依赖 MCP**）。

    返回 ``{"streams": [...], "attempts": [{step, ok, count, detail, raw}]}``。
    任何一级失败都只记日志 + 写进 attempts，不影响巡检主链路。
    """
    cfg = cfg or load_config(db)
    cli = client or build_client(cfg)
    attempts: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []

    # ① MCP list_streams
    try:
        payload = parse_tool_result(cli.call_tool(cfg.stream_tool, {}))
        found = _find_stream_list(payload) or extract_records(payload)
        attempts.append({"step": f"MCP {cfg.stream_tool}", "ok": bool(found),
                         "count": len(found), "detail": "", "raw": _snippet(payload)})
        items = found
    except McpError as exc:
        logger.warning("读取 Graylog 流清单失败（%s）：%s", cfg.stream_tool, exc)
        attempts.append({"step": f"MCP {cfg.stream_tool}", "ok": False,
                         "count": 0, "detail": str(exc), "raw": ""})

    # ② GRN-only 清单 → describe 补全
    if items and all(
        not (it.get("id") or it.get("stream_id") or it.get("title") or it.get("name"))
        for it in items if isinstance(it, dict)
    ):
        grns = [it["grn"] for it in items if isinstance(it, dict) and it.get("grn")]
        enriched = _describe_grns(cli, grns) if grns else []
        attempts.append({"step": f"MCP describe_resource × {len(grns)}", "ok": bool(enriched),
                         "count": len(enriched), "detail": "",
                         "raw": _snippet([{k: v for k, v in e.items() if k != "grn"} for e in enriched[:3]])})
        if enriched:
            items = enriched

    # ③ MCP 资源接口兜底
    if not items:
        try:
            payload = parse_tool_result(cli.call_tool("list_resource", {"type": "stream"}))
            grns = _collect_stream_grns(payload)
            enriched = _describe_grns(cli, grns) if grns else []
            attempts.append({"step": "MCP list_resource(type=stream)", "ok": bool(grns),
                             "count": len(grns), "detail": "", "raw": _snippet(payload)})
            if enriched:
                items = enriched
        except McpError as exc:
            attempts.append({"step": "MCP list_resource(type=stream)", "ok": False,
                             "count": 0, "detail": str(exc), "raw": ""})

    # ④ REST 兜底（不依赖 MCP）
    if not items:
        rest_items, err = _discover_via_rest(cfg)
        attempts.append({"step": "REST GET /api/streams", "ok": bool(rest_items),
                         "count": len(rest_items), "detail": err,
                         "raw": _snippet(rest_items[:3]) if rest_items else ""})
        items = rest_items

    return {"streams": _build_streams(items), "attempts": attempts}


def discover_streams(client: McpHttpClient | None = None,
                     cfg: PatrolConfig | None = None, db=None) -> list[dict[str, Any]]:
    """拿 Graylog 的流清单（只返回流列表，排错信息见 :func:`discover_streams_detailed`）。"""
    return discover_streams_detailed(client, cfg=cfg, db=db)["streams"]


def _status_payload(cfg: PatrolConfig, client: McpHttpClient,
                    with_streams: bool, db=None) -> dict[str, Any]:
    """用给定配置做一次连通性自检（页面「测试连接」与「保存前试连」共用）。"""
    try:
        info = client.describe()
    except McpError as exc:
        return {"configured": True, "error": str(exc), "url": mask_url(cfg.url),
                "transport": client.transport, "auth": cfg.auth}
    streams: list[dict[str, Any]] = []
    attempts: list[dict[str, Any]] = []
    if with_streams:
        detail = discover_streams_detailed(client, cfg=cfg, db=db)
        streams = detail["streams"]
        attempts = detail["attempts"]
    # 用发现的流反查配置：提示「配的 stream_id 在 Graylog 里不存在」
    known = {s["id"] for s in streams}
    current = [
        {
            "name": s["name"], "label": s["label"],
            "stream_id": s["stream_id"], "query": s["query"],
            "exists": (s["stream_id"] in known) if (streams and s["stream_id"]) else None,
        }
        for s in cfg.streams
    ]
    return {"configured": True, "error": "", **info, "streams": streams,
            "streams_attempts": attempts, "configured_streams": current, "source": cfg.source}


def mcp_status(db=None, with_streams: bool = True,
               cfg: PatrolConfig | None = None) -> dict[str, Any]:
    """页面「测试连接」：读已保存配置做自检，失败时把原因原样带回。"""
    cfg = cfg or load_config(db)
    if not cfg.configured:
        return {"configured": False, "error": "尚未配置 Graylog MCP 地址",
                "source": cfg.source}
    return _status_payload(cfg, build_client(cfg), with_streams, db)


def mcp_probe(draft: dict[str, Any], db=None) -> dict[str, Any]:
    """保存前试连：用「已保存配置 + 表单草稿」拼一个临时配置，不落库。

    这样用户可以先确认地址/token 对不对，再决定要不要保存，避免"存错了还得回滚"。
    """
    cfg = load_config(db)
    if draft.get("mcp_url"):
        cfg.url = str(draft["mcp_url"]).strip()
    if draft.get("mcp_token"):
        cfg.token = str(draft["mcp_token"]).strip()
    if draft.get("mcp_auth"):
        cfg.auth = str(draft["mcp_auth"]).strip().lower()
    if draft.get("mcp_tool"):
        cfg.tool = str(draft["mcp_tool"]).strip()
    if draft.get("mcp_stream_tool"):
        cfg.stream_tool = str(draft["mcp_stream_tool"]).strip()
    if draft.get("streams"):
        cfg.streams = patrol_settings.normalize_streams(draft["streams"])
    if not cfg.url:
        return {"configured": False, "error": "请先填写 MCP 地址"}
    return _status_payload(cfg, build_client(cfg), True, db)


def _notify_run(db: Session, run: PatrolRun, candidates: list[Candidate],
                cfg: PatrolConfig, start: datetime, end: datetime) -> dict[str, Any]:
    """写一条巡检告警 + 推飞书卡片；失败只进返回值，绝不改 run 状态。

    为什么只写一条汇总告警，而不是每个 IP 一条：巡检是周期任务，5 分钟一轮，
    按 IP 写会在告警页里堆成流；一张卡片 + 一条告警把「本轮哪些 IP 要处置、
    凭哪条规则、证据是什么」一次讲完，需要细看时点进巡检页。
    """
    max_items = int(cfg.notify.get("max_items") or 10)
    min_would = int(cfg.notify.get("min_would_block") or 0)
    items = patrol_notify.candidates_payload(candidates, max_items)
    would_block = sum(1 for c in candidates if c.decision == "would_block")
    if not items:
        return {"enabled": True, "written": False, "sent": False,
                "skipped": "本轮无待处置 IP"}
    if would_block < min_would:
        return {"enabled": True, "written": False, "sent": False,
                "skipped": f"待处置 {would_block} 个 < 阈值 {min_would}"}
    top_severity = max((int(i["severity"] or 0) for i in items), default=0)
    alert_id = f"patrol-{run.id}"
    payload = patrol_notify.alert_payload(run.id, items, would_block, start, end)
    db.add(AlertEvent(
        alert_id=alert_id,
        source_system="patrol",
        title=patrol_notify.title_of(items)[:255],
        severity=str(top_severity),
        risk_level=patrol_notify.risk_level(top_severity),
        src_ips=[i["ip"] for i in items],
        # 刻意留空：告警链路不得再对这批发一次封禁（巡检已经过闸门判定）
        ioc_candidates=[],
        raw_payload=json.dumps(payload, ensure_ascii=False),
        status="processed",
        dedupe_key=alert_id,
        process_msg="日志巡检产出：处置走巡检链路，不触发二次封禁",
    ))
    info: dict[str, Any] = {"enabled": True, "alert_id": alert_id, "written": True,
                            "items": len(items), "would_block": would_block,
                            "sent": False}
    url = str(cfg.notify.get("feishu_url") or "").strip()
    if not url:
        info["skipped_push"] = "未配置飞书 Webhook（告警已写入告警页）"
        return info
    card = patrol_notify.build_card(items, would_block, run.id, start, end)
    ok, detail = patrol_notify.send_feishu(url, card)
    info["sent"] = ok
    info["error"] = "" if ok else detail
    return info


TRACE_MAX_STEPS = 200     # 单轮流水上限：正常 30~40 步，异常刷屏时保留尾部


class PatrolTrace:
    """巡检执行流水：第几步、做了什么、扫/取了多少。

    为什么要落库而不是只写 logger：logger 里的东西运营看不到、也留不下来。
    页面上只有一个「候选 8」时，没人回答得了「19 条规则跑没跑」「URL 规则扫了
    几条」——「候选 0」到底是日志干净还是压根没扫到，全靠这条流水解释。
    """
    __slots__ = ("started", "steps")

    def __init__(self, started: float) -> None:
        self.started = started
        self.steps: list[dict[str, Any]] = []

    def add(self, msg: str, *, phase: str = "stage", level: str = "info",
            **extra: Any) -> None:
        item: dict[str, Any] = {
            "i": len(self.steps) + 1,
            "ms": int((time.monotonic() - self.started) * 1000),
            "phase": phase, "level": level, "msg": msg[:400],
        }
        if extra:
            item.update(extra)
        self.steps.append(item)
        # 刷屏保护：留下最近的一段，早期步骤对排查已经没意义（结尾有汇总）
        if len(self.steps) > TRACE_MAX_STEPS:
            del self.steps[: len(self.steps) - TRACE_MAX_STEPS]


def _flush_trace(db: Session, run: PatrolRun, trace: PatrolTrace) -> None:
    """把流水写回 run 并提交，让页面在巡检**过程中**就能看到进度。

    必须 commit 而不是 flush：页面轮询走的是另一个 session，flush 的内容在
    别人事务里不可见，进度就永远是空的。一轮只多十几次写，相对取数可忽略。
    """
    if run.id is None:
        return
    # 必须复制成新 list：直接 run.steps = trace.steps 是同一个对象，
    # SQLAlchemy 判定「没变」而不落库——进度会一直停在第一条。
    run.steps = list(trace.steps)
    try:
        db.commit()
    except Exception as exc:          # 流水写失败绝不能拖死判定
        logger.warning("巡检流水写入失败（不影响判定）：%s", exc)
        try:
            db.rollback()
        except Exception:
            pass


def _run_patrol(db: Session, *, trigger: str = "cron", created_by: str = "system",
                now: datetime | None = None, client: McpHttpClient | None = None,
                cfg: PatrolConfig | None = None) -> PatrolRun:
    """执行一轮只读巡检并落库；任何异常都转成 run.status，不向上抛。"""
    started = time.monotonic()
    trace = PatrolTrace(started)
    now = now or utcnow()
    cfg = cfg or load_config(db)
    # 一轮只加载一次判定配置：取数时判定的字段和后面聚合用的口径必须一致
    verdict_cfg = ip_verdict.load_config(db=db)
    mode = cfg.mode
    start, end, agg_start, gap_seconds = _window(db, now, cfg)

    run = PatrolRun(
        # 一开始就置 running：页面轮询能立刻看到「正在跑、跑到哪一步」，
        # 结束再改 ok/degraded/failed。历史实现只有终态，过程中完全不可见。
        trigger=trigger, mode=mode, status="running",
        window_start=start, window_end=end, created_by=created_by,
    )
    thr = cfg.thresholds or {}
    shape_parts = []
    for key in ("ips_observed", "waf_observed"):
        val = thr.get(key) or {}
        tag = "IPS" if key == "ips_observed" else "WAF"
        if not _rule_enabled(key, thr):
            shape_parts.append(f"{tag} 已停用")
        elif key == "ips_observed":
            shape_parts.append(f"{tag} {val.get('targets', 0)}/{val.get('ports', 0)}/"
                               f"{val.get('domains', 0)}/{val.get('hits', 0)}")
        else:
            shape_parts.append(f"{tag} {val.get('targets', 0)}/{val.get('ports', 0)}/"
                               f"{val.get('domains', 0)}/{val.get('urls', 0)}(URL)")
    thr_text = " · ".join(shape_parts)
    trace.add(f"开始巡检（{'手动' if trigger == 'manual' else '定时'}"
              f"{' · ' + created_by if created_by else ''}）：窗口 "
              f"{start:%m-%d %H:%M} → {end:%H:%M}（UTC），回看重叠 {cfg.overlap}s",
              phase="start")
    overrides = " · ".join(
        f"{s['name']} {int(s.get('max_records') or 0):,}"
        for s in cfg.streams if int(s.get("max_records") or 0) > 0)
    trace.add(f"配置：{len(cfg.streams)} 个数据源 · 模式 {mode} · 单轮上限 "
              f"{cfg.max_records} 条" + (f"（{overrides}）" if overrides else "")
              + (f" · 阈值 {thr_text}" if thr_text else ""),
              phase="config")
    disabled_rules = [
        key for key in [*RULES, *ACCOUNT_RULES]
        if not _rule_enabled(key, cfg.thresholds)
    ]
    if disabled_rules:
        names = "、".join((RULES.get(key) or ACCOUNT_RULES.get(key))[0]
                          for key in disabled_rules)
        trace.add(f"已停用规则 {len(disabled_rules)} 条：{names}",
                  phase="config", level="warn")

    # 未配置 MCP 时不报错、不刷屏：记一条 skipped，页面能看出"还没接上"
    if not cfg.configured:
        run.status = "skipped"
        run.error = "尚未配置 Graylog MCP 地址（日志巡检 → MCP 配置）"
        trace.add("跳过：尚未配置 Graylog MCP 地址，未读取任何日志",
                  phase="skip", level="warn")
        run.summary = {
            "note": "P0 dry-run：未配置 MCP，未读取任何日志",
            "streams": [], "rules": [], "decisions": {},
            "account_rules": [], "accounts": [], "account_total": 0,
            "rule_scan": [], "scan": empty_scan_stat(),
        }
        run.duration_ms = int((time.monotonic() - started) * 1000)
        run.steps = list(trace.steps)
        db.add(run)
        db.commit()
        return run

    # run_id 只用于异常兜底：失败时要把「停在哪一步」写回同一条记录
    run_id: int | None = None
    try:
        # 先落一条 running 拿到 id：页面在巡检过程中就能轮询到流水逐条出现。
        # 这是本轮唯一一次「为看进度而提前提交」，失败也保留——正是执行日志的意义。
        db.add(run)
        db.commit()
        run_id = run.id

        client = client or build_client(cfg)
        records: list[dict[str, Any]] = []
        stream_status: list[dict[str, Any]] = []
        configured = 0
        for stream in cfg.streams:
            label = stream.get("label") or stream["name"]
            limit = _stream_limit(stream, cfg)
            if stream.get("enabled") is False:
                items, status = _fetch_stream(client, stream, start, end, limit, cfg,
                                              verdict_cfg=verdict_cfg)
                stream_status.append(status)
                trace.add(f"数据源 {label}：跳过（{status.get('skipped') or '已禁用'}）",
                          phase="fetch", level="warn", stream=stream["name"], fetched=0)
                _flush_trace(db, run, trace)
                continue
            if stream.get("stream_id") or stream.get("query"):
                configured += 1
            began = time.monotonic()
            items, status = _fetch_stream(client, stream, start, end, limit, cfg,
                                          verdict_cfg=verdict_cfg)
            cost = int((time.monotonic() - began) * 1000)
            records.extend(items)
            stream_status.append(status)
            if status.get("error"):
                trace.add(f"数据源 {label}：取数失败 · {status['error']}", phase="fetch",
                          level="error", stream=stream["name"], fetched=0, cost_ms=cost)
            else:
                tail = "（达到单轮上限，窗口内后续日志未读）" if status.get("truncated") else ""
                trace.add(f"数据源 {label}：取回 {status.get('fetched', 0):,} 条 · "
                          f"{cost} ms{tail}", phase="fetch", stream=stream["name"],
                          fetched=int(status.get("fetched", 0) or 0), cost_ms=cost)
            _flush_trace(db, run, trace)
        raw_fetched = len(records)
        # 取数回看了 60 秒重叠段，统计只认新增区间：否则每轮重复计入，
        # 24h 累计虚增 20%，阈值实际被拉低，容易误封。
        records, clipped = _clip_to_new(records, agg_start, end)
        if clipped:
            trace.add(f"区间裁剪：{raw_fetched:,} → {len(records):,} 条（{clipped:,} 条落在"
                      f"上一轮重叠段，不重复计入）", phase="clip", level="warn",
                      fetched=len(records), clipped=clipped)
        else:
            trace.add(f"区间裁剪：{len(records):,} 条全部落在新增区间", phase="clip",
                      fetched=len(records))
        _flush_trace(db, run, trace)
        if raw_fetched and not records:
            # 取到了日志却全被裁掉：要么本轮确实没有新事件（重叠段有旧日志），
            # 要么设备时钟漂移导致时间戳整体偏早。后者会让巡检静默失效，必须留痕。
            logger.warning(
                "本轮 %s 条日志全部落在取数重叠段之前（agg_start=%s），未参与判定；"
                "若持续出现请检查设备时钟与 Graylog 时间字段", raw_fetched, agg_start,
            )

        errors = [s for s in stream_status if s.get("error")]
        # 值映射与白名单按流配置下发：厂商数字枚举在这里翻译成标准词表，
        # 监控探针等可信地址在这里排除。
        action_maps = {s["name"]: (s.get("value_mapping") or {})
                       for s in cfg.streams if s.get("value_mapping")}
        ip_whitelist = {ip.strip() for s in cfg.streams
                        for ip in (s.get("ip_whitelist") or []) if ip.strip()}
        proxy_stats: dict[str, Any] = {"count": 0, "ips": {}}
        natures = {str(s["name"]).upper(): str(s.get("log_nature") or "alert")
                   for s in cfg.streams}
        ledger: dict[str, dict[str, Any]] = {}
        # 「有告警但没拦」两条规则的诊断：本轮看到多少条、多少源达标、谁没达标。
        # 没有这个数字，口径收紧之后页面只会显示「候选 0」，人分不清是「真没攻击」
        # 还是「阈值定高了」——调参全靠猜。
        shape_diag: dict[str, Any] = {}
        scan = empty_scan_stat()
        # 口径自证：扫描量的分母必须写在页面上——「只扫了 3 条」到底是窗口短、
        # 流被打断，还是设备本来就没几条，全靠这三个数字区分。
        # 用统计区间（agg_start→end）而不是取数区间：条数已经裁过重叠段，
        # 拿 6 分钟去解释 5 分钟的量，等于又造了一个对不上的数。
        scan["window_seconds"] = max(0, int((end - agg_start).total_seconds()))
        scan["per_stream_limit"] = int(cfg.max_records or 0)
        # 覆盖了全局上限的流单列出来：页面那块「每流上限 2,000 条」如果只说全局值，
        # 零信任实际按 6,000 拉的时候，人会拿错分母去算「为什么只判了 2,000 条」。
        scan["stream_limits"] = {s["name"]: _stream_limit(s, cfg) for s in cfg.streams
                                 if int(s.get("max_records") or 0) > 0}
        scan["streams_truncated"] = [s["name"] for s in stream_status if s.get("truncated")]
        trace.add(f"开始规则判定：{len(RULES)} 条 IP 规则 + {len(ACCOUNT_RULES)} 条账号规则，"
                  f"送入 {len(records):,} 条日志", phase="judge", scanned=len(records))
        _flush_trace(db, run, trace)
        candidates, ignored_non_public = build_candidates(
            records, end, action_maps=action_maps, ip_whitelist=ip_whitelist,
            verdict_cfg=verdict_cfg, proxy_stats=proxy_stats, stream_nature=natures,
            ledger=ledger, thresholds=cfg.thresholds, shape_diag=shape_diag, scan=scan,
            preauth_streams=_preauth_stream_names(cfg.streams))
        # 访问类日志按账号研判（只提示，不产生 IP 封禁）
        account_findings, account_stats = build_account_findings(
            records, end, natures, thresholds=cfg.thresholds)
        access_streams = sorted(name for name, nature in natures.items() if nature == "access")
        alert_streams = sorted(name for name, nature in natures.items() if nature != "access")

        # 先把 run 落下来拿 id，再写本轮留痕快照——跨窗聚合要把本轮算进去，
        # 所以顺序必须是「落快照 → 聚合 → 补建候选 → 过闸门」。
        db.add(run)
        db.flush()
        for ip, info in ledger.items():
            db.add(PatrolIpRound(
                run_id=run.id, ip_value=ip, agg_start=agg_start, agg_end=end,
                hits=info["hits"], waf_rejects=info["waf_rejects"],
                brute_logins=info["brute_logins"],
                streams=",".join(info["streams"]) or None,
                severity=info["severity"],
                first_seen=info["first_seen"], last_seen=info["last_seen"],
            ))
        db.flush()
        # 跨窗判定：给本轮候选补 1h/24h 统计，并把「单窗看不见、但跨窗达标」的
        # 慢速 IP 补建成候选。补建发生在闸门之前，所以它们同样要过白名单/已封。
        candidates, added_by_history = apply_history(db, candidates, now,
                                                      thresholds=cfg.thresholds)
        # 规则级白名单：某 IP 在某条规则下加白（历史候选行「加白」），该规则不再
        # 对它产出候选；同一 IP 命中的其它规则照常判定。放在跨窗补建之后，慢速
        # 规则同样受约束。
        rule_whitelist = load_rule_whitelist(db)
        if rule_whitelist:
            before_candidates = len(candidates)
            before_rules = sum(len(c.rule_counts) for c in candidates)
            candidates = apply_rule_whitelist(candidates, rule_whitelist)
            removed_rules = before_rules - sum(len(c.rule_counts) for c in candidates)
            if removed_rules:
                trace.add(
                    f"规则白名单：剔除 {removed_rules} 条已加白规则命中；"
                    f"候选 {before_candidates} → {len(candidates)}"
                    f"（仅豁免对应规则，其它规则仍判定）",
                    phase="judge",
                )
        # 阈值挂在候选上：规则说明（页面/告警/飞书/落库）四处都要用**生效值**，
        # 逐处传参总会漏一个，漏了就会在告警里写出与页面不一致的门槛数字。
        for candidate in candidates:
            candidate.thresholds = cfg.thresholds
        apply_gates(db, candidates, now, cfg)
        decisions: dict[str, int] = {}
        rule_hits: dict[str, int] = {}
        for candidate in candidates:
            decisions[candidate.decision] = decisions.get(candidate.decision, 0) + 1
            for key in candidate.rule_counts:
                rule_hits[key] = rule_hits.get(key, 0) + 1
        account_rule_hits: dict[str, int] = {}
        for finding in account_findings:
            for key in finding.rule_counts:
                account_rule_hits[key] = account_rule_hits.get(key, 0) + 1
        ledger_ips = len(ledger)
        skipped_total = sum(scan["skipped"].values())
        scan_rows = rule_scan_rows(scan, ledger_ips, rule_hits, account_rule_hits,
                                   thresholds=cfg.thresholds)
        window_min = round(scan["window_seconds"] / 60, 1)
        trace.add(f"判定完成：{len(candidates)} 个候选 IP / {len(account_findings)} 个异常账号；"
                  f"窗口 {window_min} 分钟 · 告警类 {scan['alert']:,} 条 · "
                  f"访问类 {scan['access']:,} 条 · 带 URL（告警/访问）"
                  f"{scan['with_url_alert']:,}/{scan['with_url']:,} 条 · "
                  f"跳过 {skipped_total:,} 条", phase="judge")
        # 自检：本轮「扫到了但条数不够门槛」的规则逐条报出来。命中 0 有三种原因
        # （没扫到 / 原料不足 / 日志真的干净），只有第三种才算「功能正常且无攻击」。
        # 不报这一行，前两种会被当成第三种，验证就失去意义。
        # 「带 URL 的告警日志」为 0 有两种完全不同的原因，必须当场分开：
        # ① 告警流没量；② 带 URL 的记录全在访问类（零信任全量日志），而 URL 规则
        # 按设计只吃告警类。不显式说出来，页面就只剩一串「未扫到」，人只能猜
        # 「是不是 url 字段配错了」（2026-12-14 现场）。
        if scan["with_url_alert"] == 0 and scan["with_url"] > 0:
            trace.add("口径自检：带 URL 的记录全部来自访问类"
                      f"（{scan['with_url']:,} 条），形状/载荷类 URL 规则只吃告警类"
                      "（NemesIIS 单条利用规则例外，它同时扫访问类）→ "
                      "告警类 0 条带 URL。要么告警流本轮没量，要么它的 url 映射"
                      "没指到设备真列（如 WAF 的 r_url）",
                      phase="judge", level="warn")
        # 凭据盗用规则的「命中 0」同样要能自证：拦截日志有量、凭据列却一条都没
        # 取到，说明数据源没请求那几列（老配置的复核字段清单里没有它们），
        # 不是「没人盗凭据」。不报这一行，页面只会显示「未扫到」，人无从下手。
        if scan["blocked_alert"] and not scan["with_credential"]:
            trace.add(f"口径自检：已拦截告警 {scan['blocked_alert']:,} 条，但一条都没取到凭据列"
                      "（authorization / cookie / headers / token）——凭据盗用规则无从判起。"
                      "去数据源页把这四列加进复核字段（或点「填入推荐值」）；设备列名不同"
                      "（如 http_cookie / request_header）就在字段映射里指过来",
                      phase="judge", level="warn")
        if scan.get("credential_excluded"):
            trace.add(f"排除条件过滤 {scan['credential_excluded']:,} 条已拦截告警（不计入凭据盗用）；"
                      "其它规则与扫描量口径不受影响", phase="judge")
        if scan["skipped"]["proxy"] and scan["skipped"]["proxy"] >= max(1, scan["alert"]):
            trace.add(f"口径自检：{scan['skipped']['proxy']:,} 条记录的源 IP 落在私网/保留段"
                      "且未还原真实客户端（可信代理网段未配，或设备侧 XFF 缺失），"
                      "已整条跳过、不入任何判定——告警类因此会几乎无量",
                      phase="judge", level="warn")
        starved = [r for r in scan_rows if r["short"]]
        if starved:
            detail = "；".join(f"{r['name']} {r['scanned']:,} {r['unit']}（{r['floor_text']}）"
                              for r in starved[:6])
            trace.add(f"口径自检：{len(starved)} 条规则本轮原料未达门槛，命中 0 属预期，"
                      f"不代表日志干净 · {detail}"
                      + ("…" if len(starved) > 6 else ""), phase="judge", level="warn")
        if scan["streams_truncated"]:
            trace.add(f"口径自检：{', '.join(scan['streams_truncated'])} 打满单轮上限 "
                      f"{scan['per_stream_limit']:,} 条，条数类判定只覆盖窗口的一部分",
                      phase="judge", level="warn")
        if skipped_total:
            # 跳过原因必须写清楚：全是白名单/内网刷屏，和「设备没数据」看起来一样空
            detail = " / ".join(f"{label} {value:,}" for label, value in (
                ("无源 IP", scan["skipped"]["no_ip"]),
                ("私网代理", scan["skipped"]["proxy"]),
                ("非公网地址", scan["skipped"]["non_public"]),
                ("白名单", scan["skipped"]["whitelist"]),
            ) if value)
            trace.add(f"跳过 {skipped_total:,} 条：{detail}", phase="judge", level="warn")
        for key, count in sorted(rule_hits.items(), key=lambda kv: -kv[1]):
            if key in RULES:
                trace.add(f"命中 {RULES[key][0]}：{count} 个 IP", phase="rule", level="warn")
        for key, count in sorted(account_rule_hits.items(), key=lambda kv: -kv[1]):
            if key in ACCOUNT_RULES:
                trace.add(f"命中 {ACCOUNT_RULES[key][0]}：{count} 个账号", phase="rule", level="warn")
        gate_parts = [f"可封 {decisions.get('would_block', 0)}"]
        for key, label in (("skipped_whitelist", "白名单"), ("skipped_existing", "已封"),
                           ("ban_ineffective", "已封仍命中"), ("duplicate", "重复")):
            if decisions.get(key):
                gate_parts.append(f"{label} {decisions[key]}")
        trace.add("闸门：" + " · ".join(gate_parts), phase="gate")

        run.fetched = len(records)
        run.candidate_count = len(candidates)
        run.would_block = decisions.get("would_block", 0)
        run.blocked = 0  # P0 恒定：绝不产生封禁
        if not configured:
            run.status = "skipped"
            run.error = "所有日志源均未配置 stream_id / query"
        elif len(errors) == configured:
            run.status = "failed"
            run.error = "；".join(f"{e['name']}: {e['error']}" for e in errors)[:1000]
        elif errors:
            run.status = "degraded"
            run.error = "；".join(f"{e['name']}: {e['error']}" for e in errors)[:1000]
        else:
            # 初始是 running（为了让页面能看到进度），正常结束必须显式改回 ok，
            # 否则一轮跑完页面还一直显示「进行中」，轮询永远不收敛。
            run.status = "ok"

        # 覆盖度：单流失败与 6h 截断都会造成「没巡检到」的区间，必须让页面看得见。
        # 之前这些区间是静默跳过的——页面上两轮之间看起来连续，实际有洞。
        missed_streams = [
            {"name": e["name"], "from": start.isoformat() + "Z",
             "to": end.isoformat() + "Z", "error": e["error"]}
            for e in errors
        ]
        coverage = {
            "status": "partial" if (gap_seconds > 0 or missed_streams) else "full",
            "gap_seconds": gap_seconds,
            "gap_from": (end - timedelta(seconds=gap_seconds)).isoformat() + "Z" if gap_seconds else None,
            "gap_to": end.isoformat() + "Z" if gap_seconds else None,
            "missed_streams": missed_streams,
            "note": ("有区间未被巡检：缺口来自 6 小时回看上限或单流失败，"
                     "这些时段的日志不会被判定，也不会进入跨窗累计"),
        }

        # 通知：写告警 + 推飞书。放在 summary 之前算，页面才能显示「这轮发没发出去」；
        # 失败不改 run.status——判定结果已经落库，通知只是出口。
        notify_info: dict[str, Any] = {"enabled": False}
        trace.add("通知：未启用" if not cfg.notify.get("enabled") else "通知：已启用，准备推送",
                  phase="notify")
        if cfg.notify.get("enabled"):
            try:
                notify_info = _notify_run(db, run, candidates, cfg, start, end)
            except Exception as exc:          # 通知绝不把一轮巡检变成失败
                logger.warning("巡检通知生成失败（不影响判定）：%s", exc)
                notify_info = {"enabled": True, "written": False, "sent": False,
                               "error": f"通知生成失败：{exc}"[:200]}

        run.summary = {
            "note": ("P0 只读巡检：不创建 IOC、不下发封禁。告警类日志（IPS/WAF/态感）"
                     "按 IP 计频次判封禁；访问类日志（零信任等全量访问）按账号研判，"
                     "只提示、不封 IP"),
            "configured_mode": mode,
            "window": {
                "start": start.isoformat() + "Z",
                "end": end.isoformat() + "Z",
                "agg_start": agg_start.isoformat() + "Z",
                "overlap_seconds": cfg.overlap,
                "raw_fetched": raw_fetched,
                "clipped": clipped,
            },
            "coverage": coverage,
            # 跨窗：本轮留痕量 + 由 24h 累计补建的慢速候选数
            "history": {
                "window_hours": HISTORY_24H,
                "ledger_ips": len(ledger),
                "candidates_added": added_by_history,
                "rules": [
                    {"key": key, "name": RULES[key][0], "count": count}
                    for key, count in sorted(
                        ((k, n) for k, n in rule_hits.items()
                         if k in ("slow_scan", "slow_bruteforce", "persistent_source")),
                        key=lambda kv: -kv[1])
                ],
            },
            "streams": stream_status,
            # 两类日志的分流口径：候选数与账号数分开计，避免混在一起读
            "nature_split": {
                "alert": {"streams": alert_streams,
                          "records": len(records) - int(account_stats["records"]),
                          "candidates": len(candidates)},
                "access": {"streams": access_streams, "records": account_stats["records"],
                           "accounts": account_stats["accounts"],
                           "anonymous_records": account_stats["anonymous_records"],
                           "findings": account_stats["findings"]},
            },
            "ignored_non_public": ignored_non_public,
            # 执行日志：规则的「扫了多少 / 命中几个」+ 本轮扫描量（含跳过原因）。
            # 与 steps 配合，回答「候选 0 是没攻击，还是压根没扫到」。
            "scan": scan,
            "rule_scan": scan_rows,
            "disabled_rules": [
                {"key": key, "name": (RULES.get(key) or ACCOUNT_RULES.get(key))[0]}
                for key in disabled_rules
            ],
            # 形状规则（IPS 未阻断 / WAF 放行）的诊断：候选为 0 时人能分清
            # 「没攻击」还是「没达标」，页面据此提示，也方便按现场数据调阈值
            "shape_observe": shape_diag,
            # 未配可信代理网段时无法还原的私网代理源：单列，不进 top_ips
            "proxy_unresolved": {
                "count": proxy_stats["count"],
                "top_ips": [
                    {"ip": ip, "hits": n}
                    for ip, n in sorted(proxy_stats["ips"].items(), key=lambda kv: -kv[1])[:10]
                ],
            },
            "rules": [
                {"key": key, "name": RULES[key][0], "count": count}
                for key, count in sorted(rule_hits.items(), key=lambda kv: -kv[1]) if key in RULES
            ],
            # 账号维度：主体是账号，处置在账号侧，不进 IP 封禁候选
            "account_rules": [
                {"key": key, "name": ACCOUNT_RULES[key][0], "count": count}
                for key, count in sorted(account_rule_hits.items(), key=lambda kv: -kv[1])
                if key in ACCOUNT_RULES
            ],
            "accounts": [f.to_payload(cfg.thresholds) for f in account_findings[:20]],
            "account_total": len(account_findings),
            "decisions": decisions,
            # 已封仍命中：不是"要不要封"，而是"封了没挡住"，单列供排查设备/规则
            "ineffective": [_ineffective_payload(c) for c in sorted(
                (c for c in candidates if c.decision == "ban_ineffective"),
                key=lambda c: (-(c.after_ban_hits if c.after_ban_hits is not None
                                 else c.hits), -c.severity),
            )[:10]],
            "top_ips": [
                {
                    "ip": c.ip, "hits": c.hits, "severity": c.severity,
                    "streams": sorted(c.streams), "rules": c.rules_payload(),
                    "decision": c.decision, "samples": c.samples,
                    "evidence": c.evidence,
                    "history": c.history_payload(),
                    # window = 本轮单窗就命中；history = 单窗没达标、由跨窗累计补建
                    "source": "history" if c.from_history else "window",
                }
                for c in candidates[:10]
            ],
            "mcp": {
                "tool": cfg.tool, "url": mask_url(cfg.url),
                "auth": cfg.auth, "config_source": cfg.source, "enabled": cfg.enabled,
            },
            "notify": notify_info,
        }

        db.flush()  # run 已在上文 add + flush（拿 id 写留痕），这里只把 summary 一起落下去
        for candidate in candidates:
            db.add(PatrolCandidate(
                run_id=run.id,
                ip_value=candidate.ip,
                streams=",".join(sorted(candidate.streams)) or None,
                hits=candidate.hits,
                severity=candidate.severity,
                rules=candidate.rules_payload(),
                samples=candidate.samples or None,
                evidence=candidate.evidence or None,
                credential_samples=candidate.credential_samples or None,
                decision=candidate.decision,
                decision_reason=candidate.decision_reason[:255] if candidate.decision_reason else None,
                first_seen=candidate.first_seen,
                last_seen=candidate.last_seen,
                banned_at=candidate.banned_at,
                banned_source=(candidate.banned_source or None) if candidate.banned_source else None,
                after_ban_hits=candidate.after_ban_hits,
                after_ban_first_seen=candidate.after_ban_first_seen,
                after_ban_last_seen=candidate.after_ban_last_seen,
                history=candidate.history_payload() or None,
            ))
        run.duration_ms = int((time.monotonic() - started) * 1000)
        trace.add(f"完成：拉取 {run.fetched:,} 条 · 候选 {run.candidate_count} 个 · "
                  f"可封 {run.would_block} 个 · 耗时 {run.duration_ms} ms · "
                  f"status={run.status}", phase="done",
                  level="info" if run.status in {"ok", "running"} else "warn")
        run.steps = list(trace.steps)
        db.commit()

        logger.info(
            "日志巡检完成：status=%s fetched=%s candidates=%s would_block=%s duration=%sms",
            run.status, run.fetched, run.candidate_count, run.would_block, run.duration_ms,
        )
        # AI 异常研判（L2）：有候选/账号异常才调用，失败不影响巡检结果。
        if patrol_ai.run_should_analyze(run):
            try:
                run.ai_analysis = patrol_ai.analyze_run(db, run, trigger=trigger)
                db.commit()
            except Exception as exc:  # noqa: BLE001 - AI 判探不能反噬巡检
                logger.warning("日志巡检 AI 研判失败（不影响巡检结果）：%s", exc)
                try:
                    db.rollback()
                except Exception:
                    pass
        # 凭据盗用专属 AI 复核：开关开启且本轮有带报文样本的凭据候选才调用。
        # 只标注结论（real_attack/false_positive/uncertain），不改候选与封禁判定。
        if patrol_credential_ai.should_review(db, run):
            try:
                run.credential_ai = patrol_credential_ai.review_run(db, run, trigger=trigger)
                db.commit()
            except Exception as exc:  # noqa: BLE001 - AI 复核不能反噬巡检
                logger.warning("凭据盗用 AI 复核失败（不影响巡检结果）：%s", exc)
                try:
                    db.rollback()
                except Exception:
                    pass
        return run
    except Exception as exc:      # 兜底：任何一步炸了，也要留下「失败 + 停在哪一步」
        logger.exception("日志巡检异常终止")
        # 半截写入（留痕 / 候选）回滚，避免页面读到一个「有候选但状态 failed」
        # 的半成品；run 在开头已提交过，rollback 后重新取出来再写失败状态。
        try:
            db.rollback()
        except Exception:
            pass
        failed = db.get(PatrolRun, run_id) if run_id else None
        if failed is None:
            raise
        trace.add(f"巡检异常终止：{type(exc).__name__}: {exc}",
                  phase="error", level="error")
        failed.status = "failed"
        failed.error = f"巡检异常：{exc}"[:1000]
        failed.steps = list(trace.steps)
        failed.duration_ms = int((time.monotonic() - started) * 1000)
        try:
            db.commit()
        except Exception:
            db.rollback()
        logger.info("日志巡检失败：%s", failed.error)
        return failed



# 巡检互斥：Beat 每分钟唤醒 + 手动按钮都能触发；单轮取数慢时（多流串行、MCP
# 超时）没有互斥会叠加跑，两轮同时打 Graylog / 写候选，占满单队列与 DB。
PATROL_LOCK_KEY = "aegis:patrol:run:lock"
PATROL_LOCK_TTL = 900       # 15 分钟自动过期兜底（进程崩溃/被杀也不会永久锁死）


def run_patrol(db: Session, *, trigger: str = "cron", created_by: str = "system",
               now: datetime | None = None, client: McpHttpClient | None = None,
               cfg: PatrolConfig | None = None) -> PatrolRun:
    """执行一轮只读巡检（互斥）：同一时刻只允许一轮。

    用 Redis ``set_nx`` 占锁（降级内存后端同样生效）；拿不到锁直接抛
    ``BizError(409)``——手动接口返回 409，定时任务捕获后记 skipped 不占新行。
    拿锁不会改变既有异常语义：内部步骤仍兜底写 run.status，不向上抛。
    """
    token = uuid.uuid4().hex
    if not cache.set_nx(PATROL_LOCK_KEY, token, ex=PATROL_LOCK_TTL):
        raise BizError("已有巡检正在执行，请稍后再试", 409, 409)
    try:
        return _run_patrol(
            db, trigger=trigger, created_by=created_by, now=now,
            client=client, cfg=cfg,
        )
    finally:
        # 只释放自己持有的锁：超时后锁可能已被另一轮拿到
        if cache.get(PATROL_LOCK_KEY) == token:
            cache.delete(PATROL_LOCK_KEY)
