"""凭据盗用专属 AI 复核：把**脱敏后的原始报文**交给模型，逐候选判误报。

为什么单独一条通道
------------------
``credential_replay`` 是特征命中（已拦截 + 带凭据），不是盗用确认。WAF 访问
控制策略（部分 URL 禁访 / 禁止外网）动作同样是 block，员工正常点击也带会话
Cookie——这类误报靠规则阈值压不干净，排除条件又要先知道设备用哪个字段区分。
让模型看**具体报文上下文**（URL、策略名、动作、凭据载体类型、UA）来判
「这是访问控制误拦还是真盗凭据攻击」，是比调阈值更对症的降噪手段。

与整轮 AI 研判（``patrol_ai``）的分工：整轮研判发的是脱敏**摘要**，看全局
态势；本通道只针对凭据候选发**报文样本**，逐 IP 给结论。两者独立开关、独立
审计 purpose，互不替代。

外发边界（硬约束，沿用 ``docs/ai-data-boundary.md``）
----------------------------------------------------
- 报文在**采集阶段就已脱敏**（``credential_probe.mask_packet`` 抹凭据值 +
  ``ai.redact.scrub_text`` 清洗内网 IP/邮箱等），落库的 ``credential_samples``
  与这里外发的是同一份脱敏文本——**凭据值永不出网，full 档也不放宽**；
- 报文另附 ``cred`` **凭据画像**（``credential_probe.profile_fields``）：服务端
  解码 Basic/JWT/Cookie/令牌后输出的非机密事实（长度、格式、弱口令/默认账号/
  占位符布尔、JWT alg/声明名/过期、会话 Cookie 是否自动生成的匿名会话号），
  让模型能判「凭据本身有没有盗用价值」而无需看到值；画像同样不含原文；
- 候选仍以 ``c1/c2…`` 编号引用，真实 IP 只在解析后回填给页面展示；
- 独立开关 ``ai_credential_review``（默认关）：报文上下文比摘要档外发内容多，
  须管理员显式开启；档位 ``none`` 或未配置 AI 时同样跳过；
- 统一走 :func:`app.services.ai.guard.send`（``purpose=patrol_credential``），
  出口复检命中即拒发，每次外发记 ``ai_call_log``。

**只标注，不处置**：结论（real_attack / false_positive / uncertain）只随轮次
落库供人查看，不改候选严重度、不改封禁判定、不自动排除——AI 判错也不能放掉
真攻击，封不封由人决定。
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import PatrolCandidate, PatrolRun
from app.runtime import runtime
from app.services.ai import client as ai_client
from app.services.ai import guard as ai_guard

logger = logging.getLogger("aegis")

PURPOSE = "patrol_credential"
AI_MAX_CANDIDATES = 10     # 单次复核候选上限：报文比摘要贵，取严重度/条数前 N
AI_MAX_PACKETS = 3         # 每候选最多 3 条报文样本（与采集上限一致）

# 发给模型的字段逻辑名（写 ai_call_log.fields；只记名字不记值）
AUDIT_FIELDS = [
    "window", "totals", "candidates.key", "candidates.severity",
    "candidates.hits", "candidates.streams", "candidates.rules",
    "candidates.packets", "candidates.packets.cred",
]

INSTRUCTION = (
    "你是 SOC 安全运营团队的凭据盗用复核助手。下面是一次日志巡检里命中「凭据盗用」"
    "规则的候选：边界安全产品（WAF/IPS/态势感知）**已拦截**的请求里仍带着身份凭据"
    "（Authorization/JWT/会话 Cookie/token）。每个候选以 c1、c2… 编号，附最多 3 条"
    "**已脱敏的原始报文**——凭据值已抹掉（方括号记法如 Authorization[Basic 已脱敏]、"
    "Cookie[JSESSIONID 已脱敏] 只保留载体与类型），内网 IP/邮箱等已换占位符，"
    "其余上下文（URL、策略名、动作、UA、正文）原样保留。\n"
    "每条报文可能附 `cred` 数组：平台已在服务端对报文/字段里的 authorization、"
    "cookie、headers、token（如有）做过解码，给出每份凭据的「画像」，**不含凭据原文**。"
    "字段含义：\n"
    "- kind：载体类型（authorization_basic / authorization_bearer / jwt / "
    "session_cookie / token_header / token_param 等）；carrier 形如 Cookie[JSESSIONID]。\n"
    "- Basic：decodable=能否 base64 解出 user:pass；user_len / pass_len；"
    "empty_credentials=true 表示解出来是**空账号+空口令**（如 Basic Og== 的 base64 "
    "就是 \":\"），等于根本没带凭据；user_common=常见默认账号；"
    "user_service_like=服务账号形态；pass_weak=弱口令/默认口令或与账号相同；"
    "placeholder=占位符。\n"
    "- carrier：Authorization=源站认证头；Proxy-Authorization=代理/网关认证头，"
    "空凭据（Basic empty_credentials=true）多是扫描器或代理客户端的占位行为。\n"
    "- JWT/Bearer：alg=签名算法（none 表示无签名）；claims=payload 里的声明**名**"
    "（不含值）；has_identity=含 sub/preferred_username/email 等身份声明；"
    "expiry=expired / valid / absent；token_type=opaque 时看 len / format"
    "（hex32 / uuid / alnum / base64url / numeric 等）/ looks_random / placeholder。\n"
    "- Cookie：name_class（session_id / remember / sso / token / auth / other）；"
    "auto_generated_session=true 表示会话型 Cookie 的随机值（如 JSESSIONID 32 位"
    "十六进制），通常是服务端首次访问自动下发的**匿名会话 ID**，未登录访客也会带，"
    "不代表已登录身份。\n"
    "必须先看 cred 判断「这份凭据本身有没有盗用价值」，再判——\n"
    "1) real_attack：请求带攻击载荷/探测路径/异常 UA，或策略名明确是攻击类签名；"
    "或凭据画像明显异常（alg=none、JWT 已过期却被重放、Basic 弱口令/默认口令"
    "或占位符配合探测行为、静态令牌在非业务请求上出现）；\n"
    "2) false_positive：访问控制类误拦或正常业务（策略名/类型是 URL 禁访、禁止外网、"
    "访问控制等，请求是正常页面/接口）；或凭据本身没有盗用价值——Basic 的 "
    "empty_credentials=true（如 Proxy-Authorization: Basic Og== 解出 \":\"，"
    "空账号空口令）、placeholder=true 的垃圾值，请求实际并未携带可用凭据；或凭据只是"
    "自动生成的匿名会话 ID（auto_generated_session=true）且报文无攻击特征——空凭据、"
    "占位值、匿名会话号任何访客都会带，不能当作凭据盗用证据；\n"
    "3) uncertain：报文上下文不足以区分（含报文没有 cred、凭据无法解码判断的情况）。\n"
    "若 cred 里出现弱口令/默认账号、alg=none、过期 JWT、空凭据等线索，reason 必须"
    "点明具体线索（如「Proxy-Authorization 的 Basic 解出空账号空口令（Og== → \":\"），"
    "未携带真实凭据」「Cookie 为自动生成的匿名会话 ID（hex32），请求为正常门户页面」）；"
    "不要因为缺少 cred 就臆测凭据内容。\n"
    "判 false_positive 时尽量给出可落地的排除条件建议（如「threat_type 全等 访问控制」"
    "「rule 包含 禁止外网」），供运营在规则排除条件里配置。\n"
    "纪律：凭据值已脱敏，不要试图还原或猜测凭据内容；只依据给出的报文、cred 与"
    "上下文推断，不要编造未提供的字段；引用候选必须用给定的 c 编号；你只给结论与建议，"
    "不执行任何封禁或排除操作。\n"
    "严格只输出一个 JSON 对象，不要 markdown 代码块，不要额外解释文字。格式：\n"
    '{"summary":"不超过120字的总体结论",'
    '"findings":[{"candidate":"c1","verdict":"real_attack|false_positive|uncertain",'
    '"category":"access_control|business|attack|unknown",'
    '"confidence":0.0到1.0的小数,'
    '"reason":"不超过120字的判断依据（引用报文与 cred 里的具体线索）",'
    '"advice":"不超过100字的处置或排除条件建议，无则空字符串"}]}\n'
    "findings 必须覆盖全部给出的候选，每个候选一条。"
)

_VERDICT_ALIASES = {
    "real_attack": "real_attack", "attack": "real_attack", "true": "real_attack",
    "real": "real_attack", "攻击": "real_attack", "真实攻击": "real_attack",
    "盗用": "real_attack", "true_positive": "real_attack",
    "false_positive": "false_positive", "false": "false_positive",
    "fp": "false_positive", "误报": "false_positive", "正常": "false_positive",
    "business": "false_positive", "access_control": "false_positive",
    "uncertain": "uncertain", "unknown": "uncertain", "suspect": "uncertain",
    "存疑": "uncertain", "不确定": "uncertain",
}


def _iso_now() -> str:
    return utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def enabled() -> bool:
    """开关 + 接入 + 档位三者齐备才复核（任一不满足都只跳过，不影响巡检）。"""
    return (bool(runtime.ai_credential_review)
            and ai_client.configured()
            and ai_guard.current_level() != "none")


def _run_stats(db: Session, run: PatrolRun) -> dict[str, int]:
    """跳过/结果里的诊断计数，避免「没有带报文样本」只剩一句无法排查的话。

    候选总数 = 本轮全部候选；credential_hits = 命中「凭据盗用攻击」规则的候选数；
    sample_packets = 实际留下（已脱敏通过复检）的报文样本条数；ai_analyzed 由
    调用方填（跳过=0，成功=实际送模型分析的候选数）。
    """
    rows = db.query(PatrolCandidate).filter(PatrolCandidate.run_id == run.id).all()
    cred_hits = 0
    sample_packets = 0
    for row in rows:
        rules = row.rules if isinstance(row.rules, list) else []
        if any(isinstance(item, dict) and item.get("key") == "credential_replay"
               for item in rules):
            cred_hits += 1
        sample_packets += len(_packets(row.credential_samples))
    return {
        "candidates_total": len(rows),
        "credential_hits": cred_hits,
        "sample_packets": sample_packets,
        "ai_analyzed": 0,
    }


def _credential_rows(db: Session, run: PatrolRun) -> list[PatrolCandidate]:
    return (
        db.query(PatrolCandidate)
        .filter(PatrolCandidate.run_id == run.id,
                PatrolCandidate.credential_samples.isnot(None))
        .order_by(PatrolCandidate.severity.desc(),
                  PatrolCandidate.hits.desc(),
                  PatrolCandidate.id.asc())
        .limit(AI_MAX_CANDIDATES)
        .all()
    )


def should_review(db: Session, run: PatrolRun) -> bool:
    """自动复核条件：开关开且本轮有带报文样本的凭据候选。"""
    if not enabled():
        return False
    return (
        db.query(PatrolCandidate.id)
        .filter(PatrolCandidate.run_id == run.id,
                PatrolCandidate.credential_samples.isnot(None))
        .first() is not None
    )


def _rule_names(rules: Any) -> list[str]:
    out: list[str] = []
    if isinstance(rules, list):
        for item in rules[:8]:
            if isinstance(item, dict):
                name = str(item.get("name") or item.get("key") or "").strip()[:64]
                if name and name not in out:
                    out.append(name)
    return out


def _packets(samples: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(samples, list):
        for item in samples[:AI_MAX_PACKETS]:
            if not isinstance(item, dict):
                continue
            text = str(item.get("text") or "").strip()
            if not text:
                continue
            entry: dict[str, Any] = {
                "ts": str(item.get("ts") or "")[:32],
                "stream": str(item.get("stream") or "")[:32],
                "text": text,
            }
            # 凭据画像（采集阶段服务端解码所得，不含凭据原文）。旧样本没有
            # 这个键，模型按「无画像」处理——不补造、不猜。
            profile = item.get("cred")
            if isinstance(profile, list):
                clean = [dict(p) for p in profile[:5] if isinstance(p, dict)]
                if clean:
                    entry["cred"] = clean
            out.append(entry)
    return out


def build_payload(run: PatrolRun, rows: list[Any]) -> dict[str, Any]:
    """构造待外发的复核报文（公开给测试只读使用）。候选只有 c 编号，无真实 IP。"""
    minutes = 0
    try:
        if run.window_start and run.window_end:
            minutes = max(0, int((run.window_end - run.window_start).total_seconds() // 60))
    except (TypeError, AttributeError):
        minutes = 0
    items: list[dict[str, Any]] = []
    for idx, row in enumerate(rows[:AI_MAX_CANDIDATES], start=1):
        packets = _packets(row.credential_samples)
        if not packets:
            continue
        items.append({
            "key": f"c{idx}",
            "severity": int(row.severity or 0),
            "hits": int(row.hits or 0),
            "streams": [s.strip() for s in str(row.streams or "").split(",") if s.strip()][:8],
            "rules": _rule_names(row.rules),
            "packets": packets,
        })
    return {
        "window": {"minutes": minutes},
        "totals": {"credential_candidates": len(items)},
        "candidates": items,
    }


def _norm_verdict(value: Any) -> str:
    text = str(value or "").strip().lower()
    return _VERDICT_ALIASES.get(text, "uncertain")


def _norm_confidence(value: Any) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0.0
    if num > 1:                      # 模型有时给百分制
        num = num / 100.0
    return round(max(0.0, min(1.0, num)), 2)


def _norm_candidate_key(value: Any) -> str:
    text = str(value or "").strip()
    match = re.search(r"c\s*0*([1-9]\d*)", text, re.I)
    if match:
        return f"c{int(match.group(1))}"
    if text.isdigit():
        return f"c{int(text)}"
    return ""


def _parse_reply(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        raise ValueError("模型返回为空")
    body = raw
    fenced = re.search(r"```(?:json)?\s*(.*?)```", body, re.S | re.I)
    if fenced:
        body = fenced.group(1).strip()
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("回复里没有 JSON 对象")
    obj = json.loads(body[start:end + 1])
    if not isinstance(obj, dict):
        raise ValueError("回复不是 JSON 对象")
    summary = str(obj.get("summary") or "").strip()[:500]
    findings: list[dict[str, Any]] = []
    raw_findings = obj.get("findings")
    if isinstance(raw_findings, list):
        for item in raw_findings[:AI_MAX_CANDIDATES]:
            if not isinstance(item, dict):
                continue
            key = _norm_candidate_key(item.get("candidate") or item.get("key"))
            if not key:
                continue
            findings.append({
                "candidate": key,
                "verdict": _norm_verdict(item.get("verdict")),
                "category": str(item.get("category") or "unknown").strip()[:40],
                "confidence": _norm_confidence(item.get("confidence")),
                "reason": str(item.get("reason") or "").strip()[:300],
                "advice": str(item.get("advice") or "").strip()[:200],
            })
    return {"parsed": True, "summary": summary, "findings": findings}


def _skipped(reason: str, *, trigger: str,
             diagnostics: dict[str, Any] | None = None) -> dict[str, Any]:
    out = {
        "status": "skipped", "reason": reason, "error": reason,
        "level": ai_guard.current_level(), "model": "",
        "created_at": _iso_now(), "trigger": trigger,
    }
    if diagnostics:
        out.update(diagnostics)
    return out


def review_run(db: Session, run: PatrolRun, *, trigger: str = "auto") -> dict[str, Any]:
    """对本轮凭据候选做一次专属 AI 复核，返回可写入 ``PatrolRun.credential_ai`` 的字典。

    不抛业务异常：未开启/未配置/被拦截/失败/解析失败都收敛成 status。
    **只标注不处置**：不触碰候选的 severity / decision。
    """
    if not ai_client.configured():
        return _skipped("未配置 AI 接入：到「AI 接入」页填写接口地址与 API Key", trigger=trigger)
    if not runtime.ai_credential_review:
        return _skipped("凭据盗用 AI 复核未开启：到「AI 接入」页打开「凭据盗用报文复核」开关",
                        trigger=trigger)
    level = ai_guard.current_level()
    if level == "none":
        return _skipped("AI 外发档位为「不外发」：到「AI 接入」页调整档位后再试", trigger=trigger)

    rows = _credential_rows(db, run)
    payload = build_payload(run, rows)
    if not payload["candidates"]:
        # 说清「为什么没样本」：候选几个、凭据盗用命中几个、留下样本几条、送 AI 分析几条。
        # 光一句「没有带报文样本」没法区分「没命中」与「命中了但字段/报文没留下来」。
        stats = _run_stats(db, run)
        return _skipped(
            f"本轮没有带报文样本的凭据盗用候选（候选 {stats['candidates_total']} 个，"
            f"其中凭据盗用命中 {stats['credential_hits']} 个、"
            f"留下样本 {stats['sample_packets']} 条、"
            f"AI 分析 {stats['ai_analyzed']} 条）",
            trigger=trigger, diagnostics=stats,
        )

    model = ai_client.model_name()
    # redactions：报文样本在采集阶段已逐条脱敏，这里按样本数记「已脱敏处数」
    redactions = sum(len(c["packets"]) for c in payload["candidates"])
    try:
        reply = ai_guard.send(
            db=db, purpose=PURPOSE, instruction=INSTRUCTION,
            payload=payload, fields=list(AUDIT_FIELDS), redactions=redactions,
            timeout=30,
        )
    except Exception as exc:  # noqa: BLE001 - AI 复核不能反噬巡检结果
        logger.warning("凭据盗用 AI 复核调用异常：%s", exc)
        return {
            "status": "failed", "error": f"AI 调用异常：{exc}"[:300],
            "level": level, "model": model, "created_at": _iso_now(),
            "trigger": trigger,
        }
    if not reply.ok:
        logger.info("凭据盗用 AI 复核未产出：status=%s reason=%s", reply.status, reply.reason)
        return {
            "status": reply.status, "error": (reply.reason or "")[:300],
            "level": level, "model": model, "created_at": _iso_now(),
            "trigger": trigger,
        }

    base = {
        "status": "ok", "level": level, "model": model,
        "created_at": _iso_now(), "trigger": trigger,
        "candidates_total": len(payload["candidates"]),
        "ai_analyzed": len(payload["candidates"]),
    }
    try:
        parsed = _parse_reply(reply.text or "")
    except Exception as exc:  # noqa: BLE001 - 未按 JSON 输出时保留原文供人看
        logger.info("凭据盗用 AI 复核回复解析失败：%s", exc)
        return {
            **base, "parsed": False,
            "error": f"模型回复不是约定的 JSON：{exc}"[:200],
            "text": (reply.text or "")[:4000],
        }
    # 真实 IP 只回填给页面定位；外发 payload 里始终只有 c 编号。
    # 与 build_payload 同口径过滤（无有效报文的行不占 c 编号），避免编号错位。
    valid_rows = [r for r in rows if _packets(r.credential_samples)]
    ip_map = {f"c{i}": row.ip_value
              for i, row in enumerate(valid_rows[:AI_MAX_CANDIDATES], start=1)}
    for finding in parsed.get("findings") or []:
        finding["ip"] = ip_map.get(finding.get("candidate") or "", "")
    parsed.update(base)
    return parsed