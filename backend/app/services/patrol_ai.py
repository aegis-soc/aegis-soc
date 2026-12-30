"""日志巡检的 AI 异常研判：把告警摘要脱敏后交给大模型，判断边界与访问行为异常。

定位：日志巡检已由确定性规则给出候选与证据；本模块再把**脱敏后的告警摘要**
交给 AI，让它从边界安全产品（IPS / WAF / 零信任 / NTA）与访问行为视角，
判断是否存在真实攻击/异常访问、疑似误报与验证处置建议。AI 只解释、不计算、
不执行封禁，也不参与规则判定与候选生成，结果只随巡检轮次落库供人查看。

外发边界（沿用 ``docs/ai-data-boundary.md`` 与 ``services.ai.guard``）：

- 候选只以 ``c1`` / ``c2`` … 编号引用，**不发**外网/内网 IP、账号原文、
  目标资产、请求报文、Cookie 等 C 档内容；
- 只发聚合计数、流名（不发 stream_id）、规则 key/中文名/权重/次数、候选的
  严重度/条数/规则、跨窗统计数字；
- 路径证据只发模板化后的 URL 路径（数字 / UUID / 长十六进制折叠，路径里的
  IPv4 替换为 ``{ip}``）；``feature`` 档才附带脱敏后的 query 参数名
  （值一律 ``***``）；其它自由文本（原始 evidence、错误信息等）一律不发；
- 凭据盗用规则（``credential_replay``）的证据在**采集阶段就已脱敏**
  （``credential_probe`` 只输出载体名 + 类型 + ``***``），因此即使 ``full``
  档把原始 evidence 发出去，也不会带出 Authorization / Cookie / token 原文；
- 所有调用统一走 :func:`app.services.ai.guard.send`，出口复检命中即拒发，
  每次真实外发（含失败/拦截）都记 ``ai_call_log``（``purpose=patrol_analysis``）；
- 管理员显式选择「全量」（``AI_EXTERNAL_LEVEL=full``，慎重）时放宽到 C 档：
  候选附真实 IP（``ip``）、证据发原始文本（``paths`` 不再模板化）、
  流状态附 ``stream_id`` 与 ``error`` 原文、账号异常附 ``account_findings``；
  出口复检只记录命中项到审计，不拦截。
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Iterator
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.database import utcnow
from app.models import PatrolCandidate, PatrolRun
from app.services.ai import client as ai_client
from app.services.ai import guard as ai_guard
from app.services.ai import redact

logger = logging.getLogger("aegis")

PURPOSE = "patrol_analysis"
# 单次发给模型的候选上限：候选最多 200 条，全发既慢又贵；按严重度/条数取前 N，
# 页面会告知「合计 N 个，本次研判覆盖前 M 个」。
AI_MAX_CANDIDATES = 20
AI_MAX_RULES_PER_CANDIDATE = 8
AI_MAX_PATHS_PER_CANDIDATE = 6
AI_MAX_STREAMS = 12

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SPLIT_TOKEN = re.compile(r"[\s→（）()\"'，,;；]")

# 发给模型的字段逻辑名（写 ai_call_log.fields；只记名字不记值）
AUDIT_FIELDS = [
    "window", "totals", "streams", "rules", "account_rules",
    "candidates.key", "candidates.streams", "candidates.severity",
    "candidates.hits", "candidates.rules", "candidates.paths",
    "candidates.history",
]

INSTRUCTION = (
    "你是 SOC 安全运营团队的边界安全与访问行为分析助手。下面是一次 Graylog 日志巡检的"
    "结构化告警摘要（来自边界安全产品 IPS / WAF / 零信任等与访问行为规则引擎）。候选以 "
    "c1、c2… 编号，数据中不含真实 IP、账号原文与报文原文，路径已做模板化脱敏。\n"
    "任务：从边界安全产品与访问行为视角判断是否存在真实攻击/异常访问——例如扫描探测、"
    "目录爆破、认证重定向扫描、Web 漏洞利用、WebShell、凭据盗用（已拦截攻击仍带 "
    "Authorization/JWT/会话 Cookie）、撞库/多账号访问、跨流协同攻击、"
    "慢速持续攻击、异常访问模式等；同时判断哪些可能是正常业务或误报，并给出可执行的验证"
    "与处置建议。\n"
    "纪律：AI 只解释不计算、只建议不执行（不要声称已封禁，也不要下达自动封禁指令）；"
    "只能依据给出的数据推断，不要编造 IP、账号、域名、URL 或未提供的证据；引用候选时必须"
    "使用给定的 c 编号。\n"
    "严格只输出一个 JSON 对象，不要 markdown 代码块，不要额外解释文字。格式：\n"
    '{"risk_level":"normal|suspicious|high",'
    '"summary":"不超过120字的总体结论",'
    '"findings":[{"candidate":"c1","label":"异常类型","risk":"low|medium|high",'
    '"reason":"不超过80字的判断依据"}],'
    '"behavior":"不超过160字的访问行为/边界产品异常判断",'
    '"advice":["验证或处置建议，最多3条，每条不超过60字"]}\n'
    "若没有明显异常，risk_level 用 normal，findings 可为空数组。"
)

# 全量档（慎重）的指令：把「不含真实 IP」换成明确告知已含敏感原文
FULL_INSTRUCTION = INSTRUCTION.replace(
    "候选以 c1、c2… 编号，数据中不含真实 IP、账号原文与报文原文，路径已做模板化脱敏。",
    "候选以 c1、c2… 编号，每条附真实 IP（ip 字段）；当前为全量档（full，管理员显式选择），"
    "路径、账号与错误原文均未脱敏，仅限授权研判，回复中不要复述凭据类原文。",
)

_RISK_ALIASES = {
    "high": "high", "critical": "high", "severe": "high", "高": "high", "高危": "high",
    "suspicious": "suspicious", "medium": "suspicious", "warn": "suspicious",
    "warning": "suspicious", "可疑": "suspicious", "中": "suspicious", "中危": "suspicious",
    "normal": "normal", "low": "normal", "ok": "normal", "info": "normal",
    "正常": "normal", "低": "normal", "低危": "normal",
}
_FINDING_RISK = {
    "high": "high", "critical": "high", "severe": "high", "高": "high",
    "medium": "medium", "suspicious": "medium", "warn": "medium", "中": "medium",
    "low": "low", "normal": "low", "info": "low", "低": "low",
}


def _iso_now() -> str:
    return utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _val(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(value)
    except (TypeError, ValueError):
        return default


def _raw_evidence(row: Any) -> list[str]:
    """全量档下的原始证据：evidence 与 samples 里的字符串原样保留（截断）。

    仅 ``level=full`` 调用；整理顺序与 :func:`_candidate_paths` 一致，方便对照。
    """
    out: list[str] = []
    evidence = _val(row, "evidence")
    if isinstance(evidence, dict):
        for rule_key in sorted(evidence):
            value = evidence.get(rule_key)
            items = value if isinstance(value, list) else [value]
            for item in items:
                text = str(item or "").strip()
                if text and text not in out:
                    out.append(text[:200])
    samples = _val(row, "samples")
    if isinstance(samples, list):
        for item in samples:
            text = str(item or "").strip()
            if text and text not in out:
                out.append(text[:200])
    return out[:AI_MAX_PATHS_PER_CANDIDATE]


def _safe_path(value: Any, level: str) -> tuple[str, bool] | None:
    """从一条证据/样本里提取可外发的路径模板。

    只接受以 ``/`` 或 ``http(s)://`` 开头的 URL/路径片段，并在第一个空白/
    箭头/括号处截断——WAF 证据常见 ``URL → 目标 IP:端口（域名）``，只取
    URL 部分，后面的目标 IP/域名（C / B 档）根本不会进入待发结构。
    """
    text = str(value or "").strip()
    if not text:
        return None
    token = _SPLIT_TOKEN.split(text, maxsplit=1)[0].strip()
    if not token.startswith(("/", "http://", "https://")):
        return None
    try:
        if token.startswith("/"):
            parts = urlsplit("http://local" + token)
        else:
            parts = urlsplit(token)
    except ValueError:
        return None
    raw_path = parts.path or "/"
    path = redact.templatize_path(raw_path)
    # 路径里若嵌了 IPv4 实例值（如 /1.2.3.4/x）同样替换掉，避免泄露目标地址
    path = _IPV4.sub("{ip}", path)
    changed = (path != raw_path) or bool(parts.query) or bool(parts.fragment)
    if level == "feature" and parts.query:
        names: list[str] = []
        for pair in parts.query.split("&"):
            name = pair.split("=", 1)[0].strip()
            if name:
                names.append(f"{name}=***")
        if names:
            path = path + "?" + "&".join(names)
            changed = True
    if not path.startswith("/"):
        path = "/" + path
    return path[:160], changed


def _candidate_paths(row: Any, level: str) -> tuple[list[str], int]:
    """从候选的 evidence / samples 中只挑出路径形状的值，去重后最多 6 条。"""
    raw_values: list[Any] = []
    evidence = _val(row, "evidence")
    if isinstance(evidence, dict):
        for rule_key in sorted(evidence):
            value = evidence.get(rule_key)
            if isinstance(value, list):
                raw_values.extend(value)
            elif isinstance(value, str):
                raw_values.append(value)
    samples = _val(row, "samples")
    if isinstance(samples, list):
        raw_values.extend(samples)

    paths: list[str] = []
    masked = 0
    for raw in raw_values:
        got = _safe_path(raw, level)
        if not got:
            continue
        path, changed = got
        if changed:
            masked += 1
        if path not in paths:
            paths.append(path)
        if len(paths) >= AI_MAX_PATHS_PER_CANDIDATE:
            break
    return paths, masked


def _stream_hit_rules(rules: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(rules, list):
        return out
    for item in rules[:AI_MAX_RULES_PER_CANDIDATE]:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()[:64]
        name = str(item.get("name") or key).strip()[:64]
        if not key and not name:
            continue
        entry: dict[str, Any] = {
            "rule": key, "name": name, "count": _as_int(item.get("count")),
        }
        weight = item.get("weight")
        if isinstance(weight, (int, float)):
            entry["weight"] = int(weight)
        out.append(entry)
    return out


def _rule_hits(items: Any, limit: int = 20) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return out
    for item in items[:limit]:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or item.get("rule") or "").strip()[:64]
        name = str(item.get("name") or key).strip()[:64]
        if not key and not name:
            continue
        out.append({"rule": key, "name": name, "count": _as_int(item.get("count"))})
    return out


def _safe_history(value: Any) -> dict[str, Any]:
    """跨窗数字快照：只保留计数/比率类白名单键，不发送其它自由字段。"""
    if not isinstance(value, dict):
        return {}
    out: dict[str, Any] = {}
    for key in ("hits_1h", "hits_24h", "rounds_24h", "persist_ratio"):
        val = value.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            out[key] = val
    return out


def _streams(summary: dict[str, Any], level: str = "summary") -> list[dict[str, Any]]:
    """每流状态只发名字/条数/性质/是否失败；非全量档不发 stream_id 与错误原文。"""
    out: list[dict[str, Any]] = []
    for item in (summary.get("streams") or [])[:AI_MAX_STREAMS]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("stream") or "").strip()[:32]
        if not name:
            continue
        row: dict[str, Any] = {"stream": name, "fetched": _as_int(item.get("fetched"))}
        nature = str(item.get("log_nature") or "").strip().lower()
        if nature in ("alert", "access"):
            row["nature"] = nature
        if item.get("skipped"):
            row["skipped"] = True
        if item.get("error"):
            row["status"] = "error"
        if item.get("truncated"):
            row["truncated"] = True
        if level == "full":
            sid = str(item.get("stream_id") or "").strip()
            if sid:
                row["stream_id"] = sid[:64]
            err = str(item.get("error") or "").strip()
            if err:
                row["error"] = err[:200]
        out.append(row)
    return out


def _build_payload(run: PatrolRun, candidates: list[Any],
                   level: str) -> tuple[dict[str, Any], int]:
    summary = run.summary if isinstance(run.summary, dict) else {}
    nature = summary.get("nature_split") if isinstance(summary.get("nature_split"), dict) else {}
    alert_part = nature.get("alert") if isinstance(nature.get("alert"), dict) else {}
    access_part = nature.get("access") if isinstance(nature.get("access"), dict) else {}

    minutes = 0
    try:
        if run.window_start and run.window_end:
            minutes = max(0, int((run.window_end - run.window_start).total_seconds() // 60))
    except (TypeError, AttributeError):
        minutes = 0

    totals = {
        "fetched_logs": _as_int(run.fetched),
        "candidates": _as_int(run.candidate_count),
        "alert_records": _as_int(alert_part.get("records")),
        "access_records": _as_int(access_part.get("records")),
        "accounts": _as_int(access_part.get("accounts")),
        "account_anomalies": _as_int(summary.get("account_total")),
    }

    items: list[dict[str, Any]] = []
    redactions = 0
    for idx, row in enumerate(candidates[:AI_MAX_CANDIDATES], start=1):
        streams = [s.strip() for s in str(_val(row, "streams") or "").split(",") if s.strip()]
        entry: dict[str, Any] = {
            "key": f"c{idx}",
            "streams": streams[:8],
            "severity": _as_int(_val(row, "severity")),
            "hits": _as_int(_val(row, "hits")),
            "rules": _stream_hit_rules(_val(row, "rules")),
        }
        if level == "full":
            ip_value = str(_val(row, "ip_value") or "").strip()
            if ip_value:
                entry["ip"] = ip_value[:64]
            raw = _raw_evidence(row)
            if raw:
                entry["paths"] = raw
        else:
            paths, masked = _candidate_paths(row, level)
            redactions += masked
            if paths:
                entry["paths"] = paths
        history = _safe_history(_val(row, "history"))
        if history:
            entry["history"] = history
        items.append(entry)

    payload: dict[str, Any] = {
        "window": {"minutes": minutes,
                   "start": str(run.window_start or "")[:32],
                   "end": str(run.window_end or "")[:32]},
        "totals": totals,
        "streams": _streams(summary, level),
        "rule_hits": _rule_hits(summary.get("rules")),
        "account_rule_hits": _rule_hits(summary.get("account_rules"), limit=12),
        "candidates_total": _as_int(run.candidate_count),
        "candidates_note": (
            f"共 {_as_int(run.candidate_count)} 个候选，本次仅覆盖按严重度/条数排序的前 "
            f"{len(items)} 个" if _as_int(run.candidate_count) > len(items) else "覆盖全部候选"
        ),
        "candidates": items,
    }
    if level == "full":
        accounts = summary.get("accounts")
        if isinstance(accounts, list) and accounts:
            payload["account_findings"] = accounts[:10]
    return payload, redactions


def build_payload(run: PatrolRun, candidates: list[Any],
                  level: str = "summary") -> dict[str, Any]:
    """构造待发给 AI 的脱敏告警摘要（公开给测试与调用方只读使用）。"""
    payload, _ = _build_payload(run, candidates, level)
    return payload


def run_should_analyze(run: PatrolRun) -> bool:
    """自动研判条件：本轮有告警候选或账号异常（无异常不调模型，省 token）。"""
    if _as_int(run.candidate_count) > 0:
        return True
    summary = run.summary if isinstance(run.summary, dict) else {}
    return _as_int(summary.get("account_total")) > 0


def _norm_risk(value: Any, aliases: dict[str, str], default: str = "unknown") -> str:
    text = str(value or "").strip().lower()
    if not text:
        return default
    return aliases.get(text, "unknown")


def _norm_candidate_key(value: Any) -> str:
    text = str(value or "").strip()
    match = re.search(r"c\s*0*([1-9]\d*)", text, re.I)
    if match:
        return f"c{int(match.group(1))}"
    if text.isdigit():
        return f"c{int(text)}"
    return ""


def _parse_ai_reply(text: str) -> dict[str, Any]:
    """把模型回复解析成固定结构；不是合法 JSON 时抛 ValueError 由调用方降级。"""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("模型返回为空")
    body = raw
    fenced = re.search(r"```(?:json)?\s*(.*?)```", body, re.S | re.I)
    if fenced:
        body = fenced.group(1).strip()
    start = body.find("{")
    end = body.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("回复里没有 JSON 对象")
    obj = json.loads(body[start:end + 1])
    if not isinstance(obj, dict):
        raise ValueError("回复不是 JSON 对象")

    risk = _norm_risk(obj.get("risk_level"), _RISK_ALIASES, "unknown")
    summary = str(obj.get("summary") or obj.get("conclusion") or "").strip()[:500]
    behavior = str(obj.get("behavior") or obj.get("access_behavior") or "").strip()[:500]

    findings: list[dict[str, Any]] = []
    raw_findings = obj.get("findings")
    if isinstance(raw_findings, list):
        for item in raw_findings[:10]:
            if not isinstance(item, dict):
                continue
            key = _norm_candidate_key(
                item.get("candidate") or item.get("candidate_key")
                or item.get("key") or item.get("id"))
            label = str(item.get("label") or item.get("type")
                        or item.get("category") or "").strip()[:80]
            reason = str(item.get("reason") or item.get("evidence")
                         or item.get("desc") or "").strip()[:300]
            if not (key or label or reason):
                continue
            finding_risk = _norm_risk(
                item.get("risk") or item.get("risk_level"),
                _FINDING_RISK, "unknown")
            findings.append({
                "candidate": key, "label": label,
                "risk": finding_risk, "reason": reason,
            })

    advice_raw = obj.get("advice") or obj.get("suggestions") or []
    if isinstance(advice_raw, str):
        advice_raw = [advice_raw]
    advice: list[str] = []
    if isinstance(advice_raw, list):
        for item in advice_raw[:5]:
            text_item = str(item or "").strip()[:200]
            if text_item:
                advice.append(text_item)

    return {
        "parsed": True,
        "risk_level": risk,
        "summary": summary,
        "behavior": behavior,
        "findings": findings,
        "advice": advice,
    }


def _skipped(reason: str, *, trigger: str) -> dict[str, Any]:
    return {
        "status": "skipped", "reason": reason, "error": reason,
        "level": ai_guard.current_level(), "model": "",
        "created_at": _iso_now(), "trigger": trigger,
    }


def analyze_run(db: Session, run: PatrolRun, *, trigger: str = "auto") -> dict[str, Any]:
    """对本轮巡检做一次 AI 异常研判，返回可写入 ``PatrolRun.ai_analysis`` 的字典。

    不抛业务异常：未配置/被拦截/失败/解析失败都收敛成 status，由调用方落库展示；
    真正的调用与审计（ai_call_log）由 :func:`app.services.ai.guard.send` 完成。
    """
    if not ai_client.configured():
        return _skipped("未配置 AI 接入：到「AI 接入」页填写接口地址与 API Key", trigger=trigger)
    level = ai_guard.current_level()
    if level == "none":
        return _skipped("AI 外发档位为「不外发」：到「AI 接入」页调整档位后再试", trigger=trigger)

    rows = (
        db.query(PatrolCandidate)
        .filter(PatrolCandidate.run_id == run.id)
        .order_by(
            PatrolCandidate.severity.desc(),
            PatrolCandidate.hits.desc(),
            PatrolCandidate.id.asc(),
        )
        .limit(AI_MAX_CANDIDATES)
        .all()
    )
    payload, redactions = _build_payload(run, rows, level)
    full = level == "full"
    model = ai_client.model_name()
    fields = list(AUDIT_FIELDS)
    if full:
        fields += ["candidates.ip", "candidates.raw_paths", "streams.error",
                   "account_findings"]

    try:
        reply = ai_guard.send(
            db=db, purpose=PURPOSE,
            instruction=FULL_INSTRUCTION if full else INSTRUCTION,
            payload=payload, fields=fields, redactions=redactions, timeout=25,
        )
    except Exception as exc:  # noqa: BLE001 - AI 研判不能反噬巡检结果
        logger.warning("日志巡检 AI 研判调用异常：%s", exc)
        return {
            "status": "failed", "error": f"AI 调用异常：{exc}"[:300],
            "level": level, "model": model, "created_at": _iso_now(),
            "trigger": trigger,
        }

    if not reply.ok:
        logger.info("日志巡检 AI 研判未产出：status=%s reason=%s", reply.status, reply.reason)
        return {
            "status": reply.status, "error": (reply.reason or "")[:300],
            "level": level, "model": model, "created_at": _iso_now(),
            "trigger": trigger,
        }

    base = {
        "status": "ok", "level": level, "model": model,
        "created_at": _iso_now(), "trigger": trigger,
    }
    try:
        parsed = _parse_ai_reply(reply.text or "")
    except Exception as exc:  # noqa: BLE001 - 模型未按 JSON 输出时保留原文供人看
        logger.info("日志巡检 AI 研判回复解析失败：%s", exc)
        return {
            **base, "parsed": False,
            "error": f"模型回复不是约定的 JSON：{exc}"[:200],
            "text": (reply.text or "")[:4000],
        }

    # 页面上用候选真实 IP 便于定位；发给模型的 payload 里始终只有 c1/c2 编号
    ip_map = {f"c{i}": row.ip_value for i, row in enumerate(rows, start=1)}
    for finding in parsed.get("findings") or []:
        key = finding.get("candidate") or ""
        finding["ip"] = ip_map.get(key, "")
    parsed.update(base)
    return parsed
