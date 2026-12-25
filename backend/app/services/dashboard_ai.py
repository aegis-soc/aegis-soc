"""首页大盘的 AI 总结：把大盘聚合指标交给大模型，从运营视角给出结论与建议。

定位：首页大盘已经给出各项数字（告警量、黑名单、设备、任务、用户行为、
边界防护、AI 巡检态势、封禁未生效提示），本模块把这些**聚合指标**脱敏后
交给已配置的 LLM，生成一段面向安全运营人员的总结与建议，展示在首页
「AI 大盘总结」卡片。AI 只解读已给出的数字，不参与任何统计口径、不查询
明细、不执行封禁，也不改变任何业务状态。

外发边界（沿用 ``docs/ai-data-boundary.md`` 与 ``services.ai.guard``）：

- 只发聚合计数与固定的布尔/枚举（如 ``available``、``status``），**不发**
  告警标题、原始日志、IP / 账号 / 域名 / URL、封禁未生效 IP 明细、规则
  白名单、设备名等任何明细字段；
- 规则只发规则 key、名称与命中次数（后台固定字典）；
- 统一经 :func:`app.services.ai.guard.send`（``purpose=dashboard_summary``）：
  档位闸门 → 出口复检 → 审计 ``ai_call_log``；未配置 / 档位 ``none`` 返回
  ``skipped``，失败 / 被拦截返回对应状态，绝不影响大盘接口本身。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any

from sqlalchemy.orm import Session

from app.database import utcnow
from app.services.ai import client as ai_client
from app.services.ai import guard as ai_guard

logger = logging.getLogger("aegis")

PURPOSE = "dashboard_summary"

# 发给模型的字段逻辑名（写 ai_call_log.fields；只记名字不记值）
AUDIT_FIELDS = [
    "as_of", "window", "alerts", "blocklist", "devices", "tasks",
    "user_behavior", "edge_protection", "patrol", "ineffective_block",
    "kill_switch",
]

# 固定风险等级与 AI 巡检/大盘共用的别名归并
_RISK_LEVELS = ("critical", "high", "medium", "low")
_RISK_ALIASES = {
    "high": "high", "critical": "high", "severe": "high", "高": "high", "高危": "high", "高风险": "high",
    "suspicious": "suspicious", "medium": "suspicious", "warn": "suspicious",
    "warning": "suspicious", "可疑": "suspicious", "中": "suspicious", "中危": "suspicious", "需关注": "suspicious",
    "normal": "normal", "low": "normal", "ok": "normal", "info": "normal",
    "正常": "normal", "低": "normal", "低危": "normal", "平稳": "normal",
}
_PATROL_STATUS = {"ok", "degraded", "failed", "skipped"}

INSTRUCTION = (
    "你是 SOC 安全运营平台的态势研判助手。下面是一份首页大盘的**聚合指标摘要**"
    "（近 24 小时口径）：告警量、风险等级分布、黑名单/白名单规模、封禁设备在线情况、"
    "拦截任务成功/失败、用户行为（LBA）、边界防护产品（IPS / WAF / 态势感知）事件量、"
    "AI 巡检态势（规则扫描轮次/候选/可封禁/规则 Top5/最近一轮）、封禁未生效提示与"
    "全局熔断开关。数据里没有任何真实 IP、账号、域名、URL、日志原文。\n"
    "任务：从安全运营视角解读这组指标——当前整体风险如何、哪些数字值得警惕或互相"
    "印证（例如封禁未生效 / 任务失败 / 熔断开启 / 巡检候选升高 / 边界事件量突增 / "
    "高危用户增加）、最该先核查什么。若数据正常或为空，也如实说明，不要夸大。\n"
    "纪律：只能依据给出的数字推断，不要编造数据或具体地址；AI 只解释与建议，不执行"
    "封禁、不改任何配置；不要声称已经处置。\n"
    "严格只输出一个 JSON 对象，不要 markdown 代码块，不要额外解释文字。格式：\n"
    '{"risk_level":"normal|suspicious|high",'
    '"summary":"不超过120字的总体结论",'
    '"highlights":[{"label":"不超过12字的指标名","detail":"不超过60字的解读"}],'
    '"advice":["不超过60字的处置/核查建议，最多3条"]}\n'
    "highlights 最多 4 条；没有可说的可为空数组。"
)


def _as_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return int(value or 0)
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _short(value: Any, limit: int = 48) -> str:
    return str(value or "").strip()[:limit]


def _risk_distribution(raw: Any) -> dict[str, int]:
    data = raw if isinstance(raw, dict) else {}
    return {level: _as_int(data.get(level)) for level in _RISK_LEVELS}


def _patrol_overview(raw: Any) -> dict[str, Any]:
    ov = raw if isinstance(raw, dict) else {}
    runs = ov.get("runs") if isinstance(ov.get("runs"), dict) else {}
    latest = ov.get("latest") if isinstance(ov.get("latest"), dict) else None
    rules: list[dict[str, Any]] = []
    for item in (ov.get("rules_top") or [])[:5]:
        if not isinstance(item, dict):
            continue
        key = _short(item.get("key") or item.get("rule"))
        name = _short(item.get("name"))
        if not key and not name:
            continue
        rules.append({"rule": key, "name": name, "count": _as_int(item.get("count"))})
    out: dict[str, Any] = {
        "available": _as_int(runs.get("total")) > 0,
        "window_hours": _as_int(ov.get("window_hours")) or 24,
        "runs": {
            "total": _as_int(runs.get("total")),
            "ok": _as_int(runs.get("ok")),
            "degraded": _as_int(runs.get("degraded")),
            "failed": _as_int(runs.get("failed")),
            "skipped": _as_int(runs.get("skipped")),
        },
        "candidate_hits": _as_int(ov.get("candidate_hits")),
        "unique_ips": _as_int(ov.get("unique_ips")),
        "would_block_ips": _as_int(ov.get("would_block_ips")),
        "would_block_hits": _as_int(ov.get("would_block_hits")),
        "account_findings": _as_int(ov.get("account_findings")),
        "rules_top": rules,
    }
    if latest:
        status = _short(latest.get("status"), 16).lower()
        out["latest"] = {
            "status": status if status in _PATROL_STATUS else "unknown",
            "fetched": _as_int(latest.get("fetched")),
            "candidate_count": _as_int(latest.get("candidate_count")),
            "would_block": _as_int(latest.get("would_block")),
            "duration_ms": _as_int(latest.get("duration_ms")),
            "created_at": _short(latest.get("created_at"), 32),
        }
    return out


def _edge_protection(raw: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for src in raw if isinstance(raw, list) else []:
        if not isinstance(src, dict):
            continue
        code = _short(src.get("source_code"), 24).lower()
        if not code:
            continue
        items.append({
            "source": code,
            "available": src.get("source") != "store_empty",
            "requests": _as_int(src.get("requests")),
            "attack_ips": _as_int(src.get("src_ips")),
        })
    return items


def build_payload(data: dict[str, Any]) -> dict[str, Any]:
    """构造待发给模型的脱敏大盘指标摘要（只读，公开给测试）。

    只挑白名单字段；``recent_alerts``、``ineffective_block.items``、
    设备名/标签、告警标题、IP、账号、域名、URL 一律不进 payload。
    """
    data = data if isinstance(data, dict) else {}
    ineffective = data.get("ineffective_block")
    ineffective = ineffective if isinstance(ineffective, dict) else {}
    patrol_raw = data.get("patrol_overview")
    patrol_raw = patrol_raw if isinstance(patrol_raw, dict) else {}
    return {
        "as_of": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window": {
            "patrol_hours": _as_int(patrol_raw.get("window_hours")) or 24,
            "lba_hours": 24,
            "edge_hours": 24,
            "ineffective_block_hours": 24,
        },
        "alerts": {
            "today": _as_int(data.get("alerts_today")),
            "total": _as_int(data.get("alerts_total")),
            "risk_distribution": _risk_distribution(data.get("risk_distribution")),
        },
        "blocklist": {
            "active": _as_int(data.get("ioc_active")),
            "expired": _as_int(data.get("ioc_expired")),
            "rejected": _as_int(data.get("ioc_rejected")),
            "whitelist_count": _as_int(data.get("whitelist_count")),
        },
        "devices": {
            "online": _as_int(data.get("device_online")),
            "total": _as_int(data.get("device_total")),
        },
        "tasks": {
            "pending": _as_int(data.get("task_pending")),
            "success": _as_int(data.get("task_success")),
            "failed": _as_int(data.get("task_failed")),
            "total": _as_int(data.get("task_total")),
        },
        "user_behavior": {
            "available": data.get("lba_source") != "store_empty",
            "active_users": _as_int(data.get("lba_active_users")),
            "devices": _as_int(data.get("lba_devices")),
            "high_risk_users": _as_int(data.get("lba_high_risk_users")),
            "pending_anomaly": _as_int(data.get("lba_pending_anomaly")),
        },
        "edge_protection": _edge_protection(data.get("edge_protection")),
        "patrol": _patrol_overview(data.get("patrol_overview")),
        "ineffective_block": {
            "ips": _as_int(ineffective.get("ips")),
            "records": _as_int(ineffective.get("records")),
        },
        "kill_switch": bool(data.get("kill_switch")),
    }


def fingerprint(data: dict[str, Any]) -> str:
    """按大盘指标算指纹，用于判断缓存的大盘总结是否已过期。

    ``as_of`` 是生成时刻、每次都会变，必须排除在指纹之外；其余字段都是
    纯指标，指标不变就复用上次总结。
    """
    payload = build_payload(data)
    payload.pop("as_of", None)
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _iso_now() -> str:
    return utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ai_reply(text: str) -> dict[str, Any]:
    """解析模型回复为固定结构；非 JSON / 缺内容时抛 ValueError 由调用方降级。"""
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

    risk = str(obj.get("risk_level") or obj.get("risk") or "").strip().lower()
    risk_level = _RISK_ALIASES.get(risk, "unknown")
    summary = str(obj.get("summary") or obj.get("conclusion") or "").strip()[:400]

    highlights: list[dict[str, str]] = []
    raw_highlights = obj.get("highlights") or obj.get("findings") or []
    if isinstance(raw_highlights, list):
        for item in raw_highlights[:4]:
            if isinstance(item, dict):
                label = str(item.get("label") or item.get("name") or "").strip()[:40]
                detail = str(item.get("detail") or item.get("reason")
                             or item.get("desc") or "").strip()[:200]
                if label or detail:
                    highlights.append({"label": label, "detail": detail})
            elif str(item or "").strip():
                highlights.append({"label": "", "detail": str(item).strip()[:200]})

    advice_raw = obj.get("advice") or obj.get("suggestions") or []
    if isinstance(advice_raw, str):
        advice_raw = [advice_raw]
    advice: list[str] = []
    if isinstance(advice_raw, list):
        for item in advice_raw[:4]:
            text_item = str(item or "").strip()[:200]
            if text_item:
                advice.append(text_item)

    if not (summary or highlights or advice):
        raise ValueError("JSON 缺少 summary / highlights / advice")
    return {"risk_level": risk_level, "summary": summary,
            "highlights": highlights, "advice": advice}


def _skipped(reason: str) -> dict[str, Any]:
    return {
        "status": "skipped", "reason": reason, "error": reason,
        "level": ai_guard.current_level(), "model": "", "created_at": _iso_now(),
    }


def analyze(db: Session, data: dict[str, Any]) -> dict[str, Any]:
    """对首页大盘数据做一次 AI 总结，返回可直接存缓存/给前端的字典。

    不抛业务异常：未配置 / 档位 none / 被拦截 / 调用失败 / 非 JSON 都收敛为
    status 字段；真实外发与审计由 :func:`app.services.ai.guard.send` 完成。
    """
    if not ai_client.configured():
        return _skipped("未配置 AI 接入：到「AI 接入」页填写接口地址与 API Key")
    level = ai_guard.current_level()
    if level == "none":
        return _skipped("AI 外发档位为「不外发」：到「AI 接入」页调整档位后再试")

    payload = build_payload(data)
    model = ai_client.model_name()
    try:
        reply = ai_guard.send(
            db=db, purpose=PURPOSE, instruction=INSTRUCTION,
            payload=payload, fields=list(AUDIT_FIELDS), redactions=0, timeout=25,
        )
    except Exception as exc:  # noqa: BLE001 - AI 总结不能反噬大盘
        logger.warning("大盘 AI 总结调用异常：%s", exc)
        return {
            "status": "failed", "error": f"AI 调用异常：{exc}"[:300],
            "level": level, "model": model, "created_at": _iso_now(),
        }

    if not reply.ok:
        logger.info("大盘 AI 总结未产出：status=%s reason=%s", reply.status, reply.reason)
        return {
            "status": reply.status, "error": (reply.reason or "")[:300],
            "level": level, "model": model, "created_at": _iso_now(),
        }

    base = {"status": "ok", "level": level, "model": model, "created_at": _iso_now()}
    try:
        parsed = _parse_ai_reply(reply.text or "")
    except Exception as exc:  # noqa: BLE001 - 保留原文供人工判读
        logger.info("大盘 AI 总结回复解析失败：%s", exc)
        return {
            **base, "parsed": False,
            "error": f"模型回复不是约定的 JSON：{exc}"[:200],
            "text": (reply.text or "")[:4000],
        }
    parsed.update(base, parsed=True)
    return parsed
