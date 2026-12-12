"""巡检结果的通知出口：写一条告警记录 + 可选推飞书卡片。

为什么通知独立成模块
--------------------
巡检本身只负责「判定」。通知失败（webhook 挂了、飞书限流）绝不能让一轮巡检
变成 failed —— 判定结果已经落库，通知只是出口。所以这里的每个函数都不抛异常，
统一返回 ``(ok, 详情)``，由调用方写进 ``summary.notify``。

为什么同时写告警表
------------------
5 分钟一轮的巡检，运营不会一直盯着巡检页；告警页是所有人日常看的地方，
把「待处置 IP + 命中规则 + 证据」写进去，才有统一的入口。
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any

import requests

logger = logging.getLogger("aegis")

FEISHU_TIMEOUT = 6
MAX_EVIDENCE_PER_RULE = 2
# 与 enums.risk 同一套取值（critical/high/medium/low），告警页据此着色
_RISK_BY_SEVERITY = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "low", 0: "low"}


def risk_level(severity: int) -> str:
    return _RISK_BY_SEVERITY.get(int(severity or 0), "low")


def _rule_line(rule: dict[str, Any]) -> str:
    """一条规则 → 一行文字：名称 ×次数（门槛）。"""
    name = rule.get("name") or rule.get("key") or "—"
    count = rule.get("count")
    threshold = rule.get("threshold") or ""
    head = f"{name}×{count}" if count else str(name)
    return f"{head}（{threshold}）" if threshold else head


def candidates_payload(candidates: list[Any], max_items: int = 10) -> list[dict[str, Any]]:
    """候选 → 可落库/可进卡片的纯净结构（不依赖 ORM，方便测试与复用）。"""
    actionable = [c for c in candidates if c.decision in {"would_block", "ban_ineffective"}]
    actionable.sort(key=lambda c: (c.decision != "would_block", -c.severity, -c.hits))
    out: list[dict[str, Any]] = []
    for candidate in actionable[:max_items]:
        rules = []
        for rule in candidate.rules_payload():
            rules.append({
                "key": rule.get("key"), "name": rule.get("name"),
                "count": rule.get("count"), "threshold": rule.get("threshold"),
                "desc": rule.get("desc"),
                "evidence": list(rule.get("evidence") or [])[:MAX_EVIDENCE_PER_RULE],
            })
        out.append({
            "ip": candidate.ip,
            "hits": candidate.hits,
            "severity": candidate.severity,
            "streams": sorted(candidate.streams),
            "decision": candidate.decision,
            "reason": candidate.decision_reason,
            "rules": rules,
            "samples": list(candidate.samples)[:3],
        })
    return out


def alert_payload(run_id: int, items: list[dict[str, Any]], would_block: int,
                  window_start: datetime, window_end: datetime) -> dict[str, Any]:
    """告警 raw_payload：只放「给人判断」需要的东西，不含原始日志全文。"""
    return {
        "run_id": run_id,
        "window": {"start": window_start.isoformat() + "Z",
                   "end": window_end.isoformat() + "Z"},
        "would_block": would_block,
        "items": items,
        "note": ("由日志巡检产生：处置走巡检链路，本告警不再触发二次封禁。"
                 "证据为设备日志中的 URL / 参数片段，可回 Graylog 按 IP + 时间窗核对。"),
    }


def title_of(items: list[dict[str, Any]]) -> str:
    if not items:
        return "日志巡检：无待处置 IP"
    top_rules = []
    for item in items:
        for rule in item["rules"]:
            if rule["name"] not in top_rules:
                top_rules.append(rule["name"])
    suffix = "、".join(top_rules[:2])
    return f"日志巡检：{len(items)} 个 IP 待处置" + (f"（{suffix}）" if suffix else "")


def _ip_block(index: int, item: dict[str, Any]) -> dict[str, Any]:
    head = f"**{index}. {item['ip']}**　严重度 {item['severity']}　{item['hits']} 次"
    if item["streams"]:
        head += f"　流量 {'/'.join(item['streams'])}"
    lines = [head]
    for rule in item["rules"]:
        lines.append(f"- {_rule_line(rule)}")
        for evidence in rule["evidence"]:
            lines.append(f"  证据：`{evidence}`")
    if item.get("reason"):
        lines.append(f"　处置：{item['reason']}")
    return {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}}


def build_card(items: list[dict[str, Any]], would_block: int, run_id: int,
               window_start: datetime, window_end: datetime) -> dict[str, Any]:
    """飞书自定义机器人卡片（interactive）。"""
    start = window_start.strftime("%m-%d %H:%M")
    end = window_end.strftime("%H:%M")
    elements: list[dict[str, Any]] = [
        {"tag": "div", "text": {"tag": "lark_md", "content":
            f"窗口 {start} → {end}（UTC）　待处置 **{would_block}** 个 IP"}},
        {"tag": "hr"},
    ]
    for index, item in enumerate(items, start=1):
        elements.append(_ip_block(index, item))
        elements.append({"tag": "hr"})
    elements.append({"tag": "note", "elements": [{"tag": "plain_text", "content":
        f"巡检批次 #{run_id} · 处置入口：AegisSoc → AI 分析 → 日志巡检"}]})
    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "red" if would_block else "orange",
                "title": {"tag": "plain_text", "content": title_of(items)},
            },
            "elements": elements,
        },
    }


def send_feishu(url: str, payload: dict[str, Any], timeout: float = FEISHU_TIMEOUT
                ) -> tuple[bool, str]:
    """推一张卡片。失败只返回原因，不抛——通知不能影响巡检结果落库。

    飞书成功返回 ``{"code": 0}`` 或 ``{"StatusCode": 0}``（新旧两版接口），
    两者都要认；只认 HTTP 200 会把「签名错误」当成成功。
    """
    if not url:
        return False, "未配置 Webhook"
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
    except requests.RequestException as exc:
        logger.warning("飞书通知发送失败：%s", exc)
        return False, str(exc)[:200]
    text = (resp.text or "")[:500]
    if resp.status_code != 200:
        return False, f"HTTP {resp.status_code}: {text}"
    try:
        data = json.loads(resp.text or "{}")
    except json.JSONDecodeError:
        return False, f"返回非 JSON：{text}"
    code = data.get("code", data.get("StatusCode", 0))
    if code not in (0, "0", None):
        return False, f"飞书返回 code={code} msg={data.get('msg') or data.get('StatusMessage')}"
    return True, "ok"
