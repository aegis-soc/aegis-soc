"""AI 接入状态与外发审计（只读）。

权限沿用 ``inspection:read``——这和巡检是同一类问题：看「AI 做了什么、发出去了
什么」，而不是改配置。配置仍只在环境变量里，页面只做展示：密钥不落库、不进
前端，攻击面最小；要换模型/换档位改 `.env` 重启即可。

这里额外做一件数据库看不出来的事：**把配置组合翻译成一句人话的诊断**。运维
最常见的问题是「为什么我的总结没有 AI 标签」，原因只有三种——没配接口、
档位被设成 none、调用失败；页面上直接给结论比让人翻日志快得多。
"""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.common import ok
from app.config import settings
from app.database import get_db, utcnow
from app.deps import require_perms
from app.models import AiCallLog
from app.services import ai
from app.services.ai import client as ai_client
from app.services.ai import redact

router = APIRouter(tags=["AI 外发"])


def _notes(configured: bool, level: str) -> list[dict[str, str]]:
    """按严重度排列的提示；空列表表示配置健康。"""
    items: list[dict[str, str]] = []
    if not configured:
        items.append({
            "level": "warning",
            "text": "未配置 AI_LLM_BASE_URL / AI_LLM_API_KEY：所有 AI 分析自动跳过，"
                    "巡检总结回退内置规则模板，不会发起任何外发请求。",
        })
    if level == "none":
        items.append({
            "level": "warning",
            "text": "AI_EXTERNAL_LEVEL=none：已完全关闭外发。即使配了接口也不会有任何调用。",
        })
    if not (settings.ai_redact_salt or "").strip():
        items.append({
            "level": "warning",
            "text": "未设置 AI_REDACT_SALT：账号别名用内置常量做 HMAC，工号空间小、可被穷举。"
                    "建议填随机 32 字节（换盐后历史别名无法再对齐）。",
        })
    if configured and level == "summary":
        items.append({
            "level": "info",
            "text": "当前档位 summary：只外发 A 档（规则名、动作、严重度、计数、路径、国家）。"
                    "URL 参数值、账号、域名、UA 原文一律不外发。",
        })
    return items


@router.get("/ai/status")
def ai_status(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """接入状态 + 24h 调用分布 + 最近一次调用。"""
    configured = ai_client.configured()
    level = ai.current_level()

    since = utcnow() - timedelta(hours=24)
    stats = {"ok": 0, "blocked": 0, "failed": 0}
    chars_in = chars_out = 0
    for status, count, cin, cout in db.query(
        AiCallLog.status, func.count(AiCallLog.id),
        func.sum(AiCallLog.chars_in), func.sum(AiCallLog.chars_out),
    ).filter(AiCallLog.created_at >= since).group_by(AiCallLog.status).all():
        stats[str(status)] = int(count or 0)
        chars_in += int(cin or 0)
        chars_out += int(cout or 0)

    last = ai.recent_calls(db, limit=1)
    last_error = (db.query(AiCallLog.error)
                  .filter(AiCallLog.status == "failed",
                          AiCallLog.error.isnot(None))
                  .order_by(AiCallLog.id.desc()).limit(1).scalar())

    return ok({
        "configured": configured,
        "level": level,
        "levels": list(redact.LEVELS),
        "provider": ai_client.provider_of(),
        "model": ai_client.model_name(),
        "base_url": ai_client.base_url(),
        "key_set": bool(ai_client.api_key()),
        "redact_salt_set": bool((settings.ai_redact_salt or "").strip()),
        "window_hours": 24,
        "stats": stats,
        "chars_in": chars_in,
        "chars_out": chars_out,
        "last_call": last[0] if last else None,
        "last_error": last_error,
        "notes": _notes(configured, level),
        "field_scope": {
            "safe": sorted(redact.SAFE_FIELDS),
            "masked": sorted(redact.MASKED_FIELDS),
            "forbidden_count": len(redact.FORBIDDEN_FIELDS),
        },
    })


@router.get("/ai/calls")
def ai_calls(
    limit: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """最近的外发记录。按时间倒序，含被拦截与失败。"""
    return ok({"items": ai.recent_calls(db, limit=limit)})
