"""AI 外发的统一出口（guard）。

**所有** AI 调用都必须走这里，禁止业务代码自己拼 HTTP 请求。这里做四件事，
顺序不能变：

1. 档位闸门：``AI_EXTERNAL_LEVEL=none`` 或未配置接口时直接跳过，返回的
   ``text`` 为 ``None``，调用方回退规则结果；
2. 出网复检：对最终报文做 ``scan_sensitive``，命中敏感模式**拒发**
   （fail-closed）。命中说明上游脱敏有漏洞，应该修上游——这里不自动替换，
   否则漏洞会被悄悄掩盖；
3. 调用：``client.complete``，失败一律收敛成 ``status=failed``；
4. 审计：**先落库再返回**。没有审计会话（``db=None``）时直接拒绝外发，
   避免出现"发出去但查不到"的空白。

``chars_in`` 记的是实际发出去的字符数，``redactions`` 由调用方把
``redact_record`` 的返回值带进来——审计要能回答"这次脱敏了几处"。
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.models import AiCallLog
from app.services.ai import client, redact

logger = logging.getLogger("aegis")


@dataclass
class AiReply:
    """调用结果。``text`` 只在 ``status == "ok"`` 时非空。"""

    text: str | None = None
    status: str = "ok"          # ok / skipped / blocked / failed
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok" and bool(self.text)


def current_level() -> str:
    level = (settings.ai_external_level or "summary").strip().lower()
    return level if level in redact.LEVELS else "summary"


def _hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:16]


def _record(db: Session, *, purpose: str, level: str, status: str,
            fields: list[str], chars_in: int, chars_out: int, redactions: int,
            sensitive: list[str], duration_ms: int, prompt_hash: str,
            reply_hash: str, error: str) -> None:
    """审计写失败不能反噬业务：记应用日志后继续。"""
    row = AiCallLog(
        purpose=purpose[:64], level=level,
        provider=client.provider_of(), model=client.model_name()[:64],
        status=status, fields=list(fields or []),
        chars_in=int(chars_in), chars_out=int(chars_out),
        redactions=int(redactions), sensitive=list(sensitive or []),
        duration_ms=int(duration_ms), prompt_hash=prompt_hash,
        reply_hash=reply_hash, error=(error or "")[:255] or None,
    )
    try:
        db.add(row)
        db.commit()
    except Exception as exc:  # noqa: BLE001 - 审计失败不阻断
        logger.warning("AI 外发审计写入失败：%s", exc)
        db.rollback()


def send(*, db: Session, purpose: str, instruction: str, payload: dict[str, Any],
         fields: list[str], redactions: int = 0, level: str | None = None,
         model: str | None = None, temperature: float = 0.3,
         timeout: int = 20) -> AiReply:
    """发一次 AI 分析。返回 ``AiReply``，调用方按 ``status`` 决定是否回退。"""
    target = (level or current_level()).strip().lower()
    if target not in redact.LEVELS:
        target = "summary"

    if target == "none":
        return AiReply(None, "skipped", "AI_EXTERNAL_LEVEL=none")
    if not client.configured():
        return AiReply(None, "skipped", "未配置 AI_LLM_BASE_URL / AI_LLM_API_KEY")
    if db is None:
        raise ValueError("AI 外发必须带审计会话（db），不允许无审计出网")

    body = json.dumps(payload or {}, ensure_ascii=False, default=str)
    hits = redact.scan_sensitive(body)
    if hits:
        _record(db, purpose=purpose, level=target, status="blocked",
                fields=fields, chars_in=len(body), chars_out=0,
                redactions=redactions, sensitive=hits, duration_ms=0,
                prompt_hash=_hash(body), reply_hash="",
                error="出口复检命中：" + "、".join(hits))
        logger.warning("AI 外发被拦截（%s）：命中 %s", purpose, "、".join(hits))
        return AiReply(None, "blocked", "出口复检命中：" + "、".join(hits))

    content = f"{instruction.strip()}\n\n{body}"
    started = time.monotonic()
    try:
        text = client.complete(
            [{"role": "user", "content": content}],
            model=model, temperature=temperature, timeout=timeout,
        )
    except RuntimeError as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        _record(db, purpose=purpose, level=target, status="failed",
                fields=fields, chars_in=len(content), chars_out=0,
                redactions=redactions, sensitive=[], duration_ms=elapsed,
                prompt_hash=_hash(content), reply_hash="", error=str(exc))
        logger.warning("AI 调用失败（%s）：%s", purpose, exc)
        return AiReply(None, "failed", str(exc))

    elapsed = int((time.monotonic() - started) * 1000)
    _record(db, purpose=purpose, level=target, status="ok",
            fields=fields, chars_in=len(content), chars_out=len(text),
            redactions=redactions, sensitive=[], duration_ms=elapsed,
            prompt_hash=_hash(content), reply_hash=_hash(text), error="")
    return AiReply(text, "ok", "")


def recent_calls(db: Session, limit: int = 20) -> list[dict[str, Any]]:
    """最近的外发记录（给运维核对"到底发出去了什么"）。"""
    rows = (db.query(AiCallLog)
            .order_by(AiCallLog.created_at.desc(), AiCallLog.id.desc())
            .limit(max(1, min(int(limit or 20), 200)))
            .all())
    return [{
        "id": row.id,
        "purpose": row.purpose,
        "level": row.level,
        "provider": row.provider,
        "model": row.model,
        "status": row.status,
        "fields": row.fields or [],
        "chars_in": row.chars_in,
        "chars_out": row.chars_out,
        "redactions": row.redactions,
        "sensitive": row.sensitive or [],
        "duration_ms": row.duration_ms,
        "error": row.error,
        "created_at": row.created_at.isoformat() + "Z" if row.created_at else None,
    } for row in rows]
