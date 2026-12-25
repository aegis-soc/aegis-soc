"""AI 外发的统一出口（guard）。

**所有** AI 调用都必须走这里，禁止业务代码自己拼 HTTP 请求。这里做四件事，
顺序不能变：

1. 档位闸门：``AI_EXTERNAL_LEVEL=none`` 或未配置接口时直接跳过，返回的
   ``text`` 为 ``None``，调用方回退规则结果；
2. 出网复检：对最终报文做 ``scan_sensitive``，命中敏感模式**拒发**
   （fail-closed）。命中说明上游脱敏有漏洞，应该修上游——这里不自动替换，
   否则漏洞会被悄悄掩盖；唯一例外是管理员显式选择的 ``full``（全量）档：
   命中项只写入审计 ``sensitive`` 供核对，不拦截（该档本就允许 C 档原文）；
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

from app.runtime import runtime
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
    level = (runtime.ai_external_level or "summary").strip().lower()
    return level if level in redact.LEVELS else "summary"


def _hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:16]


def _record(db: Session, *, purpose: str, level: str, status: str,
            fields: list[str], chars_in: int, chars_out: int, redactions: int,
            sensitive: list[str], duration_ms: int, prompt_hash: str,
            reply_hash: str, error: str,
            provider: str | None = None, model: str | None = None) -> None:
    """审计写失败不能反噬业务：记应用日志后继续。

    ``provider`` / ``model`` 默认取运行期配置；「测试连接」测的可能是页面上还没
    保存的地址，得由调用方把实际打的那个标进来，否则审计会指向错误的端点。
    """
    row = AiCallLog(
        purpose=purpose[:64], level=level,
        provider=provider or client.provider_of(),
        model=(model or client.model_name())[:64],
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
    if hits and target != "full":
        _record(db, purpose=purpose, level=target, status="blocked",
                fields=fields, chars_in=len(body), chars_out=0,
                redactions=redactions, sensitive=hits, duration_ms=0,
                prompt_hash=_hash(body), reply_hash="",
                error="出口复检命中：" + "、".join(hits))
        logger.warning("AI 外发被拦截（%s）：命中 %s", purpose, "、".join(hits))
        return AiReply(None, "blocked", "出口复检命中：" + "、".join(hits))
    if hits:
        # full 档：C 档内容本来就会命中复检模式，记录命中项供审计核对，不拦截
        logger.info("AI 全量档外发（%s）：复检命中 %s，按 full 档放行",
                    purpose, "、".join(hits))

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
                redactions=redactions, sensitive=hits, duration_ms=elapsed,
                prompt_hash=_hash(content), reply_hash="", error=str(exc))
        logger.warning("AI 调用失败（%s）：%s", purpose, exc)
        return AiReply(None, "failed", str(exc))

    elapsed = int((time.monotonic() - started) * 1000)
    _record(db, purpose=purpose, level=target, status="ok",
            fields=fields, chars_in=len(content), chars_out=len(text),
            redactions=redactions, sensitive=hits, duration_ms=elapsed,
            prompt_hash=_hash(content), reply_hash=_hash(text), error="")
    return AiReply(text, "ok", "")


# --------------------------------------------------------------- 连通性测试

# 测试请求用的固定消息：**不含任何业务数据、不含任何可脱敏字段**。
# 它是一次单向握手，唯一目的是证明「地址通、密钥认、模型在」。
PROBE_MESSAGES: tuple[dict[str, str], ...] = (
    {"role": "user", "content": "Reply with exactly: pong"},
)
# 审计里记的字符数就是这句握手语的长度：测试流量也是外发，量不大但不该记成 0
HANDSHAKE_LEN = len(PROBE_MESSAGES[0]["content"])

# 失败翻译表：(匹配片段, 原因, 建议)，**顺序有意义**——先具体后笼统。
# 光回一句 "HTTP 401" 等于让运维去猜，而配错的地方就那几种，能直接指出来就没必要猜。
_DIAGNOSES: tuple[tuple[str, str, str], ...] = (
    ("HTTP 401", "接口拒绝了这个密钥（401）",
     "确认 Key 复制完整（前后别带空格换行）、属于该平台；刚换过 Key 的话先保存再测。"),
    ("HTTP 403", "密钥没有调用权限（403）",
     "确认该 Key 已开通此模型：方舟需在控制台给推理接入点授权，OpenAI 需项目权限。"),
    ("HTTP 404", "接口地址路径不对（404）",
     "地址只填到版本号为止：火山方舟 /api/v3、OpenAI /v1，不要带 /chat/completions。"),
    ("HTTP 429", "被限流或额度不足（429）",
     "稍后重试；持续如此请查账户余额与模型的 QPS 配额。"),
    ("HTTP 400", "请求被拒绝（400）",
     "多半是模型名不对：方舟填 Model ID 或 ep- 开头的接入点 ID，其它平台填官方模型名。"),
    ("HTTP 5", "对方服务异常（5xx）", "上游故障，本地配置没问题；过几分钟再测。"),
    ("返回空内容", "接口通了但没有回复",
     "端点可能不是 chat/completions 兼容接口，或该模型被内容策略拦下。"),
    ("timed out", "连接超时",
     "先确认这台机器能出网（curl 同一地址）；要走代理得在后端进程的环境变量里配 http_proxy/https_proxy。"),
    ("getaddrinfo", "域名解析失败", "检查地址拼写；DNS 解析不了外部域名时换 IP 或在系统层补 DNS。"),
    ("Name or service not known", "域名解析失败", "检查地址拼写，或该主机没有可用 DNS。"),
    ("10061", "端口拒绝连接",
     "地址能解析但端口没开：确认是不是内网代理、端口号是否写错、对方是否需要走 https。"),
    ("Connection refused", "端口拒绝连接", "端口没开或服务没起：确认地址与端口，以及是否该用 https。"),
    ("WRONG_VERSION_NUMBER", "协议不匹配（https 打到了 http 端口）",
     "把地址的 http:// 改成 https://，或反过来。"),
    ("certificate verify failed", "TLS 证书校验失败",
     "对方用的是自签证书或中间有代理拦截；换官方地址，别用 HTTPS 代理的 MITM 证书。"),
    ("Remote end closed connection", "对端在返回响应前关闭了连接",
     "地址/端口可能不对（例如 https 打到了不提供 HTTPS 的端口），或出网被防火墙、"
     "代理直接重置、上游网关主动断开。先在能出网的机器上 curl 同一地址确认；"
     "要走代理需在后端进程环境变量里配 http_proxy/https_proxy。"),
    ("Connection reset by peer", "连接被对端重置",
     "常见于代理/防火墙拦截或服务端主动断开：确认这台机器能出网，并检查是否需要配置 http_proxy/https_proxy。"),
    ("EOF occurred in violation of protocol", "TLS 握手被中断",
     "确认地址的 http/https 协议与端口匹配，以及中间代理没有拦截 TLS。"),
    ("地址不合法", "接口地址里有空格或非法字符",
     "去掉地址里的空格、换行或中文标点；复制粘贴时最容易带进来。"),
    ("control characters", "接口地址里有空格或非法字符",
     "去掉地址里的空格、换行或中文标点；复制粘贴时最容易带进来。"),
)


def _diagnose(error: str) -> tuple[str, str]:
    """把底层错误翻成「原因 + 下一步」。认不出来就原样给出，不编。"""
    text = error or ""
    for fragment, reason, advice in _DIAGNOSES:
        if fragment.lower() in text.lower():
            return reason, advice
    if not text:
        return "调用失败但没有错误信息", "看后端日志（aegis 日志里会有完整堆栈）。"
    return "调用失败", "对照下面的原始错误排查；看不出原因时先确认网络能通到该地址。"


def _key_tail(key: str) -> str:
    """只回尾号 4 位，用来确认「测的是哪把钥匙」。太短的 key 直接不回。"""
    key = (key or "").strip()
    return key[-4:] if len(key) >= 12 else ""


def probe(*, db: Session, base_url: str | None = None, api_key: str | None = None,
          model: str | None = None, timeout: int = 15,
          source: str = "saved") -> dict[str, Any]:
    """测一次连通性：地址对不对、密钥认不认、模型在不在。

    三个刻意的设计：

    1. **不带业务数据**。消息是固定的 "Reply with exactly: pong"，既没有日志
       字段也没有脱敏负担，所以它不走 :func:`send` 的字段白名单——那里是为了
       拦住业务数据，而这里本来就没有业务数据；
    2. **可以测还没保存的配置**。``base_url`` / ``api_key`` / ``model`` 传空就
       用当前生效值，传了就用传的（页面把输入框里的内容一起带过来）。运维改完
       想先验证再落库，不该被迫「先保存一个可能是错的配置」；
    3. **失败也记审计**。测不通往往比测通更值得留痕——那是配置改坏的第一个证据。
    """
    if db is None:
        raise ValueError("连通性测试必须带审计会话（db）")

    current = client.current_endpoint()
    override_url = (base_url or "").strip()
    override_key = (api_key or "").strip()
    target = client.Endpoint(
        base_url=(override_url.rstrip("/") or current.base_url),
        api_key=(override_key or current.api_key),
    )
    used_model = client.model_name(model)
    level = current_level()
    hints: list[str] = []

    def result(status: str, reason: str = "", advice: str = "",
               reply: str = "", raw: str = "", ms: int = 0) -> dict[str, Any]:
        if target.api_key and len(target.api_key) < 12:
            hints.append(f"密钥只有 {len(target.api_key)} 位，多数平台的 Key 在 30 位以上，"
                         "确认没有漏复制。")
        if level == "none":
            hints.append("外发档位是「不外发」：连通性正常也不会产生任何 AI 调用，"
                         "改成「仅摘要」「摘要 + 脱敏特征」或「全量（慎重）」后才生效。")
        if level == "full":
            hints.append("当前外发档位是「全量（含 C 档敏感原文）」：调用会发送未脱敏的"
                         "IP、账号、URL 与错误原文，仅确认合规且模型可信时使用。")
        return {
            "ok": status == "ok", "status": status,
            "duration_ms": int(ms),
            "provider": client.provider_of(target.base_url) if target.base_url else "",
            "model": used_model,
            "endpoint": target.display,
            "key_tail": _key_tail(target.api_key),
            "level": level,
            "source": source,
            "reply_preview": reply[:120].replace("\n", " ").strip(),
            "reason": reason, "advice": advice,
            "raw_error": raw[:200],
            "hints": hints,
        }

    if not target.base_url:
        return result("invalid", "还没有填接口地址",
                      "填到版本号为止，例如 https://ark.cn-beijing.volces.com/api/v3")
    if not target.base_url.lower().startswith(("http://", "https://")):
        return result("invalid", "接口地址必须以 http:// 或 https:// 开头",
                      "补上协议头；只填域名会当成相对路径，发不出去。")
    if not target.display:
        return result("invalid", "接口地址解析不出主机名", "检查地址是否写错，例如多余的冒号或空格。")
    if not target.api_key:
        return result("invalid", "还没有填 API Key",
                      "填 Key 后可直接测试；不想改现有 Key 就留空，会用已保存的那把。")

    started = time.monotonic()
    try:
        text = client.complete(list(PROBE_MESSAGES), model=model, temperature=0,
                               timeout=timeout, max_tokens=16, endpoint=target)
    except RuntimeError as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        reason, advice = _diagnose(str(exc))
        _record(db, purpose="connectivity_test", level=level, status="failed",
                fields=[], chars_in=HANDSHAKE_LEN, chars_out=0, redactions=0, sensitive=[],
                duration_ms=elapsed, prompt_hash=_hash(PROBE_MESSAGES[0]["content"]),
                reply_hash="", error=str(exc),
                provider=client.provider_of(target.base_url), model=used_model)
        logger.warning("AI 连通性测试失败（%s）：%s", target.display, exc)
        return result("failed", reason, advice, raw=str(exc), ms=elapsed)

    elapsed = int((time.monotonic() - started) * 1000)
    _record(db, purpose="connectivity_test", level=level, status="ok",
            fields=[], chars_in=HANDSHAKE_LEN, chars_out=len(text), redactions=0,
            sensitive=[],
            duration_ms=elapsed, prompt_hash=_hash(PROBE_MESSAGES[0]["content"]),
            reply_hash=_hash(text), error="",
            provider=client.provider_of(target.base_url), model=used_model)
    return result("ok", reply=text, ms=elapsed)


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
