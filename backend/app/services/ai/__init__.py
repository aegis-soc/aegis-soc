"""AI 外发层：字段分级 + 脱敏 + 出网复检 + 审计。

对外只暴露 ``guard.send()``——所有 AI 调用必须走这个出口，业务代码不得自己
拼 HTTP 请求，也不得跳过 ``redact``。模块分工：

- ``redact``  字段白名单（default-deny）与脱敏规则，C 档字段不在任何白名单里；
- ``client``  OpenAI 兼容调用（豆包方舟 / OpenAI / 其他兼容端点）；
- ``guard``   档位闸门、出网复检、审计落库，失败统一回退规则结果。

口径详见 ``docs/ai-data-boundary.md``。
"""
from app.services.ai import client, guard, redact
from app.services.ai.guard import AiReply, current_level, probe, recent_calls, send

__all__ = ["AiReply", "client", "current_level", "guard", "probe", "recent_calls",
           "redact", "send"]
