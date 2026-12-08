"""OpenAI 兼容的对话补全客户端。

只做一件事：把 messages 发出去、把第一段文本拿回来。**不重试、不缓存**——
巡检和研判失败时应该尽快回退规则结果，重试只会拖长任务耗时，还会把同一份
数据重复留在对方日志里。

豆包（火山方舟）与 OpenAI 走的是同一个协议，差别只在 base URL 与 model：

- 火山方舟 ``https://ark.cn-beijing.volces.com/api/v3``，model 填 Model ID
  或推理接入点 ID（``ep-`` 开头）；
- OpenAI    ``https://api.openai.com/v1``。

用标准库 urllib 而不是 httpx，是为了让这个模块在没有第三方依赖时也能被
单测直接导入（AI 层最该被测的就是"发什么"，不该被网络库拖住）。
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from app.runtime import runtime

# 只用于审计日志里标"发给了谁"，不影响调用（任何 OpenAI 兼容端点都能用）
PROVIDER_HOSTS = (
    ("ark", "ark.cn-beijing.volces.com"),
    ("openai", "api.openai.com"),
    ("dashscope", "dashscope.aliyuncs.com"),
    ("deepseek", "api.deepseek.com"),
    ("moonshot", "api.moonshot.cn"),
)


def base_url() -> str:
    return (runtime.ai_llm_base_url or "").strip().rstrip("/")


def api_key() -> str:
    return (runtime.ai_llm_api_key or "").strip()


def configured() -> bool:
    """未配置 base_url 或 key 时，所有 AI 调用都直接跳过、走规则结果。"""
    return bool(base_url() and api_key())


@dataclass(frozen=True)
class Endpoint:
    """一次调用要打的地址与凭据。

    默认取运行期配置（页面保存的值），但「测试连接」需要能测**页面上还没保存**
    的内容——运维改完地址/密钥想先验证再落库，是更自然的顺序。所以把地址和
    凭据收进一个小对象，让调用方能传一份临时的进来，而不必先写库。
    """

    base_url: str = ""
    api_key: str = ""

    @property
    def ready(self) -> bool:
        return bool(self.base_url and self.api_key)

    @property
    def display(self) -> str:
        """给人看的地址：只留 scheme+host+path。

        query 里可能塞着 token（有些网关就是这么传的），不能出现在页面、审计
        或错误提示里，所以统一剥掉 query/fragment/userinfo。
        """
        try:
            parts = urllib.parse.urlsplit(self.base_url)
        except ValueError:
            return ""
        if not parts.scheme or not parts.hostname:
            return ""
        return f"{parts.scheme}://{parts.hostname}{parts.path}".rstrip("/")


def current_endpoint() -> Endpoint:
    return Endpoint(base_url=base_url(), api_key=api_key())


def provider_of(url: str | None = None) -> str:
    host = (url if url is not None else base_url()).lower()
    for name, fragment in PROVIDER_HOSTS:
        if fragment in host:
            return name
    return "compatible"


def model_name(model: str | None = None) -> str:
    return (model or runtime.ai_llm_model or "gpt-4o-mini").strip()


def complete(messages: list[dict], *, model: str | None = None,
             temperature: float = 0.3, timeout: int = 20,
             max_tokens: int | None = None,
             endpoint: Endpoint | None = None) -> str:
    """调用 ``/chat/completions``，返回第一段回复文本。

    失败一律抛 ``RuntimeError``，由上层（``ai.guard``）统一记失败状态并回退，
    这样"AI 挂了"永远不会变成"巡检挂了"。

    ``endpoint`` 只在「测试连接」时传：测的是页面上还没保存的地址与密钥。
    业务调用一律不传，用运行期配置。
    """
    target = endpoint or current_endpoint()
    if not target.ready:
        raise RuntimeError("未配置 AI_LLM_BASE_URL / AI_LLM_API_KEY")

    body: dict = {
        "model": model_name(model),
        "messages": messages,
        "temperature": temperature,
    }
    if max_tokens:
        body["max_tokens"] = int(max_tokens)

    try:
        req = urllib.request.Request(
            f"{target.base_url}/chat/completions",
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {target.api_key}",
            },
        )
    except ValueError as exc:
        # 地址里有非法字符（空格、中文句号之类）时，Request 在发出去之前就抛，
        # 不收进 RuntimeError 的话会一路冒到接口层变成 500，测试按钮就白点了
        raise RuntimeError(f"地址不合法：{exc}") from exc
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "ignore")[:200]
        except Exception:  # noqa: BLE001 - 读错误体失败不影响报错
            pass
        raise RuntimeError(f"HTTP {exc.code} {detail}") from exc
    except Exception as exc:  # noqa: BLE001 - 网络/解析错误统一收敛
        raise RuntimeError(str(exc)) from exc

    content = ((payload.get("choices") or [{}])[0]
               .get("message", {}).get("content") or "")
    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("接口返回空内容")
    return content.strip()
