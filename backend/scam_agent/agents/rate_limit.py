"""模型 429（額度用完）的處理：依伺服器建議的時間等待，並讓同一個行程內的呼叫共用冷卻時間。spec §2、§5.5。

為什麼不交給 HttpRetryOptions：它的退避只有 1～2 秒，額度用完時根本等不到恢復，只是多浪費呼叫次數
（5xx 與逾時仍由它處理，見 llm.LLM_RETRY_OPTIONS）。

為什麼包在 BaseLlm 外面：429 發生在模型呼叫內，Agent 的 on_model_error callback 只能「換成固定回應」，
沒辦法重打一次。包一層模型最乾淨，Agent、規則地板與失敗路徑都不用改：等不起或再次 429 時照常拋出原例外，
由既有的 model_error_fallback 變成 llmFailed（謹慎報告，不判安全）。

備援模型（SCAM_FALLBACK_MODEL，預設關閉）：主模型因為 429 冷卻等不起、或 5xx／逾時重試用完而失敗時，
改用備援模型再試一次；備援也失敗才讓例外往上拋（照常變成 llmFailed）。備援是另一個供應商，不受 Gemini 的共用冷卻影響。

可以等多久：api.py 為每次判讀設定整體期限（deadline_scope），剩餘期限扣掉安全餘量不夠就不等；
沒有期限的路徑（例如 adk web）以設定值 SCAM_LLM_MAX_429_WAIT_S 為上限。
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, AsyncGenerator, Callable, Iterator

import httpx
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.models.registry import LLMRegistry
from google.genai import errors

from scam_agent.agents.llm import describe_llm_error, make_model

log = logging.getLogger(__name__)

DEFAULT_RETRY_DELAY_S = 10.0  # 伺服器沒告訴我們要等多久時的預設值
SAFETY_MARGIN_S = 5.0  # 等完之後還要留給重打與後面步驟的時間

# 這一版 ADK／genai 的模型物件與時鐘都經過這兩個函式，測試可以換掉它們而不用真的等
_now: Callable[[], float] = time.monotonic
_sleep = asyncio.sleep

# 目前這次判讀的期限（單調時鐘的絕對時間）；None 表示沒有期限（adk web 等路徑）
_deadline_at: ContextVar[float | None] = ContextVar("scam_request_deadline_at", default=None)
# 行程內共用的冷卻結束時間：任一呼叫收到 429 就往後推，其他呼叫先等到這個時間
_cooldown_until: float = 0.0

# 這次判讀是否用過備援模型。用「可變的旗標物件」放進 ContextVar：ParallelAgent 的子任務會複製 context，
# 但複本裡拿到的仍是同一個物件，子任務設的旗標外層讀得到。
@dataclass
class FallbackFlag:
    used: bool = False


_fallback_flag: ContextVar[FallbackFlag | None] = ContextVar("scam_fallback_flag", default=None)


@contextmanager
def fallback_scope() -> Iterator[FallbackFlag]:
    """標記「這段程式碼是一次判讀」，備援模型被用到時會在回傳的旗標上記一筆。"""
    flag = FallbackFlag()
    token = _fallback_flag.set(flag)
    try:
        yield flag
    finally:
        _fallback_flag.reset(token)


_RETRY_DELAY = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*s\s*$")


class RateLimitedError(Exception):
    """冷卻時間比剩餘期限長，這次呼叫不打了（等同模型呼叫失敗）。"""


@contextmanager
def deadline_scope(seconds: float) -> Iterator[None]:
    """標記「這段程式碼要在 seconds 秒內完成」，讓模型呼叫知道還能等多久。"""
    token = _deadline_at.set(_now() + seconds)
    try:
        yield
    finally:
        _deadline_at.reset(token)


def reset_cooldown() -> None:
    global _cooldown_until
    _cooldown_until = 0.0


def is_rate_limited(error: BaseException) -> bool:
    """google-genai 的 APIError（ClientError）code 429；ADK 的 _ResourceExhaustedError 是它的子類別。"""
    return isinstance(error, errors.APIError) and error.code == 429


def _walk_details(details: Any) -> Iterator[dict]:
    if isinstance(details, dict):
        yield details
        for v in details.values():
            yield from _walk_details(v)
    elif isinstance(details, list):
        for v in details:
            yield from _walk_details(v)


def retry_delay_s(error: BaseException) -> float:
    """伺服器建議的等待秒數；取不到時用預設值。

    順序：回應內容裡 google.rpc.RetryInfo 的 retryDelay（例如 "17s"、"1.5s"），再來 Retry-After 標頭（秒數）。
    """
    details = getattr(error, "details", None)
    for d in _walk_details(details):
        if str(d.get("@type", "")).endswith("RetryInfo"):
            m = _RETRY_DELAY.match(str(d.get("retryDelay", "")))
            if m:
                return float(m.group(1))
    headers = getattr(getattr(error, "response", None), "headers", None)
    if headers is not None:
        try:
            return max(0.0, float(headers.get("retry-after")))
        except (TypeError, ValueError):
            pass  # 沒有標頭，或是 HTTP 日期格式：用預設值
    return DEFAULT_RETRY_DELAY_S


def is_transient_failure(error: BaseException) -> bool:
    """備援值得一試的失敗：429 冷卻等不起（RateLimitedError、仍是 429）、5xx、逾時／連線錯誤。

    4xx（請求本身有問題）不算：換模型也一樣失敗，只會多燒一次呼叫。
    不綁特定 SDK：genai 的 APIError.code、Anthropic／LiteLLM 例外的 status_code 都看。
    """
    if isinstance(error, (RateLimitedError, TimeoutError, httpx.TimeoutException, httpx.ConnectError)):
        return True
    code = getattr(error, "code", None)
    if not isinstance(code, int):
        code = getattr(error, "status_code", None)
    if isinstance(code, int):
        return code == 429 or 500 <= code < 600
    return type(error).__name__ in ("APITimeoutError", "APIConnectionError", "Timeout", "ServiceUnavailableError")


def _budget(max_wait_s: float) -> float:
    deadline_at = _deadline_at.get()
    if deadline_at is None:
        return max_wait_s
    return deadline_at - _now() - SAFETY_MARGIN_S


def note_cooldown(delay_s: float) -> None:
    global _cooldown_until
    _cooldown_until = max(_cooldown_until, _now() + delay_s)


class RateLimitedLlm(BaseLlm):
    """包住真正的模型：429 時依建議時間等待後重打一次，並讓其他呼叫共用冷卻時間。

    fallback_factory 不為 None 時，主模型的暫時性失敗（見 is_transient_failure）會改用備援模型再試一次。
    """

    inner: BaseLlm
    max_wait_s: float
    fallback_factory: Callable[[], BaseLlm] | None = None
    _fallback: BaseLlm | None = None

    async def _wait_for_cooldown(self) -> None:
        while (wait := _cooldown_until - _now()) > 0:
            if wait > _budget(self.max_wait_s):
                raise RateLimitedError("cooldown longer than remaining time")
            log.info("LLM cooldown, waiting %.1fs", wait)
            await _sleep(wait)

    async def _generate_primary(
        self, llm_request: LlmRequest, stream: bool
    ) -> AsyncGenerator[LlmResponse, None]:
        waited_for_429 = False  # 每次呼叫最多為 429 額外等 1 次
        while True:
            await self._wait_for_cooldown()
            yielded = False
            try:
                async for response in self.inner.generate_content_async(llm_request, stream):
                    yielded = True
                    yield response
                return
            except Exception as e:
                # 已經送出部分串流內容就不能重打（會重複）
                if yielded or not is_rate_limited(e):
                    raise
                delay = retry_delay_s(e)
                note_cooldown(delay)  # 連第二次 429 也記下來：額度還沒恢復，其他呼叫別去撞
                if waited_for_429 or delay > _budget(self.max_wait_s):
                    log.warning("LLM 429, not waiting (%.1fs suggested): %s", delay, describe_llm_error(e))
                    raise
                log.warning("LLM 429, waiting %.1fs before one retry: %s", delay, describe_llm_error(e))
                waited_for_429 = True

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        if self.fallback_factory is None:
            async for response in self._generate_primary(llm_request, stream):
                yield response
            return
        # 備援要用主模型呼叫前的 request：主模型（例如 Gemini）可能會就地改動它
        pristine = llm_request.model_copy(deep=True)
        yielded = False
        try:
            async for response in self._generate_primary(llm_request, stream):
                yielded = True
                yield response
            return
        except Exception as e:
            if yielded or not is_transient_failure(e):
                raise
            primary_error = e
        async for response in self._generate_fallback(pristine, stream, primary_error):
            yield response

    async def _generate_fallback(
        self, llm_request: LlmRequest, stream: bool, primary_error: Exception
    ) -> AsyncGenerator[LlmResponse, None]:
        try:
            if self._fallback is None:
                self._fallback = self.fallback_factory()  # type: ignore[misc]
        except Exception as e:  # 備援建立不起來（沒裝套件等）：當作沒有備援，丟回原本的錯誤
            log.error("fallback model unavailable: %s", type(e).__name__)
            raise primary_error from None
        fallback = self._fallback
        log.warning("primary model failed (%s), trying fallback model", describe_llm_error(primary_error))
        llm_request.model = fallback.model
        first = True
        try:
            async for response in fallback.generate_content_async(llm_request, stream):
                if first:
                    first = False
                    flag = _fallback_flag.get()
                    if flag is not None:
                        flag.used = True
                yield response
        except Exception as e:
            log.warning("fallback model failed too: %s", describe_llm_error(e))
            raise


def with_rate_limit(
    factory: Callable[[str], "str | BaseLlm"],
    max_wait_s: float,
    fallback_model: str = "",
    fallback_factory: Callable[[str], "str | BaseLlm"] | None = None,
) -> Callable[[str], "str | BaseLlm"]:
    """把 model_factory 產生的每個模型包上 429 處理。LiteLLM 有自己的重試與相容處理，原樣放行。

    fallback_model 不是空字串時（SCAM_FALLBACK_MODEL）加上備援：LiteLLM 主模型也要包起來才能備援。
    備援模型第一次需要時才建立（fallback_factory 預設是 llm.make_model：claude- 走 AnthropicLlm、含「/」走 LiteLLM）。
    """
    fallback_name = fallback_model.strip()

    def build_fallback() -> BaseLlm:
        if fallback_factory is None:
            model = make_model(fallback_name)
        else:
            model = fallback_factory(fallback_name)
        return LLMRegistry.new_llm(model) if isinstance(model, str) else model

    def wrapped(role: str) -> "str | BaseLlm":
        model = factory(role)
        inner = LLMRegistry.new_llm(model) if isinstance(model, str) else model
        if type(inner).__module__.startswith("google.adk.models.lite_llm") and not fallback_name:
            return model
        return RateLimitedLlm(
            model=inner.model, inner=inner, max_wait_s=max_wait_s,
            fallback_factory=build_fallback if fallback_name else None,
        )

    return wrapped
