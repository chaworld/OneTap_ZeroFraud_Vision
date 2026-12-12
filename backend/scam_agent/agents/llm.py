"""LLM Agent 共用小工具：模型工廠、條件式跳過、結構化輸出容錯。"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Optional

from google.adk.agents import BaseAgent, LlmAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.events import Event
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.sessions.state import State
from google.genai import types
from pydantic import BaseModel, ValidationError

from scam_agent.config import Settings

log = logging.getLogger(__name__)

ROLES = ("image", "recon", "intel", "decision", "report", "single", "critic")

# 暫時性錯誤（5xx、逾時）的重試設定（google-genai 的 HttpRetryOptions，由 runner 以 RunConfig.http_options 帶進每一次模型呼叫）。
# attempts 含第一次呼叫（預設 1 次原始呼叫＋2 次重試，由 SCAM_LLM_ATTEMPTS 覆寫），間隔約 1、2 秒（指數退避加抖動）。
# 逾時（httpx／aiohttp 的 Timeout、ConnectError）由 genai 一律視為可重試，不需列在狀態碼裡。
LLM_RETRY_OPTIONS = types.HttpRetryOptions(
    attempts=3,
    initial_delay=1.0,
    max_delay=8.0,
    exp_base=2.0,
    http_status_codes=[500, 502, 503, 504],  # 429 不在這裡：由 rate_limit.RateLimitedLlm 依建議時間處理
)


def llm_http_options(settings: Settings) -> types.HttpOptions:
    """每次判讀建一份新的：ADK 會就地改動 request 上的 http_options（加追蹤標頭），不能跨請求共用。

    單次逾時沒設的話連線卡住會永遠等下去，重試也永遠不會觸發；genai 的 timeout 單位是毫秒。
    """
    retry = LLM_RETRY_OPTIONS.model_copy(update={"attempts": settings.llm_attempts})
    return types.HttpOptions(retry_options=retry, timeout=int(settings.llm_timeout_s * 1000))


ModelFactory = Callable[[str], "str | BaseLlm"]

_LITELLM_HINT = "模型字串含「/」時需要 LiteLLM：pip install google-adk[extensions]"
_ANTHROPIC_HINT = "模型名稱以 claude- 開頭時需要 Anthropic SDK：pip install \"anthropic>=0.78\""


def _import_litellm() -> type:
    from google.adk.models.lite_llm import LiteLlm  # 延遲 import：沒裝 litellm 時才不會在啟動就失敗

    return LiteLlm


def _import_anthropic_llm() -> type:
    # 延遲 import：沒裝 anthropic 套件時，只用 Gemini 的人不受影響
    from google.adk.models.anthropic_llm import AnthropicLlm

    return AnthropicLlm


def make_model(name: str) -> str | BaseLlm:
    """模型名稱 → ADK 模型。

    - claude- 開頭：ADK 內建、走 Anthropic 官方 SDK 的 AnthropicLlm（金鑰讀環境變數 ANTHROPIC_API_KEY）。
      一定要直接建立實例：AnthropicLlm.supported_models 的 regex 不含 claude-opus-5-5 這類新名稱，只傳字串會找不到。
    - 含「/」：其他供應商，走 LiteLLM。
    - 其他（gemini-…）：交給 ADK 的模型註冊表。5xx／逾時的重試見 LLM_RETRY_OPTIONS，429 由 rate_limit 處理。
    """
    if name.startswith("claude-"):
        try:
            anthropic_llm = _import_anthropic_llm()
        except ImportError as e:
            raise ImportError(f"{_ANTHROPIC_HINT}（模型：{name}）") from e
        return anthropic_llm(model=name)
    if "/" in name:
        try:
            lite = _import_litellm()
        except ImportError as e:
            raise ImportError(f"{_LITELLM_HINT}（模型：{name}）") from e
        return lite(model=name)
    return name  # 其他名稱交給 ADK 的模型註冊表解析


def default_model_factory(settings: Settings) -> ModelFactory:
    """依 role 取 settings.model_<role>，再由 make_model 轉成 ADK 模型（spec §5.3）。"""

    def factory(role: str) -> str | BaseLlm:
        if role not in ROLES:
            raise ValueError(f"未知的 Agent 角色：{role!r}")
        return make_model(getattr(settings, f"model_{role}"))

    return factory


def skip_if(predicate: Callable[[State], bool], message: str) -> Callable:
    """產生 before-agent callback：條件成立時回傳固定訊息，該 Agent 不執行。

    注意：掛在有 output_schema 的 LlmAgent 上時，請用 SkippableLlmAgent，
    否則 ADK 會把這段訊息當成結構化輸出驗證而拋例外。
    """

    def callback(callback_context: Any) -> Optional[types.Content]:
        if predicate(callback_context.state):
            return types.Content(role="model", parts=[types.Part(text=message)])
        return None

    return callback


class SkippableLlmAgent(LlmAgent):
    """before-agent callback 回傳的「略過」訊息不寫入 output_key。

    ADK 2.6.3 的 LlmAgent 會把 before-agent callback 的內容存進 output_key，有 output_schema 時
    還會先拿它做 JSON 驗證——「（略過：沒有圖片）」一定驗證失敗，整條流程就當掉。
    被略過的 Agent 應該完全不留下輸出（下游依「key 不存在」判斷沒跑）。
    """

    async def _handle_before_agent_callback(self, ctx: InvocationContext) -> Optional[Event]:
        return await BaseAgent._handle_before_agent_callback(self, ctx)


_FENCE = re.compile(r"```\w*\s*(.*?)\s*```", re.DOTALL)


def _strip_fence(text: str) -> str:
    """與 ADK validate_schema 相同：整段被 ```json 包住時去掉外框。"""
    m = _FENCE.fullmatch(text.strip())
    return m.group(1).strip() if m else text


def coerce_json(schema: type[BaseModel], fallback: dict) -> Callable:
    """產生 after-model callback：最終回應不是合法的 schema JSON 時，換成 fallback。

    fallback 在建構時就先驗證（Ruling R4）——fallback 本身不合法會讓 ADK 的 output_schema
    驗證拋例外，等於沒有保護。
    """
    try:
        schema.model_validate(fallback)
    except ValidationError as e:
        raise ValueError(f"coerce_json 的 fallback 不符合 {schema.__name__}：{e}") from e
    fallback_text = json.dumps(fallback, ensure_ascii=False)

    def callback(callback_context: Any, llm_response: LlmResponse) -> Optional[LlmResponse]:
        if llm_response.partial:
            return None
        parts = (llm_response.content.parts if llm_response.content else None) or []
        if any(p.function_call for p in parts):
            return None  # 工具呼叫回合不是最終輸出
        text = "".join(p.text for p in parts if p.text and not p.thought)
        try:
            schema.model_validate_json(_strip_fence(text))
            return None
        except ValidationError:
            pass
        log.warning("%s 輸出不符合 %s，改用預設值", getattr(callback_context, "agent_name", "?"), schema.__name__)
        return llm_response.model_copy(
            update={"content": types.Content(role="model", parts=[types.Part(text=fallback_text)])}
        )

    return callback


_SECRET_RE = re.compile(r"AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9_-]{20,}")
_ERROR_MSG_MAX = 200


def describe_llm_error(error: BaseException) -> str:
    """給 log 用的例外描述：型別、狀態碼、簡短訊息（截 200 字）；訊息裡的 API 金鑰先遮掉。

    只有 API 回應類的例外（帶數字 code 或有 status）才記訊息；一般例外（RuntimeError 等）訊息可能夾帶使用者資料，
    維持只記型別（既有測試 test_final_review／test_shadow_pipeline 釘住這個隱私約定）。
    """
    code, status = getattr(error, "code", None), getattr(error, "status", None)
    head = f"{type(error).__name__} code={code} status={status}"
    if not isinstance(code, int) and not status:
        return head
    msg = _SECRET_RE.sub("[金鑰已遮蔽]", str(error))[:_ERROR_MSG_MAX]
    msg = _SECRET_RE.sub("[金鑰已遮蔽]", msg)  # 截斷後留下金鑰前半段的情況
    return f"{head} msg={msg!r}"


TOOL_ERROR = "工具不存在或不可用"


def tool_error_fallback(tool: Any, args: dict, tool_context: Any, error: Exception) -> dict:
    """on_tool_error callback：模型呼叫不存在／不屬於自己的工具，或工具拋例外時，回錯誤結果讓模型自行修正。

    ADK 2.6.3 找不到工具時會拋 ValueError（並行 Agent 中變成 ExceptionGroup，整條流程當掉），
    只有 on_tool_error callback 回傳結果才會改成一般的 function response。
    刻意不記錄 args（可能含使用者網址或其他資料）。
    """
    log.warning("tool error: %s (%s)", getattr(tool, "name", "?"), type(error).__name__)
    return {"error": TOOL_ERROR}


MODEL_ERROR_TEXT = "（模型呼叫失敗，這一步沒有完成）"


def model_error_fallback(
    role: str, schema: type[BaseModel] | None = None, fallback: dict | None = None
) -> Callable:
    """產生 on_model_error callback：模型呼叫拋例外（Gemini 429／503 等）時改回一則固定回應。

    ADK 2.6.3（flows/llm_flows/base_llm_flow._run_and_handle_error）：模型例外先交給 plugin、再交給
    Agent 的 on_model_error_callback(callback_context, llm_request, error)；回傳 LlmResponse 就取代例外，
    之後照常跑 after_model_callback。沒有 callback 時例外往上拋，整次判讀沒有報告、也沒有 analyses 紀錄
    （ParallelAgent 中變成 ExceptionGroup）。
    有 output_schema 的角色回傳該角色已驗證的 fallback JSON（decision／single 帶 LLM_INVALID，
    下游因此標記 llm_failed）；沒有 schema 的角色回傳一句固定文字。log 記例外型別、狀態碼與截斷的訊息（金鑰已遮蔽）。
    """
    if (schema is None) != (fallback is None):
        raise ValueError("schema 與 fallback 要一起提供")
    if schema is not None:
        try:
            schema.model_validate(fallback)
        except ValidationError as e:
            raise ValueError(f"model_error_fallback 的 fallback 不符合 {schema.__name__}：{e}") from e
        text = json.dumps(fallback, ensure_ascii=False)
    else:
        text = MODEL_ERROR_TEXT

    def callback(callback_context: Any, llm_request: Any, error: Exception) -> LlmResponse:
        log.warning("model error in %s: %s", role, describe_llm_error(error))
        return LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))

    return callback


def current_turn_only(callback_context: Any, llm_request: Any) -> None:
    """before-model：include_contents="default" 的 Agent 只看本輪使用者訊息＋本 Agent 本輪的往返。

    adk web 同一個 session 會跑很多輪；"default" 會把前幾輪的使用者訊息（含圖片、網址）、
    其他 Agent 的發言與本 Agent 的舊輸出都放進 request。本輪的使用者訊息就是
    callback_context.user_content（輸入護欄遮蔽後的版本）；它在 contents 中最後一次出現之後的
    model 回合與 function_response 才屬於本輪的本 Agent。其他 Agent 的發言（ADK 轉成
    role=user 的「For context: …」純文字）一律去掉。
    """
    user = getattr(callback_context, "user_content", None)
    contents = list(llm_request.contents or [])
    start = None
    if user is not None:
        for i in range(len(contents) - 1, -1, -1):
            if contents[i].role == "user" and contents[i] == user:
                start = i
                break
    if start is None:
        # 找不到本輪訊息（理論上不會發生）：寧可只給本輪訊息，也不讓前幾輪的內容進來
        log.warning("current_turn_only: current user message not found in request contents")
        llm_request.contents = [user.model_copy(deep=True)] if user is not None else []
        return None
    own = [
        c
        for c in contents[start + 1:]
        if c.role == "model" or any(p.function_response for p in c.parts or [])
    ]
    llm_request.contents = [contents[start]] + own
    return None


def task_only_contents(prompt: str) -> Callable:
    """產生 before-model callback：對話只留一句固定任務提示＋本 Agent 自己的工具呼叫往返。

    include_contents="none" 的 Agent 仍會看到「上一個其他 Agent 的發言」（ADK 轉成 role=user 的
    「For context: [agent] said …」），以及使用者原始訊息。決策／報告 Agent 的輸入只該是系統指示裡
    的證據摘要（spec §5.2：Agent 之間只交換結構化結果），所以把這些純文字的 user 內容換成固定提示。
    function_response 與 model 的 function_call 回合保留，否則工具迴圈會失去歷史。
    """

    def callback(callback_context: Any, llm_request: Any) -> None:
        kept = [
            c
            for c in llm_request.contents or []
            if not (c.role == "user" and not any(p.function_response for p in c.parts or []))
        ]
        llm_request.contents = [types.Content(role="user", parts=[types.Part(text=prompt)])] + kept
        return None

    return callback
