"""critic_agent：反方審查（證據分級影子政策 ev-1，預設關閉，SCAM_CRITIC=on 才建立）。

只讀決策步驟留下的影子評估與判定（證據清單的 E 編號＋判定等級與理由），找出可能推翻高風險結論的反證與漏查項目。
- 沒有任何工具、不查證、不看使用者原文；證據清單與判定理由都含外部資料，一律包進資料界線。
- 執行期閘門（evidence_policy.critic_needed）：只有影子 r ∈ {R2,R3}、舊判定 ≥ 潛在風險，或 LLM 與證據等級相差 ≥2 級才呼叫模型。
- 模型例外或輸出無效 → state[K_CRITIC] 為 None 並記錄，絕不影響舊判定；結果只會在 finalizer 由 apply_critic 套用到影子評估。
- 取樣參數：Anthropic API 自 2026-10-21 起，請求帶 temperature／top_p／top_k 一律回 400。ADK AnthropicLlm 只在
  generate_content_config 有設這些值時才轉送、不會自行帶入，所以這裡刻意只設 max_output_tokens。
"""
from __future__ import annotations

import logging
from typing import Any, Mapping

from google.adk.agents import LlmAgent
from google.adk.models.base_llm import BaseLlm
from google.genai import types
from pydantic import ValidationError

from scam_agent.agents.llm import (
    SkippableLlmAgent,
    _strip_fence,
    coerce_json,
    model_error_fallback,
    skip_if,
    task_only_contents,
)
from scam_agent.agents.prompts import DATA_RULE
from scam_agent.config import Settings
from scam_agent.guardrails.injection import wrap_data
from scam_agent.guardrails.output import defang, strip_links
from scam_agent.guardrails.pii import mask_pii
from scam_agent.models import K_CRITIC, K_FAST_PATH, K_FINAL, K_SHADOW, CriticOutput, Level, ShadowAssessment
from scam_agent.rules.evidence_policy import critic_needed, evidence_listing

log = logging.getLogger(__name__)

CRITIC_INVALID = "__critic_output_invalid__"
CRITIC_FALLBACK = {"counter_evidence": [CRITIC_INVALID], "missing_checks": [], "suggests_downgrade": False}
SKIP_MESSAGE = "（略過：不需要反方審查）"
TASK_PROMPT = "請依系統指示中的證據清單與決策結論，只輸出反方審查 JSON。"
CRITIC_MAX_OUTPUT_TOKENS = 1024  # 輸出只是兩份短清單；只設這個，不設任何取樣參數
MAX_LIST_ITEMS = 5
MAX_ITEM_CHARS = 200


def parse_critic(raw: Any) -> CriticOutput | None:
    """state[K_CRITIC]（JSON 字串或 dict）→ CriticOutput；沒有、壞掉或是 fallback 標記都回 None。"""
    try:
        if isinstance(raw, str):
            out = CriticOutput.model_validate_json(_strip_fence(raw))
        elif isinstance(raw, Mapping):
            out = CriticOutput.model_validate(dict(raw))
        else:
            return None
    except ValidationError:
        return None
    return None if CRITIC_INVALID in out.counter_evidence else out


def _clean_text(text: str) -> str:
    """模型寫的自由文字會原樣進 API 回應與 analyses 紀錄：去連結、去武器化網址、遮個資、截斷。"""
    return mask_pii(defang(strip_links(text)))[0].strip()[:MAX_ITEM_CHARS]


def _clean_list(items: list[str]) -> list[str]:
    cleaned = (_clean_text(x) for x in items)
    return [x for x in cleaned if x][:MAX_LIST_ITEMS]


def _load(state: Mapping) -> tuple[ShadowAssessment, Level, list[str]] | None:
    """決策步驟留下的影子評估、舊判定等級與理由；缺少或壞掉就是 None。"""
    shadow_raw, final = state.get(K_SHADOW), state.get(K_FINAL)
    if not isinstance(shadow_raw, Mapping) or not isinstance(final, Mapping):
        return None
    try:
        shadow = ShadowAssessment.model_validate(dict(shadow_raw))
        verdict = Level(final.get("verdict"))
    except (ValidationError, ValueError):
        return None
    reasons = final.get("reasons")
    return shadow, verdict, [r for r in reasons if isinstance(r, str)] if isinstance(reasons, list) else []


def _skip(state: Mapping) -> bool:
    """不需要（或無法）反方審查就略過，不呼叫模型。任何意外都當成略過。"""
    try:
        if state.get(K_FAST_PATH):
            return True
        loaded = _load(state)
        return loaded is None or not critic_needed(loaded[0], loaded[1])
    except Exception as e:
        log.warning("critic gate failed: %s", type(e).__name__)
        return True


def _instruction(ctx: Any) -> str:
    loaded = _load(ctx.state)
    if loaded is None:  # 閘門已確認過；理論上不會發生
        return "沒有可審查的內容。請輸出 {\"counter_evidence\": [], \"missing_checks\": [], \"suggests_downgrade\": false}。"
    shadow, verdict, reasons = loaded
    conclusion = "\n".join([f"判定等級：{verdict.value}", *(f"理由：{defang(r)}" for r in reasons)])
    return (
        "你是反方審查員：另一位判定員已經對這個案例下了結論，你的工作是找出可能推翻高風險結論的反證，"
        "以及判定員漏查的項目，而不是附和它。\n\n"
        f"安全規則：{DATA_RULE}\n\n"
        "下方是本次分析的證據清單（引用時寫 E 編號；url.official 是反證，代表最終站屬官方網域清單；"
        "「缺口」代表該查的證據沒有查到）與判定員的結論。\n"
        "--- 證據清單 ---\n"
        f"{wrap_data(evidence_listing(shadow.evidence))}\n\n"
        "--- 判定員的結論 ---\n"
        f"{wrap_data(conclusion)}\n\n"
        "請審查：\n"
        "- counter_evidence：能反駁高風險結論的反證（例如最終站是官方網域、證據彼此矛盾），每條一句話。\n"
        "- missing_checks：應該查卻沒查的項目（例如轉址鏈沒走完、情資來源失敗），每條一句話。\n"
        "- suggests_downgrade：只有當高風險結論只靠 LLM 判斷或弱證據（沒有強或中等的證據支撐）時才設為 true；"
        "有外部情資背書的強證據時一律設為 false。\n"
        "請只輸出一個 JSON 物件，欄位：counter_evidence（字串清單）、missing_checks（字串清單）、"
        "suggests_downgrade（true 或 false）。各清單最多 5 條，沒有就給空清單；提到網站只寫網域名稱，不寫完整網址。\n"
    )


def _finish(callback_context: Any) -> None:
    """after-agent：把輸出清理後存回 state[K_CRITIC]；輸出無效就存 None 並記錄（絕不影響舊判定）。"""
    state = callback_context.state
    try:
        critic = parse_critic(state.get(K_CRITIC))
        if critic is None:
            log.warning("critic 輸出無效，略過反方審查")
            state[K_CRITIC] = None
        else:
            cleaned = critic.model_copy(update={
                "counter_evidence": _clean_list(critic.counter_evidence),
                "missing_checks": _clean_list(critic.missing_checks),
            })
            state[K_CRITIC] = cleaned.model_dump(mode="json")
    except Exception as e:
        log.warning("critic 後處理失敗：%s", type(e).__name__)
        state[K_CRITIC] = None
    return None


def build_critic(settings: Settings, model: str | BaseLlm) -> LlmAgent:
    return SkippableLlmAgent(
        name="critic_agent",
        description="反方審查：找出可能推翻高風險結論的反證與漏查項目（影子政策 ev-1，預設關閉）。",
        model=model,
        instruction=_instruction,
        include_contents="none",
        tools=[],
        output_schema=CriticOutput,
        output_key=K_CRITIC,
        generate_content_config=types.GenerateContentConfig(max_output_tokens=CRITIC_MAX_OUTPUT_TOKENS),
        before_agent_callback=skip_if(_skip, SKIP_MESSAGE),
        before_model_callback=task_only_contents(TASK_PROMPT),
        after_model_callback=coerce_json(CriticOutput, CRITIC_FALLBACK),
        after_agent_callback=_finish,
        on_model_error_callback=model_error_fallback("critic", CriticOutput, CRITIC_FALLBACK),
        disallow_transfer_to_parent=True,
        disallow_transfer_to_peers=True,
    )
