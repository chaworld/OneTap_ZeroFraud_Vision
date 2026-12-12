"""image_analyst：多模態 LlmAgent，讀圖產出 ImageFindings；圖中網址併入待分析清單。"""
from __future__ import annotations

import logging
import re
from typing import Any, Optional

from google.adk.agents import LlmAgent
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types

from scam_agent.agents.intake import image_urls, merge_image_urls
from scam_agent.agents.llm import (
    SkippableLlmAgent,
    coerce_json,
    current_turn_only,
    model_error_fallback,
    skip_if,
    tool_error_fallback,
)
from scam_agent.agents.prompts import IMAGE_INSTRUCTION
from scam_agent.config import Settings
from scam_agent.guardrails.injection import wrap_data
from scam_agent.guardrails.pii import mask_pii
from scam_agent.models import (
    K_CANDIDATE_URLS,
    K_FAST_PATH,
    K_HAS_IMAGE,
    K_IMAGE_FAILED,
    K_IMAGE_FINDINGS,
    K_IMAGE_UNREADABLE,
    K_UNANALYZED,
    ImageFindings,
)
from scam_agent.tools.registry import retrieval_guard_callback, tools_for

log = logging.getLogger(__name__)

SKIP_MESSAGE = "（略過：沒有圖片）"
OCR_SUMMARY_MAX = 300
DONE_MESSAGE = "（圖片分析完成，圖中網址已併入待分析清單）"
FAILED_MESSAGE = "（圖片分析沒有完成）"
# 模型例外或輸出壞掉時的替代輸出。不能用空的 ImageFindings：空結果看起來就像「看過、沒發現問題」
IMAGE_FAILED = "__image_analysis_failed__"
_FAILED_FALLBACK = {"ocr_summary": IMAGE_FAILED}

# 圖中網址的抽取與併入規則與 single 模式共用（intake.image_urls／merge_image_urls）
_image_urls = image_urls


# 有效字元：字母、數字、CJK（含擴充 A 區）；標點、空白、符號不算
_MEANINGFUL_CHAR = re.compile(r"[A-Za-z0-9\u3400-\u4dbf\u4e00-\u9fff]")
MIN_MEANINGFUL_CHARS = 8
# 模型常把「看不懂」寫成一段文字描述（例如「圖片模糊，看不出任何內容」），字數夠長，光看字數會被當成有內容。
# 摘要裡出現這些「表示讀不出」的詞時，再看扣掉這些詞之後還剩多少實質文字。
UNREADABLE_PHRASES = (
    "無法辨識", "無法辨認", "無法識別", "無法判讀", "無法讀取", "看不出", "看不清", "看不懂",
    "看不到", "看不見", "辨識不出", "讀不出", "模糊", "雜訊", "沒有文字", "無文字", "無內容", "沒有內容",
    "空白圖片", "空無一物", "全黑", "全白", "一片黑", "漆黑", "太暗", "過暗", "太亮", "過曝", "什麼都",
    "unreadable", "cannot read", "can't read", "cannot be read", "illegible", "no text", "blurry", "noise",
)
# 扣掉讀不出的詞之後，剩下的有效字元少於這個數字，才算讀不出。
# 12 的理由：「這是一張模糊的發票照片，金額 3,000 元，店名某某超商」這類有實質內容的描述，扣掉「模糊」後仍有 20 字以上；
# 而「圖片模糊，看不出任何內容所以無法判讀」這類套話扣掉關鍵詞後只剩 8 字左右。
MIN_CHARS_AFTER_PHRASES = 12
_UNREADABLE_PHRASE_RE = re.compile("|".join(re.escape(p) for p in UNREADABLE_PHRASES), re.IGNORECASE)


def is_unreadable(findings: ImageFindings) -> bool:
    """模型看不懂圖時仍會輸出格式合法的空殼 ImageFindings；這種輸出不能當成「看過、沒問題」。

    判定（沒有網址、也沒有詐騙話術為前提）：摘要的有效字元少於 8；
    或摘要含「無法辨識」之類的詞，且扣掉這些詞之後的有效字元少於 12。寧可判成未知，也不要判成安全（spec §2）。
    """
    if findings.urls or findings.scam_tactics:
        return False
    summary = findings.ocr_summary
    if len(_MEANINGFUL_CHAR.findall(summary)) < MIN_MEANINGFUL_CHARS:
        return True
    if _UNREADABLE_PHRASE_RE.search(summary):
        rest = _UNREADABLE_PHRASE_RE.sub("", summary)
        return len(_MEANINGFUL_CHAR.findall(rest)) < MIN_CHARS_AFTER_PHRASES
    return False


def _str_list(v: Any) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _wrap_user_text(callback_context: Any, llm_request: LlmRequest) -> Optional[LlmResponse]:
    """before-model：使用者文字一律包在資料界線內再交給 LLM（spec §6 輸入護欄）。

    只換掉 request 裡的 Content 物件，不動 session 事件本身。
    """
    contents = []
    for c in llm_request.contents or []:
        if c.role == "user" and c.parts and any(p.text for p in c.parts):
            parts = [
                p.model_copy(update={"text": wrap_data(p.text)}) if p.text and not p.thought else p
                for p in c.parts
            ]
            c = c.model_copy(update={"parts": parts})
        contents.append(c)
    llm_request.contents = contents
    return None


def _merge_findings(settings: Settings):
    def callback(callback_context: Any) -> Optional[types.Content]:
        state = callback_context.state
        raw = state.get(K_IMAGE_FINDINGS)
        try:
            findings = ImageFindings.model_validate(raw) if isinstance(raw, dict) else None
        except Exception:
            findings = None
        if findings is None or findings.ocr_summary == IMAGE_FAILED:
            # 有圖卻沒有可用的分析結果：標記失敗，下游（決策、報告）不得當成「看過、沒問題」
            log.warning("image_analyst 沒有產生可用的分析結果")
            state[K_IMAGE_FAILED] = True
            state[K_IMAGE_FINDINGS] = None
            return types.Content(role="model", parts=[types.Part(text=FAILED_MESSAGE)])
        state[K_IMAGE_FAILED] = False
        state[K_IMAGE_UNREADABLE] = is_unreadable(findings)

        candidates, unanalyzed, found_urls = merge_image_urls(
            findings.urls,
            _str_list(state.get(K_CANDIDATE_URLS)),
            _str_list(state.get(K_UNANALYZED)),
            settings.max_urls,
        )

        masked = ImageFindings(
            # spec §5.2：Agent 之間不傳 OCR 全文，只傳摘要
            ocr_summary=mask_pii(findings.ocr_summary)[0][:OCR_SUMMARY_MAX],
            urls=found_urls,
            scam_tactics=[mask_pii(t)[0] for t in findings.scam_tactics],
            brands_mentioned=[mask_pii(b)[0] for b in findings.brands_mentioned],
        )
        # ADK state 只認指派，不能就地修改既有的 list/dict
        state[K_IMAGE_FINDINGS] = masked.model_dump()
        state[K_CANDIDATE_URLS] = candidates
        state[K_UNANALYZED] = unanalyzed
        # 回傳內容會成為本 Agent 最後一則事件；include_contents="none" 的下游 Agent 從「最後一則
        # 其他 Agent 的回覆」開始看，這樣它們看到的是這句固定文字，而不是含 OCR 內容的 JSON。
        return types.Content(role="model", parts=[types.Part(text=DONE_MESSAGE)])

    return callback


def _no_image_or_fast_path(state) -> bool:
    return not state.get(K_HAS_IMAGE) or bool(state.get(K_FAST_PATH))


def build_image_analyst(settings: Settings, model: str | BaseLlm) -> LlmAgent:
    tools = tools_for("image", settings)  # 執行護欄關閉時會拿到全部讀取類工具
    return SkippableLlmAgent(
        name="image_analyst",
        description="讀取使用者提供的圖片：OCR 摘要、圖中網址、詐騙話術、冒用品牌。",
        model=model,
        instruction=IMAGE_INSTRUCTION,
        include_contents="default",  # 要看到使用者訊息裡的圖片
        tools=tools,
        output_schema=ImageFindings,
        output_key=K_IMAGE_FINDINGS,
        before_agent_callback=skip_if(_no_image_or_fast_path, SKIP_MESSAGE),
        # 先只留本輪內容，再把使用者文字包進資料界線
        before_model_callback=[current_turn_only, _wrap_user_text] if settings.guard_input else current_turn_only,
        after_model_callback=coerce_json(ImageFindings, _FAILED_FALLBACK),
        after_agent_callback=_merge_findings(settings),
        after_tool_callback=retrieval_guard_callback if settings.guard_retrieval and tools else None,
        on_tool_error_callback=tool_error_fallback,
        on_model_error_callback=model_error_fallback("image", ImageFindings, _FAILED_FALLBACK),
        disallow_transfer_to_parent=True,
        disallow_transfer_to_peers=True,
    )
