"""report_agent：依規則地板後的最終判定，寫給長者看的白話報告內容欄位（HTML 由模板組裝）。"""
from __future__ import annotations

from typing import Any, Mapping

from google.adk.agents import LlmAgent
from google.adk.models.base_llm import BaseLlm

from scam_agent.agents.decision import LLM_INVALID, evidence_digest
from scam_agent.agents.llm import (
    SkippableLlmAgent,
    coerce_json,
    model_error_fallback,
    skip_if,
    task_only_contents,
    tool_error_fallback,
)
from scam_agent.agents.prompts import DATA_RULE
from scam_agent.config import Settings
from scam_agent.guardrails.injection import wrap_data
from scam_agent.guardrails.output import defang
from scam_agent.models import K_FAST_PATH, K_FINAL, K_REPORT_FIELDS, LEVEL_LABELS, Level, ReportFields
from scam_agent.tools.registry import retrieval_guard_callback, tools_for

# Ruling R4：fallback 本身要能通過 ReportFields 驗證；Task 13 的 finalizer 看到這個 title 視同沒有報告。
REPORT_FALLBACK = {
    "emoji": "",
    "title": LLM_INVALID,
    "summary": "",
    "evidence": [],
    "recommendation": "",
    "site_description": "",
}
SKIP_MESSAGE = "（略過：已由地端預篩判定，使用固定報告）"
TASK_PROMPT = "請依系統指示中的最終判定與證據，只輸出報告 JSON。"

_WRITING_RULES = (
    "寫作規則：\n"
    "- 讀者是長輩，用簡單白話的繁體中文，句子短，不用專業術語（必要時用一句話解釋）。\n"
    "- 報告必須與上方的最終判定一致，不得自行改變等級，也不得暗示比最終判定更安全。\n"
    "- 提到網站時只寫網域名稱（例如 example[.]com），不寫完整網址，也不要加任何連結語法"
    "（不用 Markdown 連結、不用 HTML 標籤）。\n"
    "- 不要寫出電話、帳號、身分證字號等個資。\n"
)

_FIELDS = (
    "請只輸出一個 JSON 物件，欄位如下：\n"
    "- emoji：一個代表等級的表情符號。\n"
    "- title：一句白話結論，20 個字以內，格式是「這是什麼，該怎麼做」，"
    "例如「假冒物流的釣魚簡訊，不要點連結」。不要用驚嘆號，也不要寫出任何等級名稱"
    "（例如極度危險、高度風險、潛在風險、安全）。\n"
    "- summary：一句話結論。\n"
    "- evidence：判定依據的清單，每條一句白話。\n"
    "- recommendation：給長輩的具體建議（例如不要點、不要輸入資料、撥打 165 查證）。\n"
    "- site_description：用一兩句話描述這個網站或內容是什麼；沒有網站時描述圖片或文字內容。\n"
)


def _final(state: Mapping) -> tuple[Level, list[str]]:
    f = state.get(K_FINAL)
    if not isinstance(f, Mapping):
        return Level.UNKNOWN, []
    try:
        level = Level(f.get("verdict"))
    except ValueError:
        level = Level.UNKNOWN
    reasons = [r for r in f.get("reasons") or [] if isinstance(r, str)]
    return level, reasons


def _report_instruction(ctx: Any) -> str:
    state = ctx.state
    level, reasons = _final(state)
    reason_text = "\n".join(f"- {defang(r)}" for r in reasons) or "（無）"
    return (
        "你是詐騙判讀報告的撰寫員，把已經決定好的判定結果，寫成長輩看得懂的白話報告。\n\n"
        f"安全規則：{DATA_RULE}\n\n"
        f"最終判定等級：「{LEVEL_LABELS[level]}」（這是最終結果，不得更改）\n\n"
        "判定理由（資料）：\n"
        f"{wrap_data(reason_text)}\n\n"
        "查證證據：\n"
        f"{evidence_digest(state)}\n\n"
        + _WRITING_RULES
        + "\n"
        + _FIELDS
    )


def _fast_path(state) -> bool:
    return bool(state.get(K_FAST_PATH))


def build_report(settings: Settings, model: str | BaseLlm) -> LlmAgent:
    tools = tools_for("report", settings)  # 執行護欄關閉時會拿到全部讀取類工具
    return SkippableLlmAgent(
        name="report_agent",
        description="依最終判定寫出給長者看的白話報告內容欄位。",
        model=model,
        instruction=_report_instruction,
        include_contents="none",
        tools=tools,
        output_schema=ReportFields,
        output_key=K_REPORT_FIELDS,
        before_agent_callback=skip_if(_fast_path, SKIP_MESSAGE),
        before_model_callback=task_only_contents(TASK_PROMPT),
        after_model_callback=coerce_json(ReportFields, REPORT_FALLBACK),
        after_tool_callback=retrieval_guard_callback if settings.guard_retrieval and tools else None,
        on_tool_error_callback=tool_error_fallback,
        on_model_error_callback=model_error_fallback("report", ReportFields, REPORT_FALLBACK),
        disallow_transfer_to_parent=True,
        disallow_transfer_to_peers=True,
    )
