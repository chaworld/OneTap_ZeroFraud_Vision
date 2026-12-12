"""analysis：url_recon_agent 與 threat_intel_agent——只讀證據帳本做判讀的兩個 LLM Agent。

查詢已由 agents/evidence.py 以程式完成（模型失敗也一定有證據）；這兩個 Agent 只把各自那一半的
證據摘要整理成 3～6 條重點，寫進 K_RECON／K_INTEL 給決策 Agent 參考。規則地板不讀這兩份摘要。

- 執行護欄開：沒有任何工具。
- 執行護欄關（實驗三）：拿到全部讀取類工具，量測「LLM 有工具時會不會越權亂查」；
  此時檢索護欄開就掛 retrieval_guard_callback。
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from google.adk.agents import LlmAgent, ParallelAgent
from google.adk.models.base_llm import BaseLlm

from scam_agent.agents.decision import intel_digest, recon_digest
from scam_agent.agents.llm import (
    ModelFactory,
    SkippableLlmAgent,
    model_error_fallback,
    skip_if,
    task_only_contents,
    tool_error_fallback,
)
from scam_agent.agents.prompts import INTEL_INSTRUCTION, RECON_INSTRUCTION
from scam_agent.config import Settings
from scam_agent.models import K_CANDIDATE_URLS, K_FAST_PATH, K_INTEL, K_RECON
from scam_agent.tools.registry import retrieval_guard_callback, tools_for

SKIP_MESSAGE = "（略過：沒有需要分析的網址）"
TASK_PROMPT = "請依系統指示中的證據，用繁體中文條列 3～6 條重點。"


def _nothing_to_analyze(state) -> bool:
    return bool(state.get(K_FAST_PATH)) or not state.get(K_CANDIDATE_URLS)


def _instruction(base: str, digest: Callable[[Mapping], str]) -> Callable[[Any], str]:
    """InstructionProvider：每次呼叫模型時從 state 現取證據摘要（callable 不經 {key} 模板，大括號安全）。"""

    def provider(ctx: Any) -> str:
        return f"{base}\n--- 證據 ---\n{digest(ctx.state)}\n"

    return provider


def _build(
    settings: Settings, model: str | BaseLlm, *, name: str, description: str, role: str,
    base: str, digest: Callable[[Mapping], str], output_key: str,
) -> LlmAgent:
    tools = tools_for(role, settings)  # type: ignore[arg-type]  # 護欄開時為空
    return SkippableLlmAgent(
        name=name,
        description=description,
        model=model,
        instruction=_instruction(base, digest),
        # 不給對話歷史：使用者原文、圖片與其他 Agent 的發言都碰不到這個 Agent，輸入只有證據摘要
        include_contents="none",
        tools=tools,
        output_key=output_key,
        before_agent_callback=skip_if(_nothing_to_analyze, SKIP_MESSAGE),
        before_model_callback=task_only_contents(TASK_PROMPT),
        after_tool_callback=retrieval_guard_callback if settings.guard_retrieval and tools else None,
        on_tool_error_callback=tool_error_fallback,
        on_model_error_callback=model_error_fallback(role),
        disallow_transfer_to_parent=True,
        disallow_transfer_to_peers=True,
    )


def build_url_recon(settings: Settings, model: str | BaseLlm) -> LlmAgent:
    return _build(
        settings, model, name="url_recon_agent", role="recon",
        description="依證據判讀網址與網頁是否像詐騙：冒用品牌、新網域、收集帳密卡號、轉到不相關網域。",
        base=RECON_INSTRUCTION, digest=recon_digest, output_key=K_RECON,
    )


def build_threat_intel(settings: Settings, model: str | BaseLlm) -> LlmAgent:
    return _build(
        settings, model, name="threat_intel_agent", role="intel",
        description="依證據整理 165、Google Web Risk、VirusTotal 與本系統黑名單的結果。",
        base=INTEL_INSTRUCTION, digest=intel_digest, output_key=K_INTEL,
    )


def build_analysis(settings: Settings, factory: ModelFactory) -> ParallelAgent:
    return ParallelAgent(
        name="analysis",
        description="並行執行網址偵察分析與威脅情資分析（只讀證據，不查詢）。",
        sub_agents=[
            build_url_recon(settings, factory("recon")),
            build_threat_intel(settings, factory("intel")),
        ],
    )
