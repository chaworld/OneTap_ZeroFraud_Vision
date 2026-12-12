"""evidence：網址偵察與威脅情資的「查詢」由程式直接執行（不經 LLM）。

原本是兩個 LlmAgent，要等模型「決定呼叫工具」才會查；模型額度用完（429）時一個工具都不會執行，
判定只能落到「新或未知」。現在對每個待分析網址固定執行全部查詢，結果照舊寫進證據帳本（ev:*），
規則地板因此在任何 LLM 失敗時仍算得出來。查完之後的「判讀」交給 agents/analysis.py 的兩個分析 Agent。

- 偵察（量測列記在 recon_evidence 名下）：resolve_url、whois_lookup、fetch_page_summary
- 情資（量測列記在 intel_evidence 名下）：check_165、check_web_risk、check_virustotal、check_blacklist

偵察與情資在同一個 EvidenceAgent 裡並行，共用一個 _ToolContext：每個網址在同一次判讀只解析一次轉址鏈
（成功或失敗都共用，見 registry._chain），兩邊看到的一定是同一條鏈。
工具函式沿用 tools/registry.py（它們只讀寫 tool_context.state），量測列由 record_tool_call 補記。
single 模式的 add_urls_from_image 也呼叫這裡的 collect_evidence，查證只有這一套。
"""
from __future__ import annotations

import asyncio
import logging
import time
from types import SimpleNamespace
from typing import Any, AsyncGenerator, Awaitable, Callable, Mapping

from google.adk.agents import BaseAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.events import Event, EventActions
from google.genai import types

from scam_agent.agents.llm import skip_if
from scam_agent.config import Settings
from scam_agent.models import K_CANDIDATE_URLS, K_FAST_PATH, K_INTEL_EVIDENCE, K_RECON_EVIDENCE
from scam_agent.telemetry.plugin import record_tool_call, tool_ok
from scam_agent.tools.registry import (
    check_165,
    check_blacklist,
    check_virustotal,
    check_web_risk,
    fetch_page_summary,
    resolve_url,
    retrieval_guard_callback,
    whois_lookup,
)

log = logging.getLogger(__name__)

SKIP_MESSAGE = "（略過：沒有需要查證的網址）"
TOOL_FAILED = {"error": "查詢失敗"}
RECON_AGENT = "recon_evidence"
INTEL_AGENT = "intel_evidence"
RECON_DONE = "網址偵察完成"
INTEL_DONE = "威脅情資查詢完成"

Tool = Callable[[str, Any], Awaitable[Any]]
# 量測：(工具名稱, 耗時毫秒, 成功, 命中快取)
Recorder = Callable[[str, int, bool, bool], None]
_MISSING = object()


class _ToolContext:
    """registry 工具只用 tool_context.state；這裡給一個只有 state（dict）的小物件。

    chains：同一次查證中每個網址的轉址解析（registry._chain 依此只解析一次，成功或失敗都共用）。
    lock_165 不給工具用：多個網址的 check_165 排隊（每次查證各一把）。
    """

    def __init__(self, state: dict):
        self.state = state
        self.chains: dict[str, asyncio.Future] = {}
        self.lock_165 = asyncio.Lock()


def _str_list(v: Any) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _recorder(invocation_id: str, agent: str) -> Recorder:
    def record(name: str, ms: int, ok: bool, cache_hit: bool) -> None:
        record_tool_call(invocation_id, agent, name, ms, ok, cache_hit)

    return record


async def _call(tc: _ToolContext, record: Recorder, name: str, tool: Tool, url: str, who: str) -> Any:
    """呼叫一個工具並記一筆量測；任何例外都轉成失敗結果，絕不往外拋。

    name 是固定的工具名稱（與檢索護欄用的名稱一致），不取 tool.__name__。
    """
    start = time.perf_counter()
    try:
        result = await tool(url, tc)
    except Exception as e:
        log.warning("%s: %s failed: %s", who, name, type(e).__name__)
        result = dict(TOOL_FAILED)
    ok = tool_ok(result)
    cache_hit = isinstance(result, dict) and bool(result.get("cache_hit"))
    record(name, max(0, round((time.perf_counter() - start) * 1000)), ok, cache_hit)
    return result


async def recon_url(tc: _ToolContext, url: str, settings: Settings, record: Recorder, who: str) -> None:
    """查網址本身：轉址鏈、WHOIS、落地頁摘要。"""
    await _call(tc, record, "resolve_url", resolve_url, url, who)
    whois, page = await asyncio.gather(
        _call(tc, record, "whois_lookup", whois_lookup, url, who),
        _call(tc, record, "fetch_page_summary", fetch_page_summary, url, who),
    )
    if settings.guard_retrieval:
        # 檢索護欄：網頁標題／可見文字、WHOIS 文字含注入語句 → 帳本記 injection 旗標
        for name, result in (("whois_lookup", whois), ("fetch_page_summary", page)):
            try:
                retrieval_guard_callback(
                    tool=SimpleNamespace(name=name), args={"url": url},
                    tool_context=tc, tool_response=result,
                )
            except Exception as e:
                log.warning("%s: retrieval guard failed: %s", who, type(e).__name__)


async def intel_url(tc: _ToolContext, url: str, record: Recorder, who: str) -> None:
    """對網址（含轉址鏈每一站）查 165、Web Risk、VirusTotal、黑名單。"""
    # check_165 第一次會更新 165 資料集；多個網址並行時排隊，避免其他網址在更新完成前就查
    async with tc.lock_165:
        await _call(tc, record, "check_165", check_165, url, who)
    await asyncio.gather(
        _call(tc, record, "check_web_risk", check_web_risk, url, who),
        _call(tc, record, "check_virustotal", check_virustotal, url, who),
        _call(tc, record, "check_blacklist", check_blacklist, url, who),
    )


def _delta(before: Mapping, after: Mapping) -> dict:
    # ADK state 只認指派：只放有新增或改變的 key
    return {k: v for k, v in after.items() if before.get(k, _MISSING) != v}


async def _gather_checks(jobs: list[Awaitable[None]], who: str) -> bool:
    """並行跑查詢；回傳是否有任何一個網址的查詢整個失敗。絕不拋例外。"""
    failed = False
    try:
        for r in await asyncio.gather(*jobs, return_exceptions=True):
            if isinstance(r, BaseException):
                failed = True
                log.warning("%s: url check failed: %s", who, type(r).__name__)
    except Exception as e:  # 外層保險
        failed = True
        log.warning("%s failed: %s", who, type(e).__name__)
    return failed


async def collect_evidence(
    state: Mapping, urls: list[str], settings: Settings, invocation_id: str,
    recon_agent: str = RECON_AGENT, intel_agent: str = INTEL_AGENT,
) -> tuple[dict, bool, bool]:
    """對 urls 跑完整的偵察＋情資查詢，回傳 (state 變動, 偵察有失敗, 情資有失敗)。

    EvidenceAgent 與 single 的 add_urls_from_image 共用：查證一定由程式完成，不靠模型記得呼叫工具。
    偵察與情資共用一個 _ToolContext（每個網址只解析一次轉址鏈）。
    state 只讀不改；呼叫端自己把變動指派回去。絕不拋例外。
    """
    before = dict(state)
    tc = _ToolContext(dict(before))
    recon_rec = _recorder(invocation_id, recon_agent)
    intel_rec = _recorder(invocation_id, intel_agent)
    recon_failed, intel_failed = await asyncio.gather(
        _gather_checks([recon_url(tc, u, settings, recon_rec, recon_agent) for u in urls], recon_agent),
        _gather_checks([intel_url(tc, u, intel_rec, intel_agent) for u in urls], intel_agent),
    )
    return _delta(before, tc.state), recon_failed, intel_failed


def _status(label: str, n: int, failed: bool) -> str:
    return f"（{label}，部分查詢失敗：{n} 個網址）" if failed else f"（{label}：{n} 個網址）"


def _nothing_to_check(state) -> bool:
    return bool(state.get(K_FAST_PATH)) or not state.get(K_CANDIDATE_URLS)


class EvidenceAgent(BaseAgent):
    """對每個待分析網址並行執行偵察與情資查詢，一個 Event 帶回所有帳本變動。不呼叫任何 LLM。"""

    settings: Settings

    def __init__(self, *, settings: Settings, name: str = "evidence", **kwargs: Any):
        super().__init__(
            name=name, settings=settings,
            description="並行執行網址偵察與威脅情資查詢（程式直接執行，不經 LLM）。",
            before_agent_callback=skip_if(_nothing_to_check, SKIP_MESSAGE),
            **kwargs,
        )

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        state = dict(ctx.session.state)
        urls = _str_list(state.get(K_CANDIDATE_URLS))
        delta, recon_failed, intel_failed = await collect_evidence(state, urls, self.settings, ctx.invocation_id)
        recon = _status(RECON_DONE, len(urls), recon_failed)
        intel = _status(INTEL_DONE, len(urls), intel_failed)
        delta[K_RECON_EVIDENCE] = recon
        delta[K_INTEL_EVIDENCE] = intel
        yield Event(
            author=self.name,
            invocation_id=ctx.invocation_id,
            branch=ctx.branch,
            content=types.Content(role="model", parts=[types.Part(text=f"{recon}{intel}")]),
            actions=EventActions(state_delta=delta),
        )


def build_evidence(settings: Settings) -> EvidenceAgent:
    return EvidenceAgent(settings=settings)
