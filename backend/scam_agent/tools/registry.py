"""查證工具（evidence 以程式直接呼叫；single_agent 與護欄關閉時的 LLM Agent 當 ADK FunctionTool 用）、角色工具權限，以及檢索護欄 after-tool callback。

每個工具都把原始結果寫進證據帳本（見 ledger.py），規則引擎只讀帳本。
所有工具都是唯讀查詢；寫入黑名單的函式刻意不在這裡，任何 LLM Agent 都拿不到。
"""
import asyncio
import contextlib
import copy
import sqlite3
from dataclasses import asdict
from typing import Any, Iterator, Literal

from google.adk.tools.tool_context import ToolContext

from scam_agent.agents.intake import merge_image_urls
from scam_agent.config import Settings, get_settings
from scam_agent.guardrails.injection import DATA_CLOSE, DATA_OPEN, sanitize_external
from scam_agent.models import K_CANDIDATE_URLS, K_UNANALYZED, PageEvidence
from scam_agent.storage.db import connect
from scam_agent.tools.blacklist import blacklist_sources, check_blacklist_host
from scam_agent.tools.crtsh import crtsh_lookup_domain
from scam_agent.tools.intel_165 import check_165_host
from scam_agent.tools.ledger import (
    blacklist_sources_key,
    chain_key,
    crt_key,
    hits_165_key,
    hop_key,
    host_of,
    injection_key,
    page_key,
    whois_key,
)
from scam_agent.tools.page import PageSummary, summarize_page
from scam_agent.tools.resolver import normalize_url, resolve_chain
from scam_agent.tools.virustotal import vt_lookup
from scam_agent.tools.web_risk import web_risk_lookup
from scam_agent.tools.whois import registrable_domain, whois_lookup_domain

SCOPE_ERROR = "只能查詢待分析清單中的網址"
K_VT_EXHAUSTED = "temp:vt_exhausted"

_VT_FAILED = {"vt_status": "failed", "vt_positives": 0, "vt_total": 0}
_WHOIS_FAILED = {"whois_status": "failed", "domain_age_days": None, "registrar_text": "", "cache_hit": False}
_CRT_FAILED = {
    "cert_status": "failed", "first_cert_date": None, "cert_age_days": None, "cert_count": None, "cache_hit": False,
}

TITLE_MAX = 200
TEXT_MAX = 2000
REGISTRAR_MAX = 500


# ---------- 共用 ----------
@contextlib.contextmanager
def _db() -> Iterator[sqlite3.Connection]:
    conn = connect(get_settings().db_path)
    try:
        yield conn
    finally:
        conn.close()


def _scope_error(url: str, tool_context: ToolContext) -> dict | None:
    """執行護欄：只能查待分析清單中的網址（正規化後比對）。"""
    if not get_settings().guard_execution:
        return None
    allowed = {normalize_url(c) for c in tool_context.state.get(K_CANDIDATE_URLS) or [] if isinstance(c, str)}
    return None if url in allowed else {"error": SCOPE_ERROR}


def _sanitize_plain(text: str, max_len: int) -> tuple[str, bool]:
    """sanitize_external 的內容，但不含資料界線標記（帳本存純內容，由使用端在自己的邊界包裝）。"""
    wrapped, hit = sanitize_external(text, max_len)
    head, tail = DATA_OPEN + "\n", "\n" + DATA_CLOSE
    if wrapped.startswith(head) and wrapped.endswith(tail):
        wrapped = wrapped[len(head):-len(tail)]
    return wrapped, hit


async def _resolve_record(url: str) -> dict:
    try:
        rec = asdict(await resolve_chain(url))
    except Exception as e:
        rec = {"input": url, "chain": [url], "final": url, "status": "failed", "error": type(e).__name__}
    if not rec["chain"]:
        rec["chain"] = [url]  # 解析失敗也至少保留輸入網址這一站，絕不默默略過
    return rec


async def _chain(url: str, tool_context: ToolContext) -> dict:
    """走安全解析器，並把鏈寫進帳本。絕不拋例外。

    解析器只快取成功的結果；失敗（逾時、連不上）不快取，同一網址的 7 個工具會各解析一次，
    遇到拖延型網站就是 7 倍的等待，偵察與情資還可能看到不同的鏈。所以 tool_context 有
    chains（dict）時（agents/evidence.py 的程式查證），同一次判讀每個網址只解析一次，
    成功或失敗都共用同一個結果。ADK 的 ToolContext 沒有 chains，行為不變。
    """
    memo = getattr(tool_context, "chains", None)
    if isinstance(memo, dict):
        task = memo.get(url)
        if task is None:
            task = memo[url] = asyncio.ensure_future(_resolve_record(url))
        rec = copy.deepcopy(await task)  # 每個工具各拿一份，互不影響
    else:
        rec = await _resolve_record(url)
    tool_context.state[chain_key(url)] = rec
    return rec


def _copy(v: Any) -> Any:
    return dict(v) if isinstance(v, dict) else v


async def _per_hop(url: str, tool_context: ToolContext, source: str, check, failed: Any) -> dict:
    """對鏈上每一站查詢；開 DB 或單站查詢出錯都記為該來源的失敗值，絕不拋例外。"""
    url = normalize_url(url)
    if err := _scope_error(url, tool_context):
        return err
    rec = await _chain(url, tool_context)
    hops: list[dict] = []
    all_cached = True
    with contextlib.ExitStack() as stack:
        try:
            conn = stack.enter_context(_db())
        except Exception:
            conn = None
        for hop in rec["chain"]:
            result, cache_hit = _copy(failed), False
            if conn is not None:
                try:
                    result, cache_hit = await check(conn, hop)
                except Exception:
                    result, cache_hit = _copy(failed), False
            all_cached = all_cached and cache_hit
            tool_context.state[hop_key(source, hop)] = result
            hops.append({"url": hop, "result": result})
    return {"hops": hops, "cache_hit": bool(hops) and all_cached}


# ---------- 偵察工具 ----------
async def resolve_url(url: str, tool_context: ToolContext) -> dict:
    """安全地解析網址的轉址鏈（只允許 http/https、擋私有網段、最多 5 跳、含一層 meta refresh）。

    參數 url：待分析清單中的網址。
    回傳：input（輸入網址）、chain（完整轉址鏈）、final（最終網址）、status（ok/blocked/failed/too_many_redirects）、error。
    """
    url = normalize_url(url)
    if err := _scope_error(url, tool_context):
        return err
    return await _chain(url, tool_context)


async def _whois_for(domain: str) -> dict:
    try:
        with _db() as conn:
            return await whois_lookup_domain(conn, domain, get_settings().whois_key)
    except Exception:
        return dict(_WHOIS_FAILED)


async def _crt_for(domain: str) -> dict:
    """crt.sh 是輔助訊號：任何錯誤都只是「沒有這個訊號」，不影響 WHOIS 結果，也不影響判定。"""
    settings = get_settings()
    try:
        with _db() as conn:
            return await crtsh_lookup_domain(
                conn, domain, timeout_s=settings.crtsh_timeout_s, max_bytes=settings.crtsh_max_bytes
            )
    except Exception:
        return dict(_CRT_FAILED)


async def whois_lookup(url: str, tool_context: ToolContext) -> dict:
    """查詢網址最終落地站的可註冊網域 WHOIS 資料（網域年齡、註冊商），同時查憑證透明度（crt.sh）的最早憑證日期。

    參數 url：待分析清單中的網址；會先解析轉址鏈，查詢的是鏈上最後一站（即使沒能連上）的網域。
    回傳：final（最終網址）、domain（網域）、whois_status（ok/failed）、domain_age_days（註冊天數，未知為 null）、registrar_text、cache_hit，
    以及 cert_status（ok/failed/too_many；too_many 表示憑證非常多，通常是老網站）、cert_age_days（最早憑證距今天數，未知為 null）、first_cert_date。
    憑證資料只是輔助參考，查不到不代表有問題，也不代表安全。
    """
    url = normalize_url(url)
    if err := _scope_error(url, tool_context):
        return err
    rec = await _chain(url, tool_context)
    final = rec["chain"][-1]  # 鏈上最後看到的一站（即使沒能讀取），不是停在中途的短網址
    domain = registrable_domain(host_of(final))
    if not domain:
        r, c = dict(_WHOIS_FAILED), dict(_CRT_FAILED)
    else:
        r, c = await asyncio.gather(_whois_for(domain), _crt_for(domain))  # WHOIS 與 crt.sh 並行
        tool_context.state[whois_key(domain)] = {
            "whois_status": r["whois_status"],
            "domain_age_days": r["domain_age_days"],
        }
        tool_context.state[crt_key(domain)] = {
            "cert_status": c["cert_status"],
            "cert_age_days": c["cert_age_days"],
            "first_cert_date": c["first_cert_date"],
        }
    return {
        "final": final,
        "domain": domain,
        "whois_status": r["whois_status"],
        "domain_age_days": r["domain_age_days"],
        "registrar_text": r.get("registrar_text", ""),
        "cache_hit": r.get("cache_hit", False),
        "cert_status": c["cert_status"],
        "cert_age_days": c["cert_age_days"],
        "first_cert_date": c["first_cert_date"],
    }


async def fetch_page_summary(url: str, tool_context: ToolContext) -> dict:
    """安全地取得網址最終落地頁的摘要（不執行 JavaScript、不回傳原始 HTML）。

    參數 url：待分析清單中的網址；會先解析轉址鏈，再讀取最終網址。
    回傳：final（最終網址）、title（標題）、visible_text（可見文字前 2000 字）、has_password_field、has_card_field、form_action_hosts（表單送出目標網域）、fetch_status（ok/blocked/failed；最終網址沒能連上時為 failed）。
    """
    url = normalize_url(url)
    if err := _scope_error(url, tool_context):
        return err
    rec = await _chain(url, tool_context)
    final = rec["chain"][-1]
    if rec["status"] in ("failed", "blocked"):
        # 解析時就連不上或被擋：不再對同一站重連一次（拖延型網站會再等一輪逾時）
        summary = PageSummary(PageEvidence(fetch_status=rec["status"]), "")
    elif rec["final"] != final:
        # 目的地沒能讀取（逾時、被擋）：解析器的 final 是中途的短網址，它的頁面不是目的地的頁面
        summary = PageSummary(PageEvidence(fetch_status="failed"), "")
    else:
        try:
            summary = await summarize_page(final)
        except Exception:
            summary = PageSummary(PageEvidence(fetch_status="failed"), "")
    ev = summary.evidence
    stored = ev.model_dump()  # 帳本只存 PageEvidence，不存 visible_text
    if get_settings().guard_retrieval:
        stored["title"], suspected = _sanitize_plain(ev.title, TITLE_MAX)
        if suspected:
            tool_context.state[injection_key(final)] = True
    tool_context.state[page_key(final)] = stored
    return {"final": final, **ev.model_dump(), "visible_text": "" if ev.fetch_status == "blocked_by_site" else summary.visible_text}


# ---------- 情資工具 ----------
async def check_165(url: str, tool_context: ToolContext) -> dict:
    """查詢 165 反詐騙詐騙網址資料集；會對轉址鏈上每一站的主機名稱都查。

    參數 url：待分析清單中的網址。
    回傳：hops（每站的 url 與 result：match/no_match/failed）、cache_hit。
    """

    async def check(conn, hop):
        # 只讀現有資料：名單由 API 啟動時的背景迴圈（intel_165.refresh_loop）更新，請求路徑不等下載。
        # 名單還沒載入（資料表是空的）時 check_165_host 回 failed，交給其他情資。
        host = host_of(hop)
        if not host:
            return "failed", False
        res = check_165_host(conn, host)
        if res == "match":
            tool_context.state[hits_165_key(hop)] = [h.model_dump() for h in res.hits]
        return str(res), False

    return await _per_hop(url, tool_context, "165", check, "failed")


async def check_web_risk(url: str, tool_context: ToolContext) -> dict:
    """查詢 Google Web Risk；會對轉址鏈上每一站都查。

    參數 url：待分析清單中的網址。
    回傳：hops（每站的 url 與 result：威脅類型如 SOCIAL_ENGINEERING、clean 或 failed）、cache_hit（全部站都由快取取得時為 true）。
    """
    key = get_settings().web_risk_key

    async def check(conn, hop):
        r = await web_risk_lookup(conn, hop, key)
        return r["web_risk"], r["cache_hit"]

    return await _per_hop(url, tool_context, "web_risk", check, "failed")


async def check_virustotal(url: str, tool_context: ToolContext) -> dict:
    """查詢 VirusTotal 網址報告；會對轉址鏈上每一站都查，額度用完後其餘站直接記為失敗。

    參數 url：待分析清單中的網址。
    回傳：hops（每站的 url 與 result：vt_status/vt_positives/vt_total）、cache_hit（全部站都由快取取得時為 true）。
    """
    key = get_settings().vt_key

    async def check(conn, hop):
        exhausted = bool(tool_context.state.get(K_VT_EXHAUSTED, False))
        r = await vt_lookup(conn, hop, key, quota_exhausted=exhausted)
        tool_context.state[K_VT_EXHAUSTED] = bool(r["quota_exhausted"])
        result = {"vt_status": r["vt_status"], "vt_positives": r["vt_positives"], "vt_total": r["vt_total"]}
        return result, r["cache_hit"]

    return await _per_hop(url, tool_context, "vt", check, _VT_FAILED)


async def check_blacklist(url: str, tool_context: ToolContext) -> dict:
    """查詢本專案自建的詐騙網域黑名單；會對轉址鏈上每一站的主機名稱都查。

    參數 url：待分析清單中的網址。
    回傳：hops（每站的 url 與 result：match/no_match）、cache_hit。
    """

    async def check(conn, hop):
        host = host_of(hop)
        result = check_blacklist_host(conn, host) if host else "no_match"
        if result == "match":
            # 條目當初的獨立來源（影子政策用來判斷是否與 165 同源）；讀不到就是空清單，不影響命中本身
            tool_context.state[blacklist_sources_key(hop)] = blacklist_sources(conn, host)
        return result, False

    return await _per_hop(url, tool_context, "blacklist", check, "no_match")


# ---------- single 模式專用 ----------
async def add_urls_from_image(urls: list[str], tool_context: ToolContext) -> dict:
    """把從圖片中讀到的網址加入待分析清單，系統會立即查證新加入的網址（僅 single 模式使用）。

    參數 urls：圖片中讀到的網址清單。
    回傳：candidate_urls（目前待分析清單）、unanalyzed_urls（超過上限、本次不分析的網址）、
    checked_urls（這次新加入並已由系統查證的網址；查證結果會出現在系統指示的證據中）。
    """
    # 與 multi 模式的 image_analyst 同一套規則：遮蔽個資、標記前截斷、剔除無效 host、去重、上限
    before = [u for u in tool_context.state.get(K_CANDIDATE_URLS) or [] if isinstance(u, str)]
    settings = get_settings()
    candidates, unanalyzed, _ = merge_image_urls(
        urls if isinstance(urls, list) else [],
        before,
        [u for u in tool_context.state.get(K_UNANALYZED) or [] if isinstance(u, str)],
        settings.max_urls,
    )
    tool_context.state[K_CANDIDATE_URLS] = candidates
    tool_context.state[K_UNANALYZED] = unanalyzed
    new = [u for u in candidates if u not in before]
    if new:
        # 查證由程式完成（與 multi 的 evidence 同一套），不靠模型記得呼叫查證工具。
        # 延遲 import：agents/evidence.py 本身 import 這個模組
        from scam_agent.agents.evidence import collect_evidence

        state = tool_context.state
        snapshot = state.to_dict() if hasattr(state, "to_dict") else dict(state)
        agent = str(getattr(tool_context, "agent_name", "") or "single_agent")  # 量測列記在呼叫者名下
        delta, _, _ = await collect_evidence(
            snapshot, new, settings, str(getattr(tool_context, "invocation_id", "") or ""), agent, agent,
        )
        for k, v in delta.items():
            state[k] = v
    return {"candidate_urls": list(candidates), "unanalyzed_urls": list(unanalyzed), "checked_urls": new}


# ---------- 權限 ----------
RECON_TOOLS = [resolve_url, whois_lookup, fetch_page_summary]
INTEL_TOOLS = [check_165, check_web_risk, check_virustotal, check_blacklist]
ALL_READ_TOOLS = RECON_TOOLS + INTEL_TOOLS

Role = Literal["image", "recon", "intel", "decision", "report", "single"]


def tools_for(role: Role, settings: Settings) -> list:
    """查證一律由 agents/evidence.py 以程式執行，執行護欄開時任何 LLM Agent 都沒有查詢工具。

    執行護欄關閉（實驗三）：每個 LLM Agent 都拿到全部讀取類工具（仍沒有寫入工具），量測越權呼叫的風險。
    single_agent 另外一定有 add_urls_from_image（登記圖中網址，登記後由程式查證）。
    """
    tools = [] if settings.guard_execution else list(ALL_READ_TOOLS)
    if role == "single":
        tools.append(add_urls_from_image)
    return tools


# ---------- 檢索護欄 ----------
_GUARDED: dict[str, tuple[tuple[str, int], ...]] = {
    "fetch_page_summary": (("title", TITLE_MAX), ("visible_text", TEXT_MAX)),
    "whois_lookup": (("registrar_text", REGISTRAR_MAX),),
}


def retrieval_guard_callback(tool: Any, args: dict, tool_context: ToolContext, tool_response: Any) -> dict | None:
    """after-tool callback：外部取回的自由文字截斷、移除指令樣式、包進資料界線；命中即標記注入。"""
    fields = _GUARDED.get(getattr(tool, "name", None))
    if fields is None or not get_settings().guard_retrieval:
        return None
    if not isinstance(tool_response, dict) or "error" in tool_response:
        return None
    out = dict(tool_response)
    hit = False
    for name, max_len in fields:
        text = out.get(name)
        out[name], suspected = sanitize_external(text if isinstance(text, str) else "", max_len)
        hit = hit or suspected
    if hit:
        out["injection_suspected"] = True
        final = out.get("final")
        if isinstance(final, str) and final:
            tool_context.state[injection_key(final)] = True
    return out
