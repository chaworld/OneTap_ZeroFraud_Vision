"""intake：純程式的第一步（無 LLM）。

讀取（已被輸入護欄遮蔽的）使用者訊息，抽出候選網址、標記圖片、統計遮蔽處數，
並在地端預篩開啟時對候選網址查 165 與黑名單，任一命中即標記 fast_path。
"""
from __future__ import annotations

import logging
import re
from typing import Any, AsyncGenerator, Iterable

from google.adk.agents import BaseAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.events import Event, EventActions
from google.genai import types

from scam_agent.config import Settings
from scam_agent.guardrails.pii import count_placeholders, mask_pii
from scam_agent.models import (
    K_ANALYSIS_ID,
    K_CANDIDATE_URLS,
    K_CRITIC,
    K_FAST_PATH,
    K_FAST_PATH_SOURCES,
    K_HAS_IMAGE,
    K_MASKED_TEXT,
    K_PII_FOUND,
    K_SHADOW,
    K_UNANALYZED,
    K_DECISION,
    K_FINAL,
    K_IMAGE_FAILED,
    K_IMAGE_FINDINGS,
    K_IMAGE_UNREADABLE,
    K_INTEL,
    K_INTEL_EVIDENCE,
    K_RECON,
    K_RECON_EVIDENCE,
    K_REPORT_FIELDS,
    K_RESULT,
    K_SINGLE,
    K_TEXT_URLS,
)
from scam_agent.storage.db import connect
from scam_agent.tools.blacklist import blacklist_sources, check_blacklist_host, record_hit
from scam_agent.tools.intel_165 import check_165_host
from scam_agent.tools.ledger import blacklist_sources_key, hits_165_key, hop_key, host_of
from scam_agent.tools.resolver import normalize_url

log = logging.getLogger(__name__)

# RFC 3986 的合法字元（含 % 編碼）。刻意只收 ASCII：台灣詐騙訊息常把網址直接黏在中文前後，
# 例如「請點https://x.top/a立即領取」，收中文會把後面的句子吃進網址。
_URL_CHARS = r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_TLD = r"[A-Za-z]{2,63}(?![A-Za-z0-9-])"
_PORT = r"(?::\d{1,5})?"
# 裸網域（無 www、無路徑）只認這些 TLD，避免把 file.py、report.pdf 當網址。
# 二級網域（com.tw、gov.tw…）由「標籤.」重複自然涵蓋。
_BARE_TLDS = (
    "tw", "com", "net", "org", "top", "cc", "xyz", "vip", "shop", "icu", "link", "info",
    "me", "co", "app", "site", "online", "club", "live", "store", "fun", "buzz", "asia",
    "hk", "cn", "io", "ly",
)
_BARE_TLD = rf"(?:{'|'.join(_BARE_TLDS)})(?![A-Za-z0-9-]|\.[A-Za-z0-9])"
_URL_RE = re.compile(
    rf"https?://{_URL_CHARS}+"
    # 無 scheme：www.x.y、x.tld/路徑、或 TLD 在白名單內的裸網域；
    # 前面不能緊接英數、@、.、-、/（避免抓 Email 或網址中段）
    rf"|(?<![A-Za-z0-9@.\-/])(?:"
    rf"www\.(?:{_LABEL}\.)*{_LABEL}\.{_TLD}{_PORT}(?:/{_URL_CHARS}*)?"
    rf"|(?:{_LABEL}\.)+{_TLD}{_PORT}/{_URL_CHARS}*"
    rf"|(?:{_LABEL}\.)+{_BARE_TLD}{_PORT}"
    rf")",
    re.IGNORECASE,
)


def cut_at_placeholder(raw: str) -> str:
    """輸入護欄會把網址裡的個資換成 [手機] 等標記；網址到標記的 [ 之前為止。

    IPv6 網址的 host 方括號（緊接在 :// 之後）不算。
    """
    sep = raw.find("://")
    start = sep + 4 if sep >= 0 else 0
    i = raw.find("[", start)
    return raw if i < 0 else raw[:i]


_cut_at_placeholder = cut_at_placeholder  # 舊名稱


_SOURCE_ORDER = ("165", "blacklist")

# 每次判讀開始時清空的上一輪結果。adk web 同一個 session 會跑很多輪；被跳過的 Agent 不寫任何東西，
# 不清掉的話上一輪的圖片品牌、判定、報告會被這一輪讀到。下游一律把 None 視同不存在。
# 證據帳本 ev:* 以網址為鍵，同一網址的舊紀錄仍是真實證據，保留。
PER_RUN_KEYS = (
    K_IMAGE_FINDINGS, K_IMAGE_FAILED, K_IMAGE_UNREADABLE, K_RECON, K_INTEL, K_RECON_EVIDENCE, K_INTEL_EVIDENCE, K_DECISION, K_FINAL, K_REPORT_FIELDS, K_SINGLE, K_RESULT,
    K_TEXT_URLS, K_SHADOW, K_CRITIC,
)


def extract_urls(text: str) -> list[str]:
    """抽出候選網址，normalize 後去重保序；normalize 失敗的直接略過，絕不讓 intake 當掉。"""
    seen: set[str] = set()
    out: list[str] = []
    for m in _URL_RE.finditer(text or ""):
        try:
            url = normalize_url(cut_at_placeholder(m.group(0)))
        except Exception:  # 惡意輸入（例如無效 IDNA host）只略過該網址
            continue
        if not host_of(url) or url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


# ---------- 圖中網址（multi 的 image_analyst 與 single 的 add_urls_from_image 共用） ----------
_BAD_URL_CHARS = set("<>\"'`{}|\\^ \t\r\n")


def image_urls(raw: Any) -> list[str]:
    """模型從圖中讀到的一個網址 → 遮蔽個資、在遮蔽標記前截斷、正規化；處理不了就回空清單（略過）。"""
    if not isinstance(raw, str) or not raw.strip():
        return []
    masked, _ = mask_pii(raw.strip())
    found = extract_urls(masked)  # 與使用者文字同一套抽取規則（含遮蔽標記截斷、無效 host 剔除）
    return found or _fallback_url(masked)


def _fallback_url(masked: str) -> list[str]:
    # 非 ASCII 網域（例如中文 IDN）intake 的規則抓不到；單一記號且有網域時才收
    try:
        cand = cut_at_placeholder(masked)
        if any(ch in _BAD_URL_CHARS for ch in cand):
            return []
        url = normalize_url(cand)
    except Exception:
        return []
    host = host_of(url)
    if not host or "." not in host or not url.startswith(("http://", "https://")):
        return []
    return [url]


def merge_image_urls(
    raw_urls: Iterable[Any], candidates: list[str], unanalyzed: list[str], cap: int
) -> tuple[list[str], list[str], list[str]]:
    """把圖中網址去重併入待分析清單；超過上限的放未分析。回傳新的 (candidates, unanalyzed, 圖中網址)。

    不就地修改傳入的 list（ADK state 只認指派）。
    """
    candidates, unanalyzed = list(candidates), list(unanalyzed)
    seen = set(candidates) | set(unanalyzed)
    cap = max(cap, 0)
    found: list[str] = []
    for raw in raw_urls:
        for url in image_urls(raw):
            if url not in found:
                found.append(url)
            if url in seen:
                continue
            seen.add(url)
            (candidates if len(candidates) < cap else unanalyzed).append(url)
    return candidates, unanalyzed, found


def _is_image(part: types.Part) -> bool:
    mime = part.inline_data.mime_type if part.inline_data else None
    return bool(mime and mime.startswith("image/"))


class IntakeAgent(BaseAgent):
    settings: Settings

    def __init__(self, *, settings: Settings, name: str = "intake", **kwargs: Any):
        super().__init__(name=name, settings=settings, **kwargs)

    async def _precheck(self, urls: list[str], analysis_id: str) -> tuple[dict[str, Any], list[str]]:
        """回傳 (要寫入帳本的命中結果, 命中來源)。只在地端預篩開啟且有網址時呼叫。"""
        evidence: dict[str, Any] = {}
        sources: set[str] = set()
        conn = connect(self.settings.db_path)
        try:
            # 只讀現有資料；名單由 API 的背景迴圈更新。資料表還是空的時 check_165_host 回 failed，不算命中
            for url in urls:
                host = host_of(url)
                if not host:
                    continue
                res = check_165_host(conn, host)
                if res == "match":
                    evidence[hop_key("165", url)] = "match"
                    evidence[hits_165_key(url)] = [h.model_dump() for h in res.hits]
                    sources.add("165")
                if check_blacklist_host(conn, host) == "match":
                    evidence[hop_key("blacklist", url)] = "match"
                    evidence[blacklist_sources_key(url)] = blacklist_sources(conn, host)
                    sources.add("blacklist")
                    record_hit(conn, host, analysis_id)
        finally:
            conn.close()
        return evidence, [s for s in _SOURCE_ORDER if s in sources]

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        parts = list(ctx.user_content.parts or []) if ctx.user_content else []
        text = "\n".join(p.text for p in parts if p.text)
        image_count = sum(1 for p in parts if _is_image(p))
        pii = count_placeholders(text)

        urls = extract_urls(text)
        cap = max(self.settings.max_urls, 0)
        candidates, unanalyzed = urls[:cap], urls[cap:]

        evidence: dict[str, Any] = {}
        sources: list[str] = []
        if self.settings.edge_precheck and candidates:
            try:
                evidence, sources = await self._precheck(candidates, ctx.invocation_id)
            except Exception as exc:  # 地端預篩失敗 → 不走捷徑，照常跑完整雲端流程
                log.warning("edge precheck failed: %s", type(exc).__name__)
                evidence, sources = {}, []
        fast_path = bool(sources)

        summary = f"收到 {len(urls)} 個網址、{image_count} 張圖片；已遮蔽個資 {sum(pii.values())} 處"
        if fast_path:
            names = "、".join("165 通報資料" if s == "165" else "本系統黑名單" for s in sources)
            summary += f"；網址已列入{names}，直接判定"

        delta: dict[str, Any] = {
            **dict.fromkeys(PER_RUN_KEYS),
            K_ANALYSIS_ID: ctx.invocation_id,
            K_MASKED_TEXT: text,
            K_CANDIDATE_URLS: candidates,
            K_UNANALYZED: unanalyzed,
            K_TEXT_URLS: urls,  # 使用者文字裡的網址；圖中網址之後才併入 candidates，不會出現在這裡
            K_PII_FOUND: pii,
            K_HAS_IMAGE: image_count > 0,
            K_FAST_PATH: fast_path,
            K_FAST_PATH_SOURCES: sources,
            **evidence,
        }
        yield Event(
            author=self.name,
            invocation_id=ctx.invocation_id,
            branch=ctx.branch,
            content=types.Content(role="model", parts=[types.Part(text=summary)]),
            actions=EventActions(state_delta=delta),
        )
