"""Safe web-page summary: title, visible text, credential-field detection."""
from __future__ import annotations

import asyncio
import codecs
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

from scam_agent.models import PageEvidence
from scam_agent.tools.http import BlockedURL, safe_get

MAX_TEXT = 2000
PAGE_DEADLINE = 20.0  # 整體時限（秒）；逾時＝failed
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_CARD_RE = re.compile(r"cc-number|cardnumber|card_no|card-number|cvv|cvc|cc-exp|信用卡|卡號|安全碼", re.I)
_HEADER_CHARSET = re.compile(r"charset\s*=\s*[\"']?\s*([\w.:-]+)", re.I)
_META_CHARSET = re.compile(rb"<meta[^>]+charset\s*=\s*[\"']?\s*([\w.:-]+)", re.I)
_SKIP_TAGS = {"script", "style"}


@dataclass
class PageSummary:
    evidence: PageEvidence
    visible_text: str


_BLOCK_STATUSES = {403, 429, 503}
_BLOCK_HEADER_NAMES = ("x-datadome",)
_BLOCK_MARKERS = (b"_cf_chl", b"challenge-platform", b"captcha-delivery", b"just a moment", b"access denied")
_ARTICLE_TEXT = 300  # 2xx 且有標題、可見文字達這個字數＝正常頁面，內文關鍵字不算防護頁
_MIN_TEXT = 50  # 2xx HTML 但標題為空且可見文字少於這個字數＝讀到的是空殼（JS 殼或空白頁）


def _empty(content_type: str | None = None) -> PageSummary:
    return PageSummary(evidence=PageEvidence(fetch_status="empty", content_type=content_type), visible_text="")


def _is_html(content_type: str | None) -> bool:
    if not content_type:
        return False
    return content_type.split(";", 1)[0].strip().lower() in _HTML_TYPES


def is_bot_block(status: int, headers: dict[str, str], body: bytes) -> bool:
    """回應是不是網站的防機器人機制（Cloudflare、DataDome、Akamai、CloudFront…）擋下的。標頭比對不分大小寫。"""
    h = {k.lower(): v for k, v in headers.items()}
    if h.get("cf-mitigated", "").strip().lower() == "challenge":
        return True
    if "x-datadome" in h or "datadome" in h.get("server", "").lower():
        return True
    if status == 202 and "error from cloudfront" in h.get("x-cache", "").lower():
        return True
    if status in _BLOCK_STATUSES and _is_html(h.get("content-type")):
        return True
    head = body[:65536].lower()
    if not any(m in head for m in _BLOCK_MARKERS):
        return False
    if not 200 <= status < 300:
        return True
    # 2xx：內文關鍵字只在頁面很空（沒有標題或標題本身含關鍵字，且可見文字 < 300 字）時才算；正常文章提到這些字不算
    ev = parse_page(body[:65536], h.get("content-type") if _is_html(h.get("content-type")) else None)
    title = ev.evidence.title.lower()
    sparse = not title or any(m.decode() in title for m in _BLOCK_MARKERS)
    return sparse and len(ev.visible_text) < _ARTICLE_TEXT


def _valid(name: str | None) -> str | None:
    if not name:
        return None
    try:
        info = codecs.lookup(name)
        b"".decode(info.name)  # rejects non-text codecs (hex, rot13, zlib, ...)
        return info.name
    except (LookupError, ValueError):
        return None


def _detect_encoding(body: bytes, content_type: str | None) -> str:
    if content_type:
        m = _HEADER_CHARSET.search(content_type)
        if m and (enc := _valid(m.group(1))):
            return enc
    m = _META_CHARSET.search(body[:8192])
    if m and (enc := _valid(m.group(1).decode("ascii", "replace"))):
        return enc
    return "utf-8"


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.has_password = False
        self.has_card = False
        self.hosts: list[str] = []
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in _SKIP_TAGS:
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "input":
            if a.get("type", "").strip().lower() == "password":
                self.has_password = True
            if any(_CARD_RE.search(a.get(k, "")) for k in ("name", "id", "autocomplete", "placeholder")):
                self.has_card = True
        elif tag == "form":
            try:
                parts = urlsplit(a.get("action", "").strip())
                host = parts.hostname if parts.scheme and parts.netloc else None
            except ValueError:
                host = None
            if host and host not in self.hosts:
                self.hosts.append(host)

    def handle_endtag(self, tag):
        if tag in _SKIP_TAGS:
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
        elif not self._skip:
            self.text_parts.append(data)


def _squash(s: str) -> str:
    return " ".join(s.split())


def parse_page(body: bytes, content_type: str | None) -> PageSummary:
    if content_type is not None and not _is_html(content_type):
        return _empty(content_type)
    try:
        text = body.decode(_detect_encoding(body, content_type), errors="replace")
    except Exception:
        text = body.decode("utf-8", errors="replace")
    p = _Extractor()
    try:
        p.feed(text)
        p.close()
    except Exception:  # malformed markup must never break analysis; keep what was parsed
        pass
    ev = PageEvidence(
        title=_squash("".join(p.title_parts)),
        has_password_field=p.has_password,
        has_card_field=p.has_card,
        form_action_hosts=p.hosts,
        fetch_status="ok",
        content_type=content_type,
    )
    visible = _squash(" ".join(p.text_parts))[:MAX_TEXT]
    if not ev.title and len(visible) < _MIN_TEXT and not (p.has_password or p.has_card):
        ev.fetch_status = "empty"  # 有密碼／卡號欄位的頁面不算空：欄位本身就是證據
    return PageSummary(evidence=ev, visible_text=visible)


async def summarize_page(final_url: str) -> PageSummary:
    """Fetch an already-resolved final URL once (no redirect following) and summarize it."""
    try:
        async with asyncio.timeout(PAGE_DEADLINE):
            resp = await safe_get(final_url)
    except BlockedURL:
        return PageSummary(PageEvidence(fetch_status="blocked"), "")
    except Exception:
        return PageSummary(PageEvidence(fetch_status="failed"), "")
    ctype = resp.headers.get("content-type")
    if is_bot_block(resp.status, resp.headers, resp.body):
        return PageSummary(
            PageEvidence(fetch_status="blocked_by_site", http_status=resp.status, content_type=ctype), ""
        )
    if not 200 <= resp.status < 300:
        return PageSummary(PageEvidence(fetch_status="failed", http_status=resp.status, content_type=ctype), "")
    summary = parse_page(resp.body, ctype)
    summary.evidence.http_status = resp.status
    summary.evidence.content_type = ctype
    return summary
