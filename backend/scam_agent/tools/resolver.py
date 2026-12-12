"""URL normalization and manual, SSRF-checked redirect-chain resolution."""
from __future__ import annotations

import asyncio
import html
import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from scam_agent.config import get_settings
from scam_agent.rules.blacklist_policy import SHORTENERS
from scam_agent.tools.http import BlockedURL, safe_get

_TRAILING = "。，、）)」』.,;:!?'\""
_META_RE = re.compile(
    r"<meta\b[^>]*http-equiv\s*=\s*[\"']?refresh[\"']?[^>]*>", re.IGNORECASE
)
_META_URL_RE = re.compile(r"url\s*=\s*[\"']?([^\"'>\s;]+)", re.IGNORECASE)

# 短網址中轉頁：有些服務（例如 reurl.cc）不用 HTTP 轉址，而是回 200 頁面，
# 把目的地放在頁面裡再用 JavaScript 跳轉。依序找：隱藏欄位 → JavaScript 跳轉 → og:url → canonical。
_TAG_RE = re.compile(r"<(input|meta|link)\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")
_JS_RE = re.compile(
    r"""location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.(?:replace|assign)\(\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_TARGET_NAMES = {"target", "url", "redirect", "redirect_url", "dest"}


def normalize_url(raw: str) -> str:
    s = raw.strip().rstrip(_TRAILING + " \t\r\n")
    if "://" not in s:
        s = "https://" + s.lstrip("/")
    try:
        p = urlsplit(s)
        host = p.hostname
        if not host:
            return s
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        host = host.lower()
        if ":" in host:
            host = f"[{host}]"
        netloc = host
        if p.port is not None:
            netloc += f":{p.port}"
        if "@" in p.netloc:
            netloc = p.netloc.rpartition("@")[0] + "@" + netloc
        return urlunsplit((p.scheme.lower(), netloc, p.path, p.query, p.fragment))
    except ValueError:
        return s


@dataclass
class RedirectChain:
    input: str
    chain: list[str]
    final: str
    status: Literal["ok", "blocked", "failed", "too_many_redirects"]
    error: str | None = None
    final_status: int | None = None  # 最後一站的 HTTP 狀態碼（沒讀到回應＝None）


# 行程內快取：key → (到期時間, 結果)。有 TTL（SCAM_RESOLVER_CACHE_TTL_S）與 LRU 上限（SCAM_RESOLVER_CACHE_MAX）。
# OrderedDict 的尾端是最近用過的；超過上限就從開頭（最久沒用到的）淘汰。
_cache: OrderedDict[str, tuple[float, RedirectChain]] = OrderedDict()
_locks: dict[str, asyncio.Lock] = {}
_clock = time.monotonic  # 測試可以換成假時鐘


def clear_cache() -> None:
    _cache.clear()
    _locks.clear()


def _cache_get(key: str) -> RedirectChain | None:
    entry = _cache.get(key)
    if entry is None:
        return None
    expires_at, value = entry
    if expires_at <= _clock():
        del _cache[key]
        return None
    _cache.move_to_end(key)  # 讀到就算最近用過
    return value


def _cache_put(key: str, value: RedirectChain) -> None:
    settings = get_settings()
    _cache[key] = (_clock() + settings.resolver_cache_ttl_s, value)
    _cache.move_to_end(key)
    while len(_cache) > settings.resolver_cache_max:
        _cache.popitem(last=False)


def _meta_refresh_target(body: bytes, base: str) -> str | None:
    text = body.decode("utf-8", errors="ignore")
    for tag in _META_RE.findall(text):
        m = _META_URL_RE.search(tag)
        if m:
            return urljoin(base, m.group(1).strip())
    return None


def _is_shortener(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    parts = host.split(".")
    return any(".".join(parts[i:]) in SHORTENERS for i in range(len(parts)))


def _attrs(tag: str) -> dict[str, str]:
    return {m.group(1).lower(): html.unescape(next(g for g in m.groups()[1:] if g is not None))
            for m in _ATTR_RE.finditer(tag)}


def _transit_target(body: bytes, base: str) -> str | None:
    """短網址服務的中轉頁裡藏的目的地。只接受 http(s) 且不同主機的網址，其餘一律忽略。"""
    text = body.decode("utf-8", errors="ignore")
    hidden: list[str] = []
    meta: list[str] = []
    for m in _TAG_RE.finditer(text):
        kind, a = m.group(1).lower(), _attrs(m.group(0))
        if kind == "input" and (a.get("id", "").lower() in _TARGET_NAMES or a.get("name", "").lower() in _TARGET_NAMES):
            hidden.append(a.get("value", ""))
        elif kind == "meta" and a.get("property", "").lower() == "og:url":
            meta.append(a.get("content", ""))
        elif kind == "link" and a.get("rel", "").lower() == "canonical":
            meta.append(a.get("href", ""))
    js = [html.unescape(g1 or g2) for g1, g2 in _JS_RE.findall(text)]
    base_host = (urlsplit(base).hostname or "").lower()
    for raw in hidden + js + meta:
        try:
            cand = urljoin(base, raw.strip())
            parts = urlsplit(cand)
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.hostname and parts.hostname.lower() != base_host:
            return cand
    return None


RESOLVE_DEADLINE = 40.0  # 整條鏈的總時限（秒）；逾時＝failed，不快取


async def _resolve(url: str, max_hops: int, chain: list[str]) -> tuple[RedirectChain, bool]:
    """Returns (result, cacheable). chain is filled in place so a deadline can keep the partial chain."""
    chain.append(url)
    final = url
    redirects = 0
    meta_used = False  # spec 6.1: follow at most one meta-refresh layer
    current = url
    while True:
        try:
            resp = await safe_get(current)
        except BlockedURL as e:
            return RedirectChain(url, chain, final, "blocked", str(e)), e.cacheable
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as e:
            return RedirectChain(url, chain, final, "failed", f"{type(e).__name__}: {e}"), False
        except Exception as e:  # attacker-controlled input must never crash resolution
            return RedirectChain(url, chain, final, "failed", type(e).__name__), False
        final = current
        nxt: str | None = None
        loc = resp.headers.get("location")
        if 300 <= resp.status < 400 and loc:
            nxt = urljoin(current, loc.strip())
        elif resp.status == 200:
            if not meta_used:
                nxt = _meta_refresh_target(resp.body, current)
                if nxt is not None:
                    meta_used = True
            if nxt is None and _is_shortener(current):
                # 短網址服務的中轉頁：讀出目的地當下一站（照樣經過安全檢查、算進轉址次數）
                nxt = _transit_target(resp.body, current)
        if nxt is None and resp.status == 200 and _is_shortener(current):
            # 短網址回 200 卻找不到目的地：多半是被擋或改版的中轉頁，不能當成「解析成功」，也不快取
            return RedirectChain(url, chain, final, "failed", "transit page without target", resp.status), False
        if nxt is None or nxt == current:
            transient = resp.status >= 500 or resp.status == 429  # 暫時性錯誤：不快取，下次重試
            return RedirectChain(url, chain, final, "ok", None, resp.status), not transient
        if redirects >= max_hops:
            return RedirectChain(url, chain, final, "too_many_redirects", None, resp.status), True
        redirects += 1
        chain.append(nxt)
        current = nxt


async def resolve_chain(url: str, max_hops: int = 5) -> RedirectChain:
    key = f"{max_hops}|{url}"
    cached = _cache_get(key)
    if cached is not None:
        return cached
    lock = _locks.setdefault(key, asyncio.Lock())
    try:
        async with lock:
            cached = _cache_get(key)
            if cached is None:
                chain: list[str] = []
                try:
                    async with asyncio.timeout(RESOLVE_DEADLINE):
                        cached, cacheable = await _resolve(url, max_hops, chain)
                except TimeoutError:
                    # 最後一站是正在讀、還沒讀到的那一站；final 是最後讀到的一站（與其他失敗一致）
                    chain = chain or [url]
                    final = chain[-2] if len(chain) > 1 else chain[0]
                    cached, cacheable = RedirectChain(url, list(chain), final, "failed", "TimeoutError"), False
                except Exception as e:  # e.g. urljoin on a malformed Location; failures are not cached
                    cached, cacheable = RedirectChain(url, [url], url, "failed", type(e).__name__), False
                if cacheable:
                    _cache_put(key, cached)
            return cached
    finally:
        if not lock.locked() and _locks.get(key) is lock:
            del _locks[key]  # 鎖表也要有上限：沒人在用就移除
