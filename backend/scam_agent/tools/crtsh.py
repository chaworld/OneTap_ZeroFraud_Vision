"""crt.sh 憑證透明度查詢（免費、不需金鑰、快取）：以網域最早的憑證申請日推算「網站有多新」。spec §5.4 輔助訊號。

這是輔助訊號，不是必要證據：crt.sh 很不穩（常回 502），所以任何失敗都只回 cert_status="failed"，
規則引擎不得因此把判定改成 unknown（見 rules/rule_engine.py）。它只能在 WHOIS 拿不到網域年齡時，
幫忙把「憑證 30 天內才第一次申請」的網站視為年輕網域（讓判定變嚴，不會變寬）。

查詢不加 exclude=expired：它會把已過期的舊憑證濾掉，剩下的最早日期會比真實的晚，
老網站就會被誤看成新網站（誤報）。代價是熱門網域回應很大，所以設回應大小上限，超過就視為憑證很多＝老網站（too_many）。
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
from datetime import date, datetime, timezone
from urllib.parse import urlencode

from scam_agent.tools.cache import TTL_CRTSH, cache_get, cache_put
from scam_agent.tools.http import safe_get

log = logging.getLogger(__name__)

# 固定的公開主機，但仍走 tools/http.py 的 safe_get：它會檢查解析出的 IP 是公開位址、只對檢查過的 IP 連線
# （DNS pinning，https 以 sni_hostname 讓 SNI 與憑證驗證仍針對 crt.sh），並有整體時限與大小上限；
# 不另外自己組 httpx client，免得繞過這些保護，也避免連線行為與其他工具不一致。
ENDPOINT = "https://crt.sh/"
_SOURCE = "crtsh"
# 可註冊網域：英數與連字號組成的標籤，最後一個標籤要有字母（排除 IP 位址被 registrable_domain 切成的 "3.4"）
_DOMAIN = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*$")


def _ascii_domain(domain: str) -> str:
    """去掉前後的點、轉小寫；非 ASCII 的網域（IDN）轉成 punycode（crt.sh 的憑證名稱都是 punycode）。"""
    d = domain.strip(".").lower()
    if d.isascii():
        return d
    try:
        return d.encode("idna").decode("ascii")
    except UnicodeError:
        return d


def _failed() -> dict:
    return {"cert_status": "failed", "first_cert_date": None, "cert_age_days": None, "cert_count": None, "cache_hit": False}


def _parse_date(raw: object) -> date | None:
    """接受 2024-01-15、2024-01-15T08:30:00、2024-01-15T08:30:00.123 等；其餘一律略過。"""
    if not isinstance(raw, str) or len(raw) < 10:
        return None
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        return None


def _names(entry: dict) -> list[str]:
    """憑證涵蓋的網域：common_name 加上 name_value（可能有多行）；去掉萬用字元前綴。"""
    out: list[str] = []
    for field in ("common_name", "name_value"):
        v = entry.get(field)
        if isinstance(v, str):
            out += [line.strip().lower().removeprefix("*.") for line in v.splitlines() if line.strip()]
    return out


def _covers(entry: dict, domain: str) -> bool:
    """憑證涵蓋這個網域（或其子網域）。兩個名稱欄位都缺漏時無從判斷，寬鬆地算涵蓋。"""
    names = _names(entry)
    if not names:
        return True
    return any(n == domain or n.endswith("." + domain) for n in names)


def _summarize(data: object, domain: str) -> dict | None:
    """crt.sh JSON 陣列 → {cert_status, first_cert_date, cert_count}；格式不對回 None。"""
    if not isinstance(data, list):
        return None
    entries = [e for e in data if isinstance(e, dict) and _covers(e, domain)]
    dates = [d for e in entries if (d := _parse_date(e.get("not_before"))) is not None]
    if entries and not dates:
        return None  # 有憑證但一個日期都讀不出來：格式不是我們認得的
    return {
        "cert_status": "ok",
        "first_cert_date": min(dates).isoformat() if dates else None,
        "cert_count": len(entries),
    }


async def crtsh_lookup_domain(
    conn: sqlite3.Connection,
    domain: str,
    *,
    timeout_s: float = 8.0,
    max_bytes: int = 2 * 1024 * 1024,
    today: date | None = None,
) -> dict:
    """回傳 cert_status（ok／failed／too_many）、first_cert_date、cert_age_days、cert_count（too_many／failed 為 None）、cache_hit。絕不拋例外。

    快取 24 小時（成功與 too_many）；失敗不快取：crt.sh 的 502 多半是暫時的，快取失敗會讓整天都沒有這個訊號。
    """
    today = today or datetime.now(timezone.utc).date()
    domain = _ascii_domain(domain)
    if not _DOMAIN.match(domain):
        return _failed()
    try:
        cached = cache_get(conn, _SOURCE, domain)
    except Exception as e:  # 快取壞掉不能影響判讀
        log.warning("crt.sh cache read failed: %s", type(e).__name__)
        cached = None
    hit = cached is not None
    if cached is None:
        cached = await _fetch(domain, timeout_s, max_bytes)
        if cached is None:
            return _failed()
        try:
            cache_put(conn, _SOURCE, domain, cached, TTL_CRTSH)
        except Exception as e:
            log.warning("crt.sh cache write failed: %s", type(e).__name__)
    if cached.get("cert_status") not in ("ok", "too_many"):
        return _failed()  # 快取內容不是我們寫的格式
    first = _parse_date(cached.get("first_cert_date"))
    return {
        "cert_status": cached["cert_status"],
        "first_cert_date": first.isoformat() if first else None,
        "cert_age_days": max((today - first).days, 0) if first else None,
        "cert_count": cached.get("cert_count"),
        "cache_hit": hit,
    }


async def _fetch(domain: str, timeout_s: float, max_bytes: int) -> dict | None:
    """打 crt.sh；失敗回 None（只記例外型別）。超過大小上限回 too_many。"""
    url = f"{ENDPOINT}?{urlencode({'q': domain, 'output': 'json'})}"
    try:
        async with asyncio.timeout(timeout_s):  # 整體時限（含讀完主體）；safe_get 的 timeout 只管單次讀寫
            resp = await safe_get(url, max_bytes=max_bytes, timeout=timeout_s)
        if resp.status != 200:
            log.warning("crt.sh returned a non-200 status")
            return None
        if resp.truncated:
            # 憑證多到超過上限：多半是營運很久的大網站。年齡未知，但不是新網站
            return {"cert_status": "too_many", "first_cert_date": None, "cert_count": None}
        summary = _summarize(json.loads(resp.body), domain)
        if summary is None:
            log.warning("crt.sh returned an unrecognized body")
        return summary
    except Exception as e:  # 逾時、連線錯誤、被擋、HTML 錯誤頁（JSON 解析失敗）等
        log.warning("crt.sh lookup failed: %s", type(e).__name__)
        return None
