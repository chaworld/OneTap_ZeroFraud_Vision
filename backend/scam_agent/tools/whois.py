"""WhoisFreaks live WHOIS lookup (cached) plus registrable-domain helper."""
from __future__ import annotations

import logging
import sqlite3
from datetime import date, datetime, timezone

import httpx

from scam_agent.tools.cache import TTL_WHOIS, cache_get, cache_put
from scam_agent.tools.http import api_client, split_api_keys

log = logging.getLogger(__name__)

ENDPOINT = "https://api.whoisfreaks.com/v1.0/whois"
_SOURCE = "whois"
_SECOND_LEVEL = {
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw",
    "co.uk", "co.jp", "com.cn", "com.hk",
}
_REGISTRAR_FIELDS = ("registrar_name", "organization", "name")


def registrable_domain(host: str) -> str:
    parts = [p for p in host.strip(".").lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    n = 3 if ".".join(parts[-2:]) in _SECOND_LEVEL else 2
    return ".".join(parts[-n:])


def _failed() -> dict:
    return {"whois_status": "failed", "domain_age_days": None, "registrar_text": "", "cache_hit": False}


def _parse_date(raw: object) -> date | None:
    if not isinstance(raw, str) or len(raw) < 10:
        return None
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        return None


def _registrar_text(data: dict) -> str:
    texts: list[str] = []
    reg = data.get("registrar")
    if isinstance(reg, dict):
        for f in _REGISTRAR_FIELDS:
            v = reg.get(f)
            if isinstance(v, str) and v.strip():
                texts.append(v.strip())
    elif isinstance(reg, str) and reg.strip():
        texts.append(reg.strip())
    return " ".join(dict.fromkeys(texts))


async def whois_lookup_domain(
    conn: sqlite3.Connection, domain: str, api_key: str | None, *, today: date | None = None
) -> dict:
    today = today or datetime.now(timezone.utc).date()
    cached = cache_get(conn, _SOURCE, domain)
    if cached is None:
        keys = split_api_keys(api_key)
        if not keys:
            return _failed()
        try:
            async with api_client() as client:
                # 多把金鑰：無效（401/403）或額度用完（429）就換下一把
                for i, key in enumerate(keys, 1):
                    params = {"apiKey": key, "whois": "live", "domainName": domain}
                    resp = await client.get(ENDPOINT, params=params)
                    if resp.status_code in (401, 403):
                        # 金鑰錯誤會讓每一筆都「查詢失敗」；要讓維運看得到
                        log.warning("WHOIS 第 %d 把金鑰無效或沒有權限（HTTP %s），請檢查 WHOIS_API_KEY",
                                    i, resp.status_code)
                        continue
                    if resp.status_code == 429:
                        continue
                    break
            if resp.status_code != 200:
                return _failed()
            data = resp.json()
            if not isinstance(data, dict):
                return _failed()
        except (httpx.HTTPError, ValueError):
            return _failed()
        created = _parse_date(data.get("create_date")) if data.get("domain_registered") == "yes" else None
        cached = {
            "whois_status": "ok",
            "created": created.isoformat() if created else None,
            "registrar_text": _registrar_text(data),
        }
        cache_put(conn, _SOURCE, domain, cached, TTL_WHOIS)
        hit = False
    else:
        hit = True
    created = _parse_date(cached.get("created"))
    age = max((today - created).days, 0) if created else None
    return {
        "whois_status": "ok",
        "domain_age_days": age,
        "registrar_text": cached.get("registrar_text", ""),
        "cache_hit": hit,
    }
