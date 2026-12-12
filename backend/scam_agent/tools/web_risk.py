"""Google Web Risk uris:search lookup (cached; failures are never cached or logged with the key)."""
from __future__ import annotations

import sqlite3

import httpx

from scam_agent.tools.cache import TTL_WEB_RISK, cache_get, cache_put, intel_ttl
from scam_agent.tools.http import api_client

ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search"
THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
_SOURCE = "web_risk"


def _failed() -> dict:
    return {"web_risk": "failed", "cache_hit": False}


async def web_risk_lookup(conn: sqlite3.Connection, url: str, api_key: str | None) -> dict:
    cached = cache_get(conn, _SOURCE, url)
    if cached is not None:
        return {**cached, "cache_hit": True}
    if not api_key:
        return _failed()
    params = [("key", api_key), ("uri", url)] + [("threatTypes", t) for t in THREAT_TYPES]
    try:
        async with api_client() as client:
            resp = await client.get(ENDPOINT, params=params)
        if resp.status_code != 200:
            return _failed()
        data = resp.json()
        if not isinstance(data, dict):
            return _failed()
        threat = data.get("threat")
        types = threat.get("threatTypes") if isinstance(threat, dict) else None
        names = [t for t in types if isinstance(t, str) and t] if isinstance(types, list) else []
        # 同時命中多種威脅時，SOCIAL_ENGINEERING（詐騙／釣魚）決定極度危險，必須優先
        verdict = "SOCIAL_ENGINEERING" if "SOCIAL_ENGINEERING" in names else (names[0] if names else "clean")
    except (httpx.HTTPError, ValueError):
        return _failed()
    result = {"web_risk": verdict}
    cache_put(conn, _SOURCE, url, result, intel_ttl(verdict != "clean", TTL_WEB_RISK))
    return {**result, "cache_hit": False}
