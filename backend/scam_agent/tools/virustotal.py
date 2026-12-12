"""VirusTotal v3 URL report lookup (cached; 429 flags quota exhaustion; failures never cached)."""
from __future__ import annotations

import base64
import logging
import sqlite3

import httpx

from scam_agent.tools.cache import TTL_VT, cache_get, cache_put, intel_ttl
from scam_agent.tools.http import api_client, split_api_keys

log = logging.getLogger(__name__)

ENDPOINT = "https://www.virustotal.com/api/v3/urls/"
_SOURCE = "virustotal"


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _failed(quota_exhausted: bool) -> dict:
    return {
        "vt_status": "failed",
        "vt_positives": 0,
        "vt_total": 0,
        "quota_exhausted": quota_exhausted,
        "cache_hit": False,
    }


async def vt_lookup(
    conn: sqlite3.Connection, url: str, api_key: str | None, *, quota_exhausted: bool
) -> dict:
    cached = cache_get(conn, _SOURCE, url)
    if cached is not None:
        return {**cached, "quota_exhausted": quota_exhausted, "cache_hit": True}
    if quota_exhausted:
        return _failed(True)
    keys = split_api_keys(api_key)
    if not keys:
        return _failed(False)
    result: dict | None = None
    saw_quota = False
    try:
        async with api_client() as client:
            # 多把金鑰：額度用完（429）或無效（401/403）就換下一把
            for i, key in enumerate(keys, 1):
                resp = await client.get(ENDPOINT + vt_url_id(url), headers={"x-apikey": key})
                if resp.status_code == 429:
                    saw_quota = True
                    continue
                if resp.status_code in (401, 403):
                    # 金鑰錯誤會讓每一筆都「查詢失敗」、規則永遠給不出安全；要讓維運看得到
                    log.warning("VirusTotal 第 %d 把金鑰無效或沒有權限（HTTP %s），請檢查 VIRUSTOTAL_API_KEY",
                                i, resp.status_code)
                    continue
                if resp.status_code == 404:
                    result = {"vt_status": "not_found", "vt_positives": 0, "vt_total": 0}
                elif resp.status_code != 200:
                    return _failed(False)
                else:
                    stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                    g = lambda k: int(stats.get(k, 0) or 0)  # noqa: E731
                    result = {
                        "vt_status": "report",
                        "vt_positives": g("malicious") + g("suspicious"),
                        "vt_total": g("harmless") + g("malicious") + g("suspicious") + g("undetected") + g("timeout"),
                    }
                break
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        return _failed(False)
    if result is None:
        return _failed(saw_quota)
    cache_put(conn, _SOURCE, url, result, intel_ttl(result["vt_positives"] > 0, TTL_VT))
    return {**result, "quota_exhausted": False, "cache_hit": False}
