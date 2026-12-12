"""SQLite-backed API response cache (UTC ISO 8601 expiry)."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from scam_agent.config import get_settings

# 有命中（有威脅、VT 有廠商標記）的結果與 WHOIS 的快取時間；「乾淨／無命中」改用 SCAM_INTEL_CLEAN_TTL_S（較短，
# 讓剛被標記的網站不會因為舊的「乾淨」快取而被放過）
TTL_WEB_RISK = TTL_VT = 6 * 3600
TTL_WHOIS = 7 * 86400
# crt.sh：最早憑證日期是不會變的歷史事實，不是會被翻案的聲譽判定，所以不套用 intel_ttl 的「乾淨較短」規則；固定 24 小時
TTL_CRTSH = 24 * 3600


def intel_ttl(hit: bool, hit_ttl: int) -> int:
    """情資快取存活秒數：有命中用 hit_ttl，乾淨／無命中用設定的 SCAM_INTEL_CLEAN_TTL_S。"""
    return hit_ttl if hit else get_settings().intel_clean_ttl_s


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def cache_get(conn: sqlite3.Connection, source: str, key: str) -> dict | None:
    row = conn.execute(
        "SELECT value_json, expires_at FROM api_cache WHERE source = ? AND key = ?",
        (source, key),
    ).fetchone()
    if row is None:
        return None
    if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
        return None
    return json.loads(row["value_json"])


def cache_put(conn: sqlite3.Connection, source: str, key: str, value: dict, ttl_seconds: int) -> None:
    expires = _iso(datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds))
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO api_cache (source, key, value_json, expires_at) VALUES (?, ?, ?, ?)",
            (source, key, json.dumps(value, ensure_ascii=False), expires),
        )
