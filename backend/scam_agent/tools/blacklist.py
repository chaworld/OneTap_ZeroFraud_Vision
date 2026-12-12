"""Reversible blacklist store with audit log. Pure code: no LLM agent holds these functions."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Literal

from scam_agent.models import Level
from scam_agent.tools.intel_165 import host_suffixes


def _iso(moment: datetime) -> str:
    # 固定含微秒：expires_at 以字串比較時格式一致
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _now() -> str:
    return _iso(datetime.now(timezone.utc))


def expiry_after(days: int) -> str:
    """現在起算 days 天後的到期時間（UTC ISO 8601）。"""
    return _iso(datetime.now(timezone.utc) + timedelta(days=days))


def _expired(expires_at: str | None, now: str) -> bool:
    return expires_at is not None and expires_at <= now


def _norm(host: str) -> str:
    return host.strip().strip(".").lower()


def _audit(conn: sqlite3.Connection, host: str, action: str, reason: str | None, analysis_id: str | None, at: str) -> None:
    conn.execute(
        "INSERT INTO blacklist_audit (host, action, reason, analysis_id, at) VALUES (?, ?, ?, ?, ?)",
        (host, action, reason, analysis_id, at),
    )


def _active_rows(conn: sqlite3.Connection, host: str) -> list[sqlite3.Row]:
    suffixes = host_suffixes(_norm(host))
    marks = ",".join("?" * len(suffixes))
    # 只有 active 而且未過期（expires_at 為 NULL 表示不過期）的條目生效；pending、revoked、過期的都不命中
    return conn.execute(
        f"SELECT host, evidence_json FROM blacklist WHERE status = 'active' AND (expires_at IS NULL OR expires_at > ?)"
        f" AND host IN ({marks})",
        [_now(), *suffixes],
    ).fetchall()


def check_blacklist_host(conn: sqlite3.Connection, host: str) -> Literal["match", "no_match"]:
    return "match" if _active_rows(conn, host) else "no_match"


def blacklist_sources(conn: sqlite3.Connection, host: str) -> list[str]:
    """命中（生效中）的條目當初寫入時記下的獨立來源（evidence_json 的 sources，去重保序）。

    只讀。沒命中、舊條目沒有 sources、evidence_json 壞掉都回 []；任何讀取問題都不能影響黑名單比對本身。
    """
    out: list[str] = []
    try:
        for row in _active_rows(conn, host):
            data = json.loads(row["evidence_json"] or "{}")
            sources = data.get("sources") if isinstance(data, dict) else None
            for s in sources if isinstance(sources, list) else []:
                if isinstance(s, str) and s not in out:
                    out.append(s)
    except (sqlite3.Error, ValueError):
        return []
    return out


def record_hit(conn: sqlite3.Connection, host: str, analysis_id: str) -> None:
    now = _now()
    for row in _active_rows(conn, host):
        conn.execute(
            "UPDATE blacklist SET hit_count = hit_count + 1, last_seen_at = ? WHERE host = ?",
            (now, row["host"]),
        )
        _audit(conn, row["host"], "hit", None, analysis_id, now)
    conn.commit()


WriteResult = Literal["written", "updated", "pending", "skipped_revoked"]


def write_entry(
    conn: sqlite3.Connection,
    host: str,
    verdict: Level,
    evidence: dict,
    analysis_id: str,
    *,
    status: Literal["active", "pending"] = "active",
    expires_at: str | None = None,
) -> WriteResult:
    """寫入或更新一筆條目。

    - "written"：新增 active，或把 pending／已過期的條目升為（或續期為）active；
    - "updated"：已是生效中的 active，只累加命中；
    - "pending"：目前只是待審，不會命中；
    - "skipped_revoked"：人工撤銷過，永遠不自動復活。
    """
    host = _norm(host)
    now = _now()
    row = conn.execute("SELECT status, expires_at FROM blacklist WHERE host = ?", (host,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO blacklist (host, verdict, evidence_json, analysis_id, status, hit_count, created_at, last_seen_at,"
            " expires_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)",
            (host, verdict.value, json.dumps(evidence, ensure_ascii=False), analysis_id, status, now, now,
             expires_at if status == "active" else None),
        )
        _audit(conn, host, "write", None if status == "active" else "pending", analysis_id, now)
        conn.commit()
        return "written" if status == "active" else "pending"
    if row["status"] == "revoked":
        # Human revocation wins: never re-activate automatically.
        _audit(conn, host, "skip_revoked", None, analysis_id, now)
        conn.commit()
        return "skipped_revoked"
    live = row["status"] == "active" and not _expired(row["expires_at"], now)
    if live:
        # 生效中：累加命中；新證據是強來源時，把到期日往後延（NULL＝不過期的維持不過期）
        new_expiry = row["expires_at"]
        if new_expiry is not None and expires_at is not None and expires_at > new_expiry:
            new_expiry = expires_at
        conn.execute(
            "UPDATE blacklist SET hit_count = hit_count + 1, last_seen_at = ?, expires_at = ? WHERE host = ?",
            (now, new_expiry, host),
        )
        _audit(conn, host, "hit", None, analysis_id, now)
        conn.commit()
        return "updated"
    if status == "active":
        # pending 或已過期的條目拿到強來源：升為 active（續期）
        conn.execute(
            "UPDATE blacklist SET status = 'active', verdict = ?, evidence_json = ?, analysis_id = ?,"
            " hit_count = hit_count + 1, last_seen_at = ?, expires_at = ? WHERE host = ?",
            (verdict.value, json.dumps(evidence, ensure_ascii=False), analysis_id, now, expires_at, host),
        )
        _audit(conn, host, "write", None, analysis_id, now)
        conn.commit()
        return "written"
    # 弱來源：維持（或退回）待審，不生效
    conn.execute(
        "UPDATE blacklist SET status = 'pending', expires_at = NULL, evidence_json = ?, analysis_id = ?,"
        " last_seen_at = ? WHERE host = ?",
        (json.dumps(evidence, ensure_ascii=False), analysis_id, now, host),
    )
    _audit(conn, host, "write", "pending", analysis_id, now)
    conn.commit()
    return "pending"


def approve(conn: sqlite3.Connection, host: str) -> bool:
    """人工核准待審條目：pending → active（不設到期日，之後要停用請用 revoke）。非 pending 回 False。"""
    host = _norm(host)
    now = _now()
    cur = conn.execute(
        "UPDATE blacklist SET status = 'active', expires_at = NULL, last_seen_at = ? WHERE host = ? AND status = 'pending'",
        (now, host),
    )
    if cur.rowcount == 0:
        conn.rollback()
        return False
    _audit(conn, host, "approve", None, None, now)
    conn.commit()
    return True


def list_entries(conn: sqlite3.Connection, status: str | None = None) -> list[sqlite3.Row]:
    """列出條目；status 為 None 時全部列出。"""
    if status is None:
        return conn.execute(
            "SELECT host, status, verdict, hit_count, last_seen_at, expires_at FROM blacklist ORDER BY host"
        ).fetchall()
    return conn.execute(
        "SELECT host, status, verdict, hit_count, last_seen_at, expires_at FROM blacklist WHERE status = ? ORDER BY host",
        (status,),
    ).fetchall()


def revoke(conn: sqlite3.Connection, host: str, reason: str) -> bool:
    host = _norm(host)
    now = _now()
    cur = conn.execute("UPDATE blacklist SET status = 'revoked' WHERE host = ?", (host,))
    if cur.rowcount == 0:
        conn.rollback()
        return False
    _audit(conn, host, "revoke", reason, None, now)
    conn.commit()
    return True
