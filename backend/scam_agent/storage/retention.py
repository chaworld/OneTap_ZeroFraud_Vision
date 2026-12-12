"""資料保存期限：定期刪除過期資料（SQLite），避免資料庫無限成長，也避免長期保存使用者內容。

| 資料表 | 規則 |
|---|---|
| analyses、telemetry_events | 超過 SCAM_RETENTION_DAYS（預設 30 天）的列 |
| feedback | 超過 SCAM_FEEDBACK_RETENTION_DAYS（預設 180 天）的列 |
| api_cache | 已過期（expires_at 已到）的列，立即刪除 |
| blacklist | 只刪「已撤銷（revoked）而且撤銷超過 365 天」的列；active、pending 一律不刪 |

blacklist 沒有欄位記錄撤銷時間：以 blacklist_audit 裡最後一筆 revoke 的時間為準，沒有稽核紀錄才退回 last_seen_at。
blacklist_audit 本身是稽核紀錄，不在清理範圍。intel_165 由自己的更新流程管理。

API 啟動時跑一次，之後每 RETENTION_INTERVAL_S（6 小時）在背景跑一次（retention_loop，關閉時取消）。
手動：python -m scam_agent.storage.retention [--dry-run]
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scam_agent.config import Settings, get_settings
from scam_agent.storage.db import connect

log = logging.getLogger(__name__)

RETENTION_INTERVAL_S = 6 * 3600
REVOKED_BLACKLIST_DAYS = 365


@dataclass(frozen=True)
class RetentionPolicy:
    analyses_days: int
    feedback_days: int
    revoked_blacklist_days: int = REVOKED_BLACKLIST_DAYS

    @classmethod
    def from_settings(cls, settings: Settings) -> "RetentionPolicy":
        return cls(analyses_days=settings.retention_days, feedback_days=settings.feedback_retention_days)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _rules(policy: RetentionPolicy, now: datetime) -> dict[str, tuple[str, tuple]]:
    """資料表 → (WHERE 子句, 參數)。時間欄位都是 UTC ISO 8601 字串，用 julianday 比較（格式差一點也不會錯）。
    解析不了的時間（julianday 回 NULL）比較結果是 NULL＝不刪，寧可留著。"""
    day = timedelta(days=1)
    analyses_cut = _iso(now - policy.analyses_days * day)
    feedback_cut = _iso(now - policy.feedback_days * day)
    revoked_cut = _iso(now - policy.revoked_blacklist_days * day)
    return {
        "analyses": ("julianday(created_at) < julianday(?)", (analyses_cut,)),
        "telemetry_events": ("julianday(at) < julianday(?)", (analyses_cut,)),
        "feedback": ("julianday(created_at) < julianday(?)", (feedback_cut,)),
        "api_cache": ("julianday(expires_at) <= julianday(?)", (_iso(now),)),
        "blacklist": (
            "status = 'revoked' AND julianday(COALESCE("
            "(SELECT MAX(a.at) FROM blacklist_audit a WHERE a.host = blacklist.host AND a.action = 'revoke'), "
            "last_seen_at)) < julianday(?)",
            (revoked_cut,),
        ),
    }


def purge(
    conn: sqlite3.Connection,
    policy: RetentionPolicy,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
) -> dict[str, int]:
    """刪除（或 dry_run 時只計算）各資料表的過期列，回傳 {資料表: 筆數}。"""
    now = now or datetime.now(timezone.utc)
    counts: dict[str, int] = {}
    for table, (where, params) in _rules(policy, now).items():
        if dry_run:
            counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", params).fetchone()[0]
        else:
            with conn:
                counts[table] = conn.execute(f"DELETE FROM {table} WHERE {where}", params).rowcount
    return counts


def run_retention(db_path: Path, settings: Settings, *, dry_run: bool = False) -> dict[str, int]:
    conn = connect(db_path)
    try:
        return purge(conn, RetentionPolicy.from_settings(settings), dry_run=dry_run)
    finally:
        conn.close()


async def _run_once() -> None:
    settings = get_settings()
    try:
        counts = await asyncio.to_thread(run_retention, settings.db_path, settings)
    except Exception as e:  # 清理失敗不能拖垮 API；下一輪再試。只記型別
        log.error("retention failed: %s", type(e).__name__)
        return
    log.info("retention done: %s", ", ".join(f"{t}={n}" for t, n in counts.items()))


async def retention_loop(interval_s: float = RETENTION_INTERVAL_S) -> None:
    """啟動時先跑一次，之後每 interval_s 秒跑一次；被取消（API 關閉）時結束。"""
    while True:
        await _run_once()
        await asyncio.sleep(interval_s)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scam_agent.storage.retention", description="清理過期資料")
    p.add_argument("--dry-run", action="store_true", help="只顯示各資料表會刪多少筆，不刪任何資料")
    args = p.parse_args(argv)
    settings = get_settings()
    counts = run_retention(settings.db_path, settings, dry_run=args.dry_run)
    verb = "會刪除" if args.dry_run else "已刪除"
    for table, n in counts.items():
        print(f"{table}: {verb} {n} 筆")
    if args.dry_run:
        print("（--dry-run：沒有刪除任何資料）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
