"""165 名單維運指令。

    python -m scam_agent.intel_165_cli refresh [--source SOURCE] [--force]
    python -m scam_agent.intel_165_cli status

refresh 會更新（預設全部）來源；沒有 --force 時各來源只在過期且不在失敗冷卻中才下載。適合放進 cron／launchd。
status 印出各來源的筆數、更新時間、最後嘗試時間（只有數字與時間，不印任何網址）。
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from typing import Sequence

from scam_agent.config import get_settings
from scam_agent.storage.db import connect
from scam_agent.tools.intel_165 import SOURCE_IDS, refresh_all_165, source_status

_OK = {"fresh", "refreshed", "not_modified"}


def _out(line: str) -> None:
    sys.stdout.write(line + "\n")


def _refresh(source: str | None, force: bool) -> int:
    conn = connect(get_settings().db_path)
    try:
        results = asyncio.run(refresh_all_165(conn, force=force, sources=[source] if source else None))
    finally:
        conn.close()
    for name, r in results.items():
        _out(f"{name}: {r.status} rows={r.rows or r.previous_rows} skipped={r.skipped}")
    return 0 if all(r.status in _OK for r in results.values()) else 1


def _status() -> int:
    conn = connect(get_settings().db_path)
    try:
        rows = source_status(conn)
    finally:
        conn.close()
    for s in rows:
        _out(f"{s.source}: rows={s.rows} updated_at={s.updated_at or '-'} last_attempt={s.last_attempt or '-'}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scam_agent.intel_165_cli", description="165 名單維運")
    sub = parser.add_subparsers(dest="command", required=True)
    p_refresh = sub.add_parser("refresh", help="更新名單")
    p_refresh.add_argument("--source", choices=SOURCE_IDS, help="只更新這個來源（預設全部）")
    p_refresh.add_argument("--force", action="store_true", help="忽略更新週期與失敗冷卻，立即重新下載")
    sub.add_parser("status", help="印出各來源的筆數、更新時間、最後嘗試時間")
    args = parser.parse_args(argv)
    return _refresh(args.source, args.force) if args.command == "refresh" else _status()


if __name__ == "__main__":
    raise SystemExit(main())
