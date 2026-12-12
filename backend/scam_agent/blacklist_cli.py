"""Human-operated blacklist maintenance: revoke a host, approve a pending host, list entries."""
from __future__ import annotations

import argparse
import sys

from scam_agent.config import get_settings
from scam_agent.storage.db import connect
from scam_agent.tools.blacklist import approve, list_entries, revoke


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scam_agent.blacklist_cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("revoke", help="撤銷黑名單 host")
    r.add_argument("host")
    r.add_argument("reason")
    a = sub.add_parser("approve", help="核准待審（pending）的 host，使它生效")
    a.add_argument("host")
    ls = sub.add_parser("list", help="列出黑名單")
    ls.add_argument("--status", choices=("active", "pending", "revoked"), help="只列出這個狀態（預設全部）")
    args = p.parse_args(argv)

    conn = connect(get_settings().db_path)
    try:
        if args.cmd == "revoke":
            if revoke(conn, args.host, args.reason):
                print(f"已撤銷：{args.host}")
                return 0
            print(f"找不到：{args.host}", file=sys.stderr)
            return 1
        if args.cmd == "approve":
            if approve(conn, args.host):
                print(f"已核准：{args.host}")
                return 0
            print(f"找不到待審的：{args.host}", file=sys.stderr)
            return 1
        for row in list_entries(conn, args.status):
            print(
                f"{row['host']}\t{row['status']}\t{row['verdict']}\t{row['hit_count']}\t{row['last_seen_at']}"
                f"\t{row['expires_at'] or '-'}"
            )
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
