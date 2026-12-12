"""SQLite connection helper（連線時自動建表，並把舊版資料庫升級到目前的 schema）。"""
from __future__ import annotations

import sqlite3
from pathlib import Path

_SCHEMA = (Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")

# 舊版 blacklist 的 status 只允許 active／revoked、沒有 expires_at；SQLite 無法修改 CHECK，只能重建資料表。
_BLACKLIST_COLUMNS = "host, verdict, evidence_json, analysis_id, status, hit_count, created_at, last_seen_at"


def _table_sql(conn: sqlite3.Connection, name: str) -> str:
    row = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone()
    return row[0] or "" if row else ""


def _blacklist_outdated(conn: sqlite3.Connection) -> bool:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(blacklist)")}
    return "expires_at" not in cols or "'pending'" not in _table_sql(conn, "blacklist")


def _audit_outdated(conn: sqlite3.Connection) -> bool:
    return "'approve'" not in _table_sql(conn, "blacklist_audit")


def _rebuild(conn: sqlite3.Connection, table: str, create_sql: str, copy_columns: str) -> None:
    conn.execute(f"ALTER TABLE {table} RENAME TO {table}_old")
    conn.execute(create_sql)
    conn.execute(f"INSERT INTO {table} ({copy_columns}) SELECT {copy_columns} FROM {table}_old")
    conn.execute(f"DROP TABLE {table}_old")


def _create_sql(table: str) -> str:
    """從 schema.sql 取出指定資料表的 CREATE TABLE 敘述（去掉 IF NOT EXISTS 以便重建）。"""
    start = _SCHEMA.index(f"CREATE TABLE IF NOT EXISTS {table} (")
    end = _SCHEMA.index("\n);", start) + 3
    return _SCHEMA[start:end].replace("IF NOT EXISTS ", "", 1)


def _intel_165_outdated(conn: sqlite3.Connection) -> bool:
    return "source" not in {r[1] for r in conn.execute("PRAGMA table_info(intel_165)")}


# 舊版 intel_165 只有 160055 一個來源、主鍵是 host；升級後既有資料的 source 設為 moi_160055，更新時間與最後嘗試時間的 meta 也複製到帶來源代號的 key。
_INTEL_165_OLD_COLUMNS = "host, site_name, report_count, last_report_date"
_INTEL_165_INDEX = "CREATE INDEX IF NOT EXISTS idx_intel_165_host ON intel_165 (host)"


def _upgrade_intel_165(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE intel_165 RENAME TO intel_165_old")
    conn.execute(_create_sql("intel_165"))
    conn.execute(
        f"INSERT INTO intel_165 ({_INTEL_165_OLD_COLUMNS}, source) "
        f"SELECT {_INTEL_165_OLD_COLUMNS}, 'moi_160055' FROM intel_165_old"
    )
    conn.execute("DROP TABLE intel_165_old")  # 舊表上的 host 索引（若有）一併消失，下面重建在新表上
    conn.execute(_INTEL_165_INDEX)
    for old, new in (("165_updated_at", "165_updated_at:moi_160055"), ("165_last_attempt", "165_last_attempt:moi_160055")):
        conn.execute("INSERT OR IGNORE INTO meta (key, value) SELECT ?, value FROM meta WHERE key = ?", (new, old))


def migrate(conn: sqlite3.Connection) -> None:
    """舊資料庫自動升級；已是最新就什麼都不做。舊的 active 條目升級後 expires_at 為 NULL（不過期）。"""
    if not (_blacklist_outdated(conn) or _audit_outdated(conn) or _intel_165_outdated(conn)):
        return
    conn.execute("BEGIN IMMEDIATE")  # 同時有多條連線時只有一條做遷移；拿到鎖後重新檢查
    try:
        if _blacklist_outdated(conn):
            _rebuild(conn, "blacklist", _create_sql("blacklist"), _BLACKLIST_COLUMNS)
        if _audit_outdated(conn):
            _rebuild(conn, "blacklist_audit", _create_sql("blacklist_audit"), "id, host, action, reason, analysis_id, at")
        if _intel_165_outdated(conn):
            _upgrade_intel_165(conn)
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


_SCHEMA_APPLIED: set[str] = set()  # 已在本行程建好 schema 的 db 路徑；每次連線都跑 executescript 會多一次寫鎖與解析


def connect(db_path: Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    existed = db_path.exists()  # connect 會建檔，所以要先看
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    key = str(db_path.resolve())
    if key not in _SCHEMA_APPLIED or not existed:
        conn.executescript(_SCHEMA)
        _SCHEMA_APPLIED.add(key)
    migrate(conn)
    return conn
