-- All timestamps are UTC ISO 8601 strings.
-- 165 名單：三個官方來源共用一張表（source：moi_160055／moi_176455／moda_165027）。host 已正規化（小寫、IDNA、無 www.）。
CREATE TABLE IF NOT EXISTS intel_165 (
    host TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'moi_160055',
    site_name TEXT,
    report_count INTEGER,
    last_report_date TEXT,
    site_category TEXT,  -- 176455 的網站性質，或 165027 的仿冒對象描述
    PRIMARY KEY (source, host)
);
CREATE INDEX IF NOT EXISTS idx_intel_165_host ON intel_165 (host);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS blacklist (
    host TEXT PRIMARY KEY,
    verdict TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    analysis_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('active', 'pending', 'revoked')),
    hit_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT  -- NULL＝不過期（人工核准或舊資料）；只有 active 且未過期才命中
);

CREATE TABLE IF NOT EXISTS blacklist_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('write', 'hit', 'revoke', 'skip_revoked', 'approve')),
    reason TEXT,
    analysis_id TEXT,
    at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_cache (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (source, key)
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    verdict TEXT,
    result_json TEXT,
    report_html TEXT,
    settings_json TEXT
);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id TEXT,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    agent TEXT,
    name TEXT,
    duration_ms INTEGER,
    prompt_tokens INTEGER,
    output_tokens INTEGER,
    ok INTEGER,
    cache_hit INTEGER,
    extra_json TEXT
);

CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('false_positive', 'false_negative', 'other')),
    note TEXT,
    created_at TEXT NOT NULL,
    client_hash TEXT NOT NULL
);
