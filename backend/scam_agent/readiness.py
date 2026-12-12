"""就緒檢查（GET /health/ready 用）：只回報「有沒有設定／有沒有資料」，絕不輸出金鑰內容。

純函式加上對 SQLite 的唯讀查詢，不連網、不呼叫任何外部服務。
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Mapping

from scam_agent.config import Settings
from scam_agent.storage.db import connect
from scam_agent.tools.intel_165 import SOURCE_IDS, source_counts

# 這兩項為 False 時整體不就緒（503）；其餘只是資訊
REQUIRED_CHECKS = ("db", "llm_key_configured")

# 各供應商需要的環境變數（任一個有值即可）。gemini-… 走 google-genai，兩種名稱都吃
_GOOGLE_KEYS = ("GOOGLE_API_KEY", "GEMINI_API_KEY")
_ANTHROPIC_KEYS = ("ANTHROPIC_API_KEY",)


def _models_in_use(settings: Settings) -> list[str]:
    roles = [settings.model_single, settings.model_image] if settings.agent_mode == "single" else [
        settings.model_image, settings.model_recon, settings.model_intel,
        settings.model_decision, settings.model_report,
    ]
    models = list(roles)
    if settings.critic_enabled and settings.agent_mode != "single":  # single 模式沒有反方審查
        models.append(settings.model_critic)
    if settings.fallback_model:
        models.append(settings.fallback_model)
    return models


def _has_any(env: Mapping[str, str], names: tuple[str, ...]) -> bool:
    return any((env.get(n) or "").strip() for n in names)


def llm_key_configured(settings: Settings, env: Mapping[str, str] | None = None) -> bool:
    """目前會用到的每個模型，其供應商的金鑰都有設定。

    claude-… 需要 ANTHROPIC_API_KEY；provider/model（LiteLLM）各家金鑰不同，無法判斷，略過；
    其餘（gemini-…）需要 GOOGLE_API_KEY（或 GEMINI_API_KEY）。
    """
    env = os.environ if env is None else env
    for name in _models_in_use(settings):
        if name.startswith("claude-"):
            needed = _ANTHROPIC_KEYS
        elif "/" in name:
            continue
        else:
            needed = _GOOGLE_KEYS
        if not _has_any(env, needed):
            return False
    return True


def db_ok(db_path: Path) -> bool:
    """資料庫能開、能查（沒有檔案時 connect 會建立並套用 schema，與判讀流程的行為一致）。"""
    try:
        conn = connect(db_path)
        try:
            conn.execute("SELECT 1").fetchone()
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return False
    return True


def intel_165_loaded(db_path: Path) -> bool:
    """本地 165 名單已經下載過（intel_165 表至少有一列）。"""
    try:
        conn = connect(db_path)
        try:
            return conn.execute("SELECT 1 FROM intel_165 LIMIT 1").fetchone() is not None
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return False


def intel_165_sources(db_path: Path) -> dict[str, int]:
    """各 165 來源的筆數：{來源代號: 筆數}。只有數字，絕不放任何網址；資料庫打不開時每個來源都是 0。"""
    try:
        conn = connect(db_path)
        try:
            return source_counts(conn)
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return {s: 0 for s in SOURCE_IDS}


def collect_checks(settings: Settings, env: Mapping[str, str] | None = None) -> dict[str, bool | dict[str, int]]:
    """所有檢查的結果。同步函式（有磁碟 I/O），由路由用 to_thread 呼叫。

    其餘都是布林值；intel_165_sources 是各來源筆數（資訊用，不影響就緒判斷）。
    """
    database = db_ok(settings.db_path)
    return {
        "db": database,
        "llm_key_configured": llm_key_configured(settings, env),
        "intel_165_loaded": database and intel_165_loaded(settings.db_path),
        "web_risk_key_configured": bool(settings.web_risk_key),
        "virustotal_key_configured": bool(settings.vt_key),
        "intel_165_sources": intel_165_sources(settings.db_path) if database else {s: 0 for s in SOURCE_IDS},
    }


def is_ready(checks: Mapping[str, object]) -> bool:
    return all(checks.get(name, False) for name in REQUIRED_CHECKS)
