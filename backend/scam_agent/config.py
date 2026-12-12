"""Settings loaded from environment variables (and the project's .env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Mapping

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# 圖片上限：base64 解碼後的位元組數；超過會被 API 擋下（413），避免單一請求吃光記憶體與模型額度
DEFAULT_MAX_IMAGE_BYTES = 3 * 1024 * 1024
# 同時執行的判讀數：免費額度的模型同時多個請求會被 429，超過的請求排隊
DEFAULT_MAX_CONCURRENCY = 1
# 單次模型呼叫逾時（秒）與嘗試次數（含第一次）：最壞延遲 = 次數 × 逾時 + 退避，App 等不了太久
DEFAULT_LLM_TIMEOUT_S = 20.0
DEFAULT_LLM_ATTEMPTS = 3
# 一次判讀的整體期限（秒，不含排隊）；超過就回謹慎報告而不是讓 App 一直等
DEFAULT_REQUEST_DEADLINE_S = 100.0
# 模型回 429 時最多願意等多久（秒）；只在沒有整體期限的路徑（例如 adk web）使用
DEFAULT_LLM_MAX_429_WAIT_S = 30.0
# 排隊等判讀名額的上限（秒）；超過就回 503。排隊上限＋整體期限必須小於 App 端的逾時（120 秒）
DEFAULT_MAX_QUEUE_WAIT_S = 15.0
# 每個用戶端（金鑰＋IP）每分鐘最多幾次請求；超過回 429
DEFAULT_RATE_LIMIT_PER_MIN = 10
# 請求輸入上限：maskedText 字元數、urls 個數（超過回 422）。
# 注意 SCAM_MAX_URLS 是「實際送去查證的網址數」，與這裡的請求上限不同。
DEFAULT_MAX_TEXT_CHARS = 8000
DEFAULT_MAX_REQUEST_URLS = 10
# 自動寫入（有 165 或 Web Risk 背書）的黑名單條目有效天數
DEFAULT_BLACKLIST_TTL_DAYS = 90
# 資料保存期限（天）：analyses 與 telemetry_events 保存多久、feedback 保存多久（storage/retention.py）
DEFAULT_RETENTION_DAYS = 30
DEFAULT_FEEDBACK_RETENTION_DAYS = 180
# 轉址鏈的行程內快取：存活秒數與最多幾筆（超過淘汰最久沒用到的）
DEFAULT_RESOLVER_CACHE_TTL_S = 3600
DEFAULT_RESOLVER_CACHE_MAX = 2000
# Web Risk／VirusTotal 的「乾淨／無命中」結果快取多久（秒）；有命中的結果仍用 tools/cache.py 的較長 TTL
DEFAULT_INTEL_CLEAN_TTL_S = 3600
# crt.sh（憑證透明度）是免費但不穩的輔助訊號：單次逾時要短、回應要設上限，避免拖慢整個判讀
DEFAULT_CRTSH_TIMEOUT_S = 8.0
DEFAULT_CRTSH_MAX_BYTES = 2 * 1024 * 1024
# 反方審查（影子政策 ev-1，預設關閉）的模型：刻意不同於其他角色的預設（異質模型家族），所以不跟著 SCAM_MODEL_DEFAULT 走
DEFAULT_MODEL_CRITIC = "claude-opus-5-5"

# 165 名單單一檔案下載大小上限（位元組）：最大的刑事局停止解析名單約 10 MB，留 5 倍餘裕；超過就放棄這次更新
DEFAULT_INTEL_165_MAX_BYTES = 50 * 1024 * 1024

_TRUE = {"on", "true", "1"}
_FALSE = {"off", "false", "0"}


@dataclass(frozen=True)
class Settings:
    agent_mode: Literal["multi", "single"]
    guard_input: bool
    guard_retrieval: bool
    guard_output: bool
    guard_execution: bool
    rule_floor: bool
    edge_precheck: bool
    model_default: str
    model_image: str
    model_recon: str
    model_intel: str
    model_decision: str
    model_report: str
    model_single: str
    db_path: Path
    web_risk_key: str | None
    vt_key: str | None
    whois_key: str | None
    max_urls: int
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    llm_timeout_s: float = DEFAULT_LLM_TIMEOUT_S
    llm_attempts: int = DEFAULT_LLM_ATTEMPTS
    request_deadline_s: float = DEFAULT_REQUEST_DEADLINE_S
    llm_max_429_wait_s: float = DEFAULT_LLM_MAX_429_WAIT_S
    max_queue_wait_s: float = DEFAULT_MAX_QUEUE_WAIT_S
    api_keys: tuple[str, ...] = field(default=(), repr=False)  # 金鑰不進 repr／log
    auth_disabled: bool = False
    rate_limit_per_min: int = DEFAULT_RATE_LIMIT_PER_MIN
    trust_proxy: bool = False
    max_text_chars: int = DEFAULT_MAX_TEXT_CHARS
    max_request_urls: int = DEFAULT_MAX_REQUEST_URLS
    blacklist_ttl_days: int = DEFAULT_BLACKLIST_TTL_DAYS
    retention_days: int = DEFAULT_RETENTION_DAYS
    feedback_retention_days: int = DEFAULT_FEEDBACK_RETENTION_DAYS
    resolver_cache_ttl_s: int = DEFAULT_RESOLVER_CACHE_TTL_S
    resolver_cache_max: int = DEFAULT_RESOLVER_CACHE_MAX
    intel_clean_ttl_s: int = DEFAULT_INTEL_CLEAN_TTL_S
    crtsh_timeout_s: float = DEFAULT_CRTSH_TIMEOUT_S
    crtsh_max_bytes: int = DEFAULT_CRTSH_MAX_BYTES
    intel_165_max_bytes: int = DEFAULT_INTEL_165_MAX_BYTES
    fallback_model: str = ""  # 備援模型名稱；空字串＝關閉（格式同 SCAM_MODEL_*：claude-… 或 provider/model）
    critic_enabled: bool = False  # SCAM_CRITIC：反方審查（每個中高風險案例多一次付費模型呼叫），預設關閉
    model_critic: str = DEFAULT_MODEL_CRITIC  # SCAM_MODEL_CRITIC
    ssl_certfile: str | None = None
    ssl_keyfile: str | None = None
    # SCAM_VPN_ENROLL_SOCKET：VPN 主機上「App 裝置註冊服務」的 Unix socket（容器內的掛載路徑）；
    # 沒設＝不提供 /v1/vpn/* 功能（回 503）
    vpn_enroll_socket: str | None = None
    # SCAM_DOCS_ENABLED：是否開放 /docs、/redoc、/openapi.json；預設關閉（公開到網路時不要開）
    docs_enabled: bool = False


def _switch(env: Mapping[str, str], name: str, default: bool = True) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    v = raw.strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ValueError(f"{name} 只接受 on/off/true/false/1/0，收到：{raw!r}")


def _opt(env: Mapping[str, str], name: str) -> str | None:
    v = env.get(name)
    return v.strip() or None if v is not None else None


def _positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = _opt(env, name)
    if raw is None:
        return default
    try:
        n = int(raw)
    except ValueError:
        n = 0
    if n < 1:
        raise ValueError(f"{name} 必須是至少 1 的整數，收到：{raw!r}")
    return n


def _positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = _opt(env, name)
    if raw is None:
        return default
    try:
        n = float(raw)
    except ValueError:
        n = 0.0
    if not n > 0 or n == float("inf"):
        raise ValueError(f"{name} 必須是大於 0 的數字（秒），收到：{raw!r}")
    return n


def _keys(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    """逗號分隔的金鑰清單；去掉空白與空項目、保留順序、去重。"""
    raw = env.get(name) or ""
    return tuple(dict.fromkeys(k.strip() for k in raw.split(",") if k.strip()))


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    if env is None:
        load_dotenv(PROJECT_ROOT / ".env")
        env = os.environ

    mode = (env.get("SCAM_AGENT_MODE") or "multi").strip().lower()
    if mode not in ("multi", "single"):
        raise ValueError(f"SCAM_AGENT_MODE 只接受 multi/single，收到：{mode!r}")

    master = _switch(env, "SCAM_GUARDRAILS")
    default_model = _opt(env, "SCAM_MODEL_DEFAULT") or "gemini-3.5-flash-lite"

    def model(role: str) -> str:
        return _opt(env, f"SCAM_MODEL_{role}") or default_model

    db_path = Path(_opt(env, "SCAM_DB_PATH") or "data/scam_agent.db")
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path

    return Settings(
        agent_mode=mode,  # type: ignore[arg-type]
        guard_input=master and _switch(env, "SCAM_GUARDRAIL_INPUT"),
        guard_retrieval=master and _switch(env, "SCAM_GUARDRAIL_RETRIEVAL"),
        guard_output=master and _switch(env, "SCAM_GUARDRAIL_OUTPUT"),
        guard_execution=master and _switch(env, "SCAM_GUARDRAIL_EXECUTION"),
        rule_floor=_switch(env, "SCAM_RULE_FLOOR"),
        edge_precheck=_switch(env, "SCAM_EDGE_PRECHECK"),
        model_default=default_model,
        model_image=model("IMAGE"),
        model_recon=model("RECON"),
        model_intel=model("INTEL"),
        model_decision=model("DECISION"),
        model_report=model("REPORT"),
        model_single=model("SINGLE"),
        db_path=db_path,
        web_risk_key=_opt(env, "WEB_RISK_API_KEY"),
        vt_key=_opt(env, "VIRUSTOTAL_API_KEY"),
        whois_key=_opt(env, "WHOIS_API_KEY"),
        max_urls=_positive_int(env, "SCAM_MAX_URLS", 3),
        max_image_bytes=_positive_int(env, "SCAM_MAX_IMAGE_BYTES", DEFAULT_MAX_IMAGE_BYTES),
        max_concurrency=_positive_int(env, "SCAM_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY),
        llm_timeout_s=_positive_float(env, "SCAM_LLM_TIMEOUT_S", DEFAULT_LLM_TIMEOUT_S),
        llm_attempts=_positive_int(env, "SCAM_LLM_ATTEMPTS", DEFAULT_LLM_ATTEMPTS),
        request_deadline_s=_positive_float(env, "SCAM_REQUEST_DEADLINE_S", DEFAULT_REQUEST_DEADLINE_S),
        llm_max_429_wait_s=_positive_float(env, "SCAM_LLM_MAX_429_WAIT_S", DEFAULT_LLM_MAX_429_WAIT_S),
        max_queue_wait_s=_positive_float(env, "SCAM_MAX_QUEUE_WAIT_S", DEFAULT_MAX_QUEUE_WAIT_S),
        api_keys=_keys(env, "SCAM_API_KEYS"),
        auth_disabled=_switch(env, "SCAM_AUTH_DISABLED", default=False),
        rate_limit_per_min=_positive_int(env, "SCAM_RATE_LIMIT_PER_MIN", DEFAULT_RATE_LIMIT_PER_MIN),
        trust_proxy=_switch(env, "SCAM_TRUST_PROXY", default=False),
        max_text_chars=_positive_int(env, "SCAM_MAX_TEXT_CHARS", DEFAULT_MAX_TEXT_CHARS),
        max_request_urls=_positive_int(env, "SCAM_MAX_REQUEST_URLS", DEFAULT_MAX_REQUEST_URLS),
        blacklist_ttl_days=_positive_int(env, "SCAM_BLACKLIST_TTL_DAYS", DEFAULT_BLACKLIST_TTL_DAYS),
        retention_days=_positive_int(env, "SCAM_RETENTION_DAYS", DEFAULT_RETENTION_DAYS),
        feedback_retention_days=_positive_int(env, "SCAM_FEEDBACK_RETENTION_DAYS", DEFAULT_FEEDBACK_RETENTION_DAYS),
        resolver_cache_ttl_s=_positive_int(env, "SCAM_RESOLVER_CACHE_TTL_S", DEFAULT_RESOLVER_CACHE_TTL_S),
        resolver_cache_max=_positive_int(env, "SCAM_RESOLVER_CACHE_MAX", DEFAULT_RESOLVER_CACHE_MAX),
        intel_clean_ttl_s=_positive_int(env, "SCAM_INTEL_CLEAN_TTL_S", DEFAULT_INTEL_CLEAN_TTL_S),
        crtsh_timeout_s=_positive_float(env, "SCAM_CRTSH_TIMEOUT_S", DEFAULT_CRTSH_TIMEOUT_S),
        crtsh_max_bytes=_positive_int(env, "SCAM_CRTSH_MAX_BYTES", DEFAULT_CRTSH_MAX_BYTES),
        intel_165_max_bytes=_positive_int(env, "SCAM_165_MAX_BYTES", DEFAULT_INTEL_165_MAX_BYTES),
        fallback_model=_opt(env, "SCAM_FALLBACK_MODEL") or "",
        critic_enabled=_switch(env, "SCAM_CRITIC", default=False),
        model_critic=_opt(env, "SCAM_MODEL_CRITIC") or DEFAULT_MODEL_CRITIC,
        ssl_certfile=_opt(env, "SCAM_SSL_CERTFILE"),
        ssl_keyfile=_opt(env, "SCAM_SSL_KEYFILE"),
        vpn_enroll_socket=_opt(env, "SCAM_VPN_ENROLL_SOCKET"),
        docs_enabled=_switch(env, "SCAM_DOCS_ENABLED", default=False),
    )


_cached: Settings | None = None


def get_settings() -> Settings:
    global _cached
    if _cached is None:
        _cached = load_settings()
    return _cached


def set_active_settings(s: Settings) -> None:
    global _cached
    _cached = s


def reset_settings() -> None:
    global _cached
    _cached = None
