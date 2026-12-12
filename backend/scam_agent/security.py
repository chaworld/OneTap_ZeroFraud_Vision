"""API 存取保護：X-API-Key 驗證（constant-time 比對）與每個用戶端的記憶體內速率限制。

不碰 .env 的值，也不把金鑰寫進 log：金鑰只用來比對與計算 client_hash。
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

from scam_agent.config import Settings

log = logging.getLogger(__name__)

UNAUTHORIZED_MESSAGE = "未授權"
RATE_LIMITED_MESSAGE = "請求太頻繁，請稍後再試"
RATE_WINDOW_S = 60.0
_PRUNE_ABOVE = 5000  # 計數表超過這個大小就清掉已過期的項目，避免記憶體無限成長


class AuthConfigError(RuntimeError):
    """啟動時驗證設定不合法（沒有金鑰、也沒有明確停用驗證）。"""


def auth_enforced(settings: Settings) -> bool:
    """有設定金鑰就一定驗證；只有「沒有金鑰且明確 SCAM_AUTH_DISABLED=1」才停用。"""
    return bool(settings.api_keys) or not settings.auth_disabled


def check_auth_config(settings: Settings) -> None:
    """啟動檢查：SCAM_API_KEYS 為空時，必須明確設 SCAM_AUTH_DISABLED=1，否則拒絕啟動。停用時警告一次。"""
    if settings.api_keys:
        return
    if not settings.auth_disabled:
        raise AuthConfigError("SCAM_API_KEYS 是空的：請設定金鑰（逗號分隔），或明確設定 SCAM_AUTH_DISABLED=1 停用驗證")
    log.warning("SCAM_AUTH_DISABLED=1：API 驗證已停用，任何人都能呼叫 /analyze、/v1/analyze、/v1/feedback")


def match_key(provided: str | None, keys: tuple[str, ...]) -> str | None:
    """constant-time 比對：每把合法金鑰都比，不提早離開；回傳符合的那把（或 None）。"""
    given = (provided or "").encode("utf-8")
    matched: str | None = None
    for key in keys:
        if hmac.compare_digest(given, key.encode("utf-8")):
            matched = key
    return matched


def client_ip(peer: str | None, forwarded_for: str | None, trust_proxy: bool) -> str:
    """只有 SCAM_TRUST_PROXY=1 才採信 X-Forwarded-For 的第一個 IP（而且要是合法 IP）。"""
    if trust_proxy and forwarded_for:
        first = forwarded_for.split(",", 1)[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            pass
    return peer or "unknown"


def client_hash(key: str, ip: str) -> str:
    """sha256(金鑰＋IP) 的前 16 碼：回報端點用來區分來源，但不存金鑰也不存 IP。"""
    return hashlib.sha256(f"{key}{ip}".encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class ClientId:
    key: str
    ip: str


class RateLimiter:
    """滑動視窗計數（記憶體內）。以 (bucket, 金鑰, IP) 為單位；不同 bucket 的計數互不影響。"""

    def __init__(self, window_s: float = RATE_WINDOW_S, clock: Callable[[], float] = time.monotonic):
        self.window_s = window_s
        self.clock = clock
        self._hits: dict[tuple[str, str, str], deque[float]] = {}

    def check(self, bucket: str, client: ClientId, limit: int) -> int | None:
        """放行回傳 None 並記一次；超過上限回傳 Retry-After 秒數（整數、至少 1），不記次數。"""
        now = self.clock()
        if len(self._hits) > _PRUNE_ABOVE:
            self._prune(now)
        ident = (bucket, hashlib.sha256(client.key.encode("utf-8")).hexdigest(), client.ip)
        q = self._hits.setdefault(ident, deque())
        while q and now - q[0] >= self.window_s:
            q.popleft()
        if len(q) >= limit:
            return max(1, math.ceil(q[0] + self.window_s - now))
        q.append(now)
        return None

    def _prune(self, now: float) -> None:
        for ident in [i for i, q in self._hits.items() if not q or now - q[-1] >= self.window_s]:
            del self._hits[ident]

    def reset(self) -> None:
        self._hits.clear()
