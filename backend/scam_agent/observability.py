"""請求 ID 與結構化 access log（純 ASGI middleware）。

- X-Request-ID：請求帶的值只有 ≤64 字的英數字與連字號才採用，否則重新產生（uuid4）；一律放進回應標頭。
- 每個請求輸出一行 JSON：ts、request_id、method、path、status、duration_ms、client_hash。
  client_hash 是 sha256(IP) 的前 12 碼（不存 IP）。
- 絕不記錄 body、查詢字串（?後面）、標頭或金鑰：middleware 完全不讀 body。
  path 優先用路由樣板（例如 /v1/analyze）；沒對到路由（404）才用實際路徑，並截斷長度。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Callable

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from scam_agent.security import client_ip

access_log = logging.getLogger("scam_agent.access")

REQUEST_ID_HEADER = "X-Request-ID"
_VALID_REQUEST_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
_PATH_MAX = 100


def resolve_request_id(provided: str | None) -> str:
    """合法（1～64 字、只有英數字與連字號）就沿用，否則產生新的。"""
    if provided is not None and _VALID_REQUEST_ID.fullmatch(provided):
        return provided
    return str(uuid.uuid4())


def ip_hash(ip: str) -> str:
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()[:12]


def setup_access_log() -> None:
    """正式執行（python -m scam_agent.api）時，把 access log 單獨輸出到 stdout，一行一筆 JSON。重複呼叫沒有副作用。"""
    if access_log.handlers:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    access_log.addHandler(handler)
    access_log.setLevel(logging.INFO)
    access_log.propagate = False


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp, trust_proxy: Callable[[], bool] = lambda: False) -> None:
        self.app = app
        self.trust_proxy = trust_proxy  # 呼叫才取值：設定在執行時才讀（測試會換）

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        request_id = resolve_request_id(headers.get(REQUEST_ID_HEADER))
        scope.setdefault("state", {})["request_id"] = request_id
        status = 500  # 沒送出回應就出例外時的紀錄值
        started = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            self._log(scope, headers, request_id, status, started)

    def _log(self, scope: Scope, headers: Headers, request_id: str, status: int, started: float) -> None:
        try:
            route = scope.get("route")
            path = getattr(route, "path", None) or scope.get("path", "")[:_PATH_MAX]
            peer = scope["client"][0] if scope.get("client") else None
            ip = client_ip(peer, headers.get("x-forwarded-for"), self.trust_proxy())
            access_log.info(json.dumps({
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "request_id": request_id,
                "method": scope.get("method", ""),
                "path": path,
                "status": status,
                "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                "client_hash": ip_hash(ip),
            }, ensure_ascii=False))
        except Exception:  # log 失敗不能影響回應
            logging.getLogger(__name__).exception("access log failed")
