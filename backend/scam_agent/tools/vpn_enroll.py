"""呼叫 VPN 主機上的「App 裝置註冊服務」（OneTap_ZeroFraud_Vision_vpn 的 lib/enroll-service.py）。

服務只聽 Unix socket（Docker 掛載進容器），不走網路。後端負責驗證 App（X-API-Key、限流），
這裡只負責把請求轉過去、把服務的錯誤轉成 VpnEnrollError。服務回傳的錯誤訊息是給使用者看的中文，
可以原樣回給 App；連線失敗等內部細節只記型別。
"""
from __future__ import annotations

import logging
from typing import Any

import httpx

log = logging.getLogger(__name__)

TIMEOUT_S = 10.0
_transport: httpx.AsyncBaseTransport | None = None  # 測試用接縫：None＝用真的 Unix socket


def set_transport(t: httpx.AsyncBaseTransport | None) -> None:
    global _transport
    _transport = t


class VpnEnrollError(Exception):
    """status 是要回給 App 的 HTTP 狀態碼；message 是給使用者看的訊息（不含內部細節）。"""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


NOT_CONFIGURED = "VPN 註冊服務未啟用"
UNAVAILABLE = "VPN 註冊服務暫時無法使用，請稍後再試"
# 服務回傳這些狀態時，訊息原樣轉給 App；其他狀態一律當成服務端錯誤
_PASS_THROUGH = {400, 404, 409, 503}


async def _call(socket_path: str | None, method: str, path: str, body: dict[str, str]) -> httpx.Response:
    if not socket_path:
        raise VpnEnrollError(503, NOT_CONFIGURED)
    transport = _transport or httpx.AsyncHTTPTransport(uds=socket_path)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://enroll", timeout=TIMEOUT_S) as c:
            return await c.request(method, path, json=body)
    except httpx.HTTPError as e:
        log.warning("vpn enroll unreachable: %s", type(e).__name__)
        raise VpnEnrollError(503, UNAVAILABLE) from None


def _raise_for(r: httpx.Response, action: str) -> None:
    if r.status_code in _PASS_THROUGH:
        try:
            message = r.json().get("error") or UNAVAILABLE
        except ValueError:
            message = UNAVAILABLE
        raise VpnEnrollError(r.status_code, message)
    log.error("vpn enroll %s failed: HTTP %d", action, r.status_code)
    raise VpnEnrollError(500, "VPN 註冊失敗，請稍後再試")


async def register(socket_path: str | None, device_id: str, public_key: str) -> dict[str, Any]:
    r = await _call(socket_path, "POST", "/devices", {"device_id": device_id, "public_key": public_key})
    if r.status_code != 200:
        _raise_for(r, "register")
    return r.json()


async def unregister(socket_path: str | None, device_id: str, public_key: str) -> None:
    r = await _call(socket_path, "POST", "/devices/unregister", {"device_id": device_id, "public_key": public_key})
    if r.status_code != 204:
        _raise_for(r, "unregister")
