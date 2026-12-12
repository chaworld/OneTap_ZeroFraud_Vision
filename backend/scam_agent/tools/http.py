"""SSRF-safe HTTP helpers. All attacker-controlled URLs must go through safe_get."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import ssl
import time
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import urlsplit, urlunsplit

import httpx

# adk web 會 logging.basicConfig(level=INFO)；httpx 在 INFO 記錄每個請求的完整網址，
# 而 Web Risk（key=）與 WhoisFreaks（apiKey=）的金鑰就在查詢字串裡，可疑網址也會被記下。
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
)

_transport: httpx.AsyncBaseTransport | None = None
_dns_resolver: Callable[[str], Awaitable[list[str]]] | None = None


class BlockedURL(Exception):
    """URL scheme or target address is not allowed.

    cacheable is False when the block came from a (possibly transient) DNS failure.
    """

    def __init__(self, msg: str = "", *, cacheable: bool = True):
        super().__init__(msg)
        self.cacheable = cacheable


def set_transport(t: httpx.AsyncBaseTransport | None) -> None:
    global _transport
    _transport = t


def set_dns_resolver(fn: Callable[[str], Awaitable[list[str]]] | None) -> None:
    global _dns_resolver
    _dns_resolver = fn


async def _real_dns(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=0)
    return list({info[4][0] for info in infos})


def _ip_blocked(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return True  # unparseable address: fail closed
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None and _ip_blocked(str(mapped)):
            return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    )


def _sort_ips(ips: list[str]) -> list[str]:
    """IPv4 在前、再依字串排序：getaddrinfo 的結果可能是無序集合，連線順序要可預期。"""
    return sorted(set(ips), key=lambda ip: (":" in ip, ip))


async def check_target(url: str) -> list[str]:
    """檢查 URL 可以連線，並回傳「檢查時解析出的所有 IP」。

    safe_get 之後只對這些已檢查過的 IP 連線，不讓 httpx 再解析一次（DNS rebinding：
    檢查時回公開 IP、連線時回內網 IP）。
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port  # 連接埠不合法時在這裡就丟 ValueError
    except ValueError as e:
        raise BlockedURL(f"invalid url: {e}") from e
    if parts.scheme.lower() not in ("http", "https"):
        raise BlockedURL(f"scheme not allowed: {parts.scheme!r}")
    if not host:
        raise BlockedURL("missing host")
    try:
        ipaddress.ip_address(host)
        ips = [host]  # literal IP: no DNS
    except ValueError:
        resolver = _dns_resolver or _real_dns
        try:
            ips = await resolver(host)
        except OSError as e:
            raise BlockedURL(f"dns failure for {host}: {e}", cacheable=False) from e
    if not ips:
        raise BlockedURL(f"no addresses for {host}", cacheable=False)
    for ip in ips:
        if _ip_blocked(ip):
            raise BlockedURL(f"blocked address {ip} for {host}")
    return _sort_ips(ips)


@dataclass
class SafeResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    truncated: bool


def _client(
    timeout: float, headers: dict[str, str] | None = None, *, trust_env: bool = True
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=_transport,
        timeout=timeout,
        follow_redirects=False,
        headers=headers,
        trust_env=trust_env,
    )


# 整體時限：httpx 的 timeout 只管單次連線／讀取，慢慢滴資料的伺服器可以一直佔住請求（與每個網址的解析鎖）
SAFE_GET_DEADLINE = 20.0  # 含 DNS：部分網路第一次解析新網域就要 ~11 秒


RETRY_MIN_REMAINING = 6.0  # 所有 IP 都失敗後，距時限還剩超過這麼多秒才整輪重試一次
_monotonic = time.monotonic  # 測試可以換成假時鐘

_REQUEST_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    "Accept-Language": "zh-TW,zh;q=0.9,en;q=0.8",
}


async def safe_get(url: str, *, max_bytes: int = 1_000_000, timeout: float = 5.0) -> SafeResponse:
    """逾時（含 DNS、連線、讀完主體）一律在 SAFE_GET_DEADLINE 秒內以 TimeoutError 結束。"""
    started = _monotonic()
    async with asyncio.timeout(SAFE_GET_DEADLINE):
        return await _safe_get(url, max_bytes=max_bytes, timeout=timeout, started=started)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _pin_request(url: str, ip: str) -> tuple[str, dict[str, str], dict[str, str]]:
    """把 URL 的 host 換成已檢查過的 IP。回傳 (連線用 URL, Host 標頭, extensions)。

    Host 標頭仍是原主機名稱（含非預設連接埠）；https 時用 sni_hostname 讓 TLS 的 SNI 與憑證驗證
    仍然針對原主機名稱，而不是 IP。
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        host = host.encode("idna").decode("ascii")  # Host 標頭與 SNI 都要 ASCII（IDN 用 punycode）
    except UnicodeError:
        pass
    scheme = parts.scheme.lower()
    port = parts.port
    shown_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    host_header = shown_host if port in (None, default_port) else f"{shown_host}:{port}"
    ip_host = f"[{ip}]" if ":" in ip else ip
    netloc = ip_host if port is None else f"{ip_host}:{port}"  # userinfo 不帶去連線
    pinned = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    extensions = {"sni_hostname": host} if scheme == "https" else {}
    return pinned, {"Host": host_header}, extensions


async def _safe_get(url: str, *, max_bytes: int, timeout: float, started: float | None = None) -> SafeResponse:
    started = _monotonic() if started is None else started
    ips = await check_target(url)
    host = urlsplit(url).hostname or ""
    shown_url = str(httpx.URL(url))
    last_error: Exception | None = None
    async with _client(timeout, _REQUEST_HEADERS, trust_env=False) as client:
        for attempt in range(2):  # 第 2 輪是整輪重試（最多一次）
            for ip in ips:
                if _is_ip_literal(host):
                    target, extra_headers, extensions = url, {}, {}  # 已經是 IP，沒有解析可被竄改
                else:
                    target, extra_headers, extensions = _pin_request(url, ip)
                try:
                    async with client.stream("GET", target, headers=extra_headers, extensions=extensions) as resp:
                        buf = bytearray()
                        truncated = False
                        async for chunk in resp.aiter_bytes():
                            buf.extend(chunk)
                            if len(buf) >= max_bytes:
                                truncated = len(buf) > max_bytes or not resp.is_stream_consumed
                                del buf[max_bytes:]
                                break
                        return SafeResponse(
                            url=shown_url,
                            status=resp.status_code,
                            headers={k.lower(): v for k, v in resp.headers.items()},
                            body=bytes(buf),
                            truncated=truncated,
                        )
                except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError) as e:
                    last_error = e  # 這個 IP 連不上或讀不到：換下一個已檢查過的 IP
            if attempt == 0 and SAFE_GET_DEADLINE - (_monotonic() - started) <= RETRY_MIN_REMAINING:
                break
    raise last_error or BlockedURL(f"no usable address for {host}", cacheable=False)


def relaxed_x509_context() -> ssl.SSLContext:
    """完整驗證憑證鏈與主機名，只關掉 Python 3.13 預設的 VERIFY_X509_STRICT。

    台灣政府網站（opdadm.moi.gov.tw、data.gov.tw）的憑證缺 Subject Key Identifier，嚴格模式會拒絕。
    """
    ctx = ssl.create_default_context()
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def split_api_keys(raw: str | None) -> list[str]:
    """環境變數可填多把金鑰（逗號分隔）；去空白、去重複，保留順序。"""
    return list(dict.fromkeys(k.strip() for k in (raw or "").split(",") if k.strip()))


def api_client(timeout: float = 20.0, *, relaxed_x509: bool = False) -> httpx.AsyncClient:
    """Client for trusted API endpoints (Web Risk / VT / WHOIS / 165). Honors set_transport."""
    if not relaxed_x509:
        return _client(timeout)
    return httpx.AsyncClient(
        transport=_transport, timeout=timeout, follow_redirects=True, verify=relaxed_x509_context()
    )
