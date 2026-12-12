#!/usr/bin/env python3
"""App 裝置註冊服務（由 systemd 的 zerofraud-vpn-enroll.service 啟動，不需手動執行）

App 在手機上產生 WireGuard 金鑰，經後端把「裝置 ID + 公鑰」送到這裡；這裡配發 VPN 位址、
把裝置加進 WireGuard（立即生效，並寫進設定檔讓重開機後仍在），回傳手機建立連線需要的設定。
私鑰永遠不經過伺服器。

只聽 Unix socket，不開網路埠。socket 只允許指定的 uid（後端容器的使用者）與 root 連線。

API（JSON）：
  GET    /devices                      列出 App 註冊的裝置
  POST   /devices                      {"device_id", "public_key"} → 連線設定
                                       同一個 device_id 再註冊會換掉舊公鑰、沿用原本的 VPN 位址
  POST   /devices/unregister           {"device_id", "public_key"} → 移除（公鑰要對得上）
  DELETE /devices/<device_id>          管理用：直接移除（給 manage/revoke-device.sh）

只用 Python 標準函式庫。
"""
from __future__ import annotations

import argparse
import base64
import binascii
import http.server
import ipaddress
import json
import logging
import os
import re
import socketserver
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass

log = logging.getLogger("enroll")

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
DEVICE_TAG = "# zerofraud-device:"
MAX_BODY = 4096
FIRST_HOST, LAST_HOST = 2, 250  # .1 是伺服器；.251～.254 保留給自我測試

_lock = threading.Lock()


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Peer:
    text: str            # 整個 [Peer] 區塊原文
    public_key: str
    ip: str
    device_id: str | None  # 只有 App 註冊的裝置才有


@dataclass
class Config:
    iface: str
    conf: str
    server_public_key: str
    endpoint: str
    dns: str
    mtu: int
    network: ipaddress.IPv4Network
    max_devices: int


def valid_public_key(key: str) -> bool:
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) == 32 and base64.b64encode(raw).decode() == key


def parse_conf(text: str) -> tuple[str, list[Peer]]:
    """拆成 [Interface] 區段與各個 [Peer] 區塊（保留原文，寫回時不動其他人的區塊）。"""
    lines = text.splitlines(keepends=True)
    header: list[str] = []
    blocks: list[list[str]] = []
    for line in lines:
        if line.strip() == "[Peer]":
            blocks.append([line])
        elif blocks:
            blocks[-1].append(line)
        else:
            header.append(line)
    peers = []
    for b in blocks:
        body = "".join(b)
        pk = re.search(r"^\s*PublicKey\s*=\s*(\S+)", body, re.M)
        ip = re.search(r"^\s*AllowedIPs\s*=\s*([0-9.]+)/32", body, re.M)
        dev = re.search(r"^" + re.escape(DEVICE_TAG) + r"\s*(\S+)", body, re.M)
        peers.append(Peer(body, pk.group(1) if pk else "", ip.group(1) if ip else "", dev.group(1) if dev else None))
    return "".join(header), peers


def render_conf(header: str, peers: list[Peer]) -> str:
    out = header.rstrip("\n") + "\n"
    for p in peers:
        out += "\n" + p.text.strip("\n") + "\n"
    return out


def write_conf_atomic(path: str, text: str) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".enroll-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def wg(*args: str) -> str:
    r = subprocess.run(["wg", *args], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise ApiError(500, "WireGuard 操作失敗")
    return r.stdout


def handshakes(cfg: Config) -> dict[str, int]:
    out = {}
    try:
        for line in wg("show", cfg.iface, "latest-handshakes").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                out[parts[0]] = int(parts[1])
    except ApiError:
        pass
    return out


def client_config(cfg: Config, ip: str) -> dict:
    return {
        "address": f"{ip}/32",
        "serverPublicKey": cfg.server_public_key,
        "endpoint": cfg.endpoint,
        "dns": [cfg.dns],
        "allowedIPs": ["0.0.0.0/0", "::/0"],
        "mtu": cfg.mtu,
        "persistentKeepalive": 25,
    }


def register(cfg: Config, device_id: str, public_key: str) -> dict:
    with _lock:
        original = open(cfg.conf, encoding="utf-8").read()
        header, peers = parse_conf(original)

        for p in peers:
            if p.public_key == public_key and p.device_id != device_id:
                raise ApiError(409, "這把公鑰已經被其他裝置使用")

        existing = next((p for p in peers if p.device_id == device_id), None)
        if existing:
            ip = existing.ip
            peers.remove(existing)
        else:
            if sum(1 for p in peers if p.device_id) >= cfg.max_devices:
                raise ApiError(503, "VPN 裝置數已達上限")
            used = {p.ip for p in peers}
            hosts = list(cfg.network.hosts())
            ip = next(
                (str(h) for h in hosts[FIRST_HOST - 1:LAST_HOST] if str(h) not in used),
                None,
            )
            if ip is None:
                raise ApiError(503, "VPN 位址已用完")

        block = (
            "[Peer]\n"
            f"{DEVICE_TAG} {device_id}\n"
            f"# App 註冊於 {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"PublicKey  = {public_key}\n"
            f"AllowedIPs = {ip}/32\n"
        )
        peers.append(Peer(block, public_key, ip, device_id))
        write_conf_atomic(cfg.conf, render_conf(header, peers))
        try:
            if existing and existing.public_key != public_key:
                wg("set", cfg.iface, "peer", existing.public_key, "remove")
            wg("set", cfg.iface, "peer", public_key, "allowed-ips", f"{ip}/32")
        except ApiError:
            write_conf_atomic(cfg.conf, original)  # 設定檔與執行中的介面保持一致
            raise
        log.info("register device=%s ip=%s %s", device_id, ip, "rekey" if existing else "new")
        return client_config(cfg, ip)


def unregister(cfg: Config, device_id: str, public_key: str | None) -> None:
    """public_key 為 None：管理用的強制移除。"""
    with _lock:
        original = open(cfg.conf, encoding="utf-8").read()
        header, peers = parse_conf(original)
        target = next((p for p in peers if p.device_id == device_id), None)
        if target is None or (public_key is not None and target.public_key != public_key):
            raise ApiError(404, "找不到這台裝置")
        peers.remove(target)
        write_conf_atomic(cfg.conf, render_conf(header, peers))
        try:
            wg("set", cfg.iface, "peer", target.public_key, "remove")
        except ApiError:
            write_conf_atomic(cfg.conf, original)
            raise
        log.info("unregister device=%s ip=%s", device_id, target.ip)


def list_devices(cfg: Config) -> list[dict]:
    _, peers = parse_conf(open(cfg.conf, encoding="utf-8").read())
    hs = handshakes(cfg)
    return [
        {"deviceId": p.device_id, "address": f"{p.ip}/32", "publicKey": p.public_key,
         "latestHandshake": hs.get(p.public_key, 0)}
        for p in peers if p.device_id
    ]


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "zerofraud-enroll"
    cfg: Config  # 由 main 設定

    def address_string(self) -> str:  # Unix socket 沒有 IP，預設實作會出錯
        return "unix"

    def log_message(self, fmt, *args):  # 存取紀錄交給 logging（進 journald）
        log.info("%s %s", self.command, self.path)

    def _send(self, status: int, payload: dict | list | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            raise ApiError(400, "請求內容大小不正確")
        try:
            data = json.loads(self.rfile.read(n))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ApiError(400, "請求內容不是合法的 JSON") from None
        if not isinstance(data, dict):
            raise ApiError(400, "請求內容必須是 JSON 物件")
        return data

    @staticmethod
    def _ids(data: dict) -> tuple[str, str]:
        device_id, public_key = data.get("device_id"), data.get("public_key")
        if not isinstance(device_id, str) or not DEVICE_ID_RE.match(device_id):
            raise ApiError(400, "device_id 格式不正確（8～64 個英數字、底線、減號）")
        if not isinstance(public_key, str) or not valid_public_key(public_key):
            raise ApiError(400, "public_key 不是合法的 WireGuard 公鑰")
        return device_id, public_key

    def _handle(self, fn) -> None:
        try:
            fn()
        except ApiError as e:
            self._send(e.status, {"error": e.message})
        except Exception as e:  # 不回傳細節
            log.error("internal error: %s", type(e).__name__)
            self._send(500, {"error": "內部錯誤"})

    def do_GET(self):
        def run():
            if self.path != "/devices":
                raise ApiError(404, "沒有這個路徑")
            self._send(200, list_devices(self.cfg))
        self._handle(run)

    def do_POST(self):
        def run():
            if self.path == "/devices":
                self._send(200, register(self.cfg, *self._ids(self._body())))
            elif self.path == "/devices/unregister":
                unregister(self.cfg, *self._ids(self._body()))
                self._send(204)
            else:
                raise ApiError(404, "沒有這個路徑")
        self._handle(run)

    def do_DELETE(self):
        def run():
            m = re.fullmatch(r"/devices/([A-Za-z0-9_-]{8,64})", self.path)
            if not m:
                raise ApiError(404, "沒有這個路徑")
            unregister(self.cfg, m.group(1), None)
            self._send(204)
        self._handle(run)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--socket-uid", type=int, required=True)
    ap.add_argument("--iface", required=True)
    ap.add_argument("--conf", required=True)
    ap.add_argument("--server-public-key-file", required=True)
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--dns", required=True)
    ap.add_argument("--mtu", type=int, required=True)
    ap.add_argument("--subnet", required=True)
    ap.add_argument("--max-devices", type=int, required=True)
    a = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    Handler.cfg = Config(
        iface=a.iface, conf=a.conf,
        server_public_key=open(a.server_public_key_file, encoding="utf-8").read().strip(),
        endpoint=a.endpoint, dns=a.dns, mtu=a.mtu,
        network=ipaddress.ip_network(a.subnet), max_devices=a.max_devices,
    )

    if os.path.exists(a.socket):
        os.unlink(a.socket)
    old_umask = os.umask(0o177)  # socket 建立的那一刻就是 0600，不留空窗
    try:
        server = Server(a.socket, Handler)
    finally:
        os.umask(old_umask)
    # 先 chmod 再 chown：交出擁有權之後，沒有 CAP_FOWNER 的 root 就不能再改權限了
    os.chmod(a.socket, 0o600)
    os.chown(a.socket, a.socket_uid, 0)
    log.info("listening on %s (uid %d), endpoint %s", a.socket, a.socket_uid, a.endpoint)
    server.serve_forever()


if __name__ == "__main__":
    main()
