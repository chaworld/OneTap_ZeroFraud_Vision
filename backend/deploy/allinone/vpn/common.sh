#!/bin/bash
# 共用設定與函式。由 entrypoint.sh / vpn-ctl / firewall.sh source，不單獨執行。
set -euo pipefail

WG_IFACE="${WG_IFACE:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_SUBNET="${WG_SUBNET:-10.66.66.0/24}"
WG_MTU="${WG_MTU:-1380}"
WG_MODE="${WG_MODE:-auto}"            # auto = 核心模組優先，失敗退回 wireguard-go；kernel / userspace = 強制
WG_ENDPOINT="${WG_ENDPOINT:-}"
API_PORT="${API_PORT:-8080}"          # 筆電對外開放的後端 port（手機設定的後端網址用）
API_INTERNAL_PORT=8080                # 後端容器內部固定聽 8080
MAX_DEVICES="${MAX_DEVICES:-50}"
ENROLL_SOCKET_UID="${ENROLL_SOCKET_UID:-10001}"   # 後端容器內的 uid（Dockerfile 的 scamagent）
ADGUARD_ADMIN_USER="${ADGUARD_ADMIN_USER:-admin}"
ADGUARD_UPSTREAM_DNS="${ADGUARD_UPSTREAM_DNS:-https://dns10.quad9.net/dns-query}"
ADGUARD_BOOTSTRAP_DNS="${ADGUARD_BOOTSTRAP_DNS:-9.9.9.10 149.112.112.10}"
SYNC_INTERVAL_HOURS="${SYNC_INTERVAL_HOURS:-24}"
FORCE_DNS_REDIRECT="${FORCE_DNS_REDIRECT:-yes}"
BLOCK_ENCRYPTED_DNS="${BLOCK_ENCRYPTED_DNS:-yes}"

NFT_TABLE="zerofraud_vpn"
WG_DIR="/etc/wireguard"
WG_CONF="${WG_DIR}/${WG_IFACE}.conf"
WG_KEYS_DIR="${WG_DIR}/keys"
WG_CLIENTS_DIR="${WG_DIR}/clients"
ENROLL_SOCKET="/run/zerofraud-vpn/enroll.sock"
AGH_BIN="/opt/adguardhome/AdGuardHome"
AGH_ROOT="/var/lib/adguardhome"
AGH_CONF="${AGH_ROOT}/conf/AdGuardHome.yaml"
AGH_WORK="${AGH_ROOT}/work"
ZF_STATE="${AGH_ROOT}/zf"             # 威脅情資快取等（跟 AdGuard 同一個 volume）
CUSTOM_RULES="/etc/zerofraud/blocklist.txt"
AGH_URL="http://127.0.0.1:3000"
AGH_INTERNAL_WEB_PORT=3000

info() { printf '[*] %s\n' "$*"; }
ok()   { printf '[OK] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[X] %s\n' "$*" >&2; exit 1; }

if [[ ! "$WG_SUBNET" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.0/24$ ]]; then
  die "WG_SUBNET 必須是 /24 網段（例如 10.66.66.0/24），目前是：${WG_SUBNET}"
fi
WG_PREFIX="${BASH_REMATCH[1]}"
WG_SERVER_IP="${WG_PREFIX}.1"

# WG_ENDPOINT 可以是「IP」或「IP:port」或「網域」。沒寫 port 就補上 WG_PORT。
endpoint_host() { local e="${WG_ENDPOINT%:*}"; [[ "$WG_ENDPOINT" == *:* ]] && echo "$e" || echo "$WG_ENDPOINT"; }
endpoint_full() { if [[ "$WG_ENDPOINT" == *:* ]]; then echo "$WG_ENDPOINT"; else echo "${WG_ENDPOINT}:${WG_PORT}"; fi; }
is_ipv4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }

detect_wan() {
  ip -4 route show default | awk '/default/ {print $5; exit}'
}

# AdGuard API。密碼只存在容器的環境變數裡。
ag_curl() {
  curl -fsS --max-time 30 -u "${ADGUARD_ADMIN_USER}:${ADGUARD_ADMIN_PASSWORD}" \
    -H 'Content-Type: application/json' "$@"
}
ag_get()  { ag_curl "${AGH_URL}/control/$1"; }
ag_post() { ag_curl -X POST -d "$2" "${AGH_URL}/control/$1"; }
