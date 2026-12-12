#!/usr/bin/env bash
# =============================================================
#  共用函式與設定載入。其他腳本都會 source 這支，不會單獨執行。
# =============================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${PROJECT_DIR}/config/vpn.env"
RUNTIME_DIR="${PROJECT_DIR}/runtime"

if [[ ! -f "$CONFIG_FILE" ]]; then
  if [[ -f "${CONFIG_FILE}.example" ]]; then
    cp "${CONFIG_FILE}.example" "$CONFIG_FILE"
    echo "已從 ${CONFIG_FILE}.example 建立 $CONFIG_FILE（請依環境調整）" >&2
  else
    echo "找不到設定檔：$CONFIG_FILE" >&2
    exit 1
  fi
fi
# shellcheck source=/dev/null
source "$CONFIG_FILE"

# --- 由 NAME_PREFIX 推出的所有名稱 ---
NFT_TABLE="${NAME_PREFIX//-/_}"
SVC_FIREWALL="${NAME_PREFIX}-firewall.service"
SVC_SYNC="${NAME_PREFIX}-blocklist-sync"
SVC_WG="wg-quick@${WG_IFACE}.service"
UFW_COMMENT="${NAME_PREFIX}"
SYSCTL_FILE="/etc/sysctl.d/90-${NAME_PREFIX}.conf"

# --- WireGuard 檔案 ---
# 金鑰放在只有 root 能讀的 /etc/wireguard，而不是放在共用帳號的家目錄裡。
WG_CONF="/etc/wireguard/${WG_IFACE}.conf"
WG_DIR="/etc/wireguard/${WG_IFACE}"
WG_KEYS_DIR="${WG_DIR}/keys"
WG_CLIENTS_DIR="${WG_DIR}/clients"

# --- 專案資料夾內的執行期檔案 ---
ADGUARD_DIR="${RUNTIME_DIR}/AdGuardHome"
ADGUARD_BIN="${ADGUARD_DIR}/AdGuardHome"
ADGUARD_URL="http://${WG_SERVER_IP}:${ADGUARD_WEB_PORT}"
ADGUARD_DROPIN_DIR="/etc/systemd/system/AdGuardHome.service.d"
ADGUARD_DROPIN="${ADGUARD_DROPIN_DIR}/${NAME_PREFIX}.conf"
FIREWALL_RULES="${RUNTIME_DIR}/firewall.nft"
BLOCKLIST_CACHE="${RUNTIME_DIR}/blocklist.nft"
UFW_APPLIED="${RUNTIME_DIR}/ufw-applied.txt"
AUTH_FILE="${PROJECT_DIR}/config/adguard.auth"
INSTALLED_PKGS="${PROJECT_DIR}/.installed-packages"
CUSTOM_RULES="${PROJECT_DIR}/config/blocklist.txt"

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[✓]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[✗]\033[0m %s\n' "$*" >&2; exit 1; }

need_root() {
  [[ $EUID -eq 0 ]] || die "請用 sudo 執行：sudo $0 $*"
}

# 取管線第一行。用 sed -n '1p' 而不是 head -1：head 取到第一行就關閉管線，
# 上游會收到 SIGPIPE，在 set -o pipefail 之下整個腳本會中止，
# 而且只在輸出夠長時才發生（時好時壞）。sed 會讀完整個輸入。
first_line() { sed -n '1p'; }

detect_wan() {
  if [[ -n "${WAN_IFACE:-}" ]]; then
    echo "$WAN_IFACE"
    return
  fi
  local dev
  dev="$(ip -4 route show default | awk '/default/ {print $5}' | first_line)"
  [[ -n "$dev" ]] || die "偵測不到對外網卡，請在 config/vpn.env 設定 WAN_IFACE"
  echo "$dev"
}

detect_endpoint() {
  if [[ -n "${SERVER_ENDPOINT:-}" ]]; then
    echo "$SERVER_ENDPOINT"
    return
  fi
  local wan ip
  wan="$(detect_wan)"
  ip="$(ip -4 -o addr show dev "$wan" scope global | awk '{print $4}' | cut -d/ -f1 | first_line)"
  [[ -n "$ip" ]] || die "取不到 $wan 的 IP，請在 config/vpn.env 設定 SERVER_ENDPOINT"
  echo "$ip"
}

# WireGuard 內網前綴，例：10.66.66
wg_prefix() { echo "${WG_SERVER_IP%.*}"; }

# 這台主機在對外網卡上的 IPv4（不同於 detect_endpoint：那個可能是 DDNS 名稱或公網 IP）
host_ip() {
  ip -4 -o addr show dev "$(detect_wan)" scope global | awk '{print $4}' | cut -d/ -f1 | first_line
}

# 把 ALLOW_INTERNAL 展開成一行一筆「IP 埠」，host 換成主機 IP
allow_internal_list() {
  local item addr port
  for item in ${ALLOW_INTERNAL:-}; do
    addr="${item%:*}"; port="${item##*:}"
    [[ "$addr" == "host" ]] && addr="$(host_ip)"
    if [[ "$addr" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ && "$port" =~ ^[0-9]{1,5}$ ]]; then
      echo "$addr $port"
    else
      warn "ALLOW_INTERNAL 的「${item}」格式不對（應為 位址:埠 或 host:埠），略過"
    fi
  done
}

# 注意：不要寫成 `指令 | grep -q`。grep -q 一找到就結束，前面的指令會收到 SIGPIPE，
# 在 pipefail 之下整條管線被判定為失敗 —— 明明有符合，結果卻是「沒有」。
# 先把輸出存進變數再比對就不會有這個問題。
ufw_active() {
  command -v ufw >/dev/null 2>&1 || return 1
  [[ "$(ufw status 2>/dev/null)" == *"Status: active"* ]]
}

# 某個埠是否已有程式在監聽。$1 = t(TCP) 或 u(UDP)，$2 = 埠號
port_in_use() {
  [[ -n "$(ss -Hln"$1" "sport = :$2" 2>/dev/null)" ]]
}

# 讀 AdGuard 帳密。檔案不存在時回傳 1。
load_adguard_auth() {
  [[ -f "$AUTH_FILE" ]] || return 1
  # shellcheck source=/dev/null
  source "$AUTH_FILE"
  [[ -n "${ADGUARD_USER:-}" && -n "${ADGUARD_PASS:-}" ]]
}

ag_get() {
  curl -fsS --max-time 15 -u "${ADGUARD_USER}:${ADGUARD_PASS}" "${ADGUARD_URL}/control/$1"
}

ag_post() {
  curl -fsS --max-time 30 -u "${ADGUARD_USER}:${ADGUARD_PASS}" \
    -H 'Content-Type: application/json' -X POST -d "$2" "${ADGUARD_URL}/control/$1"
}

# AdGuard 是否已完成初始設定且帳密正確
adguard_ready() {
  load_adguard_auth && ag_get status >/dev/null 2>&1
}

# 讀出 nftables 某條規則的封包計數，用規則的 comment 定位
nft_counter() {
  nft list chain inet "$NFT_TABLE" "$1" 2>/dev/null \
    | grep -F "comment \"$2\"" | grep -oP 'packets \K[0-9]+' | first_line || true
}
