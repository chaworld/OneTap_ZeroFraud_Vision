#!/usr/bin/env bash
# =============================================================
#  新增一台手機 / 客戶端
#  用法：sudo ./manage/add-client.sh <名稱>
#  例如：sudo ./manage/add-client.sh iphone
#
#  產生的設定檔與 QR code 圖檔放在 /etc/wireguard/<介面>/clients/（只有 root 能讀）。
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
need_root

NAME="${1:-}"
[[ -n "$NAME" ]] || die "用法：sudo $0 <名稱>    例如：sudo $0 iphone"
[[ "$NAME" =~ ^[a-zA-Z0-9_-]+$ ]] || die "名稱只能用英數字、底線、減號"
[[ -f "$WG_CONF" ]] || die "找不到 ${WG_CONF}，請先執行 install.sh"

CLIENT_CONF="${WG_CLIENTS_DIR}/${NAME}.conf"
CLIENT_PNG="${WG_CLIENTS_DIR}/${NAME}.png"
[[ -f "$CLIENT_CONF" ]] && die "客戶端「${NAME}」已存在：${CLIENT_CONF}"

# 下一個可用 IP（伺服器是 .1，從 .2 開始；.254 保留）
PREFIX="$(wg_prefix)"
LAST="$(grep -oP 'AllowedIPs\s*=\s*'"${PREFIX//./\\.}"'\.\K[0-9]+' "$WG_CONF" | sort -n | tail -1 || true)"
NEXT=$(( ${LAST:-1} + 1 ))
[[ $NEXT -lt 254 ]] || die "此網段可用 IP 已用完"
CLIENT_IP="${PREFIX}.${NEXT}"

CLIENT_PRIV="$(wg genkey)"
CLIENT_PUB="$(wg pubkey <<<"$CLIENT_PRIV")"
PSK="$(wg genpsk)"
SERVER_PUB="$(cat "${WG_KEYS_DIR}/server.pub")"
ENDPOINT="$(detect_endpoint)"

cat >> "$WG_CONF" <<EOF

[Peer]
# ${NAME} — 新增於 $(date '+%Y-%m-%d %H:%M:%S')
PublicKey    = ${CLIENT_PUB}
PresharedKey = ${PSK}
AllowedIPs   = ${CLIENT_IP}/32
EOF

# 直接套用到執行中的介面，不需要重啟（其他已連線的手機不會斷）
wg set "$WG_IFACE" peer "$CLIENT_PUB" \
  preshared-key <(printf '%s' "$PSK") \
  allowed-ips "${CLIENT_IP}/32"

# AllowedIPs 含 ::/0：讓手機把 IPv6 也送進隧道。伺服器端不轉送 IPv6，
# 這些封包會被丟棄 —— 刻意的，避免手機走 IPv6 直接出去、繞過所有過濾。
(
  umask 077
  cat > "$CLIENT_CONF" <<EOF
# ${NAME} — OneTap ZeroFraud Vision VPN
[Interface]
PrivateKey = ${CLIENT_PRIV}
Address    = ${CLIENT_IP}/32
DNS        = ${WG_SERVER_IP}
MTU        = ${WG_MTU}

[Peer]
PublicKey           = ${SERVER_PUB}
PresharedKey        = ${PSK}
Endpoint            = ${ENDPOINT}:${WG_PORT}
AllowedIPs          = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
  qrencode -t PNG -s 8 -m 2 -o "$CLIENT_PNG" < "$CLIENT_CONF"
)

ok "已新增「${NAME}」：${CLIENT_IP}，Endpoint ${ENDPOINT}:${WG_PORT}"
echo
qrencode -t ansiutf8 < "$CLIENT_CONF"
echo
echo "  設定檔：${CLIENT_CONF}"
echo "  QR 圖檔：${CLIENT_PNG}"
