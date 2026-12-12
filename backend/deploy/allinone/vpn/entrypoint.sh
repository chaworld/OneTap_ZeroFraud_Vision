#!/bin/bash
# VPN 容器進入點：依序 防火牆 → WireGuard → AdGuard Home → 註冊服務 → 背景工作
source /usr/local/lib/zf/common.sh
source /usr/local/lib/zf/firewall.sh

[[ -n "$WG_ENDPOINT" ]] || die "沒有設定 WG_ENDPOINT（手機設定檔裡要填的位址，通常是筆電在那個網路上的 IP）"
[[ -n "${ADGUARD_ADMIN_PASSWORD:-}" ]] || die "沒有設定 ADGUARD_ADMIN_PASSWORD（AdGuard 管理員密碼，第一次啟動時用）"
[[ "$ADGUARD_ADMIN_PASSWORD" != CHANGE_ME* ]] || die "ADGUARD_ADMIN_PASSWORD 還是範例的佔位值，請在 .env 改成自己的密碼"

mkdir -p "$WG_KEYS_DIR" "$WG_CLIENTS_DIR" "$ZF_STATE" "$(dirname "$ENROLL_SOCKET")" "$AGH_WORK" "$(dirname "$AGH_CONF")"
chmod 700 "$WG_DIR" "$WG_KEYS_DIR" "$WG_CLIENTS_DIR"

# ---------- 伺服器金鑰與設定檔（金鑰存在 named volume，重啟不變）----------
if [[ -f "${WG_KEYS_DIR}/server.key" ]]; then
  ok "沿用既有的伺服器金鑰（已發出的手機設定檔繼續有效）"
else
  (umask 077; wg genkey | tee "${WG_KEYS_DIR}/server.key" | wg pubkey > "${WG_KEYS_DIR}/server.pub")
  ok "已產生伺服器金鑰"
fi
peers=""
[[ -f "$WG_CONF" ]] && peers="$(awk '/^\[Peer\]/{f=1} f' "$WG_CONF")"
(
  umask 077
  cat > "$WG_CONF" <<CONF
# zerofraud-vpn (docker all-in-one) - 由 entrypoint 產生，請勿手動編輯 [Interface]
[Interface]
Address    = ${WG_SERVER_IP}/24
ListenPort = ${WG_PORT}
PrivateKey = $(cat "${WG_KEYS_DIR}/server.key")
MTU        = ${WG_MTU}
CONF
  if [[ -n "$peers" ]]; then printf '\n%s\n' "$peers" >> "$WG_CONF"; fi
)

# ---------- 1. 防火牆先載入（介面還沒建立也沒關係，規則是用介面名稱比對）----------
firewall_load

# ---------- 2. WireGuard 介面 ----------
ip link del "$WG_IFACE" 2>/dev/null || true
wg_used=""
if [[ "$WG_MODE" != "userspace" ]] && ip link add "$WG_IFACE" type wireguard 2>/dev/null; then
  wg_used="kernel"
elif [[ "$WG_MODE" == "kernel" ]]; then
  die "WG_MODE=kernel，但核心載入不了 wireguard 模組。請改用 WG_MODE=auto 或 userspace（會退回 wireguard-go）"
else
  [[ -c /dev/net/tun ]] || die "核心沒有 wireguard 模組，退回 wireguard-go 又需要 /dev/net/tun：請確認 compose 有掛 /dev/net/tun"
  warn "核心沒有 wireguard 模組，改用 wireguard-go（userspace，效能較差但功能相同）"
  wireguard-go "$WG_IFACE" >/dev/null
  wg_used="userspace(wireguard-go)"
fi
echo "$wg_used" > /run/zf-wg-mode
tmpconf="$(umask 077; mktemp)"
wg-quick strip "$WG_CONF" > "$tmpconf"
wg setconf "$WG_IFACE" "$tmpconf"
rm -f "${tmpconf:?}"
ip addr add "${WG_SERVER_IP}/24" dev "$WG_IFACE"
ip link set "$WG_IFACE" mtu "$WG_MTU" up
ok "WireGuard 介面 ${WG_IFACE} 已啟動：${wg_used}，UDP ${WG_PORT}，${WG_SERVER_IP}/24"

# ---------- 3. AdGuard Home ----------
if [[ -f "$AGH_CONF" ]] && ! grep -qE "^[[:space:]]+-[[:space:]]+${WG_SERVER_IP}[[:space:]]*$" "$AGH_CONF"; then
  die "AdGuard 的既有設定綁的不是 ${WG_SERVER_IP}（WG_SUBNET 改過？）。要改子網請先 docker compose down -v 清掉舊狀態"
fi
first_run=no; [[ -f "$AGH_CONF" ]] || first_run=yes
"$AGH_BIN" --no-check-update -c "$AGH_CONF" -w "$AGH_WORK" -h 0.0.0.0 -p "$AGH_INTERNAL_WEB_PORT" 2>&1 &
AGH_PID=$!

if [[ "$first_run" == "yes" ]]; then
  info "第一次啟動：以 ADGUARD_ADMIN_PASSWORD 建立 AdGuard 管理員帳號（密碼由 AdGuard 自己雜湊，不會寫進 repo）"
  for _ in $(seq 1 60); do curl -fsS -o /dev/null "${AGH_URL}/control/install/get_addresses" 2>/dev/null && break; sleep 1; done
  payload="$(python3 - <<PY
import json, os
print(json.dumps({
  "web": {"ip": "0.0.0.0", "port": ${AGH_INTERNAL_WEB_PORT}},
  "dns": {"ip": "${WG_SERVER_IP}", "port": 53},
  "username": os.environ.get("ADGUARD_ADMIN_USER", "admin"),
  "password": os.environ["ADGUARD_ADMIN_PASSWORD"],
}))
PY
)"
  curl -fsS -X POST -H 'Content-Type: application/json' -d "$payload" "${AGH_URL}/control/install/configure" >/dev/null \
    || die "AdGuard 初始設定失敗（看上面 AdGuard 的輸出）"
fi
for _ in $(seq 1 90); do ag_get status >/dev/null 2>&1 && break; sleep 1; done
ag_get status >/dev/null 2>&1 || die "AdGuard 起不來，或管理員帳密不對（密碼只在第一次啟動時生效；要重設請 docker compose down -v）"
ok "AdGuard Home 執行中（DNS ${WG_SERVER_IP}:53，管理頁 :${AGH_INTERNAL_WEB_PORT} 只對宿主機 127.0.0.1 發佈）"

if [[ "$first_run" == "yes" ]]; then
  # 預設行為調整（只在第一次；之後在管理頁改的設定會被保留）：
  #   - 上游 DNS 用 DoH；
  #   - 關閉 ratelimit：預設每個 /24 每秒 20 個查詢，而所有 VPN 用戶都在同一個 /24，會互相擠掉；
  #   - 封鎖時回 0.0.0.0（預設對 adblock 語法的規則回 REFUSED，手機 App 容易重試或換 DNS）
  export ADGUARD_UPSTREAM_DNS ADGUARD_BOOTSTRAP_DNS
  dnscfg="$(python3 - <<'PY'
import json, os
print(json.dumps({
  "upstream_dns": os.environ.get("ADGUARD_UPSTREAM_DNS", "").split(),
  "bootstrap_dns": os.environ.get("ADGUARD_BOOTSTRAP_DNS", "").split(),
  "ratelimit": 0,
  "blocking_mode": "null_ip",
}))
PY
)"
  ag_post dns_config "$dnscfg" >/dev/null || warn "設定上游 DNS 失敗，沿用 AdGuard 預設值"
fi

# ---------- 4. 背景工作 ----------
# App 裝置註冊服務。包在迴圈裡：vpn-ctl rehome 之後重啟這個程式即可吃到新的 Endpoint
(
  while true; do
    python3 /usr/local/lib/zf/enroll-service.py \
      --socket "$ENROLL_SOCKET" --socket-uid "$ENROLL_SOCKET_UID" \
      --iface "$WG_IFACE" --conf "$WG_CONF" \
      --server-public-key-file "${WG_KEYS_DIR}/server.pub" \
      --endpoint "$(endpoint_full)" --dns "$WG_SERVER_IP" \
      --mtu "$WG_MTU" --subnet "$WG_SUBNET" --max-devices "$MAX_DEVICES" || true
    sleep 1
  done
) &
(
  while true; do refresh_api || true; sleep 15; done
) &
(
  sleep 5
  while true; do
    vpn-ctl sync || true
    sleep $((SYNC_INTERVAL_HOURS * 3600))
  done
) &

ok "VPN 容器就緒（endpoint $(endpoint_full)）"
# AdGuard 結束就整個容器結束，讓 restart policy 重啟
wait "$AGH_PID"
die "AdGuard Home 已結束"
