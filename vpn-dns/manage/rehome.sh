#!/usr/bin/env bash
# =============================================================
#  換網路後重新設定
#
#  伺服器換了 IP 或對外網卡時執行（換網路環境、搬到另一台主機…）：
#    1. 重新產生防火牆規則與 ufw 規則（對外網卡可能變了）
#    2. 把所有手機設定檔的 Endpoint 換成新位址（金鑰不變）
#    3. 重新產生 QR code
#
#  用法：sudo ./manage/rehome.sh
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
source "${PROJECT_DIR}/lib/firewall.sh"
source "${PROJECT_DIR}/lib/enroll.sh"
need_root

NEW_EP="$(detect_endpoint)"
info "新的 Endpoint：${NEW_EP}:${WG_PORT}"

firewall_install
# App 註冊服務回傳給手機的 Endpoint 也要跟著換。已經用 App 註冊的手機，要在 App 裡重新註冊一次
enroll_install

shopt -s nullglob
CONFS=("${WG_CLIENTS_DIR}"/*.conf)
if [[ ${#CONFS[@]} -eq 0 ]]; then
  info "還沒有任何手機設定檔"
  exit 0
fi

for conf in "${CONFS[@]}"; do
  name="$(basename "$conf" .conf)"
  sed -i -E "s|^Endpoint([[:space:]]*)=.*|Endpoint\1= ${NEW_EP}:${WG_PORT}|" "$conf"
  (umask 077; qrencode -t PNG -s 8 -m 2 -o "${WG_CLIENTS_DIR}/${name}.png" < "$conf")
  ok "已更新 ${name}"
done

echo
echo "  手機上請刪掉舊的 tunnel，重新掃描 QR code："
for conf in "${CONFS[@]}"; do
  echo "    ${conf%.conf}.png"
done
