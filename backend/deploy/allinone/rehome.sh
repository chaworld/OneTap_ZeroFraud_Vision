#!/usr/bin/env bash
# 換網路後更新 Endpoint（筆電換了 IP 或換了 Wi-Fi）。參考 VPN 專案的 manage/rehome.sh。
#   ./rehome.sh 192.0.2.23            # 新的筆電 IP
#   ./rehome.sh -p myproj 192.0.2.10     # 指定 compose 專案名
# 做三件事：
#   1. 把 .env 的 WG_ENDPOINT 改成新位址
#   2. docker compose up -d（只會重建設定有變的容器；金鑰與已註冊的裝置都在 volume 裡，不會掉）
#   3. 在 vpn 容器裡重寫 /etc/wireguard/clients/*.conf（vpn-ctl add-client 建的設定檔）的 Endpoint
# 用 App 註冊的手機：Endpoint 是註冊時回傳的，要在 App 裡重新註冊一次（沿用原本的 VPN 位址）。
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
PROJECT=""
if [[ "${1:-}" == "-p" ]]; then PROJECT="$2"; shift 2; fi
NEW="${1:-}"
[[ -n "$NEW" ]] || { sed -n '2,10p' "$0"; exit 1; }
[[ "$NEW" =~ ^[A-Za-z0-9.:-]+$ ]] || { echo "Endpoint 格式不正確：$NEW" >&2; exit 1; }
[[ -f .env ]] || { echo "找不到 .env" >&2; exit 1; }
dc() { if [[ -n "$PROJECT" ]]; then docker compose -p "$PROJECT" "$@"; else docker compose "$@"; fi; }

tmp="$(mktemp)"
if grep -q '^WG_ENDPOINT=' .env; then
  sed "s|^WG_ENDPOINT=.*|WG_ENDPOINT=${NEW}|" .env > "$tmp"
else
  { cat .env; echo "WG_ENDPOINT=${NEW}"; } > "$tmp"
fi
cat "$tmp" > .env
rm -f "${tmp:?}"
echo "已把 .env 的 WG_ENDPOINT 改為 ${NEW}"

dc up -d
echo "等 vpn 容器就緒..."
for _ in $(seq 1 60); do
  st="$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q vpn)" 2>/dev/null || true)"
  [[ "$st" == "healthy" ]] && break
  sleep 2
done
dc exec -T vpn vpn-ctl rehome
