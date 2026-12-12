#!/usr/bin/env bash
# =============================================================
#  狀態總覽（demo 時可以直接投影這個畫面）
#  用法：sudo ./check/status.sh
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
need_root

hr() { printf '%s\n' "────────────────────────────────────────────────────────────"; }

hr; echo "  服務"; hr
for svc in "$SVC_WG" "$SVC_FIREWALL" AdGuardHome "${SVC_SYNC}.timer"; do
  if systemctl is-active --quiet "$svc" 2>/dev/null; then
    printf '  \033[1;32m●\033[0m %-36s 執行中\n' "$svc"
  else
    printf '  \033[1;31m○\033[0m %-36s %s\n' "$svc" "$(systemctl is-active "$svc" 2>/dev/null || true)"
  fi
done

echo
hr; echo "  WireGuard"; hr
# 手機連不上時先看這個數字：
#   0                → 封包根本沒到主機（Endpoint 填錯／網路不通／拓樸有迴圈）
#   >0 但沒有 handshake → 封包有到，但金鑰或 PSK 不符
WG_IN="$(nft_counter input wg-in)"
echo "  收到的 WireGuard 封包：${WG_IN:-未知}"
if [[ "${WG_IN:-0}" == "0" ]]; then
  echo "  ↳ 還沒有任何手機的封包抵達主機。檢查手機的 Endpoint、網路是否互通、防火牆。"
fi
echo
if wg show "$WG_IFACE" >/dev/null 2>&1; then
  wg show "$WG_IFACE" | sed 's/^/  /'
  n_peers="$(wg show "$WG_IFACE" peers | wc -l)"
  n_live="$(wg show "$WG_IFACE" latest-handshakes | awk -v now="$(date +%s)" '$2>0 && now-$2<180' | wc -l)"
  echo
  echo "  手機：共 ${n_peers} 支，最近 3 分鐘內有連線 ${n_live} 支"
  if [[ "$n_peers" -gt 0 && "$n_live" -eq 0 ]]; then
    echo "  ↳ 都沒有連線。手機連不上時，先確認手機和主機在同一個可互通的網路，"
    echo "    以及手機設定檔的 Endpoint 是 $(detect_endpoint):${WG_PORT}"
  fi
else
  echo "  介面 ${WG_IFACE} 沒有啟動"
fi

echo
hr; echo "  各層攔截次數"; hr
printf '  %-28s %s\n' "L2 DNS 導流（UDP）"   "$(nft_counter prerouting dns-redirect-udp)"
printf '  %-28s %s\n' "L3 DoT 封鎖"          "$(nft_counter forward block-dot-tcp)"
printf '  %-28s %s\n' "L3 DoH 封鎖"          "$(nft_counter forward block-doh-tcp)"
printf '  %-28s %s\n' "L4 惡意 IP 封鎖"      "$(nft_counter forward block-ip)"
printf '  %-28s %s\n' "對外轉送（masquerade）" "$(nft_counter postrouting masquerade)"
if [[ "${BLOCK_INTERNAL:-yes}" == "yes" ]]; then
  printf '  %-28s %s\n' "擋下：連主機本身的服務" "$(nft_counter input block-host)"
  printf '  %-28s %s\n' "擋下：連區網／內部位址" "$(nft_counter forward block-internal)"
  printf '  %-28s %s\n' "放行：白名單（後端等）" "$(nft_counter forward allow-internal)"
fi
echo "  惡意 IP 黑名單：$(nft list set inet "$NFT_TABLE" blocked_v4 2>/dev/null | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | wc -l) 筆"

echo
hr; echo "  最近 10 筆封鎖事件（kernel log，24 小時內）"; hr
journalctl -k --since "-24h" --no-pager 2>/dev/null \
  | grep -oE 'FW-BLOCK-[A-Z]+ .*SRC=[0-9.]+ DST=[0-9.]+' | tail -10 | sed 's/^/  /' || true

echo
hr; echo "  ufw 規則（本專案新增的）"; hr
if ufw_active; then
  ufw status | grep -F "$UFW_COMMENT" | sed 's/^/  /' || echo "  （沒有）"
else
  echo "  ufw 未啟用"
fi

echo
hr; echo "  AdGuard Home"; hr
if load_adguard_auth && stats="$(ag_get stats 2>/dev/null)"; then
  printf '%s' "$stats" | python3 -c '
import json, sys
d = json.load(sys.stdin)
total, blocked = d.get("num_dns_queries", 0), d.get("num_blocked_filtering", 0)
print(f"  DNS 查詢：{total}　已攔截：{blocked}（{(blocked/total*100) if total else 0:.1f}%）")
for item in (d.get("top_blocked_domains") or [])[:8]:
    for k, v in item.items():
        print(f"      {v:>5}  {k}")
'
else
  echo "  讀不到統計（尚未設定 config/adguard.auth，或 AdGuard 沒有回應）"
fi
echo
echo "  儀表板：http://${WG_SERVER_IP}:${ADGUARD_WEB_PORT}（連上 VPN 後開，或用 SSH 通道）"
echo
