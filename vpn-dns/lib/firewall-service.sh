#!/usr/bin/env bash
# =============================================================
#  防火牆服務（由 systemd 的 zerofraud-vpn-firewall.service 呼叫，不需手動執行）
#    start <對外網卡>  載入 nftables 表、還原惡意 IP 黑名單、必要時補回 DOCKER-USER 規則
#    stop              刪除 nftables 表與 DOCKER-USER 規則
#  對外網卡由安裝時決定並寫進服務設定：開機初期預設路由可能還沒出現，不能在這裡偵測。
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
source "${PROJECT_DIR}/lib/firewall.sh"

case "${1:-}" in
  start)
    wan="${2:?需要指定對外網卡}"
    nft -f "$FIREWALL_RULES"
    if [[ -f "$BLOCKLIST_CACHE" ]]; then
      nft -f "$BLOCKLIST_CACHE" || echo "惡意 IP 黑名單還原失敗，請執行 manage/sync-blocklist.sh" >&2
    fi
    if docker_user_needed; then
      docker_user_add "$wan"
    fi
    ;;
  stop)
    nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    docker_user_remove || true
    ;;
  *)
    echo "用法：$0 start <對外網卡> | stop" >&2
    exit 1
    ;;
esac
