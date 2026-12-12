#!/usr/bin/env bash
# =============================================================
#  OneTap ZeroFraud Vision VPN — 移除
#
#  用法：sudo ./uninstall.sh            移除服務、防火牆規則、ufw 規則
#        sudo ./uninstall.sh --purge    連金鑰、手機設定檔、AdGuard 資料一起刪
#
#  只會移除本專案建立的東西（名稱都帶有 NAME_PREFIX）。
#  安裝時用 apt 裝的套件（wireguard-tools、qrencode）會保留，因為無法確定
#  安裝之後是否有其他人開始使用它們。
# =============================================================
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${HERE}/lib/common.sh"
source "${HERE}/lib/wireguard.sh"
source "${HERE}/lib/firewall.sh"
source "${HERE}/lib/adguard.sh"
source "${HERE}/lib/timers.sh"
source "${HERE}/lib/enroll.sh"
need_root

MODE=""
case "${1:-}" in
  "")       MODE="" ;;
  --purge)  MODE="purge" ;;
  *)        die "用法：sudo $0 [--purge]" ;;
esac

echo
echo "════════════════════════════════════════════════════════════"
echo "  OneTap ZeroFraud Vision VPN — 移除${MODE:+（含資料）}"
echo "════════════════════════════════════════════════════════════"

enroll_remove "$MODE"
timers_remove
adguard_remove "$MODE"
firewall_remove
wireguard_remove "$MODE"

if [[ "$MODE" == "purge" ]]; then
  rm -rf "$RUNTIME_DIR"
  ok "已刪除 ${RUNTIME_DIR}"
  # AdGuard 已經刪除，這組帳密沒有用了；它是機密，不該留在共用帳號裡
  if [[ -f "$AUTH_FILE" ]]; then
    rm -f "$AUTH_FILE"
    ok "已刪除 AdGuard 帳密檔 ${AUTH_FILE}"
  fi
fi

echo
ok "移除完成。專案資料夾本身（${PROJECT_DIR}）保留，可以手動刪除。"

if [[ -s "$INSTALLED_PKGS" ]]; then
  echo
  info "安裝時另外用 apt 裝了以下套件，已保留（無法確定之後是否有其他人在用）："
  sed 's/^/    /' "$INSTALLED_PKGS"
  info "確定沒人在用的話，可以自己移除：sudo apt-get remove $(paste -sd' ' "$INSTALLED_PKGS")"
fi
