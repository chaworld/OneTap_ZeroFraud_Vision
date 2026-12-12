#!/usr/bin/env bash
# =============================================================
#  OneTap ZeroFraud Vision VPN — 安裝
#
#  用法：sudo ./install.sh
#
#  可以重複執行：已完成的步驟會沿用（金鑰、手機設定檔、AdGuard 設定都保留），
#  所以第一次跑到 AdGuard 精靈那一步停下來之後，做完精靈再跑一次就會接續完成。
# =============================================================
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${HERE}/lib/common.sh"
source "${HERE}/lib/wireguard.sh"
source "${HERE}/lib/firewall.sh"
source "${HERE}/lib/adguard.sh"
source "${HERE}/lib/timers.sh"
source "${HERE}/lib/enroll.sh"
need_root

step() { printf '\n\033[1m── %s ──\033[0m\n' "$*"; }

preflight() {
  step "安裝前檢查"

  if ip link show "$WG_IFACE" >/dev/null 2>&1 && [[ ! -f "$WG_CONF" ]]; then
    die "介面 ${WG_IFACE} 已存在，但不是本專案建立的。請在 config/vpn.env 換一個 WG_IFACE"
  fi

  if port_in_use u "$WG_PORT" && ! wg show "$WG_IFACE" >/dev/null 2>&1; then
    die "UDP ${WG_PORT} 已被其他程式佔用，請在 config/vpn.env 換一個 WG_PORT"
  fi

  # VPN 網段不能跟主機上任何既有網段重疊（路由表、Docker、k8s 規則裡的位址都算）
  local overlap
  overlap="$(python3 - "$WG_SUBNET" "$WG_IFACE" "$NFT_TABLE" <<'PY'
import ipaddress, re, subprocess, sys
subnet, ifc, table = ipaddress.ip_network(sys.argv[1]), sys.argv[2], sys.argv[3]
hits = set()
routes = subprocess.run(["ip", "-4", "route", "show", "table", "all"],
                        capture_output=True, text=True).stdout
for line in routes.splitlines():
    if f"dev {ifc}" in line:
        continue
    parts = line.split()
    if not parts:
        continue
    tok = parts[1] if parts[0] in ("local", "broadcast") and len(parts) > 1 else parts[0]
    try:
        net = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        continue
    if net.overlaps(subnet):
        hits.add(f"路由：{line.strip()}")
rules = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
rules = re.sub(rf"table inet {table} {{.*?\n}}\n", "", rules, flags=re.S)
for m in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b", rules)):
    try:
        net = ipaddress.ip_network(m, strict=False)
    except ValueError:
        continue
    if net.prefixlen and net.overlaps(subnet):
        hits.add(f"防火牆規則：{m}")
print("\n".join(sorted(hits)))
PY
)"
  if [[ -n "$overlap" ]]; then
    warn "VPN 網段 ${WG_SUBNET} 和主機上既有的網段重疊："
    sed 's/^/    /' <<<"$overlap" >&2
    die "請在 config/vpn.env 換一個 WG_SUBNET / WG_SERVER_IP"
  fi
  ok "VPN 網段 ${WG_SUBNET} 沒有和主機上任何網段重疊"

  if systemctl is-enabled --quiet nftables 2>/dev/null \
     && grep -qE '^[[:space:]]*flush ruleset' /etc/nftables.conf 2>/dev/null; then
    warn "主機的 nftables.service 已啟用，而 /etc/nftables.conf 會 flush ruleset。"
    warn "它每次啟動都會清掉所有規則（包含 Docker、k8s 的）。這不是本專案造成的，"
    warn "我們的防火牆服務已排在它之後啟動，會自動重新載入自己的表。"
  fi

  if ufw_active; then
    ok "ufw 啟用中：會新增帶有「${UFW_COMMENT}」註解的放行規則"
  else
    warn "ufw 沒有啟用。AdGuard 初始精靈會暫時監聽所有介面，請盡快完成精靈"
  fi
}

summary() {
  local endpoint
  endpoint="$(detect_endpoint)"
  cat <<EOF

════════════════════════════════════════════════════════════
  安裝完成

  VPN Endpoint ： ${endpoint}:${WG_PORT}
  VPN 內網     ： ${WG_SUBNET}（伺服器 ${WG_SERVER_IP}）
  AdGuard 儀表板： http://${WG_SERVER_IP}:${ADGUARD_WEB_PORT}
                 （連上 VPN 後開，或用 SSH 通道：
                  ssh -L 13000:${WG_SERVER_IP}:${ADGUARD_WEB_PORT} ${SUDO_USER:-$(whoami)}@${endpoint}
                  再開 http://localhost:13000）

  新增手機： sudo ${PROJECT_DIR}/manage/add-client.sh iphone
  狀態總覽： sudo ${PROJECT_DIR}/check/status.sh
════════════════════════════════════════════════════════════
EOF
}

main() {
  echo
  echo "════════════════════════════════════════════════════════════"
  echo "  OneTap ZeroFraud Vision VPN — 安裝"
  echo "  專案位置：${PROJECT_DIR}"
  echo "════════════════════════════════════════════════════════════"

  preflight

  step "1/6 WireGuard";   wireguard_install
  step "2/6 防火牆";       firewall_install
  step "3/6 AdGuard Home"; adguard_install
  if [[ -f "${ADGUARD_DIR}/AdGuardHome.yaml" ]]; then
    adguard_enforce_bindings
  fi
  step "4/6 威脅情資";     "${PROJECT_DIR}/manage/sync-blocklist.sh" || warn "情資同步未完全成功，稍後可單獨執行 manage/sync-blocklist.sh"
  step "5/6 自動更新排程"; timers_install
  step "6/6 App 裝置註冊服務"; enroll_install

  if adguard_ready; then
    summary
  elif [[ -f "${ADGUARD_DIR}/AdGuardHome.yaml" ]]; then
    warn "AdGuard 精靈已完成，但還沒存帳密。請執行："
    warn "  sudo ${PROJECT_DIR}/manage/set-adguard-auth.sh"
    warn "然後再執行一次 install.sh"
  else
    adguard_print_wizard_help
  fi
}

main "$@"
