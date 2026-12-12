#!/usr/bin/env bash
# =============================================================
#  WireGuard 伺服器的安裝與移除。由 install.sh / uninstall.sh 呼叫。
# =============================================================

# 只安裝缺少的套件，並先模擬一次把會裝的東西列出來
install_packages() {
  local need=()
  command -v wg       >/dev/null 2>&1 || need+=(wireguard-tools)
  command -v qrencode >/dev/null 2>&1 || need+=(qrencode)
  command -v dig      >/dev/null 2>&1 || need+=(dnsutils)
  command -v curl     >/dev/null 2>&1 || need+=(curl)
  command -v python3  >/dev/null 2>&1 || need+=(python3)

  if [[ ${#need[@]} -eq 0 ]]; then
    ok "需要的套件都已安裝"
    return
  fi

  info "需要安裝：${need[*]}"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  local pkgs
  pkgs="$(apt-get -s install "${need[@]}" | awk '/^Inst / {print $2}')"
  info "apt 模擬結果（實際會安裝的全部套件，含相依）："
  sed 's/^/    /' <<<"$pkgs"
  apt-get install -y -qq "${need[@]}" >/dev/null
  # 記錄實際裝上的套件：check/snapshot.sh 比對時才認得相依套件是我們裝的，
  # uninstall.sh 也會列出來。放在專案根目錄，uninstall --purge 不會刪掉這份紀錄。
  { cat "$INSTALLED_PKGS" 2>/dev/null; echo "$pkgs"; } | grep -v '^$' | sort -u > "${INSTALLED_PKGS}.tmp"
  mv "${INSTALLED_PKGS}.tmp" "$INSTALLED_PKGS"
  ok "套件安裝完成（清單記錄在 $(basename "$INSTALLED_PKGS")）"
}

wireguard_install() {
  install_packages

  if ! modprobe wireguard 2>/dev/null && [[ ! -d /sys/module/wireguard ]]; then
    die "kernel 載入不了 wireguard 模組（OpenVZ / LXC 架構的主機不支援）"
  fi

  # IP forwarding：已經開著就不動（k8s / Docker 主機通常本來就是 1）。
  # 只有原本是 0 時才建立自己的設定檔，移除時也只刪這個檔。
  if [[ "$(cat /proc/sys/net/ipv4/ip_forward)" == "1" ]]; then
    ok "IP forwarding 原本就已開啟，不需變更"
  else
    warn "IP forwarding 原本是關閉的，將開啟（會影響整台主機）：${SYSCTL_FILE}"
    echo "net.ipv4.ip_forward = 1" > "$SYSCTL_FILE"
    sysctl -q -p "$SYSCTL_FILE"
  fi

  mkdir -p "$WG_KEYS_DIR" "$WG_CLIENTS_DIR"
  chmod 700 /etc/wireguard "$WG_DIR" "$WG_KEYS_DIR" "$WG_CLIENTS_DIR"

  if [[ -f "${WG_KEYS_DIR}/server.key" ]]; then
    ok "沿用既有的伺服器金鑰（已發出的手機設定檔繼續有效）"
  else
    (umask 077; wg genkey | tee "${WG_KEYS_DIR}/server.key" | wg pubkey > "${WG_KEYS_DIR}/server.pub")
    ok "已產生伺服器金鑰"
  fi

  # 重寫 [Interface]，保留既有的 [Peer]
  local peers=""
  [[ -f "$WG_CONF" ]] && peers="$(awk '/^\[Peer\]/{f=1} f' "$WG_CONF")"

  (
    umask 077
    cat > "$WG_CONF" <<EOF
# ${NAME_PREFIX} — 由 install.sh 產生，請勿手動編輯 [Interface]
[Interface]
Address    = ${WG_SERVER_IP}/${WG_SUBNET#*/}
ListenPort = ${WG_PORT}
PrivateKey = $(cat "${WG_KEYS_DIR}/server.key")
MTU        = ${WG_MTU}
EOF
    # 用 if 而不是 [[ ]] && ...：peers 是空的時候 [[ ]] 回傳 1，
    # 若它是子 shell 的最後一行，整個子 shell 會以 1 結束，set -e 會讓腳本直接退出
    if [[ -n "$peers" ]]; then
      printf '\n%s\n' "$peers" >> "$WG_CONF"
    fi
  )

  systemctl enable "$SVC_WG" >/dev/null 2>&1
  systemctl restart "$SVC_WG"
  wg show "$WG_IFACE" >/dev/null 2>&1 \
    || die "WireGuard 啟動失敗：journalctl -u ${SVC_WG} -n 50"
  ok "WireGuard 介面 ${WG_IFACE} 已啟動（UDP ${WG_PORT}）"
}

# $1 = purge：連金鑰與手機設定檔一起刪
wireguard_remove() {
  if systemctl is-enabled --quiet "$SVC_WG" 2>/dev/null || systemctl is-active --quiet "$SVC_WG" 2>/dev/null; then
    systemctl disable --now "$SVC_WG" >/dev/null 2>&1 || true
    ok "已停止並停用 ${SVC_WG}"
  fi

  if [[ -f "$SYSCTL_FILE" ]]; then
    rm -f "$SYSCTL_FILE"
    warn "已刪除 ${SYSCTL_FILE}；目前的 IP forwarding 值保持不變，重開機後才會回到原本設定"
  fi

  if [[ "${1:-}" == "purge" ]]; then
    rm -rf "$WG_CONF" "$WG_DIR"
    # /etc/wireguard 是空的才刪（裡面若有別人的 WireGuard 設定就保留）
    rmdir /etc/wireguard 2>/dev/null || true
    ok "已刪除 WireGuard 金鑰與所有手機設定檔"
  else
    info "保留 WireGuard 金鑰與手機設定檔（${WG_DIR}），重新安裝時沿用。要一併刪除請加 --purge"
  fi
}
