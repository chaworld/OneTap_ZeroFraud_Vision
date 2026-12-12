#!/usr/bin/env bash
# =============================================================
#  App 裝置註冊服務的安裝與移除（服務本體是 lib/enroll-service.py）
# =============================================================

SVC_ENROLL="${NAME_PREFIX}-enroll.service"
ENROLL_SOCKET="${ENROLL_SOCKET_DIR}/enroll.sock"
# 服務以 root 執行，程式本體複製到只有 root 能改的位置：
# 直接執行家目錄裡的檔案，等於任何能改那個資料夾的人都能讓 root 執行他寫的程式
ENROLL_BIN_DIR="/usr/local/lib/${NAME_PREFIX}"
ENROLL_BIN="${ENROLL_BIN_DIR}/enroll-service.py"

enroll_install() {
  if [[ "${ENROLL_ENABLED:-no}" != "yes" ]]; then
    info "ENROLL_ENABLED 不是 yes，不安裝 App 裝置註冊服務"
    enroll_remove
    return
  fi

  # 資料夾：root 擁有，其他人只能「穿過」去找 socket，不能列出或寫入。
  # 重開機後仍在（不在 /run），後端容器的掛載才不會因為路徑不存在而失敗。
  mkdir -p "$ENROLL_SOCKET_DIR"
  chown root:root "$ENROLL_SOCKET_DIR"
  chmod 0711 "$ENROLL_SOCKET_DIR"

  install -d -o root -g root -m 0755 "$ENROLL_BIN_DIR"
  install -o root -g root -m 0755 "${PROJECT_DIR}/lib/enroll-service.py" "$ENROLL_BIN"

  local endpoint
  endpoint="$(detect_endpoint):${WG_PORT}"

  cat > "/etc/systemd/system/${SVC_ENROLL}" <<EOF
[Unit]
Description=${NAME_PREFIX}: App device enrollment (Unix socket only)
After=${SVC_WG}
Requires=${SVC_WG}

[Service]
ExecStart=/usr/bin/python3 ${ENROLL_BIN} \\
  --socket ${ENROLL_SOCKET} --socket-uid ${ENROLL_SOCKET_UID} \\
  --iface ${WG_IFACE} --conf ${WG_CONF} \\
  --server-public-key-file ${WG_KEYS_DIR}/server.pub \\
  --endpoint ${endpoint} --dns ${WG_SERVER_IP} --mtu ${WG_MTU} \\
  --subnet ${WG_SUBNET} --max-devices ${ENROLL_MAX_DEVICES}
Restart=on-failure
RestartSec=3

# 收斂權限：只需要操作 WireGuard（CAP_NET_ADMIN）與把 socket 交給後端的 uid（CAP_CHOWN）
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/etc/wireguard ${ENROLL_SOCKET_DIR}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SVC_ENROLL" >/dev/null 2>&1
  systemctl stop "$SVC_ENROLL" 2>/dev/null || true
  rm -f "$ENROLL_SOCKET"   # 舊的 socket 會讓下面的檢查誤以為服務已經起來
  systemctl start "$SVC_ENROLL"

  local i up=""
  for i in $(seq 1 20); do
    if curl -fsS --max-time 2 --unix-socket "$ENROLL_SOCKET" http://enroll/devices >/dev/null 2>&1; then
      up=1; break
    fi
    sleep 0.5
  done
  if [[ -n "$up" ]]; then
    ok "App 裝置註冊服務執行中：${ENROLL_SOCKET}（只給 uid ${ENROLL_SOCKET_UID} 使用），Endpoint ${endpoint}"
  else
    warn "App 裝置註冊服務沒有正常回應：journalctl -u ${SVC_ENROLL} -n 30"
  fi
}

# $1 = purge：連 socket 資料夾一起刪
enroll_remove() {
  if [[ -f "/etc/systemd/system/${SVC_ENROLL}" ]]; then
    systemctl disable --now "$SVC_ENROLL" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${SVC_ENROLL}"
    systemctl daemon-reload
    ok "已移除 ${SVC_ENROLL}"
  fi
  rm -f "$ENROLL_SOCKET"
  if [[ -d "$ENROLL_BIN_DIR" ]]; then
    rm -f "$ENROLL_BIN"
    rmdir "$ENROLL_BIN_DIR" 2>/dev/null || true
  fi
  if [[ "${1:-}" == "purge" && -d "$ENROLL_SOCKET_DIR" ]]; then
    rmdir "$ENROLL_SOCKET_DIR" 2>/dev/null || true
    rmdir "$(dirname "$ENROLL_SOCKET_DIR")" 2>/dev/null || true
  fi
}

enroll_call() {  # $1 = 方法, $2 = 路徑, $3 = JSON（選填）
  local args=(-sS --max-time 10 --unix-socket "$ENROLL_SOCKET" -X "$1" -w '\n%{http_code}')
  [[ -n "${3:-}" ]] && args+=(-H 'Content-Type: application/json' -d "$3")
  curl "${args[@]}" "http://enroll$2"
}
