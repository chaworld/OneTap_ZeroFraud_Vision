#!/usr/bin/env bash
# =============================================================
#  每日自動更新威脅情資的排程
#  （開機時還原惡意 IP 名單的工作，由 firewall 服務的 ExecStartPost 負責）
# =============================================================

timers_install() {
  cat > "/etc/systemd/system/${SVC_SYNC}.service" <<EOF
[Unit]
Description=${NAME_PREFIX}: sync threat-intel blocklists
After=network-online.target AdGuardHome.service ${SVC_FIREWALL}
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${PROJECT_DIR}/manage/sync-blocklist.sh
EOF

  cat > "/etc/systemd/system/${SVC_SYNC}.timer" <<EOF
[Unit]
Description=${NAME_PREFIX}: daily threat-intel sync

[Timer]
OnBootSec=5min
OnCalendar=daily
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now "${SVC_SYNC}.timer" >/dev/null 2>&1
  ok "已安裝每日自動更新排程（${SVC_SYNC}.timer）"
}

timers_remove() {
  if [[ -f "/etc/systemd/system/${SVC_SYNC}.timer" ]]; then
    systemctl disable --now "${SVC_SYNC}.timer" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${SVC_SYNC}.timer" "/etc/systemd/system/${SVC_SYNC}.service"
    systemctl daemon-reload
    ok "已移除每日自動更新排程"
  fi
}
