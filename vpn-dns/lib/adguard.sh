#!/usr/bin/env bash
# =============================================================
#  AdGuard Home（DNS 過濾層 + 儀表板）的安裝與移除
#
#  共用主機原則：
#    - 程式與資料都放在專案資料夾的 runtime/ 底下，不寫 /opt。
#    - 只監聽 VPN 內網位址 WG_SERVER_IP，不碰 systemd-resolved
#      （它佔用的是 127.0.0.53:53，兩者不衝突）。
#    - 管理介面也只綁 VPN 內網，區網連不到。
# =============================================================

ADGUARD_UNIT="/etc/systemd/system/AdGuardHome.service"

adguard_is_ours() {
  [[ -f "$ADGUARD_UNIT" ]] && grep -qF "$ADGUARD_DIR" "$ADGUARD_UNIT"
}

adguard_download() {
  [[ -x "$ADGUARD_BIN" ]] && { ok "AdGuard Home 已存在：${ADGUARD_DIR}"; return; }

  local arch
  case "$(uname -m)" in
    x86_64)  arch="amd64" ;;
    aarch64) arch="arm64" ;;
    armv7l)  arch="armv7" ;;
    *) die "不支援的 CPU 架構：$(uname -m)" ;;
  esac

  local url="https://github.com/AdguardTeam/AdGuardHome/releases/latest/download/AdGuardHome_linux_${arch}.tar.gz"
  local tmp
  tmp="$(mktemp -d)"
  info "下載 AdGuard Home：${url}"
  curl -fsSL --retry 3 -o "${tmp}/agh.tar.gz" "$url" || { rm -rf "$tmp"; die "下載失敗"; }
  mkdir -p "$RUNTIME_DIR"
  tar -xzf "${tmp}/agh.tar.gz" -C "$RUNTIME_DIR"
  rm -rf "$tmp"
  ok "已解壓縮到 ${ADGUARD_DIR}"
}

adguard_install() {
  if [[ -f "$ADGUARD_UNIT" ]] && ! adguard_is_ours; then
    die "主機上已經有別人安裝的 AdGuardHome 服務（${ADGUARD_UNIT}），為避免衝突中止安裝"
  fi

  adguard_download

  if ! adguard_is_ours; then
    if port_in_use t "$ADGUARD_WEB_PORT"; then
      die "埠 ${ADGUARD_WEB_PORT} 已被其他程式佔用，請在 config/vpn.env 改用別的 ADGUARD_WEB_PORT"
    fi
    "$ADGUARD_BIN" -s install >/dev/null 2>&1 || die "AdGuard Home 服務安裝失敗"
    ok "已安裝 AdGuardHome 服務"
  fi

  # 開機時要等 VPN 介面起來才能綁定 WG_SERVER_IP
  mkdir -p "$ADGUARD_DROPIN_DIR"
  cat > "$ADGUARD_DROPIN" <<EOF
# ${NAME_PREFIX}：AdGuard 只監聽 ${WG_SERVER_IP}，必須等 VPN 介面建立後再啟動
[Unit]
After=${SVC_WG}
Wants=${SVC_WG}
EOF
  systemctl daemon-reload

  systemctl is-active --quiet AdGuardHome || systemctl start AdGuardHome
  ok "AdGuard Home 服務執行中"
}

# 讀出 AdGuardHome.yaml 目前的綁定位址
adguard_bindings() {
  local yaml="${ADGUARD_DIR}/AdGuardHome.yaml"
  [[ -f "$yaml" ]] || return 1
  python3 - "$yaml" <<'PY'
import re, sys
section, in_bind, web, dns = None, False, "", []
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.rstrip("\n")
    if line and not line[0].isspace():
        section, in_bind = line.split(":")[0], False
    if section == "http":
        m = re.match(r"^\s+address:\s*(\S+)", line)
        if m: web = m.group(1)
    if section == "dns":
        if re.match(r"^\s+bind_hosts:\s*$", line):
            in_bind = True; continue
        if in_bind:
            m = re.match(r"^\s+-\s*(\S+)", line)
            if m: dns.append(m.group(1)); continue
            in_bind = False
print(web)
print(",".join(dns))
PY
}

# 精靈若選了「所有介面」，在這裡改回只綁 VPN 內網
adguard_enforce_bindings() {
  local yaml="${ADGUARD_DIR}/AdGuardHome.yaml" want_web="${WG_SERVER_IP}:${ADGUARD_WEB_PORT}"
  local cur web dns
  cur="$(adguard_bindings)" || return 0
  web="$(sed -n '1p' <<<"$cur")"
  dns="$(sed -n '2p' <<<"$cur")"

  if [[ "$web" == "$want_web" && "$dns" == "$WG_SERVER_IP" ]]; then
    ok "AdGuard 只監聽 VPN 內網（管理介面 ${web}，DNS ${dns}:53）"
    return
  fi

  warn "AdGuard 目前綁在 管理介面=${web} DNS=${dns}，改成只綁 ${WG_SERVER_IP}"
  systemctl stop AdGuardHome
  cp "$yaml" "${yaml}.bak"
  python3 - "$yaml" "$WG_SERVER_IP" "$ADGUARD_WEB_PORT" <<'PY'
import re, sys
path, ip, port = sys.argv[1:4]
out, section, in_bind, done_bind = [], None, False, False
for line in open(path, encoding="utf-8").read().split("\n"):
    if line and not line[0].isspace():
        section, in_bind = line.split(":")[0], False
    if section == "http" and re.match(r"^\s+address:\s", line):
        line = re.sub(r"address:\s*\S+", f"address: {ip}:{port}", line)
    if section == "dns":
        if re.match(r"^\s+bind_hosts:\s*$", line):
            in_bind = True; out.append(line); continue
        if in_bind:
            m = re.match(r"^(\s+)-\s", line)
            if m:
                if not done_bind:
                    out.append(f"{m.group(1)}- {ip}"); done_bind = True
                continue
            in_bind = False
    out.append(line)
open(path, "w", encoding="utf-8").write("\n".join(out))
PY
  systemctl start AdGuardHome
  sleep 2
  if systemctl is-active --quiet AdGuardHome; then
    ok "已改為只監聽 ${WG_SERVER_IP}"
  else
    warn "修改後啟動失敗，還原原本設定"
    cp "${yaml}.bak" "$yaml"
    systemctl start AdGuardHome
  fi
}

adguard_print_wizard_help() {
  local host user
  host="$(detect_endpoint)"
  user="${SUDO_USER:-$(whoami)}"
  cat <<EOF

────────────────────────────────────────────────────────────
  AdGuard Home 需要做一次初始設定（約 2 分鐘）

  1. 在你的筆電開一個 SSH 通道（管理介面不對區網開放），連上後不要關：

       ssh -L 13000:127.0.0.1:${ADGUARD_WEB_PORT} ${user}@${host}

     筆電端用 13000 而不是 ${ADGUARD_WEB_PORT}：Windows 常把 3000 附近的埠保留給
     Hyper-V / WSL，SSH 會出現 "bind ... Permission denied" 而建立不了通道。

  2. 筆電瀏覽器開 http://localhost:13000
       網頁管理介面：維持預設（所有介面、埠 ${ADGUARD_WEB_PORT}），不要改
         —— 精靈此刻自己就佔著所有介面的 ${ADGUARD_WEB_PORT}，若改選 ${WG_SERVER_IP}:${ADGUARD_WEB_PORT}
            會出現 "bind: address already in use"。下一步的 install.sh 會自動改成只綁 ${WG_SERVER_IP}
       DNS 伺服器：選 ${WG_SERVER_IP}（${WG_IFACE}），埠 53
       設定一組帳號密碼

  3. 回到主機，把剛剛的帳密存起來（會先驗證是否正確）：

       sudo ${PROJECT_DIR}/manage/set-adguard-auth.sh

  4. 再執行一次 install.sh 完成剩下的步驟：

       sudo ${PROJECT_DIR}/install.sh
────────────────────────────────────────────────────────────

EOF
}

# $1 = purge：連程式與資料一起刪
adguard_remove() {
  if adguard_is_ours; then
    "$ADGUARD_BIN" -s uninstall >/dev/null 2>&1 || true
    ok "已移除 AdGuardHome 服務"
  elif [[ -f "$ADGUARD_UNIT" ]]; then
    warn "AdGuardHome 服務不是本專案安裝的，不動它"
  fi
  if [[ -f "$ADGUARD_DROPIN" ]]; then
    rm -f "$ADGUARD_DROPIN"
    rmdir "$ADGUARD_DROPIN_DIR" 2>/dev/null || true
    systemctl daemon-reload
  fi
  if [[ "${1:-}" == "purge" ]]; then
    rm -rf "$ADGUARD_DIR"
    ok "已刪除 AdGuard 程式與資料"
  fi
}
