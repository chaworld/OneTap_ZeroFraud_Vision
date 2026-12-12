#!/usr/bin/env bash
# =============================================================
#  防火牆：nftables 過濾規則 + 必要時在 ufw / DOCKER-USER 加放行規則
#
#  共用主機原則：
#    - 只建立、刪除自己的表 inet ${NFT_TABLE}，絕不 flush ruleset，
#      不碰 iptables-nft（Docker / kube-proxy / ufw）的表。
#    - 每條規則都限定在 VPN 介面或 VPN 內網，別人的封包不會符合。
#    - 不改主機的預設策略。
#    - 不寫 /etc/nftables.conf、不啟用 nftables.service
#      （Ubuntu 預設那份第一行就是 flush ruleset，啟用會在每次開機清掉所有人的規則）。
#    - 需要在 ufw 或 DOCKER-USER 加的規則，都帶 ${NAME_PREFIX} 註解，移除時只刪這些。
# =============================================================

# 已知的公開 DoH / DoT 伺服器
DOH_SERVERS='
            1.1.1.1, 1.0.0.1,
            1.1.1.2, 1.0.0.2, 1.1.1.3, 1.0.0.3,
            8.8.8.8, 8.8.4.4,
            9.9.9.9, 149.112.112.112,
            94.140.14.14, 94.140.15.15,
            208.67.222.222, 208.67.220.220,
            45.90.28.0/24, 45.90.30.0/24,
            194.242.2.0/24,
            76.76.2.0/24, 76.76.10.0/24,
            104.16.248.249, 104.16.249.249'

# 內部位址：私有網段、CGNAT、link-local。k8s 的 Pod / Service 網段與 Docker 網路都落在這裡面。
INTERNAL_NETS='10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16'

firewall_render() {
  local wan="$1" ifc="\"${WG_IFACE}\""
  mkdir -p "$RUNTIME_DIR"

  local redirect="" encdns="" host_guard="" internal="" addr port
  if [[ "${FORCE_DNS_REDIRECT}" == "yes" ]]; then
    redirect="
        iifname ${ifc} udp dport 53 counter redirect to :53 comment \"dns-redirect-udp\"
        iifname ${ifc} tcp dport 53 counter redirect to :53 comment \"dns-redirect-tcp\""
  fi

  # 注意 log 和封鎖要拆成兩條規則。
  # 舊版寫成一條：counter log ... limit rate 5/second reject
  # limit 是「比對條件」，超過速率時整條規則停止比對，reject 不會執行，
  # 封包就繼續往下走到放行規則 —— 也就是每秒超過 5 個封包時，被封鎖的流量會漏出去。
  # 現在 limit 只用來限制 log 的數量，封鎖規則本身不帶 limit。
  if [[ "${BLOCK_ENCRYPTED_DNS}" == "yes" ]]; then
    encdns="
        iifname ${ifc} tcp dport 853 limit rate 5/second log prefix \"FW-BLOCK-DOT \" level info
        iifname ${ifc} tcp dport 853 counter reject with tcp reset comment \"block-dot-tcp\"
        iifname ${ifc} udp dport 853 counter drop comment \"block-dot-udp\"
        iifname ${ifc} ip daddr @doh_servers tcp dport 443 limit rate 5/second log prefix \"FW-BLOCK-DOH \" level info
        iifname ${ifc} ip daddr @doh_servers tcp dport 443 counter reject with tcp reset comment \"block-doh-tcp\"
        iifname ${ifc} ip daddr @doh_servers udp dport 443 counter drop comment \"block-doh-udp\""
  fi

  if [[ "${BLOCK_INTERNAL:-yes}" == "yes" ]]; then
    # 主機本身：VPN 手機只能用 DNS、AdGuard 管理介面、ping，以及白名單裡直接跑在主機上的服務
    host_guard="
        iifname ${ifc} ct state established,related accept
        iifname ${ifc} udp dport 53 accept
        iifname ${ifc} tcp dport 53 accept
        iifname ${ifc} tcp dport ${ADGUARD_WEB_PORT} accept
        iifname ${ifc} icmp type echo-request accept"
    # 內部網路：白名單比對「DNAT 之前」的原始目的地 ——
    # Docker 發佈的埠會在 prerouting 被改寫成容器的 IP，看改寫後的位址就認不出來了
    while read -r addr port; do
      [[ -z "$addr" ]] && continue
      host_guard+="
        iifname ${ifc} ip daddr ${addr} tcp dport ${port} accept comment \"allow-internal\""
      internal+="
        iifname ${ifc} meta l4proto tcp ct original ip daddr ${addr} ct original proto-dst ${port} counter accept comment \"allow-internal\""
    done < <(allow_internal_list)
    host_guard+="
        iifname ${ifc} counter drop comment \"block-host\""
    internal+="
        iifname ${ifc} ip daddr @internal_nets limit rate 5/second log prefix \"FW-BLOCK-LAN \" level info
        iifname ${ifc} ip daddr @internal_nets counter reject with icmp type admin-prohibited comment \"block-internal\""
  fi

  cat > "$FIREWALL_RULES" <<EOF
#!/usr/sbin/nft -f
# ${NAME_PREFIX} — 由 install.sh 產生，請勿手動編輯
# 只管理 inet ${NFT_TABLE} 這一張表。以下三行讓整份檔案可重複套用：
# 先確保表存在、刪掉它、再整張重建，全部在同一個交易中完成，不影響其他表。
table inet ${NFT_TABLE}
delete table inet ${NFT_TABLE}

table inet ${NFT_TABLE} {

    # 惡意 IP 黑名單，內容由 manage/sync-blocklist.sh 灌入
    set blocked_v4 {
        type ipv4_addr
        flags interval
        auto-merge
    }

    set doh_servers {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { ${DOH_SERVERS} }
    }

    set internal_nets {
        type ipv4_addr
        flags interval
        elements = { ${INTERNAL_NETS} }
    }

    # 只處理從 VPN 介面進來、要給主機本身的封包；其他封包這條鏈一律不管
    # （policy accept 只代表「這條鏈不攔」，主機上其他的鏈照樣會處理）。
    # wg-in 計數：手機連不上時用來判斷封包到底有沒有到達主機。
    chain input {
        type filter hook input priority filter - 10; policy accept;
        udp dport ${WG_PORT} counter comment "wg-in"
${host_guard}
    }

    # L2：DNS 強制導流。priority 比 kube-proxy 的 dstnat 早 10，確保先處理。
    chain prerouting {
        type nat hook prerouting priority dstnat - 10; policy accept;
${redirect}
    }

    # L3、L4 與內網限制。policy 是 accept —— 這條鏈只負責擋掉 VPN 手機的流量，
    # 其他所有封包（包含別人的容器、Pod）原封不動交給後面的鏈處理。
    chain forward {
        type filter hook forward priority filter - 10; policy accept;

        iifname ${ifc} ip daddr @blocked_v4 limit rate 5/second log prefix "FW-BLOCK-IP " level info
        iifname ${ifc} ip daddr @blocked_v4 counter reject with icmp type admin-prohibited comment "block-ip"
${encdns}
${internal}
    }

    # 讓 VPN 手機能上網
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr ${WG_SUBNET} oifname "${wan}" counter masquerade comment "masquerade"
    }
}
EOF
}

# ---------- DOCKER-USER ----------
# Docker 會把 iptables 的 FORWARD 預設改成 DROP。主機沒有 ufw 時，VPN 手機要上網的
# 轉送流量會被它擋掉（nftables 裡任何一條鏈丟棄，封包就沒了，我們的鏈放行也沒用）。
# DOCKER-USER 是 Docker 保留給使用者放自訂規則的地方，Docker 不會清掉它的內容。

docker_user_needed() {
  ufw_active && return 1
  iptables -S DOCKER-USER >/dev/null 2>&1 || return 1
  local fwd
  fwd="$(iptables -S FORWARD 2>/dev/null || true)"
  [[ "$fwd" == *"-P FORWARD DROP"* ]]
}

# 只放行「VPN → 對外網卡」與它的回程。到容器的流量（例如後端）由 Docker 自己的規則放行。
docker_user_specs() {
  local wan="$1"
  printf '%s\n' "-i ${WG_IFACE} -o ${wan}" \
                "-i ${wan} -o ${WG_IFACE} -m conntrack --ctstate RELATED,ESTABLISHED"
}

docker_user_add() {
  local wan="$1" spec
  while IFS= read -r spec; do
    # shellcheck disable=SC2086
    if ! iptables -C DOCKER-USER $spec -m comment --comment "$UFW_COMMENT" -j ACCEPT 2>/dev/null; then
      iptables -I DOCKER-USER $spec -m comment --comment "$UFW_COMMENT" -j ACCEPT
    fi
  done < <(docker_user_specs "$wan")
}

# 刪掉 DOCKER-USER 裡所有帶本專案註解的規則
docker_user_remove() {
  iptables -S DOCKER-USER >/dev/null 2>&1 || return 0
  local rule
  while IFS= read -r rule; do
    # shellcheck disable=SC2086
    iptables ${rule/-A /-D } 2>/dev/null || true
  done < <(iptables -S DOCKER-USER 2>/dev/null | grep -F -- "--comment ${UFW_COMMENT}" || true)
}

docker_user_present() {
  [[ "$(iptables -S DOCKER-USER 2>/dev/null || true)" == *"--comment ${UFW_COMMENT}"* ]]
}

# ---------- systemd 服務 ----------
# 開機時由 lib/firewall-service.sh 載入 nftables 表、還原黑名單、補回 DOCKER-USER 規則。
# 排在 docker.service 之後：DOCKER-USER 鏈要等 Docker 啟動才會存在。
firewall_write_unit() {
  local wan="$1"
  cat > "/etc/systemd/system/${SVC_FIREWALL}" <<EOF
[Unit]
Description=${NAME_PREFIX}: firewall (nftables table inet ${NFT_TABLE})
After=network-pre.target nftables.service docker.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${PROJECT_DIR}/lib/firewall-service.sh start ${wan}
ExecStop=${PROJECT_DIR}/lib/firewall-service.sh stop

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

# ---------- ufw ----------
# ufw 要新增的規則，一行一條（不含 comment）
ufw_rule_specs() {
  local wan="$1" addr port
  cat <<EOF
allow ${WG_PORT}/udp
allow in on ${WG_IFACE} to any port 53 proto udp
allow in on ${WG_IFACE} to any port 53 proto tcp
allow in on ${WG_IFACE} to any port ${ADGUARD_WEB_PORT} proto tcp
route allow in on ${WG_IFACE} out on ${wan}
EOF
  # 白名單裡直接跑在主機上的服務（不是 Docker 發佈的）也要讓 ufw 放行
  while read -r addr port; do
    [[ -z "$addr" ]] && continue
    echo "allow in on ${WG_IFACE} to ${addr} port ${port} proto tcp"
  done < <(allow_internal_list)
}

ufw_add_rules() {
  local wan="$1"
  # 先移除上次記錄的規則（例如換了對外網卡），再依目前狀態新增
  ufw_remove_rules
  local spec
  : > "$UFW_APPLIED"
  while IFS= read -r spec; do
    [[ -z "$spec" ]] && continue
    # shellcheck disable=SC2086
    ufw $spec comment "$UFW_COMMENT" >/dev/null
    echo "$spec" >> "$UFW_APPLIED"
    ok "  ufw ${spec}"
  done < <(ufw_rule_specs "$wan")
}

# 只刪除自己加過的規則
#   1. 依 UFW_APPLIED 的紀錄逐條刪除
#   2. 再掃一次，刪掉所有帶本專案註解的規則（防止紀錄遺漏，例如舊版留下的）
ufw_remove_rules() {
  command -v ufw >/dev/null 2>&1 || return 0
  local spec
  if [[ -s "$UFW_APPLIED" ]]; then
    while IFS= read -r spec; do
      [[ -z "$spec" ]] && continue
      # 轉送規則的刪除語法是 `ufw route delete allow ...`，不是 `ufw delete route allow ...`
      # shellcheck disable=SC2086
      if [[ "$spec" == route\ * ]]; then
        if ufw route delete ${spec#route } >/dev/null 2>&1; then ok "  已刪除 ufw ${spec}"
        else warn "  刪除失敗：ufw ${spec}"; fi
      else
        if ufw delete $spec >/dev/null 2>&1; then ok "  已刪除 ufw ${spec}"
        else warn "  刪除失敗：ufw ${spec}"; fi
      fi
    done < "$UFW_APPLIED"
  fi
  # 檔案存在才清空：--purge 之後 runtime/ 已被刪除，重複執行移除時不能因此失敗
  if [[ -f "$UFW_APPLIED" ]]; then
    : > "$UFW_APPLIED"
  fi

  # 依註解掃除。從編號最大的開始刪，刪除後前面的編號才不會位移。
  local nums n
  nums="$(ufw status numbered 2>/dev/null \
          | awk -v c="# ${UFW_COMMENT}" 'index($0, c) { if (match($0, /^\[ *[0-9]+\]/)) { s = substr($0, RSTART + 1, RLENGTH - 2); gsub(/ /, "", s); print s } }' \
          | sort -rn || true)"
  for n in $nums; do
    ufw --force delete "$n" >/dev/null 2>&1 && ok "  已刪除殘留的 ufw 規則 #${n}" \
      || warn "  刪除殘留的 ufw 規則 #${n} 失敗"
  done
}

# ---------- 安裝 / 移除 ----------
firewall_install() {
  local wan
  wan="$(detect_wan)"
  info "對外網卡：${wan}"

  firewall_render "$wan"
  nft -c -f "$FIREWALL_RULES" || die "nftables 規則語法錯誤，未套用任何變更"
  ok "nftables 規則語法檢查通過"

  firewall_write_unit "$wan"
  systemctl enable "$SVC_FIREWALL" >/dev/null 2>&1
  systemctl restart "$SVC_FIREWALL"
  ok "nftables 表 inet ${NFT_TABLE} 已載入（${SVC_FIREWALL}）"

  if [[ "${BLOCK_INTERNAL:-yes}" == "yes" ]]; then
    local list
    list="$(allow_internal_list | awk '{printf "%s:%s ", $1, $2}')"
    ok "VPN 手機只能連外網${list:+；例外放行：${list}}"
  else
    warn "BLOCK_INTERNAL=no：VPN 手機可以透過主機連到區網與內部服務"
  fi

  if ufw_active; then
    ufw_add_rules "$wan"
  elif docker_user_present; then
    ok "主機沒有 ufw；已在 Docker 的 DOCKER-USER 鏈放行 VPN 對外流量（帶「${UFW_COMMENT}」註解）"
  else
    local fwd
    fwd="$(iptables -S FORWARD 2>/dev/null || true)"
    if [[ "$fwd" == *"-P FORWARD DROP"* ]]; then
      warn "主機的 iptables FORWARD 預設是 DROP，而且沒有 ufw 也沒有 DOCKER-USER 鏈，"
      warn "VPN 手機將無法上網。請確認是哪個程式設定了 DROP，再決定在哪裡放行 ${WG_IFACE} 的轉送。"
    else
      info "主機沒有 ufw，轉送預設允許，不需要額外的放行規則"
    fi
  fi
}

firewall_remove() {
  if [[ -f "/etc/systemd/system/${SVC_FIREWALL}" ]]; then
    systemctl disable --now "$SVC_FIREWALL" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${SVC_FIREWALL}"
    systemctl daemon-reload
    ok "已移除 ${SVC_FIREWALL}"
  fi
  if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE"
    ok "已刪除 nftables 表 inet ${NFT_TABLE}"
  fi
  if docker_user_present; then
    docker_user_remove
    ok "已刪除 DOCKER-USER 裡帶「${UFW_COMMENT}」註解的規則"
  fi
  ufw_remove_rules
}
