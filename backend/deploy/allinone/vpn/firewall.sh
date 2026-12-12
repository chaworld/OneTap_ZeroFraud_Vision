#!/bin/bash
# nftables 防火牆：只在這個容器自己的 network namespace 裡生效，不會碰到宿主機。
# source common.sh 之後使用。
#
# 與主機版（lib/firewall.sh）的差異（修掉三個已知缺口）：
#   1. 轉發限制目的地：VPN 用戶只能連公網。RFC1918、100.64/10、169.254/16、loopback、
#      multicast/保留網段一律拒絕。例外只有：容器內 VPN 子網的 DNS，以及判讀 API。
#   2. AdGuard 管理頁（3000）不對 VPN 用戶開放：input 鏈對 wg 介面只放行 DNS 與 ping。
#      管理頁只透過 compose 發佈到宿主機的 127.0.0.1。
#   3. 惡意 IP 黑名單、強制 DNS 導流、封鎖 DoT/DoH 維持原樣。

DOH_SERVERS='1.1.1.1, 1.0.0.1, 1.1.1.2, 1.0.0.2, 1.1.1.3, 1.0.0.3,
            8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112,
            94.140.14.14, 94.140.15.15, 208.67.222.222, 208.67.220.220,
            45.90.28.0/24, 45.90.30.0/24, 194.242.2.0/24,
            76.76.2.0/24, 76.76.10.0/24, 104.16.248.249, 104.16.249.249'

# 非公網網段（私有、CGNAT、link-local、loopback、multicast、保留）
INTERNAL_NETS='0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
            172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3'

firewall_render() {
  local wan="$1" ifc="\"${WG_IFACE}\"" redirect="" encdns=""
  if [[ "$FORCE_DNS_REDIRECT" == "yes" ]]; then
    redirect="
        iifname ${ifc} udp dport 53 counter redirect to :53 comment \"dns-redirect-udp\"
        iifname ${ifc} tcp dport 53 counter redirect to :53 comment \"dns-redirect-tcp\""
  fi
  # log 與封鎖要拆成兩條規則：limit 是比對條件，寫在同一條會讓超速的封包漏過封鎖
  if [[ "$BLOCK_ENCRYPTED_DNS" == "yes" ]]; then
    encdns="
        iifname ${ifc} tcp dport 853 limit rate 5/second log prefix \"FW-BLOCK-DOT \" level info
        iifname ${ifc} tcp dport 853 counter reject with tcp reset comment \"block-dot-tcp\"
        iifname ${ifc} udp dport 853 counter drop comment \"block-dot-udp\"
        iifname ${ifc} ip daddr @doh_servers tcp dport 443 limit rate 5/second log prefix \"FW-BLOCK-DOH \" level info
        iifname ${ifc} ip daddr @doh_servers tcp dport 443 counter reject with tcp reset comment \"block-doh-tcp\"
        iifname ${ifc} ip daddr @doh_servers udp dport 443 counter drop comment \"block-doh-udp\""
  fi

  cat > /run/zf-firewall.nft <<NFT
table inet ${NFT_TABLE}
delete table inet ${NFT_TABLE}

table inet ${NFT_TABLE} {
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
    # 判讀 API 容器的 IP（由 entrypoint 的背景迴圈維護）
    set api_ips {
        type ipv4_addr
    }

    # 給容器自己的封包。VPN 用戶只能用 DNS 與 ping；其餘（含 AdGuard 管理頁 3000）一律丟棄
    chain input {
        type filter hook input priority filter - 10; policy accept;
        udp dport ${WG_PORT} counter comment "wg-in"
        iifname ${ifc} ct state established,related accept
        iifname ${ifc} udp dport 53 accept
        iifname ${ifc} tcp dport 53 accept
        iifname ${ifc} icmp type echo-request accept
        iifname ${ifc} counter drop comment "block-self"
    }

    chain prerouting {
        type nat hook prerouting priority dstnat - 10; policy accept;
${redirect}
        iifname ${ifc} jump api_dnat
    }

    # 讓 VPN 用戶用「筆電IP:API_PORT」就能連到後端（App 的後端網址不用因為開 VPN 而改）。內容由 refresh_api 填
    chain api_dnat {
    }

    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname ${ifc} meta nfproto ipv6 counter drop comment "no-ipv6"
        iifname ${ifc} ip daddr @blocked_v4 limit rate 5/second log prefix "FW-BLOCK-IP " level info
        iifname ${ifc} ip daddr @blocked_v4 counter reject with icmp type admin-prohibited comment "block-ip"
${encdns}
        iifname ${ifc} ip daddr @api_ips tcp dport ${API_INTERNAL_PORT} counter accept comment "allow-api"
        iifname ${ifc} ip daddr @internal_nets limit rate 5/second log prefix "FW-BLOCK-LAN " level info
        iifname ${ifc} ip daddr @internal_nets counter reject with icmp type admin-prohibited comment "block-internal"
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr ${WG_SUBNET} oifname "${wan}" counter masquerade comment "masquerade"
    }
}
NFT
}

firewall_load() {
  local wan; wan="$(detect_wan)"
  [[ -n "$wan" ]] || die "偵測不到對外網卡"
  firewall_render "$wan"
  nft -c -f /run/zf-firewall.nft || die "nftables 規則語法錯誤"
  nft -f /run/zf-firewall.nft
  # 容器 restart 會保留 /run 的檔案，但 nft 表是全新的：清掉「上次的 API IP」，refresh_api 才會重新填
  : > /run/zf-api-ip
  ok "nftables 表 inet ${NFT_TABLE} 已載入（對外網卡 ${wan}）"
  if [[ -s "${ZF_STATE}/blocklist.nft" ]]; then
    nft -f "${ZF_STATE}/blocklist.nft" 2>/dev/null && ok "已還原上次的惡意 IP 黑名單" || warn "還原黑名單失敗，等下次同步"
  fi
}

# 判讀 API 容器的 IP 可能因容器重建而改變：定期重新解析並更新 api_ips 與 api_dnat
refresh_api() {
  local ip last="" host
  ip="$(getent hosts api 2>/dev/null | awk '{print $1; exit}')" || true
  [[ -n "$ip" ]] || return 0
  last="$(cat /run/zf-api-ip 2>/dev/null || true)"
  [[ "$ip" != "$last" ]] || return 0
  nft -f - <<NFT
flush set inet ${NFT_TABLE} api_ips
add element inet ${NFT_TABLE} api_ips { ${ip} }
flush chain inet ${NFT_TABLE} api_dnat
NFT
  host="$(endpoint_host)"
  if is_ipv4 "$host"; then
    nft add rule inet "${NFT_TABLE}" api_dnat ip daddr "$host" tcp dport "$API_PORT" counter dnat ip to "${ip}:${API_INTERNAL_PORT}" comment \"api-dnat\"
  fi
  echo "$ip" > /run/zf-api-ip
  ok "判讀 API 位址 ${ip}（VPN 用戶可連 ${host}:${API_PORT} 與 ${ip}:${API_INTERNAL_PORT}）"
}
