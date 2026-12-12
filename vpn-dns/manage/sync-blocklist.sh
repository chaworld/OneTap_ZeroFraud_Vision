#!/usr/bin/env bash
# =============================================================
#  同步威脅情資
#    惡意 IP  → nftables 集合 inet <表>/blocked_v4（IP 層攔截）
#    網域清單 → AdGuard Home 訂閱 + config/blocklist.txt 自訂規則（DNS 層攔截）
#
#  可重複執行。每天由排程自動執行一次。
#  用法：sudo ./manage/sync-blocklist.sh
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
need_root

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ---------- 惡意 IP → nftables ----------
IP_SOURCES=(
  "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
  "https://www.spamhaus.org/drop/drop.txt"
)

if ! nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
  warn "找不到 nftables 表 inet ${NFT_TABLE}，跳過 IP 黑名單（請先執行 install.sh）"
else
  info "抓取惡意 IP 情資"
  : > "${TMP}/ips.raw"
  for url in "${IP_SOURCES[@]}"; do
    if curl -fsSL --max-time 30 --retry 2 "$url" >> "${TMP}/ips.raw" 2>/dev/null; then
      ok "  ${url}"
    else
      warn "  抓取失敗，跳過：${url}"
    fi
  done

  # 只留合法的公網 IPv4 / CIDR，排除私有與保留網段
  grep -oE '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' "${TMP}/ips.raw" \
    | grep -vE '^(0\.|127\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.|22[4-9]\.|2[3-5][0-9]\.)' \
    | sort -u > "${TMP}/ips.clean" || true

  n="$(wc -l < "${TMP}/ips.clean")"
  if [[ "$n" -gt 0 ]]; then
    split -l 500 "${TMP}/ips.clean" "${TMP}/chunk_"
    {
      echo "flush set inet ${NFT_TABLE} blocked_v4"
      for c in "${TMP}"/chunk_*; do
        echo "add element inet ${NFT_TABLE} blocked_v4 { $(paste -sd, "$c") }"
      done
    } > "${TMP}/blocklist.nft"

    if nft -f "${TMP}/blocklist.nft" 2>"${TMP}/nft.err"; then
      install -m 600 "${TMP}/blocklist.nft" "$BLOCKLIST_CACHE"
      ok "惡意 IP 黑名單已更新（${n} 筆）"
    else
      warn "nftables 載入失敗："
      sed 's/^/    /' "${TMP}/nft.err" >&2
    fi
  else
    warn "沒有抓到任何 IP，保留原有黑名單"
  fi
fi

# ---------- 網域 → AdGuard Home ----------
if ! load_adguard_auth; then
  warn "尚未設定 AdGuard 帳密（config/adguard.auth），跳過網域清單同步"
  exit 0
fi
if ! ag_get status >/dev/null 2>&1; then
  warn "連不上 AdGuard API（${ADGUARD_URL}）或帳密錯誤，跳過網域清單同步"
  exit 0
fi

# 名稱|網址
DOMAIN_FEEDS=(
  "AdGuard DNS filter|https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
  # URLhaus 原本的 hostfile 下載網址已停用（2026-10 起回 HTTP 410 Gone），
  # 改用 AdGuard 清單庫維護的 URLhaus 鏡像
  "URLhaus Malicious URL|https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt"
  "Phishing Army Extended|https://phishing.army/download/phishing_army_blocklist_extended.txt"
  "OISD Small|https://small.oisd.nl/"
)

info "訂閱網域黑名單"
existing="$(ag_get filtering/status || echo '{}')"
for feed in "${DOMAIN_FEEDS[@]}"; do
  name="${feed%%|*}"
  url="${feed##*|}"
  if grep -qF "$url" <<<"$existing"; then
    echo "      已訂閱：${name}"
    continue
  fi
  payload="$(python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"url":sys.argv[2],"whitelist":False}))' "$name" "$url")"
  if ag_post filtering/add_url "$payload" >/dev/null 2>&1; then
    ok "  已加入：${name}"
  else
    warn "  加入失敗：${name}"
  fi
done

# 自訂規則。注意 set_rules 是整份覆寫：config/blocklist.txt 是唯一的真相來源，
# 在網頁上手動加的自訂規則下次同步時會被蓋掉。
if [[ -f "$CUSTOM_RULES" ]]; then
  rules_json="$(python3 - "$CUSTOM_RULES" <<'PY'
import json, sys
rules = [l.strip() for l in open(sys.argv[1], encoding="utf-8")
         if l.strip() and not l.lstrip().startswith("#")]
print(json.dumps({"rules": rules}))
PY
)"
  if ag_post filtering/set_rules "$rules_json" >/dev/null 2>&1; then
    ok "自訂規則已推送（$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])["rules"]))' "$rules_json") 條）"
  else
    warn "自訂規則推送失敗"
  fi
fi

ag_post filtering/refresh '{"whitelist":false}' >/dev/null 2>&1 \
  && ok "已要求 AdGuard 重新整理所有清單" \
  || warn "重新整理失敗"
