#!/usr/bin/env bash
# =============================================================
#  主機狀態快照：用來證明安裝／移除沒有影響到其他人
#
#  用法：
#    sudo ./check/snapshot.sh save before        安裝前
#    sudo ./install.sh
#    sudo ./check/snapshot.sh save after         安裝後
#    sudo ./check/snapshot.sh diff before after  比對
#
#  比對結果分成三組：
#    本專案的變更 —— 名稱帶本專案前綴、VPN 介面、VPN 網段等，預期中
#    背景變動     —— Kubernetes、Docker 等控制器隨著自己的工作負載自動改寫的規則與容器
#                   （例如 Pod 建立、刪除時 kube-proxy／kube-router 重寫規則鏈）。
#                   本專案不會建立或刪除 Pod／容器，這些變動跟安裝無關，但仍全部列出供檢查。
#    其他變更     —— 必須是空的。只要有任何一行，就代表動到了不屬於本專案的東西
#
#  在 Pod 變動頻繁的 k8s 節點上，可以先做一次「對照比對」量測背景變動的程度：
#    save base1 → 等幾分鐘、不做任何事 → save base2 → diff base1 base2
#
#  快照存在 snapshots/（不在 runtime/ 底下，所以 uninstall --purge 不會刪掉）
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
need_root

SNAP_DIR="${PROJECT_DIR}/snapshots"

# 每一行都加上區塊標籤，diff 出來的每一行就能自己說明是哪一類
section() { sed "s/^/[$1] /"; }

# Kubernetes 的規則鏈名稱帶有依 Pod／Service 身分算出的 16 字元雜湊，
# Pod 重建就會換名字，但內容不變。把雜湊換成固定符號，避免假差異。
normalize_hashes() {
  sed -E -e 's/(KUBE-[A-Z0-9-]*-)[A-Z0-9]{16}\b/\1<雜湊>/g' \
         -e 's/(CNI-(DN-)?)[0-9a-f]{20,}\b/\1<雜湊>/g'
}

# 監聽埠：附上程式名稱。程式自己挑的動態埠（32768–60999）每次啟動都不同，
# 換成固定符號，只比對「哪個程式在哪個位址監聽」。
# 沒有程式名稱的是核心 socket（WireGuard、VXLAN 等），埠號是設定好的固定值，保留原數字
# —— 例如本專案的 WireGuard 51820 就落在動態範圍內，若也被換掉就認不出是我們的了。
dump_listeners() {
  ss -Hlntup | awk '{
    addr = $5; n = split(addr, a, ":"); port = a[n]
    host = substr(addr, 1, length(addr) - length(port) - 1)
    proc = "-"
    if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
    if (proc != "-" && port + 0 >= 32768 && port + 0 <= 60999) port = "<動態埠>"
    print $1, host ":" port, proc
  }' | sort -u
}

# nftables：逐張表、逐條鏈列出，每條規則前面標上「表 / 鏈」，
# 這樣才能判斷一條規則屬於誰。跳過本專案自己的表；-s 省略計數器。
dump_nftables() {
  nft list tables 2>/dev/null | while read -r _ fam tbl; do
    [[ "$fam $tbl" == "inet ${NFT_TABLE}" ]] && continue
    nft -s list table "$fam" "$tbl" 2>/dev/null | awk -v t="$fam $tbl" '
      /^table /                                 { next }
      /^[ \t]*(chain|set|map|flowtable) [^ ]+ \{/ { c = $2; print t " / " c " | (" $1 ")"; next }
      /^[ \t]*\}[ \t]*$/                        { next }
      /^[ \t]*$/                                { next }
      /^[ \t]*#/                                { next }
      { sub(/^[ \t]+/, ""); print t " / " c " | " $0 }'
  done | normalize_hashes
}

save() {
  local name="$1" out
  [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || die "快照名稱只能用英數字、底線、減號"
  mkdir -p "$SNAP_DIR"
  out="${SNAP_DIR}/${name}.txt"

  # 快照要記錄「當下有什麼」，某一項不存在（例如安裝前還沒有 /etc/wireguard）
  # 是正常結果而不是錯誤，所以這裡關掉 set -e 與 pipefail
  set +e +o pipefail
  {
    dump_nftables | section nftables

    if command -v ufw >/dev/null 2>&1; then
      ufw status verbose 2>/dev/null | section ufw
    fi

    dump_listeners | section 監聽埠
    # 只記 IPv4：IPv6 的臨時位址會定期輪替，容器的 veth 只有 IPv6 link-local
    ip -br -4 addr | awk '{print $1, $3}' | sort | section 網路介面
    ip -4 route show table main | sort | section 路由
    sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding 2>/dev/null | section sysctl
    { readlink -f /etc/resolv.conf; grep '^nameserver' /etc/resolv.conf; } | section DNS

    if command -v docker >/dev/null 2>&1; then
      docker ps -a --format '{{.Names}} {{.State}} {{.Ports}}' 2>/dev/null | sort | section Docker
    fi
    if command -v kubectl >/dev/null 2>&1; then
      timeout 15 kubectl get pods -A --no-headers \
        -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,PHASE:.status.phase 2>/dev/null \
        | sort | section k8s
    fi

    # 比對「已啟用」而不是「執行中」：packagekit、登入工作階段這類服務
    # 會依需求自己啟動、停止，比對執行中的服務會一直出現假差異
    systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null \
      | awk '{print $1}' | sort | section 已啟用服務
    systemctl list-unit-files --type=timer --state=enabled --no-legend 2>/dev/null \
      | awk '{print $1}' | sort | section 排程
    ls -1 /etc/systemd/system 2>/dev/null | section systemd設定
    ls -1A /etc/wireguard 2>/dev/null | section wireguard設定
    dpkg-query -W -f='${Package}\n' 2>/dev/null | sort | section 套件
  } > "$out"
  set -e -o pipefail

  ok "快照已存：${out}（$(wc -l < "$out") 行）"
}

print_group() {
  local title="$1" body="$2"
  echo "── ${title} ──"
  if [[ -n "$body" ]]; then sed 's/^/  /' <<<"$body"; else echo "  （無）"; fi
  echo
}

diff_snapshots() {
  local a="${SNAP_DIR}/$1.txt" b="${SNAP_DIR}/$2.txt"
  [[ -f "$a" ]] || die "找不到快照：$a"
  [[ -f "$b" ]] || die "找不到快照：$b"

  # 本專案的變更。AdGuard 管理埠：install.sh 開始前會確認這個埠沒被別人佔用，
  # 所以安裝後出現在這個埠的監聽一定是我們的（精靈模式時會監聽所有介面）。
  local ours
  ours="${NAME_PREFIX}|${NFT_TABLE}|${WG_IFACE}|$(wg_prefix | sed 's/\./\\./g')\.|${WG_PORT}|AdGuardHome|wireguard-tools|qrencode|wg-quick@"
  ours+="|^[<>] \[監聽埠\] [a-z]+ [^ ]*:${ADGUARD_WEB_PORT} "
  # 安裝時 apt 實際裝上的套件（含相依），由 install.sh 記錄
  if [[ -s "$INSTALLED_PKGS" ]]; then
    ours+="|^[<>] \[套件\] ($(paste -sd'|' "$INSTALLED_PKGS"))$"
  fi

  # 背景變動：屬於 Kubernetes／Docker／CNI 控制器的規則鏈，或引用到它們的規則；
  # Pod、容器清單；這些控制器的監聽埠；容器的 veth 網卡
  local bg='^[<>] \[(k8s|Docker)\]'
  bg+='|^[<>] \[nftables\] [^|]*/ (KUBE-|FLANNEL|CNI-|cali-|CILIUM|DOCKER)'
  bg+='|^[<>] \[nftables\] .*\| .*(KUBE-|FLANNEL|CNI-|cali-|CILIUM|DOCKER|docker0|br-[0-9a-f]{12}|cni0|flannel\.)'
  bg+='|^[<>] \[監聽埠\] .* (k3s[^ ]*|containerd[^ ]*|kubelet|kube-proxy|dockerd|docker-proxy)$'
  bg+='|^[<>] \[網路介面\] veth'

  # 先排序再比對：只看「哪些行多了、哪些行少了」。
  # 控制器重排自己規則的順序不算修改內容；本專案也沒有能力去重排別人的規則。
  local changes mine bgs others
  changes="$(diff <(sort "$a") <(sort "$b") | grep -E '^[<>] ' \
             | grep -vE '^[<>] \[[^]]*\] *$' || true)"
  mine="$(grep -E "$ours" <<<"$changes" || true)"
  bgs="$(grep -vE "$ours" <<<"$changes" | grep -E "$bg" || true)"
  others="$(grep -vE "$ours" <<<"$changes" | grep -vE "$bg" | grep -v '^$' || true)"

  echo
  echo "  比對：$1 → $2　（< 只在 $1，> 只在 $2）"
  echo
  print_group "本專案的變更（預期中）" "$mine"
  if [[ -n "$bgs" ]]; then
    print_group "背景變動：Kubernetes／Docker 自己產生的（$(wc -l <<<"$bgs") 行，請過目）" "$bgs"
  else
    print_group "背景變動：Kubernetes／Docker 自己產生的" ""
  fi
  print_group "其他變更（必須是空的）" "$others"

  if [[ -n "$others" ]]; then
    warn "有 $(wc -l <<<"$others") 行不屬於本專案、也不是背景變動的差異，請逐行確認"
    return 1
  fi
  ok "沒有動到本專案以外的任何設定"
}

case "${1:-}" in
  save) [[ -n "${2:-}" ]] || die "用法：sudo $0 save <名稱>"; save "$2" ;;
  diff) [[ -n "${2:-}" && -n "${3:-}" ]] || die "用法：sudo $0 diff <名稱A> <名稱B>"; diff_snapshots "$2" "$3" ;;
  *)    die "用法：sudo $0 save <名稱> | diff <名稱A> <名稱B>" ;;
esac
