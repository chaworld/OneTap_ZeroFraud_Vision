#!/usr/bin/env bash
# =============================================================
#  儲存 AdGuard 管理帳密（給 sync-blocklist.sh、status.sh 呼叫 API 用）
#  用法：sudo ./manage/set-adguard-auth.sh
#
#  用互動方式輸入，密碼不會出現在畫面上，也不會留在 shell 歷史紀錄裡
#  （共用帳號的 .zsh_history 大家都看得到）。存檔前會先驗證帳密正確。
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
need_root

[[ -t 0 ]] || die "請在終端機直接執行（需要互動輸入）"

read -rp  "AdGuard 帳號：" u
read -rsp "AdGuard 密碼：" p
echo

code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -u "${u}:${p}" "${ADGUARD_URL}/control/status" || true)"
case "$code" in
  200) ;;
  302) die "AdGuard 的初始精靈還沒完成（它還在把請求導向安裝頁面）。請先在瀏覽器完成精靈，再執行這支" ;;
  401|403) die "帳號或密碼錯誤" ;;
  000) die "連不上 ${ADGUARD_URL}，AdGuard 是否已啟動？" ;;
  *)   die "AdGuard 回應異常（HTTP ${code}）" ;;
esac

# 用 %q 跳脫，密碼裡就算有 $ ` " 等字元，日後 source 這個檔時也不會被當成指令執行
(
  umask 077
  printf 'ADGUARD_USER=%q\nADGUARD_PASS=%q\n' "$u" "$p" > "$AUTH_FILE"
)
ok "帳密驗證成功，已存到 ${AUTH_FILE}（只有 root 能讀）"
