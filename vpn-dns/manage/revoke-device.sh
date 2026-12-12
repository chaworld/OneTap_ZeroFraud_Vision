#!/usr/bin/env bash
# =============================================================
#  撤銷一台 App 註冊的裝置（立即斷線，之後要重新註冊才能連）
#  用法：sudo ./manage/revoke-device.sh <裝置 ID>
#  裝置 ID 用 manage/list-devices.sh 查
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
source "${PROJECT_DIR}/lib/enroll.sh"
need_root

ID="${1:-}"
[[ "$ID" =~ ^[A-Za-z0-9_-]{8,64}$ ]] || die "用法：sudo $0 <裝置 ID>（用 manage/list-devices.sh 查）"
[[ -S "$ENROLL_SOCKET" ]] || die "App 裝置註冊服務沒有在執行（${SVC_ENROLL}）"

out="$(enroll_call DELETE "/devices/${ID}")"
case "${out##*$'\n'}" in
  204) ok "已撤銷 ${ID}" ;;
  404) die "找不到裝置 ${ID}" ;;
  *)   die "撤銷失敗：${out%$'\n'*}" ;;
esac
