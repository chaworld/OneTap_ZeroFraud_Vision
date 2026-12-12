#!/usr/bin/env bash
# =============================================================
#  列出 App 註冊的 VPN 裝置
#  用法：sudo ./manage/list-devices.sh
# =============================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
source "${PROJECT_DIR}/lib/enroll.sh"
need_root

[[ -S "$ENROLL_SOCKET" ]] || die "App 裝置註冊服務沒有在執行（${SVC_ENROLL}）"
out="$(enroll_call GET /devices)"
code="${out##*$'\n'}"
[[ "$code" == "200" ]] || die "服務回應 HTTP ${code}"

printf '%s' "${out%$'\n'*}" | python3 -c '
import json, sys, time
devices = json.load(sys.stdin)
if not devices:
    print("  （目前沒有 App 註冊的裝置）"); sys.exit()
now = time.time()
print("  %-40s %-16s %s" % ("裝置 ID", "VPN 位址", "最後連線"))
for d in devices:
    hs = d["latestHandshake"]
    seen = "從未" if hs == 0 else "%d 分鐘前" % ((now - hs) // 60)
    print("  %-40s %-16s %s" % (d["deviceId"], d["address"], seen))
print(f"\n  共 {len(devices)} 台")
'
