# 一指視界 all-in-one（Docker Compose）

把後端判讀 API、WireGuard 全通道 VPN、AdGuard Home DNS 過濾、App 裝置註冊服務、nftables 防火牆、每日威脅情資同步，包成一份 compose。可在 Windows 筆電的 Docker Desktop 或 Linux 主機上執行。

```
手機(App) ──WireGuard UDP──► [vpn 容器]  WireGuard + AdGuard Home(DNS) + 註冊服務 + nftables + 情資同步
    │                              │  Unix socket（named volume）
    └─ http://<筆電IP>:8080 ─────► [api 容器]  判讀 API（/v1/analyze、/v1/vpn/register …）
```

## 1. 前置需求（Windows）

1. 安裝 Docker Desktop，後端用 WSL2（預設）。
2. PowerShell 執行 `wsl --version`，**WSL 版本要 >= 2.3.11**（從這版開始 WSL 核心才帶大量模組；沒有的話先 `wsl --update`）。
3. 先跑這一行確認核心有 WireGuard、TUN 與 nftables（成功會印出 `WG_NFT_OK`）：

   ```
   docker run --rm --cap-add NET_ADMIN --device /dev/net/tun alpine sh -c "apk add -q wireguard-tools nftables && ip link add wg0 type wireguard && nft add table inet t && echo WG_NFT_OK"
   ```
   沒印出 `WG_NFT_OK`：看「排解」第 2 點。
4. 需要 Git Bash（Git for Windows 內建）來跑 `rehome.sh`；其餘只用 `docker compose`。
5. **不要和 VirtualBox 同時使用。** VirtualBox 官方說明跑 VirtualBox 時要關掉 Hyper-V／Virtual Machine Platform，而 Docker Desktop（WSL2）需要它們。

## 2. 設定 `.env`

```
cd deploy/allinone
cp .env.example .env      # 然後用編輯器改 .env
```

| 變數 | 說明 |
|---|---|
| `WG_ENDPOINT` | **必填。** 手機設定檔裡的 VPN 位址：筆電在「手機所連的那個網路」上的 IP（`ipconfig` 看 Wi-Fi 的 IPv4）。可寫 `IP` 或 `IP:port` |
| `SCAM_API_KEYS` | **必填。** 後端金鑰，逗號分隔。自己產生：`openssl rand -hex 16`。沒填或還是 `CHANGE_ME…` 時後端容器會拒絕啟動。App 用 `X-API-Key` header 帶 |
| `ADGUARD_ADMIN_PASSWORD` | **必填。** AdGuard 管理員（帳號 `admin`）密碼，**只在第一次啟動時**用來建立帳號（由 AdGuard 自己雜湊，不會寫進 repo） |
| `GOOGLE_API_KEY`、`WEB_RISK_API_KEY`、`VIRUSTOTAL_API_KEY`、`WHOIS_API_KEY`、`SCAM_MODEL_DEFAULT` | 後端用的第三方金鑰與預設模型。空白＝該功能不啟用 |
| `API_PORT`（8080）、`WG_PORT`（51820/udp）、`WG_SUBNET`（10.66.66.0/24，必須是 /24）、`WG_MTU`、`MAX_DEVICES`（50）、`ADGUARD_ADMIN_PORT`（3000）、`WG_MODE`、`ADGUARD_UPSTREAM_DNS`、`SYNC_INTERVAL_HOURS` | 全部可調，見 `.env.example` 註解。Windows 若 3000 被保留，`ADGUARD_ADMIN_PORT` 改 13000 |

不要設 `SCAM_AUTH_DISABLED`（設了就關掉驗證）。`.env` 已加進 `.gitignore`；整份 `.env` 會傳給後端容器當環境變數。

## 3. 啟動、停止

```
docker compose up -d --build           # 第一次會 build 兩個映像，約數分鐘
docker compose ps                      # api、vpn 都要是 running (healthy)
docker compose logs -f vpn             # 看 VPN 容器 log
docker compose stop                    # 停止（保留狀態）
docker compose down                    # 移除容器（volume 保留：金鑰、已註冊裝置、AdGuard 設定、後端資料）
docker compose down -v                 # 連 volume 一起刪（伺服器金鑰會換新，所有手機要重新註冊）
```

用 `-p 名稱` 可以同時有多組（記得 port 與子網不要重複）。管理指令：`docker compose exec vpn vpn-ctl status | sync | add-client <名稱> | revoke <名稱> | rehome`。

AdGuard 管理頁：筆電瀏覽器開 `http://127.0.0.1:<ADGUARD_ADMIN_PORT>`（帳號 `admin`）。**只有筆電本機連得到**，VPN 用戶與區網都連不到。自訂封鎖規則在 `vpn/blocklist.txt`，改完執行 `docker compose exec vpn vpn-ctl sync`。

## 4. Windows 防火牆

Docker Desktop 對外開放的 port 預設區網連得到，但官方文件沒有明確說明 UDP，Windows 防火牆也可能擋。用**系統管理員** PowerShell 放行（port 依 `.env`）：

```
New-NetFirewallRule -DisplayName "ZeroFraud WireGuard" -Direction Inbound -Protocol UDP -LocalPort 51820 -Action Allow
New-NetFirewallRule -DisplayName "ZeroFraud API" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
```

## 5. 手機（App）設定

1. 手機和筆電連同一個網路（Wi-Fi 若開了「用戶端隔離」會連不到筆電；改用不隔離的 Wi-Fi 或手機熱點）。
2. App 的後端網址填 `http://<筆電IP>:8080`（`API_PORT` 有改就填那個），API 金鑰填 `SCAM_API_KEYS` 的其中一把。
3. 在 App 開啟 VPN：App 在手機上產生 WireGuard 金鑰，呼叫 `/v1/vpn/register` 取得設定（Endpoint 就是 `.env` 的 `WG_ENDPOINT:WG_PORT`），私鑰不離開手機。取消則呼叫 `/v1/vpn/unregister`。
4. 開著 VPN 時 App 仍可用同一個後端網址（`筆電IP:API_PORT`）：vpn 容器會把它轉到 api 容器，這是 VPN 用戶唯一連得到的內部服務。

## 6. 換網路（筆電 IP 變了）

```
bash rehome.sh 192.0.2.23        # 新的筆電 IP
```
它會改 `.env` 的 `WG_ENDPOINT`、`docker compose up -d`（金鑰與已註冊裝置都在 volume，不會掉）、並重寫 `vpn-ctl add-client` 建立的設定檔裡的 `Endpoint`。**用 App 註冊的手機要在 App 裡重新註冊一次**（Endpoint 是註冊時回傳的；同一個裝置重新註冊會沿用原本的 VPN 位址）。

## 7. 安全設計（相對於主機版修掉的三個缺口）

| 缺口 | 容器版作法 |
|---|---|
| VPN 用戶連得到整個區網 | 轉發鏈只放行公網：RFC1918、100.64/10、169.254/16、127/8、multicast 等一律 reject；例外只有容器內 VPN 子網的 DNS（強制導回 AdGuard）與判讀 API |
| AdGuard 管理頁對所有 VPN 用戶開放 | input 鏈對 wg 介面只放行 DNS 與 ping，其餘丟棄；管理頁只發佈到宿主機 `127.0.0.1` |
| 後端沒開驗證 | 預設開驗證，沒設金鑰就不啟動 |

其他：不用 host network、不用 privileged；只給 `NET_ADMIN`、`NET_BIND_SERVICE`、`CHOWN`、`DAC_OVERRIDE`、`FOWNER`（其餘 drop）；沒有 `SYS_MODULE`（容器不需要自己載模組，核心建 wireguard 介面時自會載入）。nftables 只在 vpn 容器自己的 network namespace。也封鎖 DoT(853) 與已知 DoH、擋惡意 IP 黑名單、IPv6 一律丟棄。

## 8. 排解

1. **手機握手不了（UDP 進不來）**：檢查：Windows 防火牆（第 4 節）、`WG_ENDPOINT` 是否為手機能到達的 IP、Wi-Fi 是否隔離、Docker Desktop 是否有把 UDP port 開到區網（官方沒寫 UDP，需實測；Docker Desktop 設定可試著重啟或更新）。
2. **WireGuard 模組載入失敗**（`WG_NFT_OK` 沒印出、或 vpn log 出現「核心沒有 wireguard 模組」）：
   - `WG_MODE=auto`（預設）會自動**退回 wireguard-go**（userspace，效能較差、功能相同），vpn log 會寫明。這需要 `/dev/net/tun`（compose 已掛）。
   - 也可手動指定 `WG_MODE=userspace`；`WG_MODE=kernel` 則強制只用核心模組。
   - 若連 `/dev/net/tun` 或 nftables 都不行：`wsl --update`，確認 `wsl --version` >= 2.3.11，再 `wsl --shutdown` 重開 Docker Desktop。
3. **vpn 容器一直重啟**：`docker compose logs vpn`。常見：`WG_ENDPOINT` 或 `ADGUARD_ADMIN_PASSWORD` 沒設；改了 `WG_SUBNET` 但沒 `down -v`；port 被佔用（改 `.env` 的 port）。
4. **後端容器起不來**：`SCAM_API_KEYS` 沒填或還是 `CHANGE_ME…`。
5. **AdGuard 密碼忘了／想改 `ADGUARD_ADMIN_PASSWORD`**：只在第一次啟動生效。可在管理頁改，但之後 `vpn-ctl sync` 仍用 `.env` 的密碼呼叫 API，所以要同步改；最簡單是 `docker compose down -v` 重來。
6. **`.sh` 腳本報 `\r` 錯誤**：Git 把換行轉成 CRLF 了。本資料夾有 `.gitattributes` 強制 LF；若已 clone，執行 `git add --renormalize .` 再重新 checkout。

## 9. 已知限制

- 本資料夾在 Linux（Ubuntu、核心 6.8、原生 Docker）上實測通過；Docker Desktop 對 UDP port 的區網可達性、WSL2 核心行為未在 Windows 驗證。
- `WG_SUBNET` 必須是 /24；改子網要清舊狀態。只支援 IPv4（VPN 內 IPv6 流量一律丟棄）。
- 「`筆電IP:API_PORT` 轉到後端」只在 `WG_ENDPOINT` 是 IPv4 位址時有效（用網域名稱時，VPN 用戶只能連 api 容器的內部位址）。
- VPN 用戶對後端來說來源都是 vpn 容器（NAT），後端的限流會把所有 VPN 用戶算同一個來源；必要時調高 `SCAM_RATE_LIMIT_PER_MIN`。
- 為了讓所有 VPN 用戶不互相擠掉，AdGuard 的 ratelimit 預設關閉；封鎖時回 `0.0.0.0`。
- 威脅情資同步（惡意 IP 與網域清單）需要容器能連外；清單來源與主機版相同。
- 筆電睡眠、換網路、換 IP 時 VPN 會中斷，見第 6 節。
- 關於 VPN 專案原版（systemd 主機版，見 repo 根目錄 `vpn-dns/`）：`lib/enroll-service.py` 原樣沿用，其餘腳本改寫成容器版。
