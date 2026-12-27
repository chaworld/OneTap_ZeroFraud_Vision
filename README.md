# OneTap ZeroFraud Vision｜一指視界

多 AI 代理人架構與雲邊協同的防詐系統。手機端先在地端讀圖、遮蔽個資、比對 165 黑名單並用地端模型判斷；需要時只把遮蔽後的文字送雲端多代理人判讀；另可用 WireGuard VPN + DNS 過濾在整支手機擋下詐騙網站。

A multi-agent, edge-cloud anti-fraud system for Android. The phone reads the image on device, masks personal data, checks it against Taiwan's 165 scam blacklist and judges it with a local model. Only the masked text goes to the cloud agents when needed. An optional WireGuard VPN with DNS filtering blocks scam sites across the whole phone.

```
┌──────────────┐  遮蔽後文字 / 網址（X-API-Key）   ┌──────────────────┐
│ android/     │ ─────────────────────────────────► │ backend/         │
│ 一指視界 App │ ◄── 風險報告 ───────────────────── │ 雲端判讀 API      │
│              │                                    │ (Google ADK)     │
│              │  /v1/vpn/register（只送公鑰）      └────────┬─────────┘
│              │ ───────────────────────────────────────────►│ Unix socket
│              │                                    ┌────────▼─────────┐
│              │ ══ WireGuard（全通道）════════════► │ vpn-dns/         │
└──────────────┘                                    │ WireGuard +      │
                                                    │ AdGuard Home DNS │
                                                    └──────────────────┘
```

| 資料夾 | 內容 | 說明 |
|---|---|---|
| [`android/`](android/README.md) | Android App（Kotlin、Jetpack Compose） | 地端 OCR / QR、個資遮蔽、165 黑名單、地端 LLM、DNS 主動防禦、VPN 防護 |
| [`backend/`](backend/README.md) | 雲端判讀 API（Python、FastAPI、Google ADK） | 多代理人判讀、165 / Web Risk / VirusTotal / WHOIS 查證、VPN 裝置註冊 |
| [`backend/deploy/allinone/`](backend/deploy/allinone/README.md) | Docker Compose 一鍵版 | 後端 + VPN + DNS 過濾包成一份 compose |
| [`vpn-dns/`](vpn-dns/README.md) | Linux 主機安裝版 VPN + DNS 過濾 | WireGuard、AdGuard Home、nftables、App 裝置註冊服務（systemd） |

## 快速開始

### 1. 後端

```bash
cd backend
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env          # 填入模型與查證服務的金鑰、SCAM_API_KEYS
.venv/bin/python -m scam_agent.api
```

或用 Docker 一次起後端 + VPN + DNS：

```bash
cd backend/deploy/allinone
cp .env.example .env          # 填 WG_ENDPOINT、SCAM_API_KEYS、ADGUARD_ADMIN_PASSWORD 等
docker compose up -d --build
```

### 2. VPN + DNS（Linux 主機版，不用 Docker 時）

```bash
cd vpn-dns
sudo ./install.sh             # 第一次會從 config/vpn.env.example 建立 config/vpn.env
sudo ./check/status.sh
```

### 3. Android App

```powershell
cd android
.\gradlew.bat assembleDebug -PcloudBaseUrl=https://api.example.com
```

後端網址也可以寫在 `android/gradle.properties` 的 `cloudBaseUrl`，或在 App「設定 → 後端設定」輸入；API 金鑰只在 App 設定頁輸入，不會編進 APK。

## 設定檔與機密

所有機密都不進版控，只提供範例檔：

| 範例檔 | 複製成 |
|---|---|
| `backend/.env.example` | `backend/.env` |
| `backend/deploy/allinone/.env.example` | `backend/deploy/allinone/.env` |
| `vpn-dns/config/vpn.env.example` | `vpn-dns/config/vpn.env`（安裝時自動複製） |

文件與範例中的位址一律使用文件保留網段（`192.0.2.0/24`、`203.0.113.0/24`）或 `example.com`，請換成自己的環境。

## 授權

本專案以 [MIT License](LICENSE) 授權。第三方素材（Noto Sans TC 字型、165 政府開放資料、AdGuard Home）各依其授權，見 [NOTICE](NOTICE)。
