# OneTap ZeroFraud Vision — VPN

手機連上 WireGuard VPN 後，所有流量經過伺服器的多層過濾，阻擋惡意與詐騙網站。
對應系統架構圖左上角的「VPN 主動防禦設施」，與 `OneTap_ZeroFraud_Vision_backend` 是同一個系統的兩部分。

```
手機 ──WireGuard──▶ 伺服器 ──┬─ AdGuard Home   L1 網域黑名單
                             ├─ nftables       L2 強制 DNS 導流（防止改 DNS 繞過）
                             ├─ nftables       L3 封鎖 DoT / DoH（防止加密 DNS 繞過）
                             ├─ nftables       L4 惡意 IP 黑名單
                             └─ 網際網路
```

## 可以裝在共用主機上

設計成可以和 Docker、Kubernetes、ufw 共存，不影響主機上的其他人：

- 防火牆只建立、刪除自己的 nftables 表 `inet zerofraud_vpn`，**絕不 `flush ruleset`**，不碰 Docker、kube-proxy、ufw 的規則
- 每條規則都限定在 VPN 介面或 VPN 網段，別人的封包不會符合
- AdGuard 只監聽 VPN 內網位址 `10.66.66.1`，不動 systemd-resolved
- 不寫 `/etc/nftables.conf`、不啟用 `nftables.service`
- 所有建立的東西名稱都帶 `zerofraud-vpn` 前綴，`uninstall.sh` 只刪這些
- 用 `check/snapshot.sh` 比對安裝前後的主機狀態，證明沒有改到別人的東西

## 安裝

需求：Ubuntu 22.04 / 24.04、KVM 或實體機（OpenVZ / LXC 載入不了 WireGuard 模組）、手機連得到 UDP 51820。

```bash
sudo ./check/snapshot.sh save before     # 建議：先拍一張主機狀態快照
sudo ./install.sh
```

第一次執行會停在 AdGuard 初始精靈，畫面會告訴你怎麼用 SSH 通道開精靈。做完精靈後：

```bash
sudo ./manage/set-adguard-auth.sh        # 互動輸入帳密，不會留在 shell 歷史紀錄
sudo ./install.sh                        # 再跑一次，接續完成
sudo ./check/snapshot.sh save after
sudo ./check/snapshot.sh diff before after
```

`diff` 的「其他變更」必須是空的。

## 日常使用

| 指令 | 用途 |
|---|---|
| `sudo ./manage/add-client.sh iphone` | 新增一支手機，印出 QR code |
| `sudo ./manage/sync-blocklist.sh` | 更新威脅情資（每天也會自動跑） |
| `sudo ./manage/rehome.sh` | 主機換 IP 或換網卡後，更新所有手機設定檔 |
| `sudo ./manage/set-adguard-auth.sh` | 儲存 AdGuard 管理帳密 |
| `sudo ./check/status.sh` | 狀態總覽，demo 可直接投影 |
| `sudo ./check/snapshot.sh save/diff` | 主機狀態快照與比對 |
| `sudo ./uninstall.sh [--purge]` | 移除；`--purge` 連金鑰與資料一起刪 |

AdGuard 儀表板只在 VPN 內網開放：連上 VPN 後開 `http://10.66.66.1:3000`，
或從筆電開 SSH 通道 `ssh -L 13000:10.66.66.1:3000 <帳號>@<主機>`，再開 `http://localhost:13000`。
筆電端用 13000 是因為 Windows 常把 3000 附近的埠保留給 Hyper-V / WSL，SSH 會無法建立通道。

## 黑白名單

編輯 `config/blocklist.txt` 後執行 `manage/sync-blocklist.sh`：

| 寫法 | 意思 |
|---|---|
| `\|\|example.com^` | 封鎖網域及所有子網域 |
| `@@\|\|safe.example.com^` | 白名單，優先於封鎖規則 |

> `config/blocklist.txt` 是唯一的真相來源。同步時用的 API 會整份覆寫，
> 在 AdGuard 網頁上手動加的自訂規則下次同步就會被蓋掉。

## 檔案結構

```
install.sh              安裝（可重複執行）
uninstall.sh            移除
manage/                 日常管理
  add-client.sh           新增手機
  sync-blocklist.sh       同步威脅情資
  rehome.sh               換網路後重新設定
  set-adguard-auth.sh     儲存 AdGuard 帳密
check/                  檢查
  status.sh               狀態總覽
  snapshot.sh             主機狀態快照與比對
lib/                    內部實作，不直接執行
config/
  vpn.env.example         設定範例（第一次執行時自動複製成 vpn.env，vpn.env 不進版控）
  blocklist.txt           自訂黑白名單
docs/                   文件
```

安裝後產生（不進版控）：`runtime/`（AdGuard 程式與資料、防火牆規則、黑名單快取）、`snapshots/`、`config/vpn.env`、`config/adguard.auth`。
WireGuard 金鑰與手機設定檔放在 `/etc/wireguard/wg-zerofraud/`，只有 root 能讀。

## 設計取捨

**不做 SSL Bump（HTTPS 解密）**：手機不用裝自簽憑證、不會弄壞有 cert pinning 的 App（銀行、Line）。
代價是只能以「網域」為單位封鎖，看不到完整網址路徑。

## 情資來源

網域：AdGuard DNS filter、URLhaus、Phishing Army、OISD Small
IP：Feodo Tracker、Spamhaus DROP
