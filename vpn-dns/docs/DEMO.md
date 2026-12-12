# Demo 驗證腳本

部署完成後，照這個順序驗證每一層防禦都真的有生效。
每一步都有「預期結果」，用來確認不是只有看起來有跑。

---

## 前置

- 手機已安裝 WireGuard App，掃過 `manage/add-client.sh` 產生的 QR code
- 電腦瀏覽器開好 AdGuard 儀表板，切到「查詢日誌」頁面。儀表板只在 VPN 內網開放：從筆電開 SSH 通道 `ssh -L 13000:10.66.66.1:3000 <帳號>@<主機>`，再開 `http://localhost:13000`

---

## 1. 隧道通不通

手機打開 WireGuard 開關，回到伺服器上執行：

```bash
sudo wg show
```

**預期**：看到你的手機那筆 peer，`latest handshake` 是幾秒前，`transfer` 有數字在跳。

若 handshake 一直空白 → 封包沒到伺服器，問題在網路層（防火牆 / port forwarding / Endpoint IP 填錯）：確認主機防火牆與路由器有放行 UDP 51820、Endpoint 是手機連得到的位址。

---

## 2. 流量真的有走隧道

手機瀏覽器開 `https://ifconfig.me`。

**預期**：顯示的 IP 是**伺服器的對外 IP**，不是手機電信商的 IP。

---

## 3. DNS 有走到 AdGuard

手機瀏覽器隨便開幾個網站，看 AdGuard 儀表板的「查詢日誌」。

**預期**：即時看到手機發出的 DNS 查詢，來源 IP 是 `10.66.66.x`。

---

## 4. 惡意網域被擋（核心 demo）

先把 `config/blocklist.txt` 裡兩個驗證用測試網域取消註解，執行 `sudo ./manage/sync-blocklist.sh`。

手機瀏覽器開：

```
http://testsafebrowsing.appspot.com
```

**預期**：連不上；AdGuard 查詢日誌那筆是紅色「已封鎖」。

也可以直接在伺服器上用指令驗證：

```bash
dig @10.66.66.1 testsafebrowsing.appspot.com +short
```

**預期**：回 `0.0.0.0` 或空的（NXDOMAIN），不是真實 IP。

對照組 —— 正常網域應該要通：

```bash
dig @10.66.66.1 www.google.com +short
```

**預期**：回正常的 IP。

---

## 5. 繞不過去（這段最能說服口試委員）

### 5-1 手機把 DNS 改成 8.8.8.8

手機設定裡把 Wi-Fi/VPN 的 DNS 硬改成 `8.8.8.8`，再測一次第 4 步。

**預期**：**還是被擋**。因為 nftables 的 `redirect to :53` 把所有 53 埠流量強制導回 AdGuard。

驗證命中次數在增加：

```bash
sudo nft list chain inet zerofraud_vpn prerouting
```

**預期**：`dns-redirect-udp` 那條規則的 `counter packets` 數字大於 0。

### 5-2 瀏覽器開 DoH（加密 DNS）

手機 Chrome → 設定 → 隱私權 → 「使用安全 DNS」開啟。

**預期**：網頁大量載入失敗或自動退回一般 DNS —— 因為對已知 DoH 伺服器的 443 連線被 reject 了。

```bash
sudo nft list chain inet zerofraud_vpn forward | grep block-doh
```

**預期**：`block-doh-tcp` 那條規則的 counter 有數字。

### 5-3 直接連惡意 IP（不查 DNS）

從黑名單裡挑一個 IP 測：

```bash
sudo nft list set inet zerofraud_vpn blocked_v4 | head -20
```

手機或伺服器上試著連那個 IP。

**預期**：被 reject；kernel log 有記錄：

```bash
sudo journalctl -k -f | grep FW-BLOCK
```

---

## 6. 一頁式總覽（投影片可以直接截這張）

```bash
sudo ./check/status.sh
```

會一次顯示：服務狀態、連線中的手機、各層攔截命中次數、黑名單筆數、最近的封鎖事件、AdGuard 攔截統計與 Top 攔截網域。

---

## 常見狀況排查

### 先看這個數字

```bash
sudo ./check/status.sh
```

最上面的「收到的 WireGuard 封包」決定往哪個方向查：

| 讀數 | 意義 | 往哪查 |
|---|---|---|
| `0` | 客戶端封包**根本沒到伺服器** | Endpoint 位址/埠、網路可達性、防火牆、拓樸（見下方） |
| `>0` 但沒有 handshake | 封包有到，**但金鑰或 PSK 不符** | 重新產生設定檔：`manage/add-client.sh` |
| `>0` 且有 handshake | 隧道正常 | 問題在過濾或路由，往下看 |

### 陷阱：提供熱點的手機不能同時當 VPN 客戶端

如果 VM 是靠某支手機的個人熱點上網，**那支手機就不能拿來當 demo 的 VPN 客戶端**。它會同時扮演兩個矛盾的角色：VM 唯一的對外出口，以及要被 VM 過濾的客戶端。

結果是 handshake 死鎖 —— 客戶端設定 `AllowedIPs = 0.0.0.0/0` 讓隧道搶走預設路由，而 Endpoint 又正好在自己的熱點介面上，WireGuard 為 Endpoint 加的例外路由常常不生效，handshake 封包就被丟進一條還沒建立的隧道裡出不去。症狀是**手機一開 VPN 就完全斷網，伺服器端封包計數器停在 0**。

解法是把兩個角色拆開，任選一種：

- **兩支手機**：A 繼續開熱點，B 加入該熱點 Wi-Fi 後連 VPN（最快，伺服器不用改）
- **家用 Wi-Fi**：路由器供網、VM 橋接、手機連同一個 Wi-Fi（最乾淨）
- **VPS**：手機用行動網路直接連公網 IP（正式 demo 建議）

### 其他

| 症狀 | 檢查 |
|---|---|
| handshake 空白 | Endpoint IP/埠對不對、UDP 51820 有沒有被防火牆擋、是不是 CGNAT |
| 有 handshake 但不能上網 | `sysctl net.ipv4.ip_forward` 應為 1；`nft list chain inet zerofraud_vpn postrouting` 的 masquerade counter 有沒有動；`ufw status` 有沒有 `ALLOW FWD` 的轉送規則；`WAN_IFACE` 是否偵測正確 |
| 網頁很慢 / 圖片載不出來 | MTU 太大，把 `config/vpn.env` 的 `WG_MTU` 調到 1280 後重新產生 client 設定檔 |
| DNS 完全不通 | `systemctl status AdGuardHome`；`ss -lnup \| grep :53` 確認有在聽 |
| 所有網站都被擋 | 黑名單訂閱抓到太激進的清單，去 AdGuard 儀表板停用某個過濾器 |
