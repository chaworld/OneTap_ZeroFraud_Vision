# OneTap ZeroFraud Vision｜雲端判讀後端

專題「多 AI 代理人架構與雲邊協同之新一代防詐系統」的雲端層：用 Google ADK 建立多個 AI 代理人，分析可疑訊息與截圖，產生白話風險報告。

## 安裝

以 **Python 3.14** 開發（`.python-version` 為 `3.14`）。`requirements.txt` 只放執行依賴，全部用 `==` 鎖定版本。

```bash
python3 -m venv .venv
```

```bash
.venv/bin/python -m pip install -r requirements.txt
```

```bash
cp .env.example .env
```

在 `.env` 填入 `GOOGLE_API_KEY`、`WEB_RISK_API_KEY`、`VIRUSTOTAL_API_KEY`、`WHOIS_API_KEY`，以及 API 存取金鑰 `SCAM_API_KEYS`（見下方「存取保護」）。

## 執行

給 App 呼叫的 API（預設 `0.0.0.0:8080`）：

```bash
.venv/bin/python -m scam_agent.api
```

| 端點 | 用途 | 需要 `X-API-Key` |
|---|---|---|
| `POST /v1/analyze` | 送 App 的 `EscalationContext`，回傳 `CloudAnalysisResult`（`report` 即 `RiskReport`） | 是 |
| `POST /analyze` | 相容別名，行為與 `/v1/analyze` 完全相同（舊版 App 繼續用） | 是 |
| `POST /v1/feedback` | 使用者回報誤報或漏報 | 是 |
| `GET /health` | 確認後端有開著 | 否 |
| `GET /health/ready` | 就緒檢查：資料庫、模型金鑰、165 名單、情資金鑰（見下方「就緒檢查」） | 是 |
| `GET /docs` | 自動產生的 API 說明頁，可直接試打；**預設關閉**（回 404），`SCAM_DOCS_ENABLED=1` 才開（`/redoc`、`/openapi.json` 同） | 否 |

### 存取保護

- **金鑰**：`/analyze`、`/v1/analyze`、`/v1/feedback`、`/health/ready` 都要帶 `X-API-Key` 標頭。合法金鑰從 `SCAM_API_KEYS` 讀（逗號分隔，可同時有多把，方便輪替），用 constant-time 比對。缺少或錯誤回 **401**，body 為 `{"detail": "未授權"}`。`/health` 不需要金鑰。
- **啟動檢查**：`SCAM_API_KEYS` 是空的時候，`python -m scam_agent.api` 會直接報錯退出；只有明確設 `SCAM_AUTH_DISABLED=1`（只限本機開發，絕不可用在公開網址）才會停用驗證，並在啟動時警告一次。只要設了金鑰，`SCAM_AUTH_DISABLED` 就不起作用。沒有金鑰又沒停用驗證時（例如直接用 `uvicorn` 載入 `app`），所有請求都是 401。
- **速率限制**：以「金鑰＋用戶端 IP」為單位，在記憶體中計數（重啟歸零、多個行程各算各的）。每分鐘最多 `SCAM_RATE_LIMIT_PER_MIN` 次（預設 10），超過回 **429**，body 為 `{"detail": "請求太頻繁，請稍後再試"}`，並帶 `Retry-After`（整數秒）。檢查發生在排隊與佔用同時執行名額之前；`/v1/feedback` 用同一套機制，但計數與分析分開。`/analyze` 與 `/v1/analyze` 共用同一個計數。
- **用戶端 IP**：預設用連線對端的 IP。放在反向代理後面時設 `SCAM_TRUST_PROXY=1`，才會改讀 `X-Forwarded-For` 的第一個 IP（沒有代理時千萬不要開，否則用戶端可以偽造 IP 繞過限制）。
- **API 說明頁**：`/docs`、`/redoc`、`/openapi.json` 預設關閉（回 404，與不存在的路徑一致）；本機開發可設 `SCAM_DOCS_ENABLED=1`，公開到網路時不要開。
- **CORS**：刻意不開 CORS（不給瀏覽器呼叫）。App 是原生程式，不受同源政策限制；後端沒有加 `CORSMiddleware`，網頁前端的跨來源請求會被瀏覽器擋下。

**就緒檢查**（`GET /health/ready`，要 `X-API-Key`；限流計數與分析、回報分開）：

```json
{"ready": true, "checks": {"db": true, "llm_key_configured": true, "intel_165_loaded": true, "web_risk_key_configured": true, "virustotal_key_configured": true, "intel_165_sources": {"moi_160055": 8500, "moi_176455": 93000, "moda_165027": 1700}}}
```

`db` 或 `llm_key_configured` 為 `false` 時 `ready` 為 `false`，HTTP 狀態 **503**（body 格式不變）；其餘各項只是資訊，不影響狀態碼。`intel_165_loaded` 維持布林值；`intel_165_sources` 是各 165 資料來源目前的筆數（`{來源代號: 筆數}`，只有數字，不含任何網址）。`llm_key_configured` 依目前會用到的模型判斷：`gemini-…` 需要 `GOOGLE_API_KEY`（或 `GEMINI_API_KEY`），`claude-…` 需要 `ANTHROPIC_API_KEY`（`provider/model` 的 LiteLLM 模型各家金鑰不同，不檢查）。**只回報有沒有設定，絕不輸出金鑰內容。**

### `POST /v1/analyze`（同 `/analyze`）的輸入與限制

| 欄位 | 說明 |
|---|---|
| `inputKind` | 只接受 `url`、`qr`、`image`、`text`，其他值回 422 |
| `maskedText` | 已在手機上遮蔽個資的文字；最多 `SCAM_MAX_TEXT_CHARS` 字元（預設 8000），超過回 422 |
| `urls` | 每一項必須是 `http`／`https` 網址，或不含 scheme 的網域（`example.com`、`example.com/path`）；`javascript:`、`data:`、`file:` 等一律回 422。最多 `SCAM_MAX_REQUEST_URLS` 個（預設 10），超過回 422（注意：`SCAM_MAX_URLS` 是「實際送去查證的網址數」，預設 3，是另一回事） |
| `imageBase64` | JPEG、PNG、WebP 或 HEIC 的 base64；格式不符回 400，解碼後超過 `SCAM_MAX_IMAGE_BYTES`（預設 3 MB）回 413 |
| `schemaVersion` | 選填，整數，預設 1：請求格式版本 |
| `appVersion` | 選填，字串（最多 64 字）：App 版本，僅供紀錄 |
| `ruleHits`、`localRisk`、`injectionDetected` | 選填，手機端的**未經驗證提示**（見下方）；格式不對會被忽略，不會回 422 |

其他沒列出的欄位會被接受但不使用。

**地端提示只能提高謹慎、不能降低**：

- `injectionDetected` 為 `true` → `reasons` 補一條 `kind=injection`（雲端已經有就不重複）。
- `localRisk` 為 `high`，而雲端結果是 `safe` → 最終 `level` 改成 `suspicious`，並加理由「手機端偵測到高風險跡象，建議再確認」。
- `ruleHits` 與 `localRisk` 會以「未經驗證的用戶端提示」的文字，包在資料界線內放進決策 AI 的上下文，並明確告知它只能據以提高謹慎。
- 這些提示不會讓任何結果變成 `safe`，也不會影響黑名單寫入（有提示時，黑名單只看「由外部證據算出的規則地板」，不看 AI 的判定）。

同時執行的判讀數由 `SCAM_MAX_CONCURRENCY` 控制（預設 1），超過的請求會排隊等待（排隊上限見下方 503 說明）。模型呼叫遇到 500、502、503、504 或逾時，會自動重試（預設共 3 次嘗試，`SCAM_LLM_ATTEMPTS`；單次逾時 20 秒，`SCAM_LLM_TIMEOUT_S`）；重試仍失敗時 `detail.llmFailed` 為 `true`，且不會判為安全。

一次判讀的整體期限是 `SCAM_REQUEST_DEADLINE_S`（預設 100 秒，不含排隊等名額的時間）。超過時不回錯誤，而是回 200 的謹慎報告：`level` 為 `suspicious`、`noRecord` 為 `true`、`detail.llmFailed` 為 `true`，理由寫「分析逾時，無法確認是否安全」；這次分析不寫黑名單，也沒有歷史紀錄。

模型回 429（額度用完）時，不走短間隔重試，而是依伺服器建議的等待時間（`retryDelay`／`Retry-After`，取不到用 10 秒）等待後重打一次；剩餘期限扣掉 5 秒不夠等就直接當作分析失敗（`llmFailed` 為 `true`，不會判為安全）。任一呼叫收到 429 後，行程內其他呼叫會先等到冷卻結束。沒有期限的路徑（例如 `adk web`）最多等 `SCAM_LLM_MAX_429_WAIT_S` 秒（預設 30）。

同時執行的判讀滿了，後來的請求最多排隊 `SCAM_MAX_QUEUE_WAIT_S` 秒（預設 15）；超過回 **503**，body 為 `{"detail": "伺服器忙碌，請稍後再試"}`，並帶 `Retry-After: 10` 標頭。503 發生在分析開始之前，不會寫黑名單或歷史紀錄。

最壞總時間 = 排隊 15 秒 ＋ 整體期限 100 秒 = **115 秒**，所以 App 端的請求逾時請設 **120 秒**以上（調整任一設定時要維持「排隊上限＋期限 < App 逾時」）。

### `POST /v1/analyze` 的回應（`report`）

| 欄位 | 說明 |
|---|---|
| `id` | 報告 ID（UUID）；由 `detail.analysisId` 產生，同一次分析永遠相同 |
| `createdAt` | 分析時間，ISO 8601、UTC，以 `Z` 結尾，例如 `2026-10-24T14:03:05Z`；與後端資料庫紀錄同一個時間 |
| `level` | `safe`、`suspicious`、`danger` |
| `headline` | 一句白話結論，不含等級名稱與驚嘆號；沒有網址時不會出現「網站」 |
| `reasons` | 最多 4 條 `{kind, text}`，結構化理由排在前面 |
| `noRecord` | 查無紀錄；看不懂的圖片、查詢失敗都會是 `true`，介面要明說「不代表安全」 |

回應頂層的其他欄位：

| 欄位 | 說明 |
|---|---|
| `newBlacklistedURLs` | 這次在本系統黑名單中**生效**的主機（待審 `pending` 的不算） |
| `blockedHosts` | 本次判定為危險（`level` 為 `danger`），而且證據來自 165、Google Web Risk 或生效中黑名單的主機（短網址與白名單網域不列入）；沒有就是 `[]`。VirusTotal、新網域、仿冒網域偵測、地端提示都不足以讓主機進這個清單 |
| `historyKey`、`detail` | 歷史紀錄鍵；後端的判定細節（App 用不到可以忽略） |

`reasons[].kind` 的意思：

| kind | 來源 |
|---|---|
| `blacklist` | 165 詐騙網址名單或本系統黑名單命中 |
| `reputation` | Google Web Risk 標記有害，或 VirusTotal 有廠商標記惡意 |
| `domain` | 網域註冊不到 30 天（WHOIS 查不到網域年齡時，改以 SSL 憑證 crt.sh 第一次申請不到 30 天代替），或疑似仿冒網域（例如「網址模仿『蝦皮』官方網域」） |
| `injection` | 網頁內容含有疑似要操控分析結果的指令 |
| `phrase` | 圖片中辨識出的詐騙話術 |
| `content` | 內容分析的文字理由 |
| `url`、`other` | 保留 |

### `POST /v1/feedback`

使用者回報誤報或漏報。需要 `X-API-Key`，並受速率限制（計數與分析分開）。

```json
{"reportId": "<RiskReport.id 的 UUID>", "kind": "false_positive", "note": "選填，最多 500 字"}
```

- `kind`：`false_positive`（誤報）、`false_negative`（漏報）、`other`。
- `note` 超過 500 字回 422；存入資料庫前會先經過個資遮蔽（手機、Email、身分證等換成 `[手機]` 之類的標記）。
- 成功回 **202**，body 為 `{"status": "received"}`。資料存在 `feedback` 資料表（`id, report_id, kind, note, created_at, client_hash`）；`client_hash` 是 `sha256(金鑰＋IP)` 的前 16 碼，不存金鑰也不存 IP。

### 黑名單：待審與有效期限

判讀結果符合條件時會自動寫入黑名單（`blacklist` 資料表）：

- 證據來源含 **165**（三個來源任一）或 **Google Web Risk** → `active`，有效期限 `SCAM_BLACKLIST_TTL_DAYS` 天（預設 90）。
- 其他來源組合（例如只有 VirusTotal ＋ 新網域）→ `pending`（待審）：不會命中，也不會觸發地端預篩的 fast path，也不會出現在 `newBlacklistedURLs`。
- 只有 `active` 而且未過期的條目會命中。舊資料庫的 `active` 條目沒有期限（不過期）。
- 人工撤銷（`revoke`）之後不會自動復活。

```bash
.venv/bin/python -m scam_agent.blacklist_cli list --status pending   # 看待審清單（也可 active、revoked，不加 --status 就是全部）
.venv/bin/python -m scam_agent.blacklist_cli approve example.top      # 核准待審條目，使它生效（不設期限）
.venv/bin/python -m scam_agent.blacklist_cli revoke example.top 誤判   # 撤銷
```

舊版資料庫（沒有 `pending`、`expires_at`）在下次連線時自動升級，既有資料與稽核紀錄都保留。

### 165 詐騙網址名單：三個官方資料來源

比對時會同時查下面三份政府開放資料（都存在 `intel_165` 資料表，以 `source` 欄區分；網址只比對 host，含上層網域）。命中任何一份都算 165 官方佐證（黑名單可直接 `active`）。

| 來源代號 | 資料集 | 格式 | 檢查週期 | 回應的理由文字 |
|---|---|---|---|---|
| `moi_160055` | [data.gov.tw 160055](https://data.gov.tw/dataset/160055)「165 假投資(博弈)網站」（內政部警政署） | CSV | 30 天（資料已於 2025-12-31 停止更新，只保留） | 網址在 165 詐騙網址名單中 |
| `moi_176455` | [data.gov.tw 176455](https://data.gov.tw/dataset/176455)「165 反詐騙諮詢專線＿遭停止解析涉詐網站」（刑事警察局） | CSV，約 10 MB、9 萬多列 | 24 小時 | 網址已被刑事局依法聲請停止解析（165 涉詐網站） |
| `moda_165027` | [data.gov.tw 165027](https://data.gov.tw/dataset/165027)「數產署詐騙網域名稱停止解析網址清單」（數位發展部） | JSON，約 1,700 筆 | 24 小時 | 網址在數位發展部停止解析的詐騙網址清單中（仿冒：{仿冒對象，最多 30 字}） |

**授權與出處**：三份資料皆採[政府資料開放授權條款－第 1 版](https://data.gov.tw/license)，使用時須註明出處：資料來源為內政部警政署刑事警察局、內政部、數位發展部（原數位產業署），經政府資料開放平臺（data.gov.tw）提供。本專案只保存網域與分類欄位（網站性質、仿冒對象描述）供比對。

**更新方式**：名單在**背景**更新，判讀請求不會等下載：API 啟動時背景下載一次，之後每 60 分鐘檢查各來源是否到期，到期的來源才下載。**首次啟動後，名單會在背景下載；下載完成前 165 檢查會回報「查詢失敗」並交給其他情資。**來源之間彼此獨立（各有自己的 `165_updated_at:<來源>`、`165_last_attempt:<來源>`，存在 `meta` 表）。
- 一個來源下載或解析失敗，不會動到其他來源，也不會清掉自己的舊資料；失敗後 1 小時內不重試。刪除與插入在同一個交易內完成。
- 解析後筆數為 0，或比上次少超過 50%，視為異常：不更新並記錄警告（避免官方檔案暫時是空的時把名單清光）。
- 下載帶 `If-None-Match`／`If-Modified-Since`；伺服器回 304 時資料不動，只更新最後嘗試時間與確認時間（`165_confirmed_at:<來源>`），到期改看 `max(updated_at, confirmed_at)`，所以沒變動的來源不會每小時重送。
- 下載網址優先用 data.gov.tw 資料集 API（`https://data.gov.tw/api/v2/rest/dataset/<id>` 的 `result.distribution[].resourceDownloadUrl`，必須是 `*.gov.tw` 的 https）動態取得，失敗時退回寫死的網址；160055 已凍結，只用寫死的網址。
- 單一檔案最大 `SCAM_165_MAX_BYTES`（預設 50 MB），超過就放棄這次更新。
- host 一律正規化後才存（小寫、去空白、剝除 scheme／帳密／連接埠／路徑／前置 `;`、去掉 `www.`、轉 IDNA）；無效的 host 略過。

```bash
.venv/bin/python -m scam_agent.intel_165_cli status                       # 各來源筆數、更新時間、最後嘗試時間
.venv/bin/python -m scam_agent.intel_165_cli refresh                      # 更新過期的來源（適合放進 cron／launchd）
.venv/bin/python -m scam_agent.intel_165_cli refresh --source moi_176455 --force   # 指定來源、忽略週期立即重抓
```

舊版資料庫（`intel_165` 沒有 `source`）在下次連線時自動升級：既有資料的來源設為 `moi_160055`，主鍵改為 `(source, host)`。

### 仿冒網域偵測

證據帳本裡的每一個主機（含轉址鏈中途與短網址中轉頁還原後的目的地）都會檢查（`scam_agent/rules/lookalike.py`），命中後 `reasons` 的 kind 為 `domain`，**但不寫黑名單、也不算黑名單的獨立來源**。以下三項是 `high_risk` 等級的硬規則：

- punycode（`xn--`）主機，或同一個標籤混用多種文字系統（例如拉丁字母夾雜西里爾字母）。
- 與台灣品牌或機關的官方網域相似：先把易混淆字元正規化（`0→o`、`1→l`、`rn→m` 等），再算編輯距離；距離 ≤ 2（官方網域很短如 `line.me`、`gov.tw` 時要求正規化後完全相同），而且不是官方網域本身或它的子網域。
- 主機名稱含 `gov.tw` 或 `gov-tw` 字樣，但實際上不在 `.gov.tw` 之下。

另外，主機的任何標籤（以 `-` 切開）含有品牌代號（官方網域的主標籤，至少 5 個字元，`family` 這類通用字不算）時，例如 `ctbcbank-login-verify.example.com`，只判 `potential_risk`，理由為「網址裡含有『中國信託』的名稱，但不是官方網域」；已經命中上面 `high_risk` 規則的維持 high。

例外：主標籤和官方網域完全相同、只差 TLD／後綴（例如 `shopee.sg`、`family.com`）可能是品牌在其他國家的合法網域，只判 `potential_risk`（`suspicious`），理由為「網址用了『蝦皮』的名稱，但不是台灣官方網域」。

### 證據分級影子政策（ev-1）

**用途**：把每一筆證據分成強／中／弱／缺口四級、依固定政策算出 R0–R3／U，與現行判定並排觀察，作為之後調整規則的依據。**影子模式**：現行的 6 級判定（`detail.verdict`）、規則地板、黑名單寫入條件、`report.*`（`level`、`noRecord`、`headline`、`reasons`、`advice`）完全不變；新政策只寫進新欄位 `detail.shadow`（同時隨 `analyses.result_json` 的 `shadow` 保存）。算不出來時 `shadow` 為 `null`，不影響其他欄位；逾時回應與舊紀錄也是 `null`。

**`detail.shadow` 欄位**

| 欄位 | 說明 |
|---|---|
| `policyVersion` | 政策版本，目前固定 `ev-1` |
| `rLevel` | `R0`、`R1`、`R2`、`R3`、`U`，意義見下表 |
| `evidenceStatus` | `decided`（已判定）或 `undetermined`（`rLevel` 為 `U`） |
| `evidence` | 證據項目清單，每筆 `{id, family, strength, supports, provenance, subject, observedAt}`：`id` 如 `url.165`、`domain.young.whois`、`content.transfer`；`family` 為 `url_intel`、`domain_attr`、`page`、`content`、`coverage`、`llm`；`strength` 為 `S`、`M`、`W`、`G`；`supports=false` 表示反證；`provenance` 是同源鍵；`subject` 是網域或 `text` |
| `llmLevel` | LLM 的判定換算成 R 等級；LLM 失敗或沒有輸出為 `null` |
| `llmRefsValid` | LLM 判 `extreme_danger`／`high_risk` 時引用的證據編號（`E1`…）是否有效 |
| `critic` | 反方審查的 `{counterEvidence, missingChecks, suggestsDowngrade}`；沒開啟、沒觸發或失敗為 `null` |
| `criticApplied` | 反方審查是否把 `R3` 降為 `R2` |

**R 等級**：`R0` 目前未發現明顯風險（不等於安全）；`R1` 低度可疑（只有弱證據）；`R2` 中度風險（有中等證據，或 LLM 判高風險但沒有引用證據）；`R3` 高度風險（有強證據，或跨證據家族的中等證據且其一為敏感操作，或 LLM 高風險判定有引用有效證據）；`U` 無法判定（該查的證據缺漏，例如轉址鏈沒走完、情資來源失敗、LLM 失敗，而且沒有足夠的正向證據）。

**證據強度**：`S` 強（165 命中、Web Risk 威脅、生效中的黑名單）；`M` 中（VirusTotal ≥ 4 家、WHOIS 網域不到 30 天、高等級仿冒網域、網頁疑似注入、密碼／卡號欄位且冒用品牌、要求轉帳／交出驗證碼／安裝遠端控制或 App／到 ATM 操作、冒名機構）；`W` 弱（VirusTotal 1–3 家、憑證不到 30 天、潛在仿冒、急迫用語）；`G` 缺口。「查無惡意紀錄」與「頁面看起來正常」都不是反證，唯一的反證是最終站屬官方網域清單（`url.official`）。內容規則（`scam_agent/rules/content_rules.py`）逐句判斷：句子含否定詞（請勿、切勿、不要、不會、絕不、不得、勿）或防詐宣導詞（詐騙集團、詐騙手法、常見詐騙、防詐、反詐）時整句不產生任何內容項目；「已成功轉帳」這類過去式通知不產生 `content.transfer`。「提醒您」「小心」「注意」不是排除條件（詐騙簡訊常以「提醒您：」開頭），也不會連帶排除下一句。

**LLM 引用證據**：決策提示新增一段「證據清單」，把項目編成 `E1…En`；LLM 判高風險時要在 `evidence_refs` 列出支持結論的編號。沒有引用、引用不存在的編號，或只引用弱證據時，LLM 的高風險只算到 `R2`。`evidence_refs` 不影響現行的判定。

**反方審查（預設關閉）**：

| 設定 | 說明 |
|---|---|
| `SCAM_CRITIC` | `on`／`off`，預設 `off`。關閉時不建立反方模型，流程與以前完全相同 |
| `SCAM_MODEL_CRITIC` | 反方審查用的模型，預設 `claude-opus-5-5`（刻意與其他角色不同的模型家族；不跟著 `SCAM_MODEL_DEFAULT`） |
| `ANTHROPIC_API_KEY` | 反方模型是 `claude-…` 時必填；開啟反方審查後 `/health/ready` 會檢查它，缺少時回報未就緒 |

開啟後（只限 multi 模式）在決策之後多一步 `critic_agent`：它沒有工具，只看證據清單與決策的判定和理由（一律包在資料界線內），找出反證與漏查項目。**成本提醒**：開啟後，影子等級為 `R2`／`R3`、現行判定在「潛在風險」以上，或 LLM 與證據等級差兩級以上的案例，每次多一次付費模型呼叫；其他案例不呼叫。反方只在「`R3` 且沒有任何強證據且反方建議降級」時把影子等級降為 `R2`，不會改現行判定。反方例外或輸出無效時 `critic` 為 `null`。反方不設定 `temperature`、`top_p`、`top_k`（Anthropic API 自 2026-10-21 起帶這些參數會回 400），只限制 `max_output_tokens`。

### 維運：日誌、保存期限、備援模型、HTTPS、快取

**請求 ID 與 access log**：每個回應都帶 `X-Request-ID`。請求自己帶的值只有「1～64 字、只含英數字與連字號」才沿用，否則後端重新產生（UUID）。`python -m scam_agent.api` 會把每個請求輸出一行 JSON 到 stdout：`ts`、`request_id`、`method`、`path`、`status`、`duration_ms`、`client_hash`。`path` 用路由樣板（沒對到路由才用實際路徑，截斷到 100 字）；`client_hash` 是 `sha256(IP)` 的前 12 碼。**不記錄** body、查詢字串、標頭、金鑰與 IP。

**資料保存期限**（`scam_agent/storage/retention.py`）：API 啟動時清一次，之後每 6 小時在背景清一次；清理失敗只記錄錯誤型別，不影響服務。

| 資料表 | 規則 |
|---|---|
| `analyses`、`telemetry_events` | 超過 `SCAM_RETENTION_DAYS`（預設 30）天 |
| `feedback` | 超過 `SCAM_FEEDBACK_RETENTION_DAYS`（預設 180）天 |
| `api_cache` | 已過期的列 |
| `blacklist` | 只刪「已撤銷而且撤銷超過 365 天」的列；`active`、`pending` 一律不刪 |

`blacklist_audit`（稽核紀錄）與 `intel_165` 不在清理範圍（`intel_165` 由上面的 165 更新流程管理）。手動執行：`.venv/bin/python -m scam_agent.storage.retention [--dry-run]`（`--dry-run` 只顯示各資料表會刪幾筆，不刪資料）。

**備援模型**：設定 `SCAM_FALLBACK_MODEL`（格式同 `SCAM_MODEL_*`：`claude-…` 或 `provider/model`；預設空白＝關閉）後，主模型因 429 冷卻等不起、5xx、逾時或連線錯誤而失敗時，會改用備援模型重試一次；4xx（請求本身有問題）不會換。備援也失敗才照常變成 `llmFailed`（謹慎報告，不判安全）。備援模型第一次需要時才建立。回應的 `detail.fallbackUsed` 表示這次判讀有沒有用到備援。

**HTTPS**：`SCAM_SSL_CERTFILE` 與 `SCAM_SSL_KEYFILE` 兩個都設才由 uvicorn 直接提供 HTTPS；只設一個、或檔案不存在，啟動時直接報錯退出。放在反向代理後面時通常不需要，由代理處理 TLS（同時設 `SCAM_TRUST_PROXY=1`）。

**快取**：轉址鏈的行程內快取存活 `SCAM_RESOLVER_CACHE_TTL_S` 秒（預設 3600），最多 `SCAM_RESOLVER_CACHE_MAX` 筆（預設 2000，超過淘汰最久沒用到的）。Web Risk、VirusTotal 的「乾淨／無命中」結果只快取 `SCAM_INTEL_CLEAN_TTL_S` 秒（預設 3600），有命中的結果仍快取 6 小時，避免剛被標記的網站被舊的「乾淨」快取放過。

**crt.sh 憑證透明度（輔助訊號）**：除了 165、Google Web Risk、VirusTotal、WHOIS，查證還會向 [crt.sh](https://crt.sh/)（免費、不需金鑰）查可註冊網域「最早的 SSL 憑證」申請日，與 WHOIS 在同一個步驟並行查詢，結果寫進證據帳本（`cert_status`、`cert_age_days`、`first_cert_date`）。它只在 **WHOIS 拿不到網域年齡、而且最早憑證不到 30 天**時，才比照年輕網域處理（高度風險）；WHOIS 有值一律以 WHOIS 為準，所以它只會讓判定變嚴，不會讓判定變寬。crt.sh 很不穩（常回 502），查詢失敗不算「查詢失敗」，判定與沒有接 crt.sh 時完全相同。回應超過 `SCAM_CRTSH_MAX_BYTES`（預設 2 MB）表示憑證非常多，視為營運很久的老網站；單次逾時 `SCAM_CRTSH_TIMEOUT_S`（預設 8 秒）。成功的結果快取 24 小時，失敗不快取。連線走下方的安全抓取（`safe_get`）。

### 安全抓取（SSRF 與 DNS rebinding）

後端抓取使用者給的網址時（轉址鏈、短網址中轉頁、落地頁），`safe_get` 會先解析主機並檢查每個 IP 都是公開位址，之後**只對檢查時解析出的 IP 連線**：URL 的 host 換成該 IP、加上 `Host` 標頭；https 時用 `sni_hostname` 讓 TLS 的 SNI 與憑證驗證仍針對原主機名稱。解析只發生一次，所以「檢查時回公開 IP、連線時回內網 IP」的 DNS rebinding 攻擊無效；每一跳轉址都獨立做一次。

展示用的網頁介面：

```bash
.venv/bin/adk web . --port 8000
```

用瀏覽器開 http://127.0.0.1:8000 ，左上角選 `scam_agent`。

## 部署

**正式環境一定要走 HTTPS；App 端只能用 HTTPS 網域。** 兩種做法都由反向代理處理 TLS，後端要設 `SCAM_TRUST_PROXY=1`（限流才能讀到真實用戶端 IP）。

### Docker＋Caddy（建議）

`deploy/docker-compose.yml` 起兩個服務：`api`（用根目錄的 `Dockerfile` 建置，非 root 使用者執行，`/app/data` 是資料庫的具名 volume，不對外開 port）與 `caddy`（對外開 80／443，自動申請與更新憑證，轉給 `api:8080`）。

```bash
cp .env.example .env          # 填好金鑰與 SCAM_API_KEYS
cd deploy
export DOMAIN=api.example.com  # 換成你的網域，DNS 要先指到這台主機
docker compose up -d --build
```

沒設 `DOMAIN` 時 `docker compose` 會直接報錯。`.env` 不會被打包進映像（`.dockerignore`），只在執行時由 `env_file` 讀入；`SCAM_TRUST_PROXY=1` 與 `SCAM_API_HOST=0.0.0.0` 由 compose 設定。部署後用 `curl -H "X-API-Key: <金鑰>" https://$DOMAIN/health/ready` 確認就緒。

### systemd 搭配既有的反向代理

程式放在 `/opt/scam-agent`（含 `.venv` 與 `.env`），以專用使用者 `scamagent` 執行，並事先建立可寫的資料目錄：

```bash
sudo useradd --system --home-dir /opt/scam-agent --shell /usr/sbin/nologin scamagent
sudo -u scamagent mkdir -p /opt/scam-agent/data
sudo cp deploy/scam-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now scam-agent
```

單元檔（`deploy/scam-agent.service`）開了 `NoNewPrivileges=true`、`ProtectSystem=strict`，只有 `/opt/scam-agent/data` 可寫。服務只聽本機或內網，由 nginx、Caddy 等反向代理對外提供 HTTPS 並轉發到 `SCAM_API_PORT`（預設 8080）；`.env` 要設 `SCAM_TRUST_PROXY=1`。
