package com.example.one_fraud_vision.core

enum class QrPayloadKind { URL, BARE_DOMAIN, WIFI, TEL, SMS, MAILTO, PAYMENT, TEXT }

/** QR Code 內容分類(移植自 iOS QRPayload)。[raw] 是去頭尾空白後的原文。 */
data class QrPayload(val kind: QrPayloadKind, val raw: String) {

    /** 只有網址與裸網域走網址檢查 */
    val usesUrlCheck: Boolean get() = kind == QrPayloadKind.URL || kind == QrPayloadKind.BARE_DOMAIN
    val isPayment: Boolean get() = kind == QrPayloadKind.PAYMENT

    /** 送去文字分析的內容。Wi-Fi 碼的密碼(`P:` 欄位)先換成 `***`,不要讓密碼離開手機。 */
    val analysisText: String
        get() {
            if (kind != QrPayloadKind.WIFI) return raw
            // WIFI:T:WPA;S:name;P:secret;H:false;;  欄位以 ; 分隔,\; 是跳脫的分號
            val result = StringBuilder()
            val field = StringBuilder()
            var escaped = false
            fun flush() {
                result.append(if (field.startsWith("P:")) "P:***" else field.toString())
                field.setLength(0)
            }
            for (ch in raw) {
                when {
                    escaped -> { field.append(ch); escaped = false }
                    ch == '\\' -> { field.append(ch); escaped = true }
                    ch == ';' -> { flush(); result.append(';') }
                    else -> field.append(ch)
                }
            }
            flush()
            return result.toString()
        }

    companion object {
        /** 付款碼固定附上的理由 */
        const val PAYMENT_REASON = "這是付款 QR，付款前請確認收款對象"

        private val bareDomain = Regex(
            "^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+([a-z]{2,63}|xn--[a-z0-9-]+)(:[0-9]{1,5})?([/?#][^\\s]*)?$",
            RegexOption.IGNORE_CASE
        )
        private val bareIPv4 = Regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}(:[0-9]{1,5})?([/?#][^\\s]*)?$")
        private val httpUrl = Regex("https?://[^\\s<>\"'　，。；、）)]+", RegexOption.IGNORE_CASE)

        fun classify(text: String): QrPayload {
            val raw = text.trim()
            return QrPayload(kindOf(raw), raw)
        }

        private fun kindOf(raw: String): QrPayloadKind {
            if (raw.isEmpty()) return QrPayloadKind.TEXT
            val lower = raw.lowercase()
            return when {
                lower.startsWith("twqrp://") -> QrPayloadKind.PAYMENT
                lower.startsWith("wifi:") -> QrPayloadKind.WIFI
                lower.startsWith("tel:") -> QrPayloadKind.TEL
                lower.startsWith("sms:") || lower.startsWith("smsto:") -> QrPayloadKind.SMS
                lower.startsWith("mailto:") -> QrPayloadKind.MAILTO
                lower.startsWith("http://") || lower.startsWith("https://") ->
                    if (hasHost(raw)) QrPayloadKind.URL else QrPayloadKind.TEXT
                isBareDomain(raw) -> QrPayloadKind.BARE_DOMAIN
                else -> QrPayloadKind.TEXT
            }
        }

        private fun isBareDomain(raw: String): Boolean {
            if (raw.any { it.isWhitespace() }) return false
            return bareDomain.matches(raw) || bareIPv4.matches(raw)
        }

        /** http(s) 網址的 authority 去掉帳密與 port 後 host 不為空 */
        private fun hasHost(url: String): Boolean {
            val rest = url.substring(url.indexOf("://") + 3)
            var authority = rest.takeWhile { it != '/' && it != '?' && it != '#' }
            authority = authority.substringAfterLast('@')
            val host = if (authority.startsWith("[")) authority.substringAfter('[').substringBefore(']')
            else authority.substringBefore(':')
            return host.isNotEmpty()
        }

        /** 從文字裡抽出 http/https 網址(去重、保留順序、最多 [limit] 筆)。呼叫端應傳入已遮蔽個資的文字。 */
        fun extractHttpUrls(text: String, limit: Int = 10): List<String> {
            val urls = ArrayList<String>()
            for (m in httpUrl.findAll(text)) {
                val candidate = m.value.trimEnd('.', ',', ';', ':', '!', '?')
                if (hasHost(candidate) && candidate !in urls) {
                    urls.add(candidate)
                    if (urls.size >= limit) break
                }
            }
            return urls
        }
    }
}
