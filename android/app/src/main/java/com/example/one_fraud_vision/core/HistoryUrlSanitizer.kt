package com.example.one_fraud_vision.core

/** 歷史紀錄 originalURL 的隱私處理(移植自 iOS HistoryURLSanitizer)。 */
object HistoryUrlSanitizer {
    /** 去掉 query、fragment 與網址裡的帳密;不是網址的標籤原樣回傳。 */
    fun sanitized(raw: String): String {
        var text = raw.trim()
        val cut = text.indexOfFirst { it == '?' || it == '#' }
        if (cut >= 0) text = text.substring(0, cut)
        val scheme = text.indexOf("://")
        if (scheme >= 0) {
            val authorityStart = scheme + 3
            val slash = text.indexOf('/', authorityStart)
            val authorityEnd = if (slash < 0) text.length else slash
            val at = text.substring(authorityStart, authorityEnd).lastIndexOf('@')
            if (at >= 0) text = text.removeRange(authorityStart, authorityStart + at + 1)
        }
        return text
    }
}
