package com.example.one_fraud_vision.core

import java.net.URLDecoder

/**
 * 網址參數遮蔽(移植自 iOS URLQueryRedactor)。host、path、參數順序不變;
 * 敏感名稱參數、值含個資的參數換成 REDACTED;fragment 一律去除;冪等。
 */
object UrlQueryRedactor {

    const val PLACEHOLDER = "REDACTED"

    val sensitiveNames: Set<String> = setOf(
        "token", "access_token", "id_token", "session", "sid", "auth", "code", "otp", "key", "apikey",
        "password", "pwd", "pass", "email", "mail", "phone", "tel", "mobile", "uid", "user", "userid",
        "account", "acct", "name", "idno", "birthday"
    )

    /** [redactedCount] = 被遮蔽的參數個數 + 被去除的 fragment(有內容才算一筆) */
    data class Result(val url: String, val redactedCount: Int)

    fun redactedUrl(url: String): String = redact(url).url

    fun redact(url: String): Result {
        var count = 0
        var rest = url
        val hash = rest.indexOf('#')
        if (hash >= 0) {
            if (hash + 1 < rest.length) count++
            rest = rest.substring(0, hash)
        }
        val question = rest.indexOf('?')
        if (question < 0) return Result(rest, count)
        val base = rest.substring(0, question)
        val query = rest.substring(question + 1)

        val pairs = ArrayList<String>()
        for (pair in query.split("&")) {
            val eq = pair.indexOf('=')
            if (eq < 0) { pairs.add(pair); continue }
            val name = pair.substring(0, eq)
            val value = pair.substring(eq + 1)
            if (value.isNotEmpty() && value != PLACEHOLDER && shouldRedact(name, value)) {
                pairs.add("$name=$PLACEHOLDER")
                count++
            } else {
                pairs.add(pair)
            }
        }
        return Result(base + "?" + pairs.joinToString("&"), count)
    }

    private fun shouldRedact(name: String, value: String): Boolean {
        if (isSensitiveName(name)) return true
        // 值內若又含網址也只做文字規則(不再處理網址區段),避免 PiiMasker <-> Redactor 遞迴
        return PiiMasker.maskWithoutUrlSegments(decode(value)).counts.isNotEmpty()
    }

    /** 表單編碼:+ 代表空白,百分比編碼先解開;解不開就用原值 */
    private fun decode(raw: String): String =
        try { URLDecoder.decode(raw, "UTF-8") } catch (_: Exception) { raw }

    fun isSensitiveName(rawName: String): Boolean {
        val name = decode(rawName)
        if (name.lowercase() in sensitiveNames) return true
        return segments(name).any { it in sensitiveNames }
    }

    /** 以非英數字元與駝峰大小寫拆開 */
    private fun segments(name: String): List<String> {
        val result = ArrayList<String>()
        val current = StringBuilder()
        var previousWasLowercase = false
        for (ch in name) {
            if (ch.isLetterOrDigit()) {
                if (ch.isUpperCase() && previousWasLowercase && current.isNotEmpty()) {
                    result.add(current.toString().lowercase())
                    current.setLength(0)
                }
                current.append(ch)
                previousWasLowercase = ch.isLowerCase()
            } else {
                if (current.isNotEmpty()) result.add(current.toString().lowercase())
                current.setLength(0)
                previousWasLowercase = false
            }
        }
        if (current.isNotEmpty()) result.add(current.toString().lowercase())
        return result
    }
}
