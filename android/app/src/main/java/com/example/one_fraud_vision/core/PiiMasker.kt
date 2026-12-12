package com.example.one_fraud_vision.core

object PiiMasker {

    private val email = Regex("[A-Za-z0-9._%+\\-]+@[A-Za-z0-9\\-]+(?:\\.[A-Za-z0-9\\-]+)+")
    private val nationalId = Regex("(?<![A-Za-z0-9])[A-Za-z][12A-Da-d89]\\d{8}(?![A-Za-z0-9])")
    private val creditCard = Regex("(?<!\\d)\\d(?:[ \\-]?\\d){12,18}(?!\\d)")
    private val phones = listOf(
        Regex("\\+886[-\\s]?9\\d{2}[-\\s]?\\d{3}[-\\s]?\\d{3}(?!\\d)"),
        Regex("(?<!\\d)09\\d{2}[-\\s]?\\d{3}[-\\s]?\\d{3}(?!\\d)"),
        Regex("(?<!\\d)\\(0\\d{1,2}\\)\\d{3,4}-?\\d{4}(?!\\d)"),
        Regex("(?<!\\d)0\\d{1,2}[-\\s]?\\d{3,4}[-\\s]?\\d{4}(?!\\d)")
    )
    private val bankAccount = Regex("(?<!\\d)\\d{10,16}(?!\\d)")

    private fun toHalfWidthDigits(text: String): String {
        val sb = StringBuilder(text.length)
        for (c in text) sb.append(if (c in '０'..'９') ('0' + (c - '０')) else c)
        return sb.toString()
    }

    private fun luhnOk(digits: String): Boolean {
        var sum = 0
        var alt = false
        for (i in digits.length - 1 downTo 0) {
            var d = digits[i] - '0'
            if (alt) {
                d *= 2
                if (d > 9) d -= 9
            }
            sum += d
            alt = !alt
        }
        return sum % 10 == 0
    }

    fun mask(text: String): MaskResult {
        val counts = LinkedHashMap<PiiType, Int>()
        fun bump(t: PiiType) { counts[t] = (counts[t] ?: 0) + 1 }

        // 先遮 Email 帳號、保留網域(網域是判斷寄件者身分的線索,例如自稱企業卻用 gmail.com);
        // 「[Email]@網域」的網域前面有 '@',UrlExtractor 的 lookbehind 不會把它當網址保護
        val half = toHalfWidthDigits(text)
        val afterEmail = email.replace(half) { m ->
            bump(PiiType.EMAIL)
            PiiType.EMAIL.placeholder + "@" + m.value.substringAfter('@')
        }

        // 網址區段不套文字規則,改由 UrlQueryRedactor 遮 query 參數與 fragment(正規化長度不變,範圍可直接套用在 afterEmail 上)
        val ranges = UrlExtractor.findRanges(afterEmail)
        val out = StringBuilder()
        var pos = 0
        for (r in ranges) {
            if (r.first > pos) out.append(maskSegment(afterEmail.substring(pos, r.first), ::bump))
            val redacted = UrlQueryRedactor.redact(afterEmail.substring(r.first, r.last + 1))
            out.append(redacted.url)
            repeat(redacted.redactedCount) { bump(PiiType.URL_PARAMETER) }
            pos = r.last + 1
        }
        if (pos < afterEmail.length) out.append(maskSegment(afterEmail.substring(pos), ::bump))
        return MaskResult(out.toString(), counts)
    }

    /** 內部入口:整段文字都當非網址套用文字規則(給 UrlQueryRedactor 判斷參數值,避免互相遞迴)。 */
    internal fun maskWithoutUrlSegments(text: String): MaskResult {
        val counts = LinkedHashMap<PiiType, Int>()
        fun bump(t: PiiType) { counts[t] = (counts[t] ?: 0) + 1 }
        val half = toHalfWidthDigits(text)
        val afterEmail = email.replace(half) { m ->
            bump(PiiType.EMAIL)
            PiiType.EMAIL.placeholder + "@" + m.value.substringAfter('@')
        }
        return MaskResult(maskSegment(afterEmail, ::bump), counts)
    }

    private fun maskSegment(segment: String, bump: (PiiType) -> Unit): String {
        var s = nationalId.replace(segment) { bump(PiiType.NATIONAL_ID); PiiType.NATIONAL_ID.placeholder }
        s = creditCard.replace(s) { m ->
            val digits = m.value.filter { it.isDigit() }
            if (digits.length in 13..19 && luhnOk(digits)) {
                bump(PiiType.CREDIT_CARD)
                PiiType.CREDIT_CARD.placeholder
            } else m.value
        }
        for (p in phones) s = p.replace(s) { bump(PiiType.PHONE); PiiType.PHONE.placeholder }
        s = bankAccount.replace(s) { bump(PiiType.BANK_ACCOUNT); PiiType.BANK_ACCOUNT.placeholder }
        return s
    }
}
