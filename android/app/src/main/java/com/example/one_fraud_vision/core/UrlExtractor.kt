package com.example.one_fraud_vision.core

object UrlExtractor {

    private const val URL_CHARS = "A-Za-z0-9\\-._~:/?#\\[\\]@!\\$&'()*+,;=%"
    private const val TLDS =
        "com\\.tw|net\\.tw|org\\.tw|com|net|org|info|biz|xyz|top|vip|cc|io|me|tw|shop|club|site|online|app|link|live|co|ly|gl"

    private val urlRegex = Regex(
        "https?://[$URL_CHARS]+" +
            "|(?<![A-Za-z0-9@./:\\-])" +
            "(?:[A-Za-z0-9](?:[A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?\\.)+(?:$TLDS)" +
            "(?![A-Za-z0-9\\-]|\\.[A-Za-z0-9])" +
            "(?::\\d{1,5})?(?:/[$URL_CHARS]*)?",
        RegexOption.IGNORE_CASE
    )

    private val ideographicDotInDomain = Regex("(?<=[A-Za-z0-9\\-])。(?=[A-Za-z0-9])")
    private val schemeRegex = Regex("^[A-Za-z][A-Za-z0-9+.\\-]*://")
    private val portRegex = Regex(":\\d*$")

    /** 長度不變的正規化:全形句點視為點(「。」只在網域中間才轉) */
    internal fun normalize(text: String): String =
        ideographicDotInDomain.replace(text.replace('．', '.').replace('｡', '.'), ".")

    private fun trimTrailing(raw: String): String {
        var s = raw
        while (s.isNotEmpty()) {
            val c = s.last()
            val strip = when (c) {
                '.', ',', ';', ':', '!', '?', '\'', ']' -> true
                ')' -> !s.contains('(')
                else -> false
            }
            if (!strip) break
            s = s.dropLast(1)
        }
        return s
    }

    /** 回傳每個網址在正規化後文字(長度與原文相同)中的範圍 */
    internal fun findRanges(text: String): List<IntRange> {
        val normalized = normalize(text)
        val ranges = ArrayList<IntRange>()
        for (m in urlRegex.findAll(normalized)) {
            val trimmed = trimTrailing(m.value)
            if (trimmed.isEmpty()) continue
            ranges.add(m.range.first until (m.range.first + trimmed.length))
        }
        return ranges
    }

    fun extract(text: String): List<String> {
        val normalized = normalize(text)
        val seen = LinkedHashSet<String>()
        for (r in findRanges(text)) seen.add(normalized.substring(r.first, r.last + 1))
        return seen.toList()
    }

    private fun stripScheme(url: String): String = schemeRegex.replace(url.trim(), "")

    /** 回傳小寫 host(去 www.、port、結尾點)與小寫 path(去 query/fragment、去結尾 /,無 path 為空字串) */
    internal fun hostAndPath(url: String): Pair<String, String>? {
        val rest = stripScheme(url)
        val authEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }.let { if (it < 0) rest.length else it }
        var host = rest.substring(0, authEnd)
        host = portRegex.replace(host.substringAfterLast('@'), "").lowercase().trimEnd('.')
        host = host.removePrefix("www.")
        if (host.isEmpty() || !host.contains('.')) return null
        var path = rest.substring(authEnd)
        val cut = path.indexOfFirst { it == '?' || it == '#' }
        if (cut >= 0) path = path.substring(0, cut)
        path = path.lowercase().trimEnd('/')
        return host to path
    }

    fun hostOf(url: String): String? = hostAndPath(normalize(url))?.first
}
