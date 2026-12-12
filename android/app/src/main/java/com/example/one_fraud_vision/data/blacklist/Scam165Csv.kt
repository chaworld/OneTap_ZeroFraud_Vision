package com.example.one_fraud_vision.data.blacklist

import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.io.Reader

/** 165 名單的 CSV 切列、host 正規化與 160055 解析(對齊 iOS Scam165CSV)。 */
object Scam165Csv {
    private const val BOM = '\ufeff'
    private const val PEEK_LIMIT = 8192
    private const val COLUMN_URL = "網址"
    private const val COLUMN_NAME = "網站名稱"
    private const val COLUMN_COUNT = "件數"

    /** 名單欄位前後常見的雜訊:空白與換行(含全形空白)、問號、分號、逗號、頓號、句點(含全形)、引號、零寬字元。 */
    private val edgeNoise: Set<Char> =
        "?？;；,，、.。\"'“”‘’「」『』　\u200b\u200c\u200d\u2060\ufeff".toSet()

    // region 文字準備

    /** 以 UTF-8 開啟(非法位元組以 U+FFFD 取代)並去掉開頭的 BOM。 */
    fun openText(stream: InputStream): BufferedReader {
        val reader = BufferedReader(InputStreamReader(stream, Charsets.UTF_8), 1 shl 16)
        while (true) {
            reader.mark(1)
            val c = reader.read()
            if (c != BOM.code) {
                reader.reset()
                break
            }
        }
        return reader
    }

    /** 偷看第一個非空白字元但不消耗;內容是空的(或只有空白)回 null。超過 [PEEK_LIMIT] 仍全是空白則視為有內容。 */
    fun peekFirstVisible(reader: BufferedReader): Char? {
        reader.mark(PEEK_LIMIT + 1)
        try {
            var n = 0
            while (n < PEEK_LIMIT) {
                val c = reader.read()
                if (c < 0) return null
                if (!c.toChar().isWhitespace()) return c.toChar()
                n++
            }
            return ' '
        } finally {
            reader.reset()
        }
    }

    // endregion

    // region 160055 解析

    fun parseInvestment(stream: InputStream): Scam165Parse {
        val reader = openText(stream)
        val first = peekFirstVisible(reader) ?: return Scam165Parse.Failed(Scam165ParseError.EMPTY)
        if (first == '<') return Scam165Parse.Failed(Scam165ParseError.NOT_CSV)

        var headerSeen = false
        var urlIndex = 0
        var nameIndex = -1
        var countIndex = -1
        var missing = false
        val byHost = LinkedHashMap<String, Scam165Entry>()

        forEachRow(reader) { row ->
            if (!headerSeen) {
                headerSeen = true
                val names = row.map { it.trim() }
                urlIndex = names.indexOf(COLUMN_URL)
                if (urlIndex < 0) {
                    missing = true
                    return@forEachRow false
                }
                nameIndex = names.indexOf(COLUMN_NAME)
                countIndex = names.indexOf(COLUMN_COUNT)
                return@forEachRow true
            }
            val host = if (urlIndex < row.size) normalizeHost(row[urlIndex]) else null
            if (host == null) return@forEachRow true
            val entry = Scam165Entry(
                host = host,
                siteName = field(row, nameIndex),
                reportCount = field(row, countIndex).replace(",", "").toIntOrNull() ?: 0,
                source = Scam165Source.INVESTMENT
            )
            val existing = byHost[host]
            byHost[host] = if (existing == null) entry else mergeInvestment(existing, entry)
            true
        }
        if (!headerSeen) return Scam165Parse.Failed(Scam165ParseError.EMPTY)
        if (missing) return Scam165Parse.Failed(Scam165ParseError.MISSING_URL_COLUMN)
        return Scam165Parse.Ok(byHost.values.toList())
    }

    /** 同 host 重複:件數取較大者(站名跟著件數較大的那筆,空的退回另一筆)。 */
    private fun mergeInvestment(a: Scam165Entry, b: Scam165Entry): Scam165Entry {
        val winner = if (b.reportCount > a.reportCount) b else a
        val loser = if (b.reportCount > a.reportCount) a else b
        return winner.copy(siteName = winner.siteName.ifEmpty { loser.siteName })
    }

    internal fun field(row: List<String>, index: Int): String =
        if (index < 0 || index >= row.size) "" else row[index].trim()

    // endregion

    // region RFC 4180

    /**
     * 逐字掃描,一列一列交給 [body],不把整份檔案的列同時留在記憶體。[body] 回 false 就停止。
     * 支援 CRLF / LF / 單獨 CR 換列、雙引號欄位、"" 跳脫、引號內的逗號與換行。全空的列略過。
     */
    fun forEachRow(reader: Reader, body: (List<String>) -> Boolean) {
        val row = ArrayList<String>()
        val field = StringBuilder()
        var inQuotes = false
        var fieldStarted = false
        var quotePending = false
        var skipLineFeed = false
        var stopped = false

        fun endField() {
            row.add(field.toString())
            field.setLength(0)
            fieldStarted = false
        }

        fun endRow() {
            endField()
            val blank = row.size == 1 && row[0].isEmpty()
            if (!blank && !body(ArrayList(row))) stopped = true
            row.clear()
        }

        while (true) {
            val code = reader.read()
            if (code < 0) break
            val c = code.toChar()
            if (skipLineFeed) {
                skipLineFeed = false
                if (c == '\n') continue
            }
            if (quotePending) {
                quotePending = false
                if (c == '"') {
                    field.append('"')
                    continue
                }
                inQuotes = false
            } else if (inQuotes) {
                if (c == '"') quotePending = true else field.append(c)
                continue
            }
            when {
                c == '"' && !fieldStarted -> {
                    inQuotes = true
                    fieldStarted = true
                }
                c == ',' -> endField()
                c == '\n' -> endRow()
                c == '\r' -> {
                    endRow()
                    skipLineFeed = true
                }
                else -> {
                    field.append(c)
                    fieldStarted = true
                }
            }
            if (stopped) return
        }
        if (fieldStarted || field.isNotEmpty() || row.isNotEmpty()) endRow()
    }

    // endregion

    // region host 正規化與查詢鍵

    /** 把一格(網址、網域、萬用字元列)正規化成小寫 host;空白、雜訊、無法解析、沒有點的裸 TLD 回 null。 */
    fun normalizeHost(raw: String): String? {
        var text = raw.trim { it.isWhitespace() || it in edgeNoise }
        if (text.isEmpty()) return null
        text = text.filterNot { it == '\t' || it == '\r' || it == '\n' }
        var host = hostname(if (text.contains("://")) text else "//$text") ?: return null
        host = host.trim('.').lowercase()
        if (host.startsWith("*.")) host = host.substring(2)
        if (host.startsWith("www.")) host = host.substring(4)
        if (host.isEmpty() || !host.contains('.')) return null
        return host
    }

    /** 模擬 Python urlsplit(url).hostname:只在有 scheme:// 或 // 開頭時才有 netloc。 */
    private fun hostname(url: String): String? {
        var rest = url
        val colon = rest.indexOf(':')
        if (colon > 0) {
            val candidate = rest.substring(0, colon)
            if (candidate[0].isAsciiLetter() &&
                candidate.all { it.isAsciiLetter() || it in '0'..'9' || it == '+' || it == '-' || it == '.' }
            ) {
                rest = rest.substring(colon + 1)
            }
        }
        if (!rest.startsWith("//")) return null
        rest = rest.substring(2)
        val end = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }
        val netloc = if (end < 0) rest else rest.substring(0, end)
        if (netloc.contains('[') != netloc.contains(']')) return null
        var hostinfo = netloc
        val at = hostinfo.lastIndexOf('@')
        if (at >= 0) hostinfo = hostinfo.substring(at + 1)
        val name = if (hostinfo.contains('[')) {
            hostinfo.substring(hostinfo.indexOf('[') + 1).takeWhile { it != ']' }
        } else {
            hostinfo.takeWhile { it != ':' }
        }
        return name.ifEmpty { null }
    }

    private fun Char.isAsciiLetter() = this in 'a'..'z' || this in 'A'..'Z'

    /** 會讓 host 後綴比對成立的所有鍵:host 本身與每個「.」之後的剩餘部分。a.b.example → [a.b.example, b.example, example]。 */
    fun lookupKeys(host: String): List<String> {
        if (host.isEmpty()) return emptyList()
        val keys = arrayListOf(host)
        var i = host.indexOf('.')
        while (i >= 0) {
            val rest = host.substring(i + 1)
            if (rest.isNotEmpty()) keys.add(rest)
            i = host.indexOf('.', i + 1)
        }
        return keys
    }

    // endregion
}
