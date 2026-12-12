package com.example.one_fraud_vision.data.blacklist

import com.example.one_fraud_vision.core.BlacklistMatcher

/** 解析 165 黑名單 CSV(表頭含「網域」欄),回傳正規化且去重的條目。 */
object BlacklistCsvParser {
    private const val DOMAIN_HEADER = "網域"
    private const val BOM = '\ufeff'

    fun parse(csv: String): List<String> {
        val text = csv.trimStart(BOM)
        val result = LinkedHashSet<String>()
        var domainIndex = -1
        var headerSeen = false
        forEachRow(text) { row ->
            if (!headerSeen) {
                headerSeen = true
                domainIndex = row.indexOfFirst { it.trim().trimStart(BOM) == DOMAIN_HEADER }
                return@forEachRow domainIndex >= 0
            }
            if (domainIndex < row.size) {
                val raw = row[domainIndex].trim()
                if (raw.isNotEmpty()) BlacklistMatcher.normalizeEntry(raw)?.let { result.add(it) }
            }
            true
        }
        return result.toList()
    }

    /** 逐列讀取(支援雙引號欄位、"" 跳脫、引號內逗號與換行);handler 回 false 即停止。 */
    private fun forEachRow(text: String, handler: (List<String>) -> Boolean) {
        val row = ArrayList<String>()
        val field = StringBuilder()
        var inQuotes = false
        var i = 0
        val n = text.length

        fun endRow(): Boolean {
            row.add(field.toString())
            field.setLength(0)
            val blank = row.size == 1 && row[0].isEmpty()
            val keepGoing = if (blank) true else handler(ArrayList(row))
            row.clear()
            return keepGoing
        }

        while (i < n) {
            val c = text[i]
            if (inQuotes) {
                if (c == '"' && i + 1 < n && text[i + 1] == '"') {
                    field.append('"')
                    i++
                } else if (c == '"') {
                    inQuotes = false
                } else {
                    field.append(c)
                }
            } else {
                when (c) {
                    '"' -> inQuotes = true
                    ',' -> {
                        row.add(field.toString())
                        field.setLength(0)
                    }
                    '\r' -> {}
                    '\n' -> if (!endRow()) return
                    else -> field.append(c)
                }
            }
            i++
        }
        if (field.isNotEmpty() || row.isNotEmpty()) endRow()
    }
}
