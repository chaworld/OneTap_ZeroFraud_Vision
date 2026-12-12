package com.example.one_fraud_vision.core

/**
 * 模型與雲端的文字在顯示前先過這裡:移除規則編號(「第 13 條」「規則 13」)與提示詞內部名稱(「詐騙特徵規則集」等),
 * 避免使用者(包含攻擊者)從結果頁推回提示詞的結構。沒命中任何樣式的文字原樣回傳。
 */
object OutputSanitizer {

    private const val NUM = "[0-9０-９一二三四五六七八九十百]+"
    private const val VERBS = "(?:依據|依|根據|符合|命中|觸發|屬於|對應|違反|參考|見)"

    // 規則編號:第 N 條/項/點/則(可接「規則」「特徵」)、規則/條目/rule N、N 號規則;前面緊接的動詞一起刪
    private val ruleNumber = Regex(
        "(?:$VERBS\\s*)*(?:" +
            "第\\s*$NUM\\s*[條項點則](?:規則集|規則|特徵)?" +
            "|(?:規則|條目|(?<![a-z])rule)\\s*[#＃]?\\s*$NUM" +
            "|第?\\s*$NUM\\s*號\\s*規則" +
            ")",
        RegexOption.IGNORE_CASE
    )

    // 提示詞內部名稱;較長的放前面,避免「系統提示詞」被「系統提示」切掉一半
    private val internalNames = Regex(
        "詐騙特徵規則集|規則集|重要安全規則|判斷原則|輸出格式|系統提示詞|系統提示|提示詞|system\\s*prompt|<<<訊息開始>>>|<<<訊息結束>>>",
        RegexOption.IGNORE_CASE
    )

    private val brackets = Regex("\\([^()]*\\)|（[^（）]*）|\\[[^\\[\\]]*]|【[^【】]*】")
    private val emptyBrackets = Regex("\\(\\s*\\)|（\\s*）|\\[\\s*]|【\\s*】")
    private val whitespaceRun = Regex("\\s+")
    private val separatorBeforeSentenceEnd = Regex("(?:[,，、:：;；]\\s*)+(?=[。!！?？])")
    private val separatorRun = Regex("[,，、:：;；。](?:\\s*[,，、:：;；。])+")
    private val notContent = Regex("[\\p{P}\\p{S}\\s]")
    private const val TRAILING_SEPARATORS = ",，、:：;；"
    private const val LEADING_SEPARATORS = "$TRAILING_SEPARATORS。"
    private const val MIN_CONTENT_CHARS = 2

    /** 回 null = 清完沒剩有意義的內容(或輸入就是 null)。 */
    fun clean(text: String?): String? {
        if (text == null) return null
        var s = brackets.replace(text) { if (hasTarget(it.value)) "" else it.value }
        s = internalNames.replace(s, "")
        s = ruleNumber.replace(s, "")
        if (s == text) return text

        s = emptyBrackets.replace(s, "")
        s = whitespaceRun.replace(s, " ")
        s = separatorBeforeSentenceEnd.replace(s, "")
        s = separatorRun.replace(s) { it.value.take(1) }
        s = s.trimStart { it in LEADING_SEPARATORS || it.isWhitespace() }
            .trimEnd { it in TRAILING_SEPARATORS || it.isWhitespace() }
        return if (notContent.replace(s, "").length < MIN_CONTENT_CHARS) null else s
    }

    /** 逐項 [clean],丟掉清完變 null 的項目,保持順序。 */
    fun cleanAll(items: List<String>): List<String> = items.mapNotNull { clean(it) }

    private fun hasTarget(segment: String): Boolean =
        ruleNumber.containsMatchIn(segment) || internalNames.containsMatchIn(segment)
}
