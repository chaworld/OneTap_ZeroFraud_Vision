package com.example.one_fraud_vision.screen

/**
 * 把無障礙節點樹走訪得到的文字片段整理成一段分析輸入。純邏輯,不依賴 Android。
 *
 * - 密碼欄位由呼叫端略過,不會進來。
 * - 相鄰重複(同一段同時出現在 text 與 contentDescription)只留一份。
 * - 總長截在 [maxChars] 內,不切斷 surrogate pair。
 */
class ScreenTextCollector(private val maxChars: Int = MAX_CHARS) {

    private val seen = HashSet<String>()
    private val sb = StringBuilder()

    val isFull: Boolean get() = sb.length >= maxChars

    fun add(piece: CharSequence?) {
        if (piece == null || isFull) return
        val t = piece.toString().trim()
        if (t.isEmpty() || !seen.add(t)) return
        if (sb.isNotEmpty()) sb.append('\n')
        sb.append(t)
    }

    fun result(): String {
        if (sb.length <= maxChars) return sb.toString()
        val cut = if (Character.isHighSurrogate(sb[maxChars - 1])) maxChars - 1 else maxChars
        return sb.substring(0, cut)
    }

    companion object {
        const val MAX_CHARS = 8000
    }
}
