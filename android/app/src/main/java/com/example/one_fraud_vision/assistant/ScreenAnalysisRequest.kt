package com.example.one_fraud_vision.assistant

/**
 * 把語音助理傳來的螢幕內容整理成分析輸入。純邏輯,不碰 Android,方便單元測試。
 *
 * 助理可能只給文字、只給網址,或兩者都給;網址已出現在文字裡就不重複附加。
 */
object ScreenAnalysisRequest {

    /** 與雲端上限一致;再長的畫面文字對判斷沒有幫助,只會拖慢本機模型。 */
    const val MAX_CHARS = 8000

    sealed interface Result {
        data class Ok(val text: String) : Result
        data object Empty : Result
    }

    fun compose(screenText: String?, url: String?): Result {
        val body = screenText?.trim().orEmpty()
        val link = url?.trim().orEmpty()
        val merged = when {
            body.isEmpty() && link.isEmpty() -> return Result.Empty
            link.isEmpty() || body.contains(link) -> body
            body.isEmpty() -> link
            else -> "$body\n$link"
        }
        return Result.Ok(truncate(merged))
    }

    /** 截在 [MAX_CHARS] 內,且不切斷 surrogate pair。 */
    private fun truncate(text: String): String {
        if (text.length <= MAX_CHARS) return text
        val cut = if (Character.isHighSurrogate(text[MAX_CHARS - 1])) MAX_CHARS - 1 else MAX_CHARS
        return text.substring(0, cut)
    }
}
