package com.example.one_fraud_vision.screen

/**
 * 從 Gemini 浮層的「回答」判斷使用者剛才是不是要它分析螢幕。純邏輯,方便單元測試。
 *
 * 實機(Pixel 11 / Android 17)確認:Gemini 浮層不會顯示使用者說的話,只顯示回答;
 * 使用者說「分析螢幕」時,回答一定圍繞螢幕,例如「我目前無法讀取您的螢幕畫面」
 * 「請在手機上授權截圖權限,這樣我才能幫你分析螢幕畫面」「目前畫面上沒有足夠的資訊讓我進行分析」。
 * 所以條件是:同一段文字同時提到「螢幕/畫面」與「分析/讀取/截圖/授權…」。
 *
 * 限制:Gemini 改說法就可能失效;使用者問 Gemini 其他跟螢幕有關的問題也會觸發。
 */
object GeminiReplyTrigger {

    private val SCREEN_WORDS = listOf("螢幕", "屏幕", "畫面", "萤幕", "画面", "熒幕")
    // 「看到」也涵蓋「看不到/沒辦法看到」;「分享」「提供」是 Gemini 要使用者給畫面時的說法。
    // 不用單字「看」:「畫面很漂亮,值得一看」這類一般回答會誤觸發。
    private val ACTION_WORDS = listOf(
        "分析", "讀取", "读取", "截圖", "截图", "授權", "授权", "存取",
        "看到", "看見", "看不到", "查看", "分享", "提供",
    )

    /** Gemini 介面上本來就有、含「畫面」的按鈕文字,不能當成回答。 */
    private val UI_LABELS = setOf("分享畫面給live")

    /** 回答通常是一整句;太短的多半是按鈕或狀態文字。 */
    private const val MIN_CHARS = 8

    fun matches(raw: CharSequence?): Boolean {
        if (raw.isNullOrBlank()) return false
        val s = TriggerPhrase.normalize(raw.toString())
        if (s.length < MIN_CHARS || s in UI_LABELS) return false
        return SCREEN_WORDS.any { s.contains(it) } && ACTION_WORDS.any { s.contains(it) }
    }
}
