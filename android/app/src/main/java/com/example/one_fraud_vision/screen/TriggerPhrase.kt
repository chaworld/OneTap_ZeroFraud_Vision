package com.example.one_fraud_vision.screen

import java.text.Normalizer

/**
 * 判斷語音助理畫面上的文字是不是「分析螢幕」口令。純邏輯,方便單元測試。
 *
 * Gemini 會把使用者說的話顯示在自己的視窗裡;語音轉文字可能出現「螢幕/屏幕/畫面」、
 * 中間夾空白或標點、全形英文、前面帶「OK Google」等變化,所以先 NFKC 正規化再比對。
 *
 * 去掉喚醒詞與少數客套詞(請、幫我、一下…)後,剩下的必須「剛好」是口令,
 * 這樣 Gemini 自己的回覆(「好的,我來分析螢幕」「我會分析螢幕上的內容」)不會誤觸發。
 */
object TriggerPhrase {

    private val PHRASES = setOf("分析螢幕", "分析屏幕", "分析畫面", "分析荧幕", "分析熒幕", "分析萤幕", "分析画面")

    private val WAKE_WORDS = listOf("okgoogle", "heygoogle", "嘿google", "ok谷歌")

    /** 使用者口語常帶、但 Gemini 回覆裡不會單獨出現成整句的詞。長的放前面,避免先吃掉短的。 */
    private val FILLERS = listOf("請幫我", "幫我", "幫忙", "麻煩", "一下", "請", "吧", "喔")

    fun matches(raw: CharSequence?): Boolean {
        if (raw.isNullOrBlank()) return false
        var s = normalize(raw.toString())
        for (w in WAKE_WORDS) s = s.replace(w, "")
        if (s in PHRASES) return true
        for (f in FILLERS) s = s.replace(f, "")
        return s in PHRASES
    }

    /** NFKC(全形轉半形)、轉小寫、去掉空白與標點,只留文字與數字。 */
    fun normalize(s: String): String {
        val n = Normalizer.normalize(s, Normalizer.Form.NFKC)
        return buildString(n.length) {
            for (ch in n) if (Character.isLetterOrDigit(ch)) append(ch.lowercaseChar())
        }
    }
}
