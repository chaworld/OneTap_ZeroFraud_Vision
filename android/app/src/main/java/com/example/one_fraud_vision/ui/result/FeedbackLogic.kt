package com.example.one_fraud_vision.ui.result

import com.example.one_fraud_vision.cloud.FeedbackKind
import com.example.one_fraud_vision.cloud.FeedbackOutcome

/** 「回報判斷有誤」與「請雲端再確認」的固定文案(逐字對照 iOS)。 */
object ResultFlowCopy {
    const val FEEDBACK_BUTTON = "回報判斷有誤"
    const val FEEDBACK_QUESTION = "這次的判斷哪裡不對？"
    const val FEEDBACK_NOTE_LABEL = "備註（選填）"
    const val FEEDBACK_SEND = "送出回報"
    const val FEEDBACK_SENDING = "送出中"
    const val FEEDBACK_CLOSE = "關閉"
    const val FEEDBACK_DONE = "完成"
    const val FEEDBACK_PRIVACY =
        "備註裡的電話、身分證字號、Email 等個人資料，會先在手機上遮蔽才送出。回報只用來改進判斷，不會回覆你。"
    const val FEEDBACK_FALLBACK_FAILURE = "回報沒有送出成功，請稍後再試。"

    const val RECHECK_BUTTON = "請雲端再確認"
    const val RECHECK_RUNNING = "雲端確認中"
    const val RECHECK_NOTE = "這份判斷是在手機上做的。按下後會把已遮蔽個人資料的內容送雲端，再確認一次。"
    const val RECHECK_FALLBACK_FAILURE = "雲端這次沒有確認成功。原本的判斷沒有改變，稍後可以再按一次。"
}

/** 三個單選項;[kind] 是送給後端的類型。 */
enum class FeedbackChoice(val label: String, val kind: FeedbackKind) {
    NOT_SCAM("這不是詐騙", FeedbackKind.FALSE_POSITIVE),
    IS_SCAM("這其實是詐騙", FeedbackKind.FALSE_NEGATIVE),
    OTHER("其他", FeedbackKind.OTHER),
}

/** 回報表單的狀態。純資料:每個動作回傳新狀態。 */
data class FeedbackForm(
    val choice: FeedbackChoice? = null,
    val note: String = "",
    val sending: Boolean = false,
    val outcome: FeedbackOutcome? = null,
) {
    val didSend: Boolean get() = outcome is FeedbackOutcome.Sent

    /** 沒選類別、送出中、已送出成功都不能(再)送。 */
    val canSend: Boolean get() = choice != null && !sending && !didSend

    /** 成功後關閉鈕變「完成」。 */
    val closeLabel: String get() = if (didSend) ResultFlowCopy.FEEDBACK_DONE else ResultFlowCopy.FEEDBACK_CLOSE

    val sendLabel: String get() = if (sending) ResultFlowCopy.FEEDBACK_SENDING else ResultFlowCopy.FEEDBACK_SEND

    val noteCounter: String get() = "${note.length}/$MAX_NOTE"

    /** 送出中或已成功時不能改選項。 */
    fun select(value: FeedbackChoice): FeedbackForm = if (sending || didSend) this else copy(choice = value, outcome = null)

    /** 備註超過 500 字截斷(不切斷 surrogate pair)。 */
    fun withNote(text: String): FeedbackForm {
        if (sending || didSend) return this
        return copy(note = clampNote(text))
    }

    fun begin(): FeedbackForm = copy(sending = true, outcome = null)

    fun finish(result: FeedbackOutcome): FeedbackForm = copy(sending = false, outcome = result)

    companion object {
        const val MAX_NOTE = 500

        fun clampNote(text: String): String {
            if (text.length <= MAX_NOTE) return text
            val cut = if (Character.isHighSurrogate(text[MAX_NOTE - 1])) MAX_NOTE - 1 else MAX_NOTE
            return text.substring(0, cut)
        }
    }
}
