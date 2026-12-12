package com.example.one_fraud_vision.ui.design

/** 結果頁底部動作列上的三個動作;[tag] 是自動化測試用的 testTag。 */
enum class YzResultAction(val label: String, val tag: String) {
    CALL_165("撥打 165", "result_call165"),
    TELL_FAMILY("告訴家人", "result_tell_family"),
    REPORT_165("向 165 檢舉", "result_report165"),
}

/** 動作列的排法:[primary] 是實心主按鈕,[secondary] 是鏤空次按鈕(依序,有兩顆時並排)。 */
data class YzActionLayout(val primary: YzResultAction, val secondary: List<YzResultAction>)

/**
 * 依等級決定動作列的主次(STYLE_GUIDE §10):
 * 危險=主「撥打 165」、次「告訴家人」「向 165 檢舉」;可疑與無法判定=主「告訴家人」、次「撥打 165」;
 * 安全與舊紀錄=只有主「告訴家人」。
 */
val YzLevel.actionLayout: YzActionLayout
    get() = when (this) {
        YzLevel.DANGER -> YzActionLayout(YzResultAction.CALL_165, listOf(YzResultAction.TELL_FAMILY, YzResultAction.REPORT_165))
        YzLevel.SUSPICIOUS, YzLevel.UNDETERMINED -> YzActionLayout(YzResultAction.TELL_FAMILY, listOf(YzResultAction.CALL_165))
        YzLevel.SAFE, YzLevel.LEGACY -> YzActionLayout(YzResultAction.TELL_FAMILY, emptyList())
    }
