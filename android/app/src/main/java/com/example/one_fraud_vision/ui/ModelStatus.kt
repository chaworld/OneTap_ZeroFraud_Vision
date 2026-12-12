package com.example.one_fraud_vision.ui

import com.example.one_fraud_vision.llm.LlmState

/**
 * 首頁狀態列要顯示的模型狀態。[warning] 為真用警示圖示,否則用資訊圖示;
 * [opensSettings] 為真時整列可點,點了切到設定分頁。
 */
data class ModelStatus(val text: String, val warning: Boolean, val opensSettings: Boolean)

object ModelStatusLine {
    /** 模型就緒時回 null(不顯示);其餘狀態回要顯示的一行字。 */
    fun of(state: LlmState): ModelStatus? = when (state) {
        is LlmState.Ready -> null
        is LlmState.Loading -> ModelStatus("模型載入中…", warning = false, opensSettings = false)
        is LlmState.Idle -> ModelStatus("尚未載入模型，檢查時會自動載入", warning = false, opensSettings = false)
        is LlmState.NoModel -> ModelStatus("尚未下載模型，點此前往設定", warning = true, opensSettings = true)
        is LlmState.Error -> ModelStatus("模型錯誤：${state.message}，點此前往設定", warning = true, opensSettings = true)
    }
}
