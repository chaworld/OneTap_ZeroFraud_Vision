package com.example.one_fraud_vision.llm

enum class BackendChoice(val prefValue: String) {
    GPU("GPU"), CPU("CPU");

    companion object {
        fun fromPref(value: String?): BackendChoice = entries.firstOrNull { it.prefValue == value } ?: GPU
    }
}

/** 載入失敗後下一個要試的後端;null = 沒有退路。GPU 失敗改 CPU 一次,CPU 失敗就放棄。 */
fun nextBackendAfterFailure(failed: BackendChoice): BackendChoice? =
    if (failed == BackendChoice.GPU) BackendChoice.CPU else null

/** 顯示在引擎狀態上的後端字串。 */
fun backendLabel(actual: BackendChoice, fellBackFromGpu: Boolean): String =
    if (fellBackFromGpu) "CPU(GPU 失敗自動改用)" else actual.prefValue
