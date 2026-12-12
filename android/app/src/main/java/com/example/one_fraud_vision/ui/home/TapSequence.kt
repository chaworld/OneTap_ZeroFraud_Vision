package com.example.one_fraud_vision.ui.home

/**
 * 連點偵測:[windowMs] 毫秒內連續點 [required] 下才算數。
 * 每次點擊先丟掉超過時間窗的舊點擊再計數,所以超時後會從頭重算;達標後歸零。
 */
class TapSequence(private val required: Int = 3, private val windowMs: Long = 1_500L) {
    private val taps = ArrayDeque<Long>()

    /** 回傳這一下是否湊滿連點。 */
    fun onTap(nowMs: Long): Boolean {
        while (taps.isNotEmpty() && nowMs - taps.first() > windowMs) taps.removeFirst()
        taps.addLast(nowMs)
        if (taps.size >= required) {
            taps.clear()
            return true
        }
        return false
    }
}
