package com.example.one_fraud_vision.screen

/**
 * 「助理這一輪要不要觸發」的規則,從無障礙服務抽出來方便單元測試。
 *
 * - 助理這一輪第一次出現(不論事件種類)只記基準:當下畫面上已有的符合文字(舊回答)之後都不算。
 * - 之後只有基準以外的新符合文字才觸發;每輪最多一次。
 * - 冷卻中不觸發也不標記,免得這一輪被冷卻吃掉後整輪都不再觸發。
 * - 前景換成別的 App/桌面/一指視界自己 → [endSession],下一輪重新開始。
 */
class AssistantTriggerGate(
    private val cooldownMillis: Long,
    private val clock: () -> Long,
) {
    private var present = false
    private var triggered = false
    private var baseline: Set<String> = emptySet()
    private var lastTriggerAt: Long? = null

    /**
     * 助理視窗有事件時呼叫。[matchingTexts] 只在需要時才算(走訪節點樹有成本)。
     * 回傳 true 代表這次要觸發。
     */
    fun onAssistantEvent(isWindowStateChanged: Boolean, matchingTexts: () -> Set<String>): Boolean {
        if (isWindowStateChanged || !present) {
            // 同一輪裡再來的 STATE_CHANGED(例如面板展開)不重算基準,否則剛出現的回答會被收進基準而漏觸發
            if (!present) {
                present = true
                baseline = matchingTexts()
            }
            return false
        }
        if (triggered || inCooldown()) return false
        if (matchingTexts().none { it !in baseline }) return false
        triggered = true
        lastTriggerAt = clock()
        return true
    }

    fun endSession() {
        present = false
        triggered = false
    }

    private fun inCooldown(): Boolean {
        val last = lastTriggerAt ?: return false
        return clock() - last < cooldownMillis
    }
}
