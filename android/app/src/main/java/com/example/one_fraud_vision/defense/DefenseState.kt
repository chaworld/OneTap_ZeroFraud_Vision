package com.example.one_fraud_vision.defense

/** 主動防禦(本機 VPN 只接管 DNS)的執行狀態,由 [DefenseController.state] 對外發布。 */
sealed interface DefenseState {
    /** 未啟動。 */
    data object Off : DefenseState

    /** 正在建立 VPN 通道並載入黑名單。 */
    data object Starting : DefenseState

    /** 已啟動,DNS 查詢正在過濾。 */
    data object On : DefenseState

    /** 無法啟動或中途中斷;message 可直接顯示給使用者。 */
    data class Error(val message: String) : DefenseState
}

/**
 * 攔截事件的回報介面。可能在背景執行緒被呼叫,實作不得長時間阻塞(例如寫資料庫請丟到自己的 scope)。
 * 每個被攔下的 DNS 查詢呼叫一次(同一網域的 A / AAAA 會各一次),需要合併重複事件由實作端處理。
 */
fun interface BlockEventRecorder {
    fun onBlocked(domain: String, atMillis: Long)
}
