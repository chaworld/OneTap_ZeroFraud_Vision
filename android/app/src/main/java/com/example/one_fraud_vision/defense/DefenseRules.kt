package com.example.one_fraud_vision.defense

/** 主動防禦的提示文字與狀態轉換規則。純邏輯、不依賴 Android,可直接在 JVM 測試。 */
internal object DefenseRules {
    const val NOT_AUTHORIZED = "尚未允許 VPN"
    const val START_FAILED = "無法啟動主動防禦，請再試一次"

    /**
     * VPN 通道建立失敗時給使用者的提示。只有確定還沒授權([consentMissing],即 VpnService.prepare 回非 null)
     * 才說「尚未允許 VPN」;授權沒問題卻建立失敗,一律當一般啟動失敗,以免誤導使用者去找授權。
     */
    fun tunnelFailureMessage(consentMissing: Boolean): String = if (consentMissing) NOT_AUTHORIZED else START_FAILED

    /** 服務結束時對外發布的狀態:出錯的結果要保留給 UI 顯示,其餘都回到 [DefenseState.Off]。 */
    fun stateAfterServiceEnds(current: DefenseState): DefenseState =
        if (current is DefenseState.Error) current else DefenseState.Off
}
