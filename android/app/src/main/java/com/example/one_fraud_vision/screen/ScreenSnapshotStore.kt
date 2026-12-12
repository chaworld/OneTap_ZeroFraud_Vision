package com.example.one_fraud_vision.screen

/**
 * 無障礙服務抓到的「最近一個一般 App 畫面」的文字。只放記憶體,不落地:畫面文字可能含個資。
 *
 * 語音助理或一指視界自己出現在前景時不覆蓋快照,所以觸發時拿到的是使用者喚起助理前看的那個畫面。
 */
class ScreenSnapshotStore(private val clock: () -> Long = System::currentTimeMillis) {

    data class Snapshot(val packageName: String, val text: String, val atMillis: Long)

    @Volatile private var latest: Snapshot? = null

    fun put(packageName: String, text: String) {
        if (text.isBlank()) return
        latest = Snapshot(packageName, text, clock())
    }

    /** 取得不超過 [maxAgeMillis] 的快照;太舊就當作沒有,避免分析到早已離開的畫面。 */
    fun fresh(maxAgeMillis: Long = DEFAULT_MAX_AGE_MS): Snapshot? {
        val s = latest ?: return null
        return if (clock() - s.atMillis <= maxAgeMillis) s else null
    }

    /** 不看時間,只要快照屬於 [packageName] 就給(畫面靜止時不會有新事件更新快照)。 */
    fun forPackage(packageName: String?): Snapshot? = latest?.takeIf { it.packageName == packageName }

    fun clear() { latest = null }

    companion object {
        const val DEFAULT_MAX_AGE_MS = 2 * 60 * 1000L

        /** 無障礙服務與捷徑 Activity 在同一個行程,共用這一份。 */
        val shared = ScreenSnapshotStore()
    }
}
