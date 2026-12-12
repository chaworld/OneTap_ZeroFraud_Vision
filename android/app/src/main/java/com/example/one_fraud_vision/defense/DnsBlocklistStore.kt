package com.example.one_fraud_vision.defense

import android.content.Context
import com.example.one_fraud_vision.data.local.AppDatabase

/** 記憶體中的 DNS 黑名單(行程內唯一)。[reload] 從 Room 整批重讀並原子換新,須在背景執行緒呼叫。 */
internal object DnsBlocklistStore {
    private val lock = Any()

    @Volatile
    var current: DnsBlocklist = DnsBlocklist.EMPTY
        private set

    fun reload(context: Context) {
        synchronized(lock) {
            val entries = AppDatabase.getDatabase(context.applicationContext).scamUrlDao().hostOnlyEntries()
            current = DnsBlocklist.fromEntries(entries)
        }
    }

    /** 防護停止後釋放記憶體。 */
    fun clear() {
        synchronized(lock) { current = DnsBlocklist.EMPTY }
    }
}
