package com.example.one_fraud_vision.data.blacklist

import com.example.one_fraud_vision.core.BlacklistHit
import com.example.one_fraud_vision.core.BlacklistMatcher

/**
 * 黑名單比對的純邏輯:取候選 → 分批查 host 條目 → 對每個 host 區間查帶路徑的條目 → 加上 regex 條目 → 比對。不依賴 Android。
 * [findInRange] 收 (lo, hi),回傳 url 在 [lo, hi) 內的條目;這裡對每個 host 傳 ("host/", "host0"),撈出以 "host/" 開頭的路徑條目。
 * 預設不查路徑條目(只給不碰資料庫的比對測試用);實際查庫的呼叫端([com.example.one_fraud_vision.data.BlacklistRepository])一定要傳。
 */
object BlacklistLookupLogic {
    fun match(
        urls: List<String>,
        findExisting: (List<String>) -> List<String>,
        regexEntries: () -> List<String>,
        chunkSize: Int,
        findInRange: (String, String) -> List<String> = { _, _ -> emptyList() }
    ): List<BlacklistHit> {
        if (urls.isEmpty()) return emptyList()
        val candidates = urls.flatMap { BlacklistCandidates.hostsFor(it) }.distinct()
        val found = LinkedHashSet<String>()
        candidates.chunked(chunkSize).forEach { found.addAll(findExisting(it)) }
        // '0' 緊接在 '/' 之後:[host/, host0) 剛好是以 "host/" 開頭的所有條目
        candidates.forEach { found.addAll(findInRange("$it/", "${it}0")) }
        found.addAll(regexEntries())
        return if (found.isEmpty()) emptyList() else BlacklistMatcher(found).match(urls)
    }
}
