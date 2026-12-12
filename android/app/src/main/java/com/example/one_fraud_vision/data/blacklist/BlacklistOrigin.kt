package com.example.one_fraud_vision.data.blacklist

import com.example.one_fraud_vision.core.BlacklistHit
import com.example.one_fraud_vision.core.UrlExtractor

/** 黑名單命中的來源。 */
sealed class BlacklistOrigin {
    /** 165 名單;[siteName] 不含來源前綴,可能為空。 */
    data class Scam165(val source: Scam165Source, val siteName: String) : BlacklistOrigin()

    /** 先前雲端判定為詐騙、存在本機的網域(未過期)。 */
    object Cloud : BlacklistOrigin() {
        override fun toString() = "Cloud"
    }
}

data class BlacklistMatch(val hit: BlacklistHit, val origin: BlacklistOrigin)

/** 雲端回傳網域的本機儲存最小操作面(正式版是 Room DAO,測試用記憶體實作)。 */
interface CloudBlockedStore {
    fun deleteExpired(now: Long)

    /** 以 host 為鍵新增;已存在的更新 addedAt 與 expiresAt。 */
    fun upsert(host: String, addedAt: Long, expiresAt: Long)

    /** [keys] 之中未過期(expiresAt > now)的 host。 */
    fun activeHosts(keys: List<String>, now: Long): List<String>
}

/** 雲端回傳危險網域的寫入與查詢純邏輯。 */
object CloudBlockedLogic {
    const val MAX_HOSTS = 50
    const val RETENTION_DAYS = 30
    const val RETENTION_MS = RETENTION_DAYS * 24L * 60 * 60 * 1000

    /** 最多取前 [MAX_HOSTS] 個,正規化去重,先刪過期再寫入(已存在的更新到期日)。回傳實際寫入的筆數。 */
    fun record(rawHosts: List<String>, now: Long, store: CloudBlockedStore): Int {
        val hosts = rawHosts.take(MAX_HOSTS).mapNotNullTo(LinkedHashSet()) { Scam165Csv.normalizeHost(it) }
        store.deleteExpired(now)
        for (host in hosts) store.upsert(host, now, now + RETENTION_MS)
        return hosts.size
    }

    /** 未過期的雲端網域中,host 本身或其上層網域命中者(多筆取最長)。 */
    fun find(host: String, now: Long, store: CloudBlockedStore): String? {
        val keys = Scam165Csv.lookupKeys(host)
        if (keys.isEmpty()) return null
        return store.activeHosts(keys, now).maxByOrNull { it.length }
    }
}

/** 黑名單查詢加上命中來源:先查 165,沒命中才查未過期的雲端網域。 */
object BlacklistOriginLogic {
    fun match(
        urls: List<String>,
        now: Long,
        match165: (List<String>) -> List<BlacklistHit>,
        findRows: (List<String>) -> List<Scam165Row>,
        cloud: CloudBlockedStore
    ): List<BlacklistMatch> {
        if (urls.isEmpty()) return emptyList()
        val hits165 = match165(urls)
        val rowsByUrl: Map<String, Scam165Row> =
            if (hits165.isEmpty()) emptyMap()
            else findRows(hits165.map { it.matchedEntry }.distinct()).associateBy { it.url }
        val hitByUrl = HashMap<String, BlacklistHit>()
        for (h in hits165) hitByUrl.putIfAbsent(h.url, h)

        val out = ArrayList<BlacklistMatch>()
        for (url in urls) {
            val hit = hitByUrl[url]
            if (hit != null) {
                // regex 等沒有資料列可查的條目,視為 160055 舊資料
                val row = rowsByUrl[hit.matchedEntry]
                val (source, name) = Scam165Source.decode(row?.source, row?.siteName)
                out.add(BlacklistMatch(hit, BlacklistOrigin.Scam165(source, name)))
                continue
            }
            val host = UrlExtractor.hostOf(url)?.let { Scam165Csv.normalizeHost(it) } ?: continue
            val cloudHost = CloudBlockedLogic.find(host, now, cloud) ?: continue
            out.add(BlacklistMatch(BlacklistHit(url, cloudHost), BlacklistOrigin.Cloud))
        }
        return out
    }
}
