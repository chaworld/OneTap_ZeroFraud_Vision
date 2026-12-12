package com.example.one_fraud_vision.data

import android.content.Context
import android.util.Log
import com.example.one_fraud_vision.core.BlacklistHit
import com.example.one_fraud_vision.core.BlacklistMatcher
import com.example.one_fraud_vision.data.blacklist.BlacklistLookupLogic
import com.example.one_fraud_vision.data.blacklist.BlacklistMatch
import com.example.one_fraud_vision.data.blacklist.BlacklistOriginLogic
import com.example.one_fraud_vision.data.blacklist.CloudBlockedLogic
import com.example.one_fraud_vision.data.blacklist.DaoCloudBlockedStore
import com.example.one_fraud_vision.data.blacklist.DaoScam165RowStore
import com.example.one_fraud_vision.data.blacklist.HttpScam165Fetcher
import com.example.one_fraud_vision.data.blacklist.PrefsScam165StateStore
import com.example.one_fraud_vision.data.blacklist.Scam165Fetcher
import com.example.one_fraud_vision.data.blacklist.Scam165Row
import com.example.one_fraud_vision.data.blacklist.Scam165UpdateOutcome
import com.example.one_fraud_vision.data.blacklist.Scam165Updater
import com.example.one_fraud_vision.data.local.AppDatabase
import com.example.one_fraud_vision.data.local.model.ScamUrl
import com.example.one_fraud_vision.pipeline.BlacklistLookup
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

data class BlacklistStats(val count: Int, val lastUpdatedMillis: Long?)

class BlacklistRepository(context: Context) : BlacklistLookup {
    private val appContext = context.applicationContext
    private val dao by lazy { AppDatabase.getDatabase(appContext).scamUrlDao() }
    private val cloudDao by lazy { AppDatabase.getDatabase(appContext).localBlockedHostDao() }
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** 既有簽章:165 命中,加上未過期的雲端回傳網域。要知道命中來源請用 [matchWithOrigin]。 */
    override suspend fun match(urls: List<String>): List<BlacklistHit> = matchWithOrigin(urls).map { it.hit }

    /** 同 [match],每筆命中多帶來源(165 的哪個來源與站名,或雲端回傳)。165 沒命中才查雲端網域。 */
    suspend fun matchWithOrigin(
        urls: List<String>,
        now: Long = System.currentTimeMillis()
    ): List<BlacklistMatch> = withContext(Dispatchers.IO) {
        BlacklistOriginLogic.match(
            urls = urls,
            now = now,
            match165 = { BlacklistLookupLogic.match(it, dao::findExisting, dao::regexEntries, QUERY_CHUNK, dao::findInRange) },
            findRows = { entries -> entries.chunked(QUERY_CHUNK).flatMap { dao.findRows(it) }.map { Scam165Row(it.url, it.source, it.siteName) } },
            cloud = DaoCloudBlockedStore(cloudDao)
        )
    }

    /**
     * 記錄雲端回傳的危險網域:最多取前 50 個、正規化、先刪過期、已存在的把到期日更新到 30 天後。
     * 回傳實際寫入的筆數。
     */
    suspend fun recordCloudBlockedHosts(hosts: List<String>): Int = withContext(Dispatchers.IO) {
        recordCloudBlockedHosts(hosts, System.currentTimeMillis())
    }

    internal fun recordCloudBlockedHosts(hosts: List<String>, now: Long): Int =
        CloudBlockedLogic.record(hosts, now, DaoCloudBlockedStore(cloudDao))

    /**
     * 依各來源的更新間隔下載到期的 165 來源,任一來源有更新就用全部快取合併重建資料庫。
     * 失敗的來源沿用上次的快取;全部失敗時資料庫不動。
     */
    suspend fun refresh165(
        now: Long = System.currentTimeMillis(),
        fetcher: Scam165Fetcher = HttpScam165Fetcher
    ): Scam165UpdateOutcome = withContext(Dispatchers.IO) {
        val updater = Scam165Updater(
            cacheDir = File(appContext.filesDir, CACHE_DIR),
            states = PrefsScam165StateStore(prefs),
            fetcher = fetcher,
            rows = DaoScam165RowStore(dao)
        )
        val outcome = updater.refreshIfNeeded(now)
        if (outcome.rebuilt) prefs.edit().putLong(KEY_LAST_UPDATED, now).apply()
        outcome
    }

    suspend fun stats(): BlacklistStats = withContext(Dispatchers.IO) {
        val updated = prefs.getLong(KEY_LAST_UPDATED, NOT_UPDATED)
        BlacklistStats(dao.count(), if (updated == NOT_UPDATED) null else updated)
    }

    /** 以新名單整批取代資料庫內容(單一交易),並記錄更新時間。entries 須已正規化。 */
    suspend fun replaceAll(entries: List<String>) = withContext(Dispatchers.IO) {
        dao.replaceAll(entries.map { ScamUrl(it) })
        prefs.edit().putLong(KEY_LAST_UPDATED, System.currentTimeMillis()).apply()
    }

    /** DB 是空的才匯入 assets 內建種子(不改更新時間)。失敗只記錄,不外拋;名單等 Worker 線上更新。 */
    suspend fun ensureSeeded() = withContext(Dispatchers.IO) {
        try {
            if (dao.count() > 0) return@withContext
            val lines = appContext.assets.open(SEED_ASSET).bufferedReader(Charsets.UTF_8).use { it.readLines() }
            val entries = LinkedHashSet<String>()
            for (line in lines) BlacklistMatcher.normalizeEntry(line)?.let { entries.add(it) }
            dao.replaceAll(entries.map { ScamUrl(it) })
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w(TAG, "種子名單匯入失敗,等待線上更新", e)
        }
    }

    private companion object {
        const val PREFS_NAME = "blacklist_prefs"
        const val KEY_LAST_UPDATED = "last_updated_millis"
        const val NOT_UPDATED = -1L
        const val TAG = "BlacklistRepository"
        const val SEED_ASSET = "blacklist_seed.txt"
        const val QUERY_CHUNK = 500
        const val CACHE_DIR = "165"
    }
}
