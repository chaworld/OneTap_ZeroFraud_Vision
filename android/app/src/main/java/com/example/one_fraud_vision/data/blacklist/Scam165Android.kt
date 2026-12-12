package com.example.one_fraud_vision.data.blacklist

import android.content.SharedPreferences
import com.example.one_fraud_vision.data.local.dao.LocalBlockedHostDao
import com.example.one_fraud_vision.data.local.dao.ScamUrlDao
import com.example.one_fraud_vision.data.local.model.LocalBlockedHost
import com.example.one_fraud_vision.data.local.model.ScamUrl
import com.google.gson.Gson
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/** 正式版下載:HttpURLConnection,body 串流寫進檔案(不整檔讀進記憶體)。 */
object HttpScam165Fetcher : Scam165Fetcher {
    @Throws(IOException::class)
    override fun fetch(request: Scam165Request, bodySink: File): Scam165Response {
        val connection = URL(request.url).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = request.timeoutMs
            connection.readTimeout = request.timeoutMs
            connection.useCaches = false
            for ((name, value) in request.headers) connection.setRequestProperty(name, value)
            val status = connection.responseCode
            if (status != HttpURLConnection.HTTP_OK) return Scam165Response(status)
            connection.inputStream.use { input -> bodySink.outputStream().use { input.copyTo(it) } }
            return Scam165Response(status, connection.getHeaderField("ETag"), connection.getHeaderField("Last-Modified"))
        } finally {
            connection.disconnect()
        }
    }
}

/** 以 SharedPreferences 存各來源狀態(JSON)與重建旗標。 */
class PrefsScam165StateStore(private val prefs: SharedPreferences) : Scam165StateStore {
    private val gson = Gson()

    override fun load(source: Scam165Source): Scam165SourceState {
        val json = prefs.getString(key(source), null) ?: return Scam165SourceState()
        return try {
            gson.fromJson(json, Scam165SourceState::class.java) ?: Scam165SourceState()
        } catch (e: RuntimeException) {
            Scam165SourceState()
        }
    }

    override fun save(source: Scam165Source, state: Scam165SourceState) {
        prefs.edit().putString(key(source), gson.toJson(state)).apply()
    }

    override var needsRebuild: Boolean
        get() = prefs.getBoolean(KEY_NEEDS_REBUILD, false)
        set(value) {
            prefs.edit().putBoolean(KEY_NEEDS_REBUILD, value).apply()
        }

    override var lastRebuild: Long?
        get() = if (prefs.contains(KEY_LAST_REBUILD)) prefs.getLong(KEY_LAST_REBUILD, 0L) else null
        set(value) {
            prefs.edit().apply { if (value == null) remove(KEY_LAST_REBUILD) else putLong(KEY_LAST_REBUILD, value) }.apply()
        }

    private fun key(source: Scam165Source) = "scam165.source.${source.id}"

    private companion object {
        const val KEY_NEEDS_REBUILD = "scam165.needs_rebuild"
        const val KEY_LAST_REBUILD = "scam165.last_rebuild"
    }
}

/** Room 實作的 scam_urls 操作面。 */
class DaoScam165RowStore(private val dao: ScamUrlDao) : Scam165RowStore {
    override fun isPopulated(): Boolean = dao.count() > 0

    override fun page(afterUrl: String?, limit: Int): List<Scam165Row> =
        dao.pageAfter(afterUrl.orEmpty(), limit).map { Scam165Row(it.url, it.source, it.siteName) }

    override fun upsert(rows: List<Scam165Row>) = dao.upsertAll(rows.map { ScamUrl(it.url, it.source, it.siteName) })

    override fun deleteUrls(urls: List<String>) = dao.deleteByUrls(urls)
}

/** Room 實作的雲端回傳網域操作面。 */
class DaoCloudBlockedStore(private val dao: LocalBlockedHostDao) : CloudBlockedStore {
    override fun deleteExpired(now: Long) = dao.deleteExpired(now)

    override fun upsert(host: String, addedAt: Long, expiresAt: Long) =
        dao.upsert(LocalBlockedHost(host, addedAt, expiresAt))

    override fun activeHosts(keys: List<String>, now: Long): List<String> = dao.activeHosts(keys, now)
}
