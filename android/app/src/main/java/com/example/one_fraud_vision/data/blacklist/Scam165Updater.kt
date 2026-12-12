package com.example.one_fraud_vision.data.blacklist

import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** 各來源的更新狀態與「快取已更新但資料庫還沒重建」旗標的存放處(正式版是 SharedPreferences)。 */
interface Scam165StateStore {
    fun load(source: Scam165Source): Scam165SourceState
    fun save(source: Scam165Source, state: Scam165SourceState)
    var needsRebuild: Boolean

    /** 最近一次成功重建資料庫的時間(epoch millis)。 */
    var lastRebuild: Long?
}

/** scam_urls 資料表的最小操作面(正式版是 Room DAO,測試用記憶體實作)。 */
interface Scam165RowStore {
    fun isPopulated(): Boolean

    /** 依 url 排序的下一頁(url 大於 [afterUrl];null 代表從頭)。 */
    fun page(afterUrl: String?, limit: Int): List<Scam165Row>

    /** 以 url 為鍵新增或覆蓋。 */
    fun upsert(rows: List<Scam165Row>)

    fun deleteUrls(urls: List<String>)
}

data class Scam165UpdateOutcome(
    /** 這次是否用快取重建了資料庫。 */
    val rebuilt: Boolean,
    /** 結束時資料庫是否有資料。 */
    val populated: Boolean
)

/**
 * 三個來源各自下載、各自快取原始檔(<cacheDir>/<nid>.raw),任一來源有更新就用所有來源的快取合併重建資料庫。
 * 下載失敗的來源沿用上次的快取;全部失敗時資料庫不動。非執行緒安全,呼叫端(Worker)一次只跑一個。
 */
class Scam165Updater(
    private val cacheDir: File,
    private val states: Scam165StateStore,
    private val fetcher: Scam165Fetcher,
    private val rows: Scam165RowStore,
    private val batchSize: Int = REBUILD_BATCH_SIZE,
    private val cooldownMs: Long = Scam165Sources.RETRY_COOLDOWN_MS
) {
    fun cacheFile(source: Scam165Source): File = File(cacheDir, "${source.id}.raw")

    private fun hasCache(source: Scam165Source) = cacheFile(source).isFile

    fun dueSources(now: Long): List<Scam165Source> = Scam165Source.values().filter {
        Scam165Sources.needsDownload(it, states.load(it), hasCache(it), now, cooldownMs)
    }

    /** 有到期的來源、資料庫是空的、或上次重建沒完成才更新。 */
    fun refreshIfNeeded(now: Long): Scam165UpdateOutcome {
        if (dueSources(now).isEmpty() && rows.isPopulated() && !states.needsRebuild) {
            return Scam165UpdateOutcome(rebuilt = false, populated = true)
        }
        return performUpdate(now)
    }

    /** 下載到期的來源,必要時用所有來源的快取重建資料庫。 */
    fun performUpdate(now: Long): Scam165UpdateOutcome {
        var changed = states.needsRebuild
        for (source in dueSources(now)) {
            if (download(source, now)) changed = true
        }
        val populated = rows.isPopulated()
        if (!changed && populated) return Scam165UpdateOutcome(rebuilt = false, populated = true)

        val cached = Scam165Source.values().filter { hasCache(it) }
        // 沒有任何來源的快取可用:不動資料庫
        if (cached.isEmpty()) return Scam165UpdateOutcome(rebuilt = false, populated = populated)

        states.needsRebuild = true
        val built = try {
            rebuild(cached.map { it to cacheFile(it) })
        } catch (e: Exception) {
            // 保留 needsRebuild,下次再重建;「先 upsert、最後才刪舊」的做法讓中途失敗不會清空名單
            false
        }
        if (built) {
            states.lastRebuild = now
            states.needsRebuild = false
        }
        return Scam165UpdateOutcome(rebuilt = built, populated = rows.isPopulated())
    }

    /** 下載單一來源。回傳快取是否換成新內容。失敗只記錄在該來源的狀態,快取原封不動。 */
    private fun download(source: Scam165Source, now: Long): Boolean {
        var state = states.load(source)
        val cached = hasCache(source)
        val request = Scam165Sources.makeRequest(source, state, cached)
        val tmp = File(cacheDir, "${source.id}.tmp")
        try {
            cacheDir.mkdirs()
            tmp.delete()
            val response = fetcher.fetch(request, tmp)
            if (response.status == 304) {
                if (!cached) throw IOException("304 without cache")
                states.save(source, state.copy(lastSuccess = now, lastFailure = null))
                return false
            }
            if (response.status != 200) throw IOException("HTTP ${response.status}")

            val count = validatedCount(tmp, source, state.entryCount)
            moveIntoPlace(tmp, cacheFile(source))
            state = state.copy(
                etag = response.etag,
                lastModified = response.lastModified,
                entryCount = count,
                lastSuccess = now,
                lastFailure = null
            )
            states.save(source, state)
            return true
        } catch (e: Exception) {
            states.save(source, state.copy(lastFailure = now))
            return false
        } finally {
            tmp.delete()
        }
    }

    /** 解析並檢查筆數:解析失敗、0 筆、比上次少超過 50% 都丟例外。 */
    private fun validatedCount(file: File, source: Scam165Source, previousCount: Int): Int {
        if (!file.isFile) throw IOException("no body")
        val entries = when (val result = Scam165Sources.parse(file, source)) {
            is Scam165Parse.Ok -> result.entries
            is Scam165Parse.Failed -> throw IOException("parse failed: ${result.error}")
        }
        if (entries.isEmpty()) throw IOException("empty dataset")
        if (!Scam165Sources.isAcceptable(entries.size, previousCount)) {
            throw IOException("shrunk $previousCount -> ${entries.size}")
        }
        return entries.size
    }

    private fun moveIntoPlace(from: File, to: File) {
        try {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }

    /**
     * 用快取重建資料庫。回傳是否真的重建(所有快取都解析不出資料時不動資料庫,回 false)。
     * 做法是「先 upsert、最後才刪除不在新名單裡的」,分批寫入;重建期間既有的網址一直查得到。
     * 沒有快取的來源(舊版留下的資料、從來沒下載成功過的來源)保留資料庫裡原本屬於它的列。
     */
    internal fun rebuild(cachedFiles: List<Pair<Scam165Source, File>>): Boolean {
        val lists = ArrayList<List<Scam165Entry>>()
        val covered = HashSet<Scam165Source>()
        for ((source, file) in cachedFiles) {
            val parsed = try {
                Scam165Sources.parse(file, source)
            } catch (e: IOException) {
                continue
            }
            if (parsed is Scam165Parse.Ok && parsed.entries.isNotEmpty()) {
                lists.add(parsed.entries)
                covered.add(source)
            }
        }
        if (lists.isEmpty()) return false

        // 1. 分頁讀出既有的 url,順便保留「沒有快取的來源」原本的列
        val existing = HashSet<String>()
        val preserved = ArrayList<Scam165Entry>()
        var after: String? = null
        while (true) {
            val page = rows.page(after, batchSize)
            for (row in page) {
                existing.add(row.url)
                val (source, name) = Scam165Source.decode(row.source, row.siteName)
                if (source !in covered) preserved.add(Scam165Entry(row.url, name, 0, source))
            }
            if (page.size < batchSize) break
            after = page.last().url
        }

        val merged = Scam165Sources.merge(lists + listOf(preserved))

        // 2. 分批 upsert
        merged.chunked(batchSize).forEach { chunk ->
            rows.upsert(chunk.map { Scam165Row(it.host, it.source.id, it.storedSiteName) })
        }

        // 3. 分批刪除不在新名單裡的
        val newHosts = merged.mapTo(HashSet(merged.size * 2)) { it.host }
        existing.filter { it !in newHosts }.chunked(DELETE_CHUNK).forEach { rows.deleteUrls(it) }
        return true
    }

    companion object {
        const val REBUILD_BATCH_SIZE = 2_000
        private const val DELETE_CHUNK = 500
    }
}
