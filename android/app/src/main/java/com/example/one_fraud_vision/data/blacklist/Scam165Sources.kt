package com.example.one_fraud_vision.data.blacklist

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream

/** 一次下載請求(測試用假 fetcher 會斷言 url 與 headers)。 */
data class Scam165Request(val url: String, val headers: Map<String, String>, val timeoutMs: Int)

/** 回應狀態與可條件式請求的 header。body 只在 200 時由 fetcher 寫進 sink 檔。 */
data class Scam165Response(val status: Int, val etag: String? = null, val lastModified: String? = null)

/** 下載一個請求;200 時把 body 串流寫進 [bodySink]。正式版用 HttpURLConnection,測試注入假的。 */
fun interface Scam165Fetcher {
    @Throws(IOException::class)
    fun fetch(request: Scam165Request, bodySink: File): Scam165Response
}

/** 三個來源的解析、合併、更新判斷與下載請求(對齊 iOS Scam165Sources)。純邏輯,不依賴 Android。 */
object Scam165Sources {
    /** 失敗後 1 小時內不再對該來源發請求。 */
    const val RETRY_COOLDOWN_MS = 60L * 60 * 1000

    // region 解析

    fun parse(stream: InputStream, source: Scam165Source): Scam165Parse = when (source) {
        Scam165Source.INVESTMENT -> Scam165Csv.parseInvestment(stream)
        Scam165Source.SUSPENDED -> parseSuspended(stream)
        Scam165Source.MODA -> parseModa(stream)
    }

    fun parse(file: File, source: Scam165Source): Scam165Parse = file.inputStream().use { parse(it, source) }

    fun parse(bytes: ByteArray, source: Scam165Source): Scam165Parse =
        parse(ByteArrayInputStream(bytes), source)

    /** 176455 CSV(民國年月, 網域, 網站性質...)。網域欄可能有大寫、尾端空白、混進 https://;重複網域站名取第一個非空的。 */
    fun parseSuspended(stream: InputStream): Scam165Parse {
        val reader = Scam165Csv.openText(stream)
        val first = Scam165Csv.peekFirstVisible(reader) ?: return Scam165Parse.Failed(Scam165ParseError.EMPTY)
        if (first == '<') return Scam165Parse.Failed(Scam165ParseError.NOT_CSV)

        var headerSeen = false
        var domainIndex = 0
        var natureIndex = -1
        var missing = false
        val byHost = LinkedHashMap<String, Scam165Entry>()
        Scam165Csv.forEachRow(reader) { row ->
            if (!headerSeen) {
                headerSeen = true
                val names = row.map { it.trim() }
                domainIndex = names.indexOf("網域")
                if (domainIndex < 0) {
                    missing = true
                    return@forEachRow false
                }
                natureIndex = names.indexOf("網站性質")
                return@forEachRow true
            }
            val host = if (domainIndex < row.size) Scam165Csv.normalizeHost(row[domainIndex]) else null
            if (host != null) addSameSource(byHost, Scam165Entry(host, Scam165Csv.field(row, natureIndex), 0, Scam165Source.SUSPENDED))
            true
        }
        if (!headerSeen) return Scam165Parse.Failed(Scam165ParseError.EMPTY)
        if (missing) return Scam165Parse.Failed(Scam165ParseError.MISSING_URL_COLUMN)
        return Scam165Parse.Ok(byHost.values.toList())
    }

    /**
     * 165027 JSON 陣列。host 以「偽冒網址」為準,解析不出 host 時才用「網域名稱」;
     * 一格可能有多個網址(以 ;、全形 ;、空白分隔)。以串流方式逐筆讀取。
     */
    fun parseModa(stream: InputStream): Scam165Parse {
        val textReader = Scam165Csv.openText(stream)
        val first = Scam165Csv.peekFirstVisible(textReader) ?: return Scam165Parse.Failed(Scam165ParseError.EMPTY)
        if (first != '[') return Scam165Parse.Failed(Scam165ParseError.NOT_JSON)

        val byHost = LinkedHashMap<String, Scam165Entry>()
        try {
            val json = JsonReader(textReader)
            json.beginArray()
            while (json.peek() != JsonToken.END_ARRAY) {
                val element: JsonElement = JsonParser.parseReader(json)
                val obj = element as? JsonObject ?: continue
                var hosts = hostsInField(text(obj.get("偽冒網址")))
                if (hosts.isEmpty()) hosts = hostsInField(text(obj.get("網域名稱")))
                val name = text(obj.get("一頁式數位經濟詐騙網站"))
                for (host in hosts) addSameSource(byHost, Scam165Entry(host, name, 0, Scam165Source.MODA))
            }
            json.endArray()
        } catch (e: JsonParseException) {
            return Scam165Parse.Failed(Scam165ParseError.NOT_JSON)
        } catch (e: IllegalStateException) {
            return Scam165Parse.Failed(Scam165ParseError.NOT_JSON)
        } catch (e: IOException) {
            return Scam165Parse.Failed(Scam165ParseError.NOT_JSON)
        }
        return Scam165Parse.Ok(byHost.values.toList())
    }

    private fun text(value: JsonElement?): String {
        if (value == null || !value.isJsonPrimitive) return ""
        val p = value.asJsonPrimitive
        return if (p.isString || p.isNumber) p.asString.trim() else ""
    }

    /** 一格裡的所有 host(以 ;、全形 ;、空白、換行分隔),去重、保留順序。 */
    fun hostsInField(raw: String): List<String> {
        val seen = LinkedHashSet<String>()
        for (part in raw.split(Regex("[;；\\s]+"))) {
            if (part.isEmpty()) continue
            Scam165Csv.normalizeHost(part)?.let { seen.add(it) }
        }
        return seen.toList()
    }

    /** 同一來源內重複的 host:站名取第一個非空的,件數取較大者。 */
    private fun addSameSource(map: MutableMap<String, Scam165Entry>, entry: Scam165Entry) {
        val existing = map[entry.host]
        map[entry.host] = if (existing == null) entry else existing.copy(
            siteName = existing.siteName.ifEmpty { entry.siteName },
            reportCount = maxOf(existing.reportCount, entry.reportCount)
        )
    }

    // endregion

    // region 合併

    /**
     * 多個來源合併後依 host 去重。站名取「最有資訊量」的一筆:有站名的優先,
     * 同樣有(或同樣沒有)站名時依 [Scam165Source.priority];來源跟著勝出的那筆走。輸出順序為各 host 第一次出現的順序。
     */
    fun merge(lists: List<List<Scam165Entry>>): List<Scam165Entry> {
        val byHost = LinkedHashMap<String, Scam165Entry>()
        for (list in lists) for (entry in list) {
            val existing = byHost[entry.host]
            if (existing == null) {
                byHost[entry.host] = entry
                continue
            }
            val winner = if (isMoreInformative(entry, existing)) entry else existing
            byHost[entry.host] = winner.copy(reportCount = maxOf(existing.reportCount, entry.reportCount))
        }
        return byHost.values.toList()
    }

    private fun isMoreInformative(a: Scam165Entry, b: Scam165Entry): Boolean {
        if (a.siteName.isEmpty() != b.siteName.isEmpty()) return a.siteName.isNotEmpty()
        return rank(a.source) < rank(b.source)
    }

    private fun rank(source: Scam165Source): Int =
        Scam165Source.priority.indexOf(source).let { if (it < 0) Int.MAX_VALUE else it }

    // endregion

    // region 更新判斷與請求

    /** 筆數能不能接受:0 筆、或比上次少超過 50% 都當成失敗(previousCount 為 0 代表沒有上次)。 */
    fun isAcceptable(newCount: Int, previousCount: Int): Boolean {
        if (newCount <= 0) return false
        if (previousCount <= 0) return true
        return newCount.toLong() * 2 >= previousCount
    }

    /** 失敗後冷卻:沒有紀錄、已滿冷卻、或紀錄在未來(時鐘被往回調)都該嘗試。 */
    fun shouldAttemptDownload(lastAttempt: Long?, now: Long, cooldownMs: Long): Boolean {
        if (lastAttempt == null) return true
        val elapsed = now - lastAttempt
        return elapsed < 0 || elapsed >= cooldownMs
    }

    /** 沒有成功紀錄、距上次成功已滿 [maxAgeMs](剛好等於也算)、或紀錄在未來都要更新。 */
    fun needsRefresh(lastUpdate: Long?, now: Long, maxAgeMs: Long): Boolean {
        if (lastUpdate == null) return true
        val elapsed = now - lastUpdate
        return elapsed < 0 || elapsed >= maxAgeMs
    }

    /** 這個來源現在要不要下載:冷卻期內不下載;沒有快取就下載;否則距上次成功滿 [Scam165Source.refreshIntervalMs] 才下載。 */
    fun needsDownload(
        source: Scam165Source,
        state: Scam165SourceState,
        hasCache: Boolean,
        now: Long,
        cooldownMs: Long = RETRY_COOLDOWN_MS
    ): Boolean {
        val failure = state.lastFailure
        if (failure != null && !shouldAttemptDownload(failure, now, cooldownMs)) return false
        if (!hasCache) return true
        return needsRefresh(state.lastSuccess, now, source.refreshIntervalMs)
    }

    /** 有快取才帶 If-None-Match / If-Modified-Since(收到 304 沿用快取)。 */
    fun makeRequest(source: Scam165Source, state: Scam165SourceState, hasCache: Boolean): Scam165Request {
        val headers = LinkedHashMap<String, String>()
        if (hasCache) {
            state.etag?.let { headers["If-None-Match"] = it }
            state.lastModified?.let { headers["If-Modified-Since"] = it }
        }
        return Scam165Request(source.downloadUrl, headers, source.timeoutMs)
    }

    // endregion
}
