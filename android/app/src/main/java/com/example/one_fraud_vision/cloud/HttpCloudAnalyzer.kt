package com.example.one_fraud_vision.cloud

import com.example.one_fraud_vision.core.RiskLevel
import com.example.one_fraud_vision.logging.AnalysisLogger
import com.example.one_fraud_vision.logging.NoOpAnalysisLogger
import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.IOException
import java.time.OffsetDateTime
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 送出前把請求整理到後端不會回 422 的範圍(對齊後端 scam_agent/api.py 的 EscalationContext 驗證):
 * maskedText 最多 [MAX_TEXT_CHARS] 個 UTF-16 字元(不切斷 surrogate pair,所以 code point 數一定不超過後端上限);
 * urls 去重後只留 http/https 或無 scheme(含 host:port)且不含空白與控制字元者,最多 [MAX_URLS] 個;appVersion 最多 [MAX_APP_VERSION_CHARS] 字。
 */
internal object CloudRequestSanitizer {
    const val MAX_TEXT_CHARS = 8000
    const val MAX_URLS = 10
    const val MAX_APP_VERSION_CHARS = 64

    private val webSchemes = setOf("http", "https")
    private val schemePrefix = Regex("^([A-Za-z][A-Za-z0-9+.\\-]*):")
    private val hostPort = Regex("^[^:/?#\\s]+:\\d+(?:[/?#]|\$)")

    fun sanitize(context: EscalationContext): EscalationContext = context.copy(
        maskedText = truncate(context.maskedText),
        urls = context.urls.filter { isAllowedUrl(it) }.distinct().take(MAX_URLS),
        appVersion = context.appVersion?.take(MAX_APP_VERSION_CHARS)
    )

    private fun truncate(text: String): String {
        if (text.length <= MAX_TEXT_CHARS) return text
        val cut = if (Character.isHighSurrogate(text[MAX_TEXT_CHARS - 1])) MAX_TEXT_CHARS - 1 else MAX_TEXT_CHARS
        return text.substring(0, cut)
    }

    private fun isAllowedUrl(raw: String): Boolean {
        if (raw.isEmpty() || raw.any { it.isWhitespace() || it.code < 32 }) return false
        val scheme = schemePrefix.find(raw) ?: return true
        val rest = raw.substring(scheme.range.last + 1)
        if (rest.startsWith("//")) return scheme.groupValues[1].lowercase() in webSchemes
        return hostPort.containsMatchIn(raw)
    }
}

/**
 * POST {base}/v1/analyze(後端規格同 iOS)。後端網址與金鑰每次請求都從 [config] 讀取。
 * 失敗一律回 [CloudResult.Failure](帶分類的 [BackendFailure]),不拋例外。
 * 圖片超過 3MB 先縮小;後端回 413 時用 [imageDownscaler] 縮小重送一次,第二次 413 就放棄。
 */
class HttpCloudAnalyzer(
    private val config: BackendConfig,
    private val transport: HttpTransport = UrlConnectionTransport(),
    private val imageDownscaler: ImageDownscaler = ImageDownscaler.None,
    private val logger: AnalysisLogger = NoOpAnalysisLogger,
    private val requestTimeoutMs: Int = REQUEST_TIMEOUT_MS
) : CloudAnalyzer {

    private val gson = GsonBuilder().serializeNulls().create()

    override suspend fun analyze(context: EscalationContext): CloudResult = withContext(Dispatchers.IO) {
        var outgoing = CloudRequestSanitizer.sanitize(context)
        outgoing.imageBase64?.takeIf { decodedSize(it) > MAX_IMAGE_BYTES }?.let { big ->
            imageDownscaler.downscale(big, RETRY_LONGEST_SIDE, RETRY_QUALITY)?.let { outgoing = outgoing.copy(imageBase64 = it) }
        }
        val start = System.nanoTime()
        try {
            var outcome = post(outgoing)
            if (outcome is Attempt.Failed && outcome.failure == BackendFailure.ImageTooLarge && outgoing.imageBase64 != null) {
                val smaller = imageDownscaler.downscale(outgoing.imageBase64!!, RETRY_LONGEST_SIDE, RETRY_QUALITY)
                    ?: return@withContext fail(BackendFailure.ImageTooLarge)
                logger.log("雲端回 413,圖片縮小後重送一次")
                outgoing = outgoing.copy(imageBase64 = smaller)
                outcome = post(outgoing)
            }
            logger.log("雲端判讀結束 耗時 ${elapsedMs(start)} ms")
            when (outcome) {
                is Attempt.Failed -> fail(outcome.failure)
                is Attempt.Done -> outcome.result
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.log("雲端呼叫例外 耗時 ${elapsedMs(start)} ms", e)
            fail(BackendFailure.Network)
        }
    }

    private sealed interface Attempt {
        class Failed(val failure: BackendFailure) : Attempt
        class Done(val result: CloudResult) : Attempt
    }

    private fun post(context: EscalationContext): Attempt {
        val body = gson.toJson(context).toByteArray(Charsets.UTF_8)
        val request = config.postRequest(ANALYZE_PATH, body, requestTimeoutMs) ?: return Attempt.Failed(BackendFailure.NotConfigured)
        logger.log("雲端請求 POST ${request.url} body=${body.toString(Charsets.UTF_8)}")
        val response = try {
            transport.execute(request)
        } catch (e: IOException) {
            logger.log("雲端連線失敗", e)
            return Attempt.Failed(BackendFailure.fromException(e))
        }
        logger.log("雲端回應 HTTP ${response.code} body=${response.body}")
        BackendFailure.fromStatus(response.code, response.headers["retry-after"])?.let { return Attempt.Failed(it) }
        return Attempt.Done(parse(response.body))
    }

    private fun fail(failure: BackendFailure): CloudResult.Failure {
        logger.log("雲端判讀失敗:${failure.message}")
        return CloudResult.Failure(failure.message, failure)
    }

    private fun parseFail(): CloudResult = fail(BackendFailure.ParseError)

    private fun parse(text: String): CloudResult {
        val root: JsonElement = try {
            JsonParser.parseString(text)
        } catch (e: Exception) {
            return parseFail()
        }
        if (!root.isJsonObject) return parseFail()
        val obj = root.asJsonObject
        val report = obj.get("report")?.takeIf { it.isJsonObject }?.asJsonObject ?: return parseFail()
        val level = when (str(report.get("level"))?.trim()?.lowercase()) {
            "safe" -> RiskLevel.LOW
            "suspicious" -> RiskLevel.MEDIUM
            "danger" -> RiskLevel.HIGH
            else -> return parseFail()
        }
        val detail = obj.get("detail")?.takeIf { it.isJsonObject }?.asJsonObject
        if (detail != null && bool(detail, "llmFailed") && !bool(detail, "fastPath")) {
            return fail(BackendFailure.ServerError(null))
        }
        // 後端的 unknown 會被映射成 suspicious + noRecord;verdict 與 confidence 去空白、轉小寫後原樣保存,合併規則用來判斷「未決」
        val noRecord = bool(report, "noRecord")
        val verdict = lowercaseField(detail, "verdict")
        val confidence = lowercaseField(detail, "confidence")
        val createdAt = report.get("createdAt")?.let { e ->
            parseDateMillis(str(e)) ?: return parseFail()
        }
        val blockedHosts = ArrayList<String>()
        obj.get("blockedHosts")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { e ->
            str(e)?.trim()?.takeIf { it.isNotEmpty() }?.let { blockedHosts.add(it) }
        }
        val reasons = ArrayList<String>()
        report.get("reasons")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { e ->
            val t = if (e.isJsonObject) str(e.asJsonObject.get("text")) else str(e)
            t?.trim()?.takeIf { it.isNotEmpty() }?.let { reasons.add(it) }
        }
        val advice = ArrayList<String>()
        report.get("advice")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { e ->
            str(e)?.trim()?.takeIf { it.isNotEmpty() }?.let { advice.add(it) }
        }
        return CloudResult.Success(
            CloudReport(
                level = level,
                headline = str(report.get("headline"))?.trim()?.takeIf { it.isNotEmpty() },
                reasons = reasons,
                advice = advice,
                subject = str(report.get("subject"))?.trim()?.takeIf { it.isNotEmpty() },
                noRecord = noRecord,
                verdict = verdict,
                confidence = confidence,
                reportId = str(report.get("id"))?.trim()?.takeIf { it.isNotEmpty() },
                createdAtMillis = createdAt,
                blockedHosts = blockedHosts
            )
        )
    }

    private fun str(e: JsonElement?): String? =
        if (e != null && e.isJsonPrimitive) e.asString else null

    /** [o] 的字串欄位去空白、轉小寫;[o] 為 null、欄位不是字串或去空白後為空時回 null。 */
    private fun lowercaseField(o: JsonObject?, name: String): String? =
        o?.let { str(it.get(name)) }?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }

    private fun bool(o: JsonObject, name: String): Boolean {
        val e = o.get(name)
        return e != null && e.isJsonPrimitive && e.asJsonPrimitive.isBoolean && e.asBoolean
    }

    private fun elapsedMs(start: Long) = (System.nanoTime() - start) / NANOS_PER_MILLI

    companion object {
        const val ANALYZE_PATH = "v1/analyze"

        /** 後端最壞耗時 115 秒,留一些餘裕。 */
        const val REQUEST_TIMEOUT_MS = 130_000
        const val MAX_IMAGE_BYTES = 3 * 1024 * 1024
        const val RETRY_LONGEST_SIDE = 960
        const val RETRY_QUALITY = 0.6f
        private const val NANOS_PER_MILLI = 1_000_000L

        /** base64 解碼後的位元組數(估算,忽略換行)。 */
        private fun decodedSize(base64: String): Int {
            val padding = base64.takeLastWhile { it == '=' }.length
            return base64.length / 4 * 3 - padding
        }

        /** ISO8601 轉 epoch 毫秒,接受有無小數秒(含微秒)與時區偏移;解析失敗回 null。 */
        internal fun parseDateMillis(text: String?): Long? = try {
            text?.let { OffsetDateTime.parse(it.trim()).toInstant().toEpochMilli() }
        } catch (e: Exception) {
            null
        }
    }
}
