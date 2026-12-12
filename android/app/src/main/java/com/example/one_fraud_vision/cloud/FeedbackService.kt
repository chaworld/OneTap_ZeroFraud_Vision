package com.example.one_fraud_vision.cloud

import com.example.one_fraud_vision.core.PiiMasker
import com.google.gson.GsonBuilder
import java.io.IOException
import java.net.SocketTimeoutException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** 回報類型,[wire] 就是後端的 kind。 */
enum class FeedbackKind(val wire: String) {
    FALSE_POSITIVE("false_positive"),
    FALSE_NEGATIVE("false_negative"),
    OTHER("other")
}

sealed class FeedbackOutcome {
    /** 要給使用者看的白話說明。 */
    abstract val message: String

    object Sent : FeedbackOutcome() {
        override val message = "已送出,謝謝你的回報。"
    }

    object NotConfigured : FeedbackOutcome() {
        override val message = "尚未設定後端"
    }

    data class Failed(override val message: String) : FeedbackOutcome()
}

/**
 * 誤判回報:POST {base}/v1/feedback,body {reportId, kind, note?}。沿用 [BackendConfig] 的網址與金鑰。
 * 備註送出前 trim → 個資遮蔽 → 最多 [MAX_NOTE_CHARS] 字,空的不帶 note。只在使用者按下送出時呼叫。
 */
class FeedbackService(
    private val config: BackendConfig,
    private val transport: HttpTransport = UrlConnectionTransport(),
    private val maskPii: (String) -> String = { PiiMasker.mask(it).maskedText }
) {
    private val gson = GsonBuilder().create()

    suspend fun submit(reportId: String, kind: FeedbackKind, note: String? = null): FeedbackOutcome = withContext(Dispatchers.IO) {
        val body = requestBody(reportId, kind, note).toByteArray(Charsets.UTF_8)
        val request = config.postRequest(PATH, body, TIMEOUT_MS) ?: return@withContext FeedbackOutcome.NotConfigured
        try {
            interpret(transport.execute(request).code)
        } catch (e: CancellationException) {
            throw e
        } catch (e: IOException) {
            describe(e)
        } catch (e: Exception) {
            FeedbackOutcome.Failed(GENERIC)
        }
    }

    /** 備註:去頭尾空白 → 遮蔽個資 → 最多 500 字(不切斷 surrogate pair);空的回 null。 */
    fun sanitizedNote(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        val masked = maskPii(trimmed)
        val cut = if (masked.length > MAX_NOTE_CHARS && Character.isHighSurrogate(masked[MAX_NOTE_CHARS - 1])) MAX_NOTE_CHARS - 1 else MAX_NOTE_CHARS
        return masked.take(cut).trim().takeIf { it.isNotEmpty() }
    }

    fun requestBody(reportId: String, kind: FeedbackKind, note: String?): String {
        val map = linkedMapOf<String, Any>("reportId" to reportId, "kind" to kind.wire)
        sanitizedNote(note)?.let { map["note"] = it }
        return gson.toJson(map)
    }

    companion object {
        const val PATH = "v1/feedback"
        const val TIMEOUT_MS = 15_000
        const val MAX_NOTE_CHARS = 500
        private const val GENERIC = "回報沒有送出成功,請稍後再試。"

        /** 2xx(正常是 202)都算送出成功。 */
        fun interpret(statusCode: Int): FeedbackOutcome = when (statusCode) {
            in 200..299 -> FeedbackOutcome.Sent
            401, 403 -> FeedbackOutcome.Failed("分析服務沒有接受這支 App 的授權,回報沒有送出。若後端要求金鑰,請在後端設定頁輸入。")
            404 -> FeedbackOutcome.Failed("分析服務目前還不能接收回報,請稍後再試。")
            400, 413, 422 -> FeedbackOutcome.Failed("分析服務無法讀取這份回報,回報沒有送出。")
            429 -> FeedbackOutcome.Failed("分析服務現在很忙,請稍後再試。")
            in 500..599 -> FeedbackOutcome.Failed("分析服務暫時無法使用,請稍後再試。")
            else -> FeedbackOutcome.Failed(GENERIC)
        }

        fun describe(e: IOException): FeedbackOutcome =
            if (e is SocketTimeoutException) FeedbackOutcome.Failed("等太久沒有回應,回報沒有送出,請稍後再試。")
            else FeedbackOutcome.Failed("連不上分析服務,回報沒有送出,請稍後再試。")
    }
}
