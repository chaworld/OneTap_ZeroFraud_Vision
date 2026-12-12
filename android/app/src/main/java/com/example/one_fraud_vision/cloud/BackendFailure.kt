package com.example.one_fraud_vision.cloud

import java.io.IOException
import java.net.SocketTimeoutException

/** 呼叫後端 /v1/analyze 失敗的類別。[message] 是白話原因(文案對照 iOS BackendFailure.makeReport),[headline] 是給使用者看的標題。 */
sealed class BackendFailure(val message: String, val headline: String) {
    object NotConfigured : BackendFailure("App 還沒有連上分析服務", CAUTION)

    /** 401 或 403。 */
    object Unauthorized : BackendFailure("分析服務沒有接受這支 App 的授權,若後端要求金鑰,請在後端設定頁輸入", CAUTION)

    object NotFound : BackendFailure("找不到分析服務的這個功能,請確認後端網址與版本", CAUTION)

    /** 413(圖片太大)。 */
    object ImageTooLarge : BackendFailure("圖片超過分析服務能接受的大小", "圖片太大,這次沒有檢查成功")

    /** 400 或 422。 */
    object InvalidInput : BackendFailure("分析服務無法讀取這份內容", "內容格式不符,這次沒有檢查成功")

    data class RateLimited(val retryAfterSeconds: Int?) : BackendFailure(busyMessage(retryAfterSeconds), BUSY)

    /** 5xx;503 的忙碌訊息與 429 相同,其餘是暫時無法使用。[statusCode] 為 null 表示後端回 200 但自述 LLM 失敗。 */
    data class ServerError(val statusCode: Int?, val retryAfterSeconds: Int? = null) : BackendFailure(
        if (statusCode == 503) busyMessage(retryAfterSeconds) else "分析服務暫時無法使用",
        if (statusCode == 503) BUSY else CAUTION
    )

    object Timeout : BackendFailure("分析服務沒有在時間內回應", "等太久沒有回應,這次沒有檢查成功")

    /** 連不上、沒有網路、DNS 失敗等。 */
    object Network : BackendFailure("連不上分析服務,請確認網路與後端位址", "連不上分析服務,這次沒有檢查成功")

    object ParseError : BackendFailure("分析服務的回應格式不正確", CAUTION)

    /** 其他不認得的狀態碼。 */
    data class Other(val statusCode: Int) : BackendFailure("分析服務暫時無法使用", CAUTION)

    companion object {
        private const val CAUTION = "這次沒有檢查成功,請保持警覺"
        private const val BUSY = "分析服務現在很忙,這次沒有檢查成功"

        private fun busyMessage(seconds: Int?) = seconds?.let { "服務忙碌,約 $it 秒後再試" } ?: "服務忙碌,請稍後再試"

        /** 依 HTTP 狀態碼分類;2xx 回傳 null。[retryAfter] 是 Retry-After 標頭原值(只認秒數,至少 1 秒)。 */
        fun fromStatus(code: Int, retryAfter: String? = null): BackendFailure? = when (code) {
            in 200..299 -> null
            401, 403 -> Unauthorized
            404 -> NotFound
            413 -> ImageTooLarge
            400, 422 -> InvalidInput
            429 -> RateLimited(parseRetryAfter(retryAfter))
            in 500..599 -> ServerError(code, parseRetryAfter(retryAfter))
            else -> Other(code)
        }

        fun fromException(e: IOException): BackendFailure = if (e is SocketTimeoutException) Timeout else Network

        /** 秒數;解析不出來或負數回 null,0 算 1 秒。 */
        fun parseRetryAfter(value: String?): Int? {
            val seconds = value?.trim()?.toIntOrNull() ?: return null
            return if (seconds < 0) null else maxOf(seconds, 1)
        }
    }
}
