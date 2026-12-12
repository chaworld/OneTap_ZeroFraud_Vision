package com.example.one_fraud_vision.cloud

import com.google.gson.JsonParser
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed class HealthOutcome {
    object Ok : HealthOutcome()
    data class Failed(val message: String) : HealthOutcome()
}

/** 後端設定頁「測試連線」用:GET {base}/health,不需要金鑰。只在使用者按下按鈕時呼叫。 */
class BackendHealth(
    private val config: BackendConfig,
    private val transport: HttpTransport = UrlConnectionTransport()
) {
    suspend fun check(): HealthOutcome = withContext(Dispatchers.IO) {
        val request = config.getRequest(PATH, TIMEOUT_MS) ?: return@withContext HealthOutcome.Failed("尚未設定後端")
        try {
            val response = transport.execute(request)
            interpret(response.code, response.body)
        } catch (e: CancellationException) {
            throw e
        } catch (e: IOException) {
            HealthOutcome.Failed(describe(e))
        } catch (e: Exception) {
            HealthOutcome.Failed("連線失敗")
        }
    }

    companion object {
        const val PATH = "health"
        const val TIMEOUT_MS = 10_000

        /** 2xx 且內容是 {"status":"ok"} 才算成功。 */
        fun interpret(statusCode: Int, body: String): HealthOutcome {
            if (statusCode !in 200..299) return HealthOutcome.Failed("後端有回應,但狀態不正常(HTTP $statusCode)")
            val status = try {
                JsonParser.parseString(body).asJsonObject.get("status")?.takeIf { it.isJsonPrimitive }?.asString
            } catch (e: Exception) {
                null
            }
            return if (status == "ok") HealthOutcome.Ok else HealthOutcome.Failed("後端有回應,但內容不是預期的格式")
        }

        fun describe(e: IOException): String = when (e) {
            is SocketTimeoutException -> "連線逾時,後端沒有在 ${TIMEOUT_MS / 1000} 秒內回應"
            is UnknownHostException -> "找不到這個主機,請檢查網址"
            is ConnectException -> "連不上這個位址,請確認後端有在執行、埠號正確"
            else -> "連線失敗:${e.javaClass.simpleName}"
        }
    }
}
