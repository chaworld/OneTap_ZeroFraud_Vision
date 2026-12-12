package com.example.one_fraud_vision.cloud

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

class HttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String>,
    val body: ByteArray?,
    val timeoutMs: Int
)

/** [headers] 的名稱一律小寫。 */
class HttpResponse(val code: Int, val body: String, val headers: Map<String, String> = emptyMap())

/** 可注入的 HTTP 層,測試用 fake 取代,不連網。連線、逾時、讀取失敗丟 [IOException]。 */
fun interface HttpTransport {
    @Throws(IOException::class)
    fun execute(request: HttpRequest): HttpResponse
}

/** 以 HttpURLConnection 實作;逾時 = [HttpRequest.timeoutMs](連線逾時最多 [CONNECT_TIMEOUT_MS])。 */
class UrlConnectionTransport : HttpTransport {
    override fun execute(request: HttpRequest): HttpResponse {
        val connection = URL(request.url).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = request.method
            connection.connectTimeout = minOf(request.timeoutMs, CONNECT_TIMEOUT_MS)
            connection.readTimeout = request.timeoutMs
            request.headers.forEach { (k, v) -> connection.setRequestProperty(k, v) }
            if (request.body != null) {
                connection.doOutput = true
                connection.outputStream.use { it.write(request.body) }
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.use { it.readBytes() }?.toString(Charsets.UTF_8).orEmpty()
            val headers = connection.headerFields.entries
                .filter { it.key != null && it.value.isNotEmpty() }
                .associate { it.key.lowercase() to it.value.first() }
            return HttpResponse(code, text, headers)
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        const val CONNECT_TIMEOUT_MS = 5_000
    }
}
