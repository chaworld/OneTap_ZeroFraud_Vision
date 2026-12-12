package com.example.one_fraud_vision.cloud

import java.net.URI

/** 簡單的字串鍵值儲存,可注入:網址用 SharedPreferences、金鑰用 EncryptedSharedPreferences,JVM 測試用 [InMemorySettingsStore]。 */
interface SettingsStore {
    fun get(key: String): String?

    /** 寫入失敗(例如加密儲存不可用)回 false。 */
    fun set(key: String, value: String): Boolean

    fun remove(key: String)
}

class InMemorySettingsStore : SettingsStore {
    private val map = HashMap<String, String>()

    override fun get(key: String): String? = map[key]

    override fun set(key: String, value: String): Boolean {
        map[key] = value
        return true
    }

    override fun remove(key: String) {
        map.remove(key)
    }
}

/**
 * 後端網址與金鑰。網址:覆寫值(執行期設定)→ [defaultBaseUrl](BuildConfig.CLOUD_BASE_URL)→ 未設定;金鑰:覆寫值 → 無。
 * 每次請求都重新讀取,設定變更不需重啟。覆寫的網址不合法視同沒有覆寫。
 */
class BackendConfig(
    private val urlStore: SettingsStore,
    private val keyStore: SettingsStore,
    private val defaultBaseUrl: String? = null
) {
    enum class Source { OVERRIDE, DEFAULT, NONE }

    /** 目前生效的後端網址(已驗證、無結尾斜線),未設定回 null。 */
    val baseUrl: String? get() = resolvedBaseUrl().first

    fun resolvedBaseUrl(): Pair<String?, Source> {
        urlStore.get(KEY_BASE_URL)?.let { validatedBaseUrl(it) }?.let { return it to Source.OVERRIDE }
        defaultBaseUrl?.let { validatedBaseUrl(it) }?.let { return it to Source.DEFAULT }
        return null to Source.NONE
    }

    /** 金鑰(已 trim),沒設定或空白回 null。 */
    val apiKey: String? get() = keyStore.get(KEY_API_KEY)?.trim()?.takeIf { it.isNotEmpty() }

    /** 只要有後端網址就算設定完成;金鑰選填(後端關閉驗證時不需要)。 */
    val isConfigured: Boolean get() = baseUrl != null

    /** 網址不合法回 false 且不改動原設定。 */
    fun saveBaseUrl(text: String): Boolean {
        val valid = validatedBaseUrl(text) ?: return false
        return urlStore.set(KEY_BASE_URL, valid)
    }

    /** 金鑰 trim 後存放;空白視為清除。儲存失敗回 false。 */
    fun saveApiKey(key: String): Boolean {
        val trimmed = key.trim()
        if (trimmed.isEmpty()) {
            keyStore.remove(KEY_API_KEY)
            return true
        }
        return keyStore.set(KEY_API_KEY, trimmed)
    }

    /** 恢復預設:清掉網址與金鑰的覆寫值。 */
    fun reset() {
        urlStore.remove(KEY_BASE_URL)
        keyStore.remove(KEY_API_KEY)
    }

    /** 畫面上只顯示末 4 碼;沒有金鑰回 null。 */
    fun maskedKey(): String? = apiKey?.let { maskKey(it) }

    /** 用目前設定組 POST 請求;未設定後端回 null。 */
    fun postRequest(path: String, body: ByteArray, timeoutMs: Int): HttpRequest? =
        baseUrl?.let { buildPost(it, path, apiKey, timeoutMs, body) }

    /** 用目前設定組 GET 請求(不帶金鑰);未設定後端回 null。 */
    fun getRequest(path: String, timeoutMs: Int): HttpRequest? =
        baseUrl?.let { HttpRequest("GET", "$it/$path", mapOf("Accept" to JSON), null, timeoutMs) }

    companion object {
        const val KEY_BASE_URL = "backend_base_url_override"
        const val KEY_API_KEY = "backend_api_key_override"
        const val API_KEY_HEADER = "X-API-Key"
        private const val JSON = "application/json"
        private const val MAX_PORT = 65535

        /** 只接受 http/https、有 host、port 1-65535、不含帳密/query/fragment;回傳去掉結尾斜線的網址,不合法回 null。 */
        fun validatedBaseUrl(text: String): String? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() } || '?' in trimmed || '#' in trimmed) return null
            val uri = try {
                URI(trimmed)
            } catch (e: Exception) {
                return null
            }
            val scheme = uri.scheme?.lowercase() ?: return null
            if (scheme != "http" && scheme != "https") return null
            if (uri.host.isNullOrEmpty() || uri.rawUserInfo != null) return null
            if (uri.port != -1 && uri.port !in 1..MAX_PORT) return null
            return scheme + "://" + uri.rawAuthority + uri.rawPath.trimEnd('/')
        }

        /** 組出送往後端的 JSON POST 請求。金鑰為 null 或空白時不帶 X-API-Key。 */
        fun buildPost(baseUrl: String, path: String, apiKey: String?, timeoutMs: Int, body: ByteArray?): HttpRequest {
            val headers = LinkedHashMap<String, String>()
            headers["Content-Type"] = JSON
            headers["Accept"] = JSON
            apiKey?.trim()?.takeIf { it.isNotEmpty() }?.let { headers[API_KEY_HEADER] = it }
            return HttpRequest("POST", baseUrl.trimEnd('/') + "/" + path, headers, body, timeoutMs)
        }

        fun maskKey(key: String): String = if (key.length > 4) "••••" + key.takeLast(4) else "••••"
    }
}
