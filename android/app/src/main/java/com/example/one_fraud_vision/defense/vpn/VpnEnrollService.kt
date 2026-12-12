package com.example.one_fraud_vision.defense.vpn

import com.example.one_fraud_vision.cloud.BackendConfig
import com.example.one_fraud_vision.cloud.HttpTransport
import com.example.one_fraud_vision.cloud.UrlConnectionTransport
import com.google.gson.Gson
import com.google.gson.JsonParseException
import java.io.IOException
import java.net.SocketTimeoutException

/** 後端 /v1/vpn/register 回的隧道設定(欄位與 iOS VPNConfig 相同)。 */
data class VpnConfig(
    val address: String,
    val serverPublicKey: String,
    val endpoint: String,
    val dns: List<String>,
    val allowedIPs: List<String>,
    val mtu: Int,
    val persistentKeepalive: Int,
)

/** 註冊或取消註冊失敗的原因;[message] 可直接顯示給使用者(文字與 iOS 版一致)。 */
sealed class VpnEnrollError(override val message: String) : Exception(message) {
    object NotConfigured : VpnEnrollError("尚未設定分析服務")
    object Unauthorized : VpnEnrollError("分析服務沒有接受這支 App 的授權")
    object DuplicatePublicKey : VpnEnrollError("VPN 金鑰已被其他裝置使用")
    object InvalidRequest : VpnEnrollError("VPN 設定格式無效")
    object RateLimited : VpnEnrollError("防護服務現在很忙，請稍後再試")
    object Unavailable : VpnEnrollError("防護服務暫時無法使用，請稍後再試")
    data class Server(val code: Int) : VpnEnrollError("防護服務沒有成功處理設定，請稍後再試")
    object Timeout : VpnEnrollError("連線逾時；請確認網路可連到防護服務")
    object Network : VpnEnrollError("連不上防護服務；請確認網路可連到防護服務")
    object InvalidResponse : VpnEnrollError("防護服務回傳的設定無效")
}

/**
 * VPN 裝置註冊:POST {base}/v1/vpn/register、/v1/vpn/unregister,body {deviceId, publicKey}。
 * 沿用 [BackendConfig] 的網址與金鑰(與 iOS VPNEnrollService 相同協定)。會阻塞,請在 IO 執行緒呼叫。
 */
class VpnEnrollService(
    private val config: BackendConfig,
    private val transport: HttpTransport = UrlConnectionTransport(),
) {
    private val gson = Gson()

    @Throws(VpnEnrollError::class)
    fun register(deviceId: String, publicKey: String): VpnConfig {
        val response = post(REGISTER_PATH, deviceId, publicKey)
        if (response.code != 200) throw errorFor(response.code)
        return parseConfig(response.body) ?: throw VpnEnrollError.InvalidResponse
    }

    @Throws(VpnEnrollError::class)
    fun unregister(deviceId: String, publicKey: String) {
        val response = post(UNREGISTER_PATH, deviceId, publicKey)
        if (response.code !in 200..299) throw errorFor(response.code)
    }

    /** 解析並檢查必要欄位;缺欄位或格式錯回 null。 */
    fun parseConfig(body: String): VpnConfig? {
        val parsed = try {
            gson.fromJson(body, VpnConfig::class.java)
        } catch (e: JsonParseException) {
            null
        } ?: return null
        // Gson 不管 Kotlin 的非 null 宣告,缺欄位時會塞 null,要自己擋
        @Suppress("SENSELESS_COMPARISON")
        val complete = parsed.address != null && parsed.serverPublicKey != null && parsed.endpoint != null &&
            parsed.dns != null && parsed.allowedIPs != null
        return parsed.takeIf { complete && it.allowedIPs.isNotEmpty() && it.mtu > 0 }
    }

    private fun post(path: String, deviceId: String, publicKey: String) = try {
        val body = gson.toJson(mapOf("deviceId" to deviceId, "publicKey" to publicKey)).toByteArray(Charsets.UTF_8)
        val request = config.postRequest(path, body, TIMEOUT_MS) ?: throw VpnEnrollError.NotConfigured
        transport.execute(request)
    } catch (e: SocketTimeoutException) {
        throw VpnEnrollError.Timeout
    } catch (e: IOException) {
        throw VpnEnrollError.Network
    }

    companion object {
        const val REGISTER_PATH = "v1/vpn/register"
        const val UNREGISTER_PATH = "v1/vpn/unregister"
        const val TIMEOUT_MS = 15_000

        fun errorFor(statusCode: Int): VpnEnrollError = when (statusCode) {
            401, 403 -> VpnEnrollError.Unauthorized
            409 -> VpnEnrollError.DuplicatePublicKey
            400, 422 -> VpnEnrollError.InvalidRequest
            429 -> VpnEnrollError.RateLimited
            in 500..599 -> VpnEnrollError.Unavailable
            else -> VpnEnrollError.Server(statusCode)
        }
    }
}

/** 組 wg-quick 格式設定(與 iOS wgQuickConfig 相同),交給 WireGuard 的 Config.parse。 */
fun wgQuickConfig(privateKey: String, config: VpnConfig): String = buildString {
    appendLine("[Interface]")
    appendLine("PrivateKey = $privateKey")
    appendLine("Address = ${config.address}")
    if (config.dns.isNotEmpty()) appendLine("DNS = ${config.dns.joinToString(", ")}")
    appendLine("MTU = ${config.mtu}")
    appendLine()
    appendLine("[Peer]")
    appendLine("PublicKey = ${config.serverPublicKey}")
    appendLine("Endpoint = ${config.endpoint}")
    appendLine("AllowedIPs = ${config.allowedIPs.joinToString(", ")}")
    appendLine("PersistentKeepalive = ${config.persistentKeepalive}")
}
