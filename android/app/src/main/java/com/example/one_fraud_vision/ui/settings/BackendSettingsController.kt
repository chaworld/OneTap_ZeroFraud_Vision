package com.example.one_fraud_vision.ui.settings

import com.example.one_fraud_vision.cloud.BackendConfig
import com.example.one_fraud_vision.cloud.BackendHealth
import com.example.one_fraud_vision.cloud.HealthOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** 後端設定頁的固定文案(對照 iOS BackendSettingsSheet)。 */
object BackendSettingsCopy {
    const val TITLE = "後端設定"
    const val URL_LABEL = "後端網址"
    const val URL_PLACEHOLDER = "https://api.example.com"
    const val KEY_LABEL = "API 金鑰（選填）"
    const val KEY_PLACEHOLDER = "選填：輸入新的金鑰"
    const val SAVE = "儲存"
    const val TEST = "測試連線"
    const val TESTING = "測試中"
    const val RESET = "恢復預設"
    const val CLOSE = "關閉"
    const val HINT = "留空的欄位不會改動。正式上線請使用 https 網域。"
    const val INVALID_URL = "網址格式不正確：要 http:// 或 https:// 開頭，有主機名稱，可帶埠號，不可含帳號密碼。"
    const val NOTHING_TO_SAVE = "沒有要儲存的內容。"
    const val URL_SAVE_FAILED = "網址儲存失敗。"
    const val KEY_SAVE_FAILED = "金鑰儲存失敗。"
    const val NOT_CONFIGURED = "尚未設定後端。"
    const val SAVE_BEFORE_TEST = "網址還沒儲存，請先按「儲存」再測試連線。"
    const val RESET_DONE = "已清除覆寫值，改用預設設定。"
    const val RESET_TITLE = "恢復預設？"
    const val RESET_BODY = "會清掉手動設定的後端網址與金鑰。"
    const val KEY_UNSET = "未設定（後端未開驗證時可留空）"
    const val UNSET = "未設定"

    fun saved(parts: List<String>) = "已儲存：" + parts.joinToString("、")
    fun connected(url: String) = "連線正常：$url"
    fun sourceLabel(source: BackendConfig.Source) = when (source) {
        BackendConfig.Source.OVERRIDE -> "手動設定"
        BackendConfig.Source.DEFAULT -> "內建預設"
        BackendConfig.Source.NONE -> ""
    }
}

/** 設定頁用到的後端設定能力;正式版接 [BackendConfig],測試用 fake。 */
interface BackendSettingsPort {
    fun resolvedBaseUrl(): Pair<String?, BackendConfig.Source>
    fun maskedKey(): String?
    fun saveBaseUrl(text: String): Boolean
    fun saveApiKey(key: String): Boolean
    fun reset()
    suspend fun checkHealth(): HealthOutcome
}

class ConfigBackendPort(private val config: BackendConfig, private val health: BackendHealth) : BackendSettingsPort {
    override fun resolvedBaseUrl() = config.resolvedBaseUrl()
    override fun maskedKey() = config.maskedKey()
    override fun saveBaseUrl(text: String) = config.saveBaseUrl(text)
    override fun saveApiKey(key: String) = config.saveApiKey(key)
    override fun reset() = config.reset()
    override suspend fun checkHealth() = health.check()
}

data class BackendNotice(val text: String, val ok: Boolean)

data class BackendSettingsState(
    val urlText: String = "",
    val keyText: String = "",
    val effectiveUrl: String? = null,
    val urlSource: BackendConfig.Source = BackendConfig.Source.NONE,
    val maskedKey: String? = null,
    val notice: BackendNotice? = null,
    val testing: Boolean = false,
    val confirmingReset: Boolean = false,
) {
    val trimmedUrl: String get() = urlText.trim()
    val trimmedKey: String get() = keyText.trim()
    val validUrl: String? get() = BackendConfig.validatedBaseUrl(trimmedUrl)
    val showInvalidUrl: Boolean get() = trimmedUrl.isNotEmpty() && validUrl == null

    /** 網址有改動(且合法)或金鑰有輸入才有東西可存;網址不合法不能存。 */
    val urlChanged: Boolean get() = validUrl != null && validUrl != effectiveUrl
    val canSave: Boolean get() = !showInvalidUrl && (urlChanged || trimmedKey.isNotEmpty())
    val canTest: Boolean get() = !testing && effectiveUrl != null
}

/** 隱藏後端設定頁的表單邏輯:驗證、儲存、測試連線、恢復預設。不碰 Android,也不把金鑰寫進 log。 */
class BackendSettingsController(private val scope: CoroutineScope, private val port: BackendSettingsPort) {
    private val _state = MutableStateFlow(BackendSettingsState())
    val state: StateFlow<BackendSettingsState> = _state.asStateFlow()

    init {
        reload(resetFields = true)
    }

    /** 打開頁面時呼叫:輸入框回到目前生效的值。 */
    fun open() {
        _state.value = BackendSettingsState()
        reload(resetFields = true)
    }

    fun changeUrl(text: String) = _state.update { it.copy(urlText = text, notice = null) }

    fun changeKey(text: String) = _state.update { it.copy(keyText = text, notice = null) }

    private fun reload(resetFields: Boolean) {
        val (url, source) = port.resolvedBaseUrl()
        _state.update {
            it.copy(
                urlText = if (resetFields) url.orEmpty() else it.urlText,
                keyText = if (resetFields) "" else it.keyText,
                effectiveUrl = url,
                urlSource = source,
                maskedKey = port.maskedKey(),
            )
        }
    }

    fun save() {
        val s = _state.value
        if (s.showInvalidUrl) {
            _state.update { it.copy(notice = BackendNotice(BackendSettingsCopy.INVALID_URL, false)) }
            return
        }
        val saved = ArrayList<String>()
        val url = s.validUrl
        if (url != null && s.urlChanged) {
            if (!port.saveBaseUrl(url)) return fail(BackendSettingsCopy.URL_SAVE_FAILED)
            saved.add("網址")
        }
        if (s.trimmedKey.isNotEmpty()) {
            if (!port.saveApiKey(s.trimmedKey)) return fail(BackendSettingsCopy.KEY_SAVE_FAILED)
            saved.add("金鑰")
        }
        if (saved.isEmpty()) return fail(BackendSettingsCopy.NOTHING_TO_SAVE)
        reload(resetFields = true)
        _state.update { it.copy(notice = BackendNotice(BackendSettingsCopy.saved(saved), true)) }
    }

    private fun fail(text: String) = _state.update { it.copy(notice = BackendNotice(text, false)) }

    fun testConnection() {
        val s = _state.value
        if (s.testing) return
        if (s.showInvalidUrl) return fail(BackendSettingsCopy.INVALID_URL)
        val effective = s.effectiveUrl ?: return fail(BackendSettingsCopy.NOT_CONFIGURED)
        val typed = s.validUrl
        if (typed != null && typed != effective) return fail(BackendSettingsCopy.SAVE_BEFORE_TEST)
        _state.update { it.copy(testing = true, notice = null) }
        scope.launch {
            val outcome = try {
                port.checkHealth()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                HealthOutcome.Failed("連線失敗")
            }
            val notice = when (outcome) {
                is HealthOutcome.Ok -> BackendNotice(BackendSettingsCopy.connected(effective), true)
                is HealthOutcome.Failed -> BackendNotice(outcome.message, false)
            }
            _state.update { it.copy(testing = false, notice = notice) }
        }
    }

    fun requestReset() = _state.update { it.copy(confirmingReset = true) }

    fun cancelReset() = _state.update { it.copy(confirmingReset = false) }

    fun confirmReset() {
        port.reset()
        reload(resetFields = true)
        _state.update { it.copy(confirmingReset = false, notice = BackendNotice(BackendSettingsCopy.RESET_DONE, true)) }
    }
}
