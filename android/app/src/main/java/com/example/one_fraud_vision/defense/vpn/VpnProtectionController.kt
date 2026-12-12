package com.example.one_fraud_vision.defense.vpn

import android.content.Context
import android.util.Log
import com.example.one_fraud_vision.MainApplication
import com.example.one_fraud_vision.cloud.AndroidBackendConfig
import com.example.one_fraud_vision.cloud.SettingsStore
import com.example.one_fraud_vision.defense.DefenseController
import com.example.one_fraud_vision.defense.DefenseState
import com.wireguard.android.backend.BackendException
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** VPN 防護的狀態(對應 iOS VPNProtectionManager.State)。 */
sealed interface VpnState {
    data object NotConfigured : VpnState
    data object Disconnected : VpnState
    data object Connecting : VpnState
    data object Connected : VpnState
    data object Disconnecting : VpnState
    /** [tunnelUp]:關閉或移除失敗時隧道可能還開著,此時仍算在用,主動防禦不能開。 */
    data class Failed(val message: String, val tunnelUp: Boolean = false) : VpnState
}

/**
 * VPN 防護(WireGuard):整支手機的流量經自架伺服器的防詐過濾。流程與 iOS 相同:
 * 手機產生金鑰對 → 後端 /v1/vpn/register 取得隧道設定 → 組 wg-quick 設定存加密儲存區 → GoBackend 建隧道。
 * 與主動防禦(本機 DNS VPN)互斥:Android 同時只能有一個 VPN,開 VPN 防護前會先關主動防禦。
 * 呼叫前要先取得系統 VPN 授權(VpnService.prepare),與主動防禦共用同一個授權。
 */
object VpnProtectionController {
    private const val TAG = "VpnProtection"
    private const val STORE_FILE = "vpn_secret_prefs"
    private const val KEY_TUNNEL_CONFIG = "vpn_tunnel_config"
    private const val TUNNEL_NAME = "yizhi"

    private val _state = MutableStateFlow<VpnState>(VpnState.NotConfigured)
    val state: StateFlow<VpnState> = _state.asStateFlow()

    private val lock = Mutex()

    @Volatile private var deps: Deps? = null

    private class Deps(val app: Context, val store: SettingsStore, val enroll: VpnEnrollService) {
        val identity = VpnIdentity(store)
        val backend: GoBackend by lazy { GoBackend(app) }
    }

    private val tunnel = object : Tunnel {
        override fun getName(): String = TUNNEL_NAME

        override fun onStateChange(newState: Tunnel.State) {
            // 系統收回 VPN 或隧道自己斷掉時也會走到這裡
            val current = _state.value
            if (newState == Tunnel.State.UP) {
                _state.value = VpnState.Connected
            } else if (current != VpnState.Connecting && !(current is VpnState.Failed && !current.tunnelUp)) {
                _state.value = idleState()
            }
        }
    }

    /** 開啟中、已連線、關閉中都算在用(此時主動防禦不能開)。 */
    val isActive: Boolean
        get() = VpnRules.isActive(_state.value)

    /** 讀目前的隧道狀態更新 [state]。 */
    suspend fun refresh(context: Context) = lock.withLock {
        val d = deps(context)
        withContext(Dispatchers.IO) {
            _state.value = try {
                if (d.backend.getState(tunnel) == Tunnel.State.UP) VpnState.Connected else idleState()
            } catch (e: Exception) {
                idleState()
            }
        }
    }

    /** 開啟:沒有有效設定就先向後端註冊。已有授權才呼叫。 */
    suspend fun enable(context: Context) = lock.withLock {
        val d = deps(context)
        _state.value = VpnState.Connecting
        withContext(Dispatchers.IO) {
            try {
                if (DefenseController.state.value != DefenseState.Off) DefenseController.stop(d.app)
                val text = d.store.get(KEY_TUNNEL_CONFIG)?.takeIf { parse(it) != null } ?: enroll(d)
                val config = parse(text) ?: throw VpnEnrollError.InvalidResponse
                d.backend.setState(tunnel, Tunnel.State.UP, config)
                _state.value = VpnState.Connected
            } catch (e: CancellationException) {
                _state.value = actualState(d)
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "VPN 防護開啟失敗", e)
                runCatching { d.backend.setState(tunnel, Tunnel.State.DOWN, null) }
                _state.value = failed(d, e)
            }
        }
    }

    suspend fun disable(context: Context) = lock.withLock {
        val d = deps(context)
        _state.value = VpnState.Disconnecting
        withContext(Dispatchers.IO) {
            try {
                d.backend.setState(tunnel, Tunnel.State.DOWN, null)
                _state.value = idleState()
            } catch (e: CancellationException) {
                _state.value = actualState(d)
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "VPN 防護關閉失敗", e)
                _state.value = failed(d, e)
            }
        }
    }

    /** 移除:先通知後端取消註冊(失敗就不動手機上的設定,與 iOS 相同),再關隧道、刪設定。 */
    suspend fun remove(context: Context) = lock.withLock {
        val d = deps(context)
        if (d.store.get(KEY_TUNNEL_CONFIG) == null) {
            _state.value = VpnState.NotConfigured
            return@withLock
        }
        _state.value = VpnState.Disconnecting
        withContext(Dispatchers.IO) {
            try {
                d.enroll.unregister(d.identity.deviceId(), d.identity.keyPair().publicKey)
                runCatching { d.backend.setState(tunnel, Tunnel.State.DOWN, null) }
                d.store.remove(KEY_TUNNEL_CONFIG)
                _state.value = VpnState.NotConfigured
            } catch (e: CancellationException) {
                _state.value = actualState(d)
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "VPN 防護移除失敗", e)
                _state.value = failed(d, e)
            }
        }
    }

    private fun enroll(d: Deps): String {
        var keys = d.identity.keyPair()
        val config = try {
            d.enroll.register(d.identity.deviceId(), keys.publicKey)
        } catch (e: VpnEnrollError.DuplicatePublicKey) {
            keys = d.identity.keyPair(regenerate = true)
            d.enroll.register(d.identity.deviceId(), keys.publicKey)
        }
        val text = wgQuickConfig(keys.privateKey, config)
        if (parse(text) == null) throw VpnEnrollError.InvalidResponse
        if (!d.store.set(KEY_TUNNEL_CONFIG, text)) throw IllegalStateException(VpnRules.STORE_FAILED)
        return text
    }

    private fun parse(text: String): Config? = try {
        Config.parse(text.byteInputStream())
    } catch (e: Exception) {
        null
    }

    private fun tunnelUp(d: Deps): Boolean =
        runCatching { d.backend.getState(tunnel) == Tunnel.State.UP }.getOrDefault(false)

    private fun actualState(d: Deps): VpnState = if (tunnelUp(d)) VpnState.Connected else idleState()

    private fun failed(d: Deps, e: Exception): VpnState = VpnState.Failed(describe(e), tunnelUp(d))

    private fun idleState(): VpnState =
        if (deps?.store?.get(KEY_TUNNEL_CONFIG) != null) VpnState.Disconnected else VpnState.NotConfigured

    private fun describe(e: Exception): String = when (e) {
        is VpnEnrollError -> e.message
        is BackendException -> VpnRules.backendMessage(e.reason == BackendException.Reason.VPN_NOT_AUTHORIZED)
        is IllegalStateException -> e.message ?: VpnRules.START_FAILED
        else -> VpnRules.START_FAILED
    }

    private fun deps(context: Context): Deps {
        deps?.let { return it }
        synchronized(this) {
            deps?.let { return it }
            val app = context.applicationContext
            val backendConfig = (app as? MainApplication)?.backendConfig ?: AndroidBackendConfig.create(app)
            return Deps(app, AndroidBackendConfig.encryptedStore(app, STORE_FILE), VpnEnrollService(backendConfig))
                .also { deps = it }
        }
    }
}

/** VPN 防護的文字與規則,純邏輯可在 JVM 測試。 */
object VpnRules {
    const val START_FAILED = "VPN 防護無法開啟，請再試一次"
    const val NOT_AUTHORIZED = "尚未允許 VPN"
    const val STORE_FAILED = "手機無法安全保存 VPN 設定"

    fun isActive(state: VpnState): Boolean =
        state == VpnState.Connected || state == VpnState.Connecting || state == VpnState.Disconnecting ||
            (state is VpnState.Failed && state.tunnelUp)

    /** 隧道開著(含關閉失敗仍開著)時,主按鈕是「關閉」。 */
    fun tunnelUp(state: VpnState): Boolean =
        state == VpnState.Connected || (state is VpnState.Failed && state.tunnelUp)

    fun backendMessage(notAuthorized: Boolean): String = if (notAuthorized) NOT_AUTHORIZED else START_FAILED
}
