package com.example.one_fraud_vision.defense

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.core.content.ContextCompat
import java.net.InetAddress
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * 主動防禦(本機 VPN 只接管 DNS)的對外入口,供 UI 呼叫。
 * 「使用者想要的狀態」存在 SharedPreferences([isEnabled]);「實際執行狀態」由 [state] 發布。
 */
object DefenseController {
    private const val TAG = "DefenseController"
    private const val PREFS_NAME = "defense_prefs"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_UPSTREAM = "upstream_dns"
    private const val DEFAULT_UPSTREAM = "1.1.1.1"

    /** 通知 [DefenseVpnService] 關閉通道並結束的指令;光靠 stopService 結束不了被系統綁住的 VPN 服務。 */
    internal const val ACTION_STOP = "com.example.one_fraud_vision.defense.STOP"

    private val _state = MutableStateFlow<DefenseState>(DefenseState.Off)

    /** 防護的執行狀態。 */
    val state: StateFlow<DefenseState> = _state.asStateFlow()

    /** 攔截事件接收者(寫進歷史紀錄由 UI 層接線);可在任何時候換掉或設為 null。 */
    @Volatile var recorder: BlockEventRecorder? = null

    @Volatile
    private var upstreamCache: String? = null

    private val reloadExecutor by lazy {
        Executors.newSingleThreadExecutor { r -> Thread(r, "defense-reload").apply { isDaemon = true } }
    }

    /** 等同 [VpnService.prepare]:回非 null 代表要先用 startActivityForResult 取得使用者同意。 */
    fun prepareIntent(context: Context): Intent? = VpnService.prepare(context.applicationContext)

    /** 記下「想要開啟」並啟動;尚未取得 VPN 授權時不崩潰,改發布 [DefenseState.Error]。 */
    fun start(context: Context) {
        val app = context.applicationContext
        setEnabled(app, true)
        launchService(app)
    }

    /** 記下「想要關閉」並停止服務,狀態回到 [DefenseState.Off]。 */
    fun stop(context: Context) {
        val app = context.applicationContext
        setEnabled(app, false)
        requestServiceStop(app)
        publish(DefenseState.Off)
    }

    /** 使用者想要的狀態(跨重啟保存)。 */
    fun isEnabled(context: Context): Boolean = prefs(context.applicationContext).getBoolean(KEY_ENABLED, false)

    /** 目前設定的上游 DNS,預設 1.1.1.1。 */
    fun upstreamDns(context: Context): String {
        upstreamCache?.let { return it }
        val stored = prefs(context.applicationContext).getString(KEY_UPSTREAM, null)
        val value = if (stored != null && UpstreamDnsValidator.isValidIpv4(stored)) stored else DEFAULT_UPSTREAM
        upstreamCache = value
        return value
    }

    /** 只收合法 IPv4(前後空白會先去掉);不合法回 false 且不儲存。防護執行中時,下一個查詢起立即改用新位址。 */
    fun setUpstreamDns(context: Context, ip: String): Boolean {
        val value = ip.trim()
        if (!UpstreamDnsValidator.isValidIpv4(value)) return false
        prefs(context.applicationContext).edit().putString(KEY_UPSTREAM, value).apply()
        upstreamCache = value
        return true
    }

    /** App 啟動時呼叫:使用者想要開啟、且已取得 VPN 授權才啟動;已授權被收回時發布 Error 讓 UI 提示。 */
    fun restoreIfEnabled(context: Context) {
        val app = context.applicationContext
        if (isEnabled(app)) launchService(app)
    }

    /** 黑名單更新後呼叫:防護執行中才會重讀資料庫並換新記憶體名單,否則等下次啟動再載入。 */
    fun reloadBlocklist(context: Context) {
        if (!isRunning()) return
        val app = context.applicationContext
        reloadExecutor.execute {
            try {
                if (isRunning()) DnsBlocklistStore.reload(app)
            } catch (e: Exception) {
                Log.w(TAG, "重新載入 DNS 黑名單失敗,沿用舊名單", e)
            }
        }
    }

    internal fun publish(newState: DefenseState) {
        _state.value = newState
    }

    /** 記下「想要的狀態」;使用者以外的來源(Always-on 啟動、授權被收回)改變了防護狀態時,服務也用它同步。 */
    internal fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context.applicationContext).edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    internal fun upstreamAddress(context: Context): InetAddress {
        val bytes = UpstreamDnsValidator.parseIpv4(upstreamDns(context))
            ?: UpstreamDnsValidator.parseIpv4(DEFAULT_UPSTREAM)!!
        return InetAddress.getByAddress(bytes)
    }

    private fun isRunning(): Boolean = when (_state.value) {
        DefenseState.On, DefenseState.Starting -> true
        else -> false
    }

    /** 尚未取得 VPN 授權時不崩潰,改發布 [DefenseState.Error];否則以前景服務啟動。 */
    private fun launchService(app: Context) {
        if (prepareIntent(app) != null) {
            publish(DefenseState.Error(DefenseRules.NOT_AUTHORIZED))
            return
        }
        publish(DefenseState.Starting)
        try {
            ContextCompat.startForegroundService(app, Intent(app, DefenseVpnService::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "無法啟動主動防禦服務", e)
            publish(DefenseState.Error(DefenseRules.START_FAILED))
        }
    }

    /**
     * 建立 VPN 後系統會綁住服務,此時 stopService 只會取消「已啟動」狀態,服務不會被銷毀,通道也不會關。
     * 所以改送 [ACTION_STOP],由服務自己關通道、停引擎、收前景通知;送不出去才退回 stopService。
     */
    private fun requestServiceStop(app: Context) {
        val service = Intent(app, DefenseVpnService::class.java)
        try {
            app.startService(Intent(service).setAction(ACTION_STOP))
        } catch (e: Exception) {
            Log.w(TAG, "無法送出停止指令,改用 stopService", e)
            app.stopService(service)
        }
    }

    private fun prefs(app: Context) = app.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
