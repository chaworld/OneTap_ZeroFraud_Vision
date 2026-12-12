package com.example.one_fraud_vision.ui.settings

import android.app.ActivityManager
import android.content.Context
import com.example.one_fraud_vision.MainApplication
import com.example.one_fraud_vision.defense.DefenseController
import com.example.one_fraud_vision.defense.DefenseState
import com.example.one_fraud_vision.defense.vpn.VpnProtectionController
import com.example.one_fraud_vision.defense.vpn.VpnState
import com.example.one_fraud_vision.llm.BackendChoice
import com.example.one_fraud_vision.llm.DownloadPhase
import com.example.one_fraud_vision.llm.LlmPrefs
import com.example.one_fraud_vision.llm.LlmState
import com.example.one_fraud_vision.llm.ModelCatalog
import com.example.one_fraud_vision.llm.ModelDownloader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.Locale

/** 設定頁整頁的快照。每秒由 [SettingsController.refresh] 重新組一次。 */
data class SettingsUiState(
    val models: List<ModelCardUi> = emptyList(),
    val options: List<ModelOption> = emptyList(),
    val selectedModelId: String? = null,
    val pickerLabel: String = ModelPickerText.label(null, 0),
    val backend: BackendChoice = BackendChoice.GPU,
    val preloadOnStart: Boolean = true,
    val upstreamDns: String = "",
    val blacklistInfo: String = BlacklistInfoText.of(null),
    val modelsDir: String = "",
    val adbHint: String = "",
    val ramText: String = "",
)

/**
 * 設定頁的狀態與動作:模型清單與下載、引擎載入、推論後端、預載、重新掃描、主動防禦的上游 DNS 與黑名單資訊。
 * 掛在 [com.example.one_fraud_vision.ui.app.AppViewModel] 底下,轉向重建時保留;[scope] 是該 ViewModel 的 scope。
 */
class SettingsController(private val app: MainApplication, private val scope: CoroutineScope) {
    private val llm = app.localLlm
    private val prefs = LlmPrefs(app)
    private val downloader = ModelDownloader(app, prefs) { llm.reload() }
    private val refreshLock = Mutex()
    private val _state = MutableStateFlow(initialState())

    val state: StateFlow<SettingsUiState> = _state.asStateFlow()

    /** 引擎載入狀態(直接轉發 LocalLlm)。 */
    val engine: StateFlow<LlmState> get() = llm.state

    /** 主動防禦的執行狀態(直接轉發 DefenseController)。 */
    val defense: StateFlow<DefenseState> get() = DefenseController.state

    /** VPN 防護的狀態(直接轉發 VpnProtectionController)。 */
    val vpn: StateFlow<VpnState> get() = VpnProtectionController.state

    fun refreshVpn() {
        scope.launch { VpnProtectionController.refresh(app) }
    }

    fun removeVpn() {
        scope.launch { VpnProtectionController.remove(app) }
    }

    /** 重新讀磁碟、下載進度、偏好與黑名單資訊,更新 [state]。可在任何執行緒呼叫,同時多次呼叫會排隊。 */
    suspend fun refresh() = refreshLock.withLock {
        _state.value = withContext(Dispatchers.IO) { buildSnapshot() }
    }

    fun selectModel(id: String) {
        if (prefs.selectedModelId != id) {
            prefs.selectedModelId = id
            llm.reload()
        }
        refreshAsync()
    }

    fun download(id: String) {
        val spec = ModelCatalog.findSpec(id) ?: return
        scope.launch {
            withContext(Dispatchers.IO) { downloader.start(spec)?.let { prefs.setDownloadError(spec.id, it) } }
            refresh()
        }
    }

    fun cancel(id: String) {
        val spec = ModelCatalog.findSpec(id) ?: return
        scope.launch {
            withContext(Dispatchers.IO) { downloader.cancel(spec) }
            refresh()
        }
    }

    fun delete(id: String) {
        scope.launch {
            withContext(Dispatchers.IO) {
                ModelCatalog.scan(ModelDownloader.modelsDir(app)).firstOrNull { it.id == id }?.let { downloader.delete(it) }
            }
            refresh()
        }
    }

    /** 尚未載入時開始載入,其餘重新載入。 */
    fun engineAction() {
        if (llm.state.value is LlmState.Idle) llm.preload() else llm.reload()
    }

    /** 切換推論後端:與目前相同不動作,否則存起來並重新載入。 */
    fun setBackend(choice: BackendChoice) {
        if (choice != prefs.backend) {
            prefs.backend = choice
            llm.reload()
        }
        refreshAsync()
    }

    fun setPreload(enabled: Boolean) {
        prefs.preloadOnStart = enabled
        if (enabled) llm.preload()
        refreshAsync()
    }

    /** 重新掃描模型資料夾;目前載入的不是選定的模型(或根本沒載入)就重新載入。 */
    fun rescan() {
        scope.launch {
            refresh()
            val loadedId = when (val s = llm.state.value) {
                is LlmState.Ready -> s.modelId
                is LlmState.Loading -> s.modelId
                else -> null
            }
            if (loadedId == null || loadedId != _state.value.selectedModelId) llm.reload()
        }
    }

    /** 存上游 DNS;不合法回 false 且不存。成功後 [state] 內的位址跟著更新。 */
    fun saveUpstreamDns(text: String): Boolean {
        val ok = DefenseController.setUpstreamDns(app, text)
        if (ok) refreshAsync()
        return ok
    }

    private fun refreshAsync() {
        scope.launch { refresh() }
    }

    private fun initialState() = SettingsUiState(
        backend = prefs.backend,
        preloadOnStart = prefs.preloadOnStart,
        upstreamDns = DefenseController.upstreamDns(app),
        modelsDir = ModelDownloader.modelsDir(app)?.absolutePath ?: ModelFolderText.UNAVAILABLE,
        adbHint = ModelFolderText.adbHint(app.packageName, ModelCatalog.builtIn.first().fileName),
        ramText = ModelFolderText.ram(totalRamGb(app)),
    )

    private suspend fun buildSnapshot(): SettingsUiState {
        downloader.finalizeCompleted()
        val local = ModelCatalog.scan(ModelDownloader.modelsDir(app))
        val usable = local.filter { ModelCatalog.isUsable(it) }
        val selected = prefs.resolveSelected(usable)
        val usableIds = usable.map { it.id }.toSet()

        val builtInRows = ModelCatalog.builtIn.map { spec ->
            val file = local.firstOrNull { it.id == spec.id }
            val progress = downloader.progress(spec)
            ModelRow(
                id = spec.id,
                displayName = spec.displayName,
                builtIn = true,
                sizeBytes = spec.sizeBytes,
                supportsVision = spec.supportsVision,
                phase = progress.phase,
                downloadedBytes = progress.downloadedBytes,
                totalBytes = progress.totalBytes,
                localBytes = file?.file?.length(),
                usable = spec.id in usableIds,
                selected = spec.id in usableIds && spec.id == selected?.id,
                error = prefs.downloadError(spec.id),
            )
        }
        val customRows = local.filter { it.isCustom }.map { model ->
            val length = model.file.length()
            ModelRow(
                id = model.id,
                displayName = model.displayName,
                builtIn = false,
                sizeBytes = length,
                supportsVision = false,
                phase = DownloadPhase.NONE,
                downloadedBytes = 0L,
                totalBytes = 0L,
                localBytes = length,
                usable = model.id in usableIds,
                selected = model.id in usableIds && model.id == selected?.id,
                error = null,
            )
        }
        val rows = builtInRows + customRows

        val cards = rows.map { ModelCards.of(it) }
        val downloadingIds = rows
            .filter { it.phase == DownloadPhase.QUEUED || it.phase == DownloadPhase.RUNNING }
            .map { it.id }
            .toSet()
        val options = usable
            .filter { it.id !in downloadingIds }
            .map { ModelOption(it.id, it.displayName, it.id == selected?.id) }
        val stats = try {
            app.blacklistRepository.stats()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
        return _state.value.copy(
            models = cards,
            options = options,
            selectedModelId = selected?.id,
            pickerLabel = ModelPickerText.label(options.firstOrNull { it.selected }?.name, options.size),
            backend = prefs.backend,
            preloadOnStart = prefs.preloadOnStart,
            upstreamDns = DefenseController.upstreamDns(app),
            blacklistInfo = BlacklistInfoText.of(stats),
        )
    }

    private fun totalRamGb(context: Context): String {
        val info = ActivityManager.MemoryInfo()
        (context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).getMemoryInfo(info)
        return String.format(Locale.US, "%.1f", info.totalMem / ModelDownloader.BYTES_PER_GB)
    }
}
