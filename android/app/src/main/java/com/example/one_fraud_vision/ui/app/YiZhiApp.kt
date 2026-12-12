package com.example.one_fraud_vision.ui.app

import android.app.Activity
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.example.one_fraud_vision.MainApplication
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.defense.DefenseController
import com.example.one_fraud_vision.defense.vpn.VpnProtectionController
import com.example.one_fraud_vision.defense.vpn.VpnRules
import com.example.one_fraud_vision.ui.settings.VpnText
import com.example.one_fraud_vision.pipeline.AnalysisInput
import com.example.one_fraud_vision.ui.ImageImport
import com.example.one_fraud_vision.ui.ModelStatusLine
import com.example.one_fraud_vision.ui.ShareMessage
import com.example.one_fraud_vision.ui.analysis.AnalysisViewModel
import com.example.one_fraud_vision.ui.analysis.ResultData
import com.example.one_fraud_vision.ui.analysis.UiState
import com.example.one_fraud_vision.ui.design.TabBar
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzScreen
import com.example.one_fraud_vision.ui.design.YzTabItem
import com.example.one_fraud_vision.ui.design.yzTagsAsResourceId
import com.example.one_fraud_vision.ui.history.HistoryScreen
import com.example.one_fraud_vision.ui.home.HomeActions
import com.example.one_fraud_vision.ui.home.HomeScreen
import com.example.one_fraud_vision.ui.instructions.InstructionsScreen
import com.example.one_fraud_vision.ui.nav.AppRoute
import com.example.one_fraud_vision.ui.nav.AppTab
import com.example.one_fraud_vision.ui.nav.backLabel
import com.example.one_fraud_vision.ui.result.ResultActions
import com.example.one_fraud_vision.ui.result.ResultScreen
import com.example.one_fraud_vision.ui.settings.DefenseText
import com.example.one_fraud_vision.ui.result.ResultInteractions
import com.example.one_fraud_vision.ui.settings.BackendSettingsScreen
import com.example.one_fraud_vision.ui.settings.SettingsRoute
import com.example.one_fraud_vision.ui.system.SystemActions
import com.example.one_fraud_vision.ui.toYzLevel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

private val Tabs = listOf(
    YzTabItem(AppTab.CHECK.label, YzIcons.ShieldCheck, "tab_check"),
    YzTabItem(AppTab.HISTORY.label, YzIcons.History, "tab_history"),
    YzTabItem(AppTab.SETTINGS.label, YzIcons.Gear, "tab_settings"),
)

/**
 * App 的外殼:三個分頁(檢查、紀錄、設定),加上蓋在分頁上的結果頁與使用說明。
 * 分析完成自動開結果頁;畫面內返回列與系統返回鍵都走同一個 [AppViewModel.back]。
 */
@Composable
fun YiZhiApp(appVm: AppViewModel, analysisVm: AnalysisViewModel) {
    val context = LocalContext.current
    val app = context.applicationContext as MainApplication
    val scope = rememberCoroutineScope()
    val nav by appVm.nav.collectAsState()
    val analysisState by analysisVm.state.collectAsState()
    val pending by appVm.pending.collectAsState()
    val llmState by app.localLlm.state.collectAsState()

    fun toast(message: String) = Toast.makeText(context, message, Toast.LENGTH_SHORT).show()

    fun inputOrNull(): String? = analysisVm.inputText.takeIf { it.isNotBlank() }

    LaunchedEffect(Unit) { appVm.messages.collect { toast(it) } }
    LaunchedEffect(pending) {
        if (pending != null) appVm.takePending()?.let { analysisVm.startFromShare(it) }
    }
    LaunchedEffect(analysisState) {
        val state = analysisState
        if (state is UiState.Result) {
            appVm.openResult(state.data, AppTab.CHECK)
            analysisVm.consumeResult()
        }
    }

    val takePicture = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        val path = analysisVm.cameraPath
        analysisVm.cameraPath = null
        if (path != null) {
            if (ok && File(path).length() > 0) {
                analysisVm.start(AnalysisInput(inputOrNull(), listOf(path), InputSource.CAMERA))
            } else {
                File(path).delete()
            }
        }
    }
    val pickImages = rememberLauncherForActivityResult(
        ActivityResultContracts.PickMultipleVisualMedia(ImageImport.MAX_IMAGES),
    ) { uris: List<Uri> ->
        if (uris.isNotEmpty()) {
            scope.launch {
                val paths = withContext(Dispatchers.IO) { ImageImport.copyAll(app, uris) }
                if (paths.isEmpty()) {
                    toast("圖片讀取失敗")
                } else {
                    analysisVm.start(AnalysisInput(inputOrNull(), paths, InputSource.GALLERY))
                }
            }
        }
    }

    // 開啟主動防禦:先經系統 VPN 授權框,使用者同意後才真正啟動。
    val vpnConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        when {
            result.resultCode != Activity.RESULT_OK -> toast(DefenseText.CONSENT_DENIED)
            // 授權框開著時 VPN 防護可能已被開啟,再擋一次以免兩個 VPN 搶
            VpnProtectionController.isActive -> toast(VpnText.ACTIVE_NOTICE)
            else -> DefenseController.start(context)
        }
    }

    fun toggleDefense() {
        if (DefenseText.isRunning(DefenseController.state.value)) {
            DefenseController.stop(context)
            return
        }
        if (VpnProtectionController.isActive) {
            toast(VpnText.ACTIVE_NOTICE)
            return
        }
        val consent = DefenseController.prepareIntent(context)
        if (consent != null) vpnConsent.launch(consent) else DefenseController.start(context)
    }

    // VPN 防護與主動防禦共用同一個系統 VPN 授權;隧道操作放 appScope,離開設定頁也不中斷
    fun enableVpn() {
        app.appScope.launch { VpnProtectionController.enable(app) }
    }
    val vpnProtectionConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) enableVpn() else toast(VpnText.CONSENT_DENIED)
    }

    fun toggleVpn() {
        if (VpnRules.tunnelUp(VpnProtectionController.state.value)) {
            app.appScope.launch { VpnProtectionController.disable(app) }
            return
        }
        val consent = DefenseController.prepareIntent(context)
        if (consent != null) vpnProtectionConsent.launch(consent) else enableVpn()
    }

    val homeActions = HomeActions(
        onInputChange = { analysisVm.inputText = it },
        onCheck = {
            val text = analysisVm.inputText
            if (text.isBlank()) {
                toast("請先貼上要檢查的內容")
            } else {
                analysisVm.start(AnalysisInput(text, emptyList(), InputSource.MANUAL_TEXT))
            }
        },
        onPickGallery = {
            pickImages.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
        },
        onTakePhoto = {
            try {
                val (file, uri) = SystemActions.newCameraTarget(context)
                analysisVm.cameraPath = file.absolutePath
                takePicture.launch(uri)
            } catch (e: Exception) {
                analysisVm.cameraPath = null
                toast("無法開啟相機")
            }
        },
        onScanQr = {
            SystemActions.scanQr(
                context,
                onResult = { raw ->
                    analysisVm.inputText = raw
                    analysisVm.start(AnalysisInput(raw, emptyList(), InputSource.MANUAL_TEXT))
                },
                onFailure = { toast("無法開啟掃描，請確認手機有 Google Play 服務") },
            )
        },
        onPaste = {
            val text = SystemActions.clipboardText(context)
            if (text != null) analysisVm.inputText = text else toast("剪貼簿裡沒有文字")
        },
        onCancel = analysisVm::cancel,
        onModelStatusClick = { appVm.selectTab(AppTab.SETTINGS) },
        onAllHistory = { appVm.selectTab(AppTab.HISTORY) },
        onOpenEntry = { appVm.openResult(ResultData.fromRecord(it.record), AppTab.CHECK) },
        onOpenBackendSettings = appVm::openBackendSettings,
    )

    BackHandler(enabled = nav.route == null && nav.canGoBack) { appVm.back() }

    Box(Modifier.fillMaxSize().yzTagsAsResourceId()) {
        when (val route = nav.route) {
            is AppRoute.Result -> {
                val shownAt = remember(route) { System.currentTimeMillis() }
                val data = route.data
                fun share() {
                    val text = ShareMessage.compose(
                        level = data.level.toYzLevel(),
                        conclusion = data.conclusion,
                        target = data.target,
                        reasons = data.reasons,
                        actions = data.actions,
                    )
                    SystemActions.launch(context, SystemActions.shareIntent(text), "找不到可以分享的 App")
                }
                remember(data) { appVm.resultFlow.show(data) }
                val flow by appVm.resultFlow.state.collectAsState()
                val results = appVm.resultFlow
                ResultScreen(
                    data = data,
                    backLabel = route.backLabel(),
                    shownAtMillis = shownAt,
                    actions = ResultActions(
                        onBack = appVm::back,
                        onShare = ::share,
                        onCall165 = {
                            SystemActions.launch(context, SystemActions.dial165Intent(), "找不到撥號程式")
                        },
                        onTellFamily = ::share,
                        onReport165 = {
                            SystemActions.launch(context, SystemActions.report165Intent(), "找不到瀏覽器")
                        },
                    ),
                    flow = flow,
                    interactions = ResultInteractions(
                        onRecheck = results::recheck,
                        onOpenFeedback = results::openFeedback,
                        onCloseFeedback = results::closeFeedback,
                        onSelectChoice = results::selectChoice,
                        onNoteChange = results::changeNote,
                        onSendFeedback = results::sendFeedback,
                    ),
                )
            }
            AppRoute.BackendSettings -> BackendSettingsScreen(
                controller = appVm.backendSettings,
                backLabel = route.backLabel(),
                onBack = appVm::back,
            )
            AppRoute.Instructions -> InstructionsScreen(onBack = appVm::back)
            null -> TabScaffold(selected = nav.tab, onSelect = appVm::selectTab) {
                when (nav.tab) {
                    AppTab.CHECK -> {
                        val recent by rememberHistoryEntries(limit = HOME_RECENT_LIMIT)
                        HomeScreen(
                            inputText = analysisVm.inputText,
                            state = analysisState,
                            modelStatus = ModelStatusLine.of(llmState),
                            recent = recent.orEmpty(),
                            actions = homeActions,
                        )
                    }
                    AppTab.HISTORY -> {
                        val history by rememberHistoryEntries(limit = HISTORY_LIMIT)
                        HistoryScreen(
                            entries = history,
                            onOpenEntry = { appVm.openResult(ResultData.fromRecord(it.record), AppTab.HISTORY) },
                            onClearAll = {
                                scope.launch {
                                    try {
                                        app.historyRepository.clearAll()
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        toast("清除失敗")
                                    }
                                }
                            },
                        )
                    }
                    AppTab.SETTINGS -> SettingsRoute(
                        controller = appVm.settings,
                        onOpenInstructions = appVm::openInstructions,
                        onToggleDefense = ::toggleDefense,
                        onToggleVpn = ::toggleVpn,
                    )
                }
            }
        }
    }
}

/** 分頁頁面加底部分頁列。鍵盤出現時收起分頁列,內容讓出鍵盤的高度。 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TabScaffold(selected: AppTab, onSelect: (AppTab) -> Unit, content: @Composable () -> Unit) {
    val imeVisible = WindowInsets.isImeVisible
    YzScreen {
        Box(Modifier.weight(1f).fillMaxWidth().imePadding()) { content() }
        if (!imeVisible) {
            TabBar(
                items = Tabs,
                selectedIndex = AppTab.entries.indexOf(selected),
                onSelect = { onSelect(AppTab.entries[it]) },
            )
        }
    }
}

private const val HOME_RECENT_LIMIT = 3
private const val HISTORY_LIMIT = 500
