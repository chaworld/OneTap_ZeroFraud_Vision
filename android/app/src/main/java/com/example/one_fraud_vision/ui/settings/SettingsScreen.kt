package com.example.one_fraud_vision.ui.settings

import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.example.one_fraud_vision.defense.DefenseState
import com.example.one_fraud_vision.defense.vpn.VpnRules
import com.example.one_fraud_vision.defense.vpn.VpnState
import com.example.one_fraud_vision.llm.BackendChoice
import com.example.one_fraud_vision.llm.LlmState
import com.example.one_fraud_vision.ui.design.HorizontalRule
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.SegmentedChoice
import com.example.one_fraud_vision.ui.design.ToggleRow
import com.example.one_fraud_vision.ui.design.YiZhiLine
import com.example.one_fraud_vision.ui.design.YiZhiSize
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzSegment
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.yzTag
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

/** 設定頁上所有會觸發動作的入口,由 [SettingsRoute] 接到 [SettingsController] 與外殼。 */
class SettingsActions(
    val onSelectModel: (String) -> Unit,
    val onDownload: (String) -> Unit,
    val onCancelDownload: (String) -> Unit,
    val onDelete: (String) -> Unit,
    val onEngineAction: () -> Unit,
    val onToggleDefense: () -> Unit,
    val onToggleVpn: () -> Unit,
    val onRemoveVpn: () -> Unit,
    val onSaveDns: (String) -> Boolean,
    val onOpenInstructions: () -> Unit,
    val onBackend: (BackendChoice) -> Unit,
    val onPreload: (Boolean) -> Unit,
    val onRescan: () -> Unit,
)

/**
 * 設定分頁:收集 [controller] 的狀態並接上動作。畫面在前景時每秒重新整理模型清單與下載進度,
 * 退到背景就停。[onToggleDefense] 由外殼處理(開啟時要先走系統的 VPN 授權)。
 */
@Composable
fun SettingsRoute(
    controller: SettingsController,
    onOpenInstructions: () -> Unit,
    onToggleDefense: () -> Unit,
    onToggleVpn: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val state by controller.state.collectAsState()
    val engine by controller.engine.collectAsState()
    val defense by controller.defense.collectAsState()
    val vpn by controller.vpn.collectAsState()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(controller, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (isActive) {
                controller.refresh()
                delay(POLL_INTERVAL_MS)
            }
        }
    }
    LaunchedEffect(controller) { controller.refreshVpn() }
    val actions = remember(controller, onOpenInstructions, onToggleDefense, onToggleVpn) {
        SettingsActions(
            onSelectModel = controller::selectModel,
            onDownload = controller::download,
            onCancelDownload = controller::cancel,
            onDelete = controller::delete,
            onEngineAction = controller::engineAction,
            onToggleDefense = onToggleDefense,
            onToggleVpn = onToggleVpn,
            onRemoveVpn = controller::removeVpn,
            onSaveDns = controller::saveUpstreamDns,
            onOpenInstructions = onOpenInstructions,
            onBackend = controller::setBackend,
            onPreload = controller::setPreload,
            onRescan = controller::rescan,
        )
    }
    SettingsScreen(state, engine, defense, vpn, actions, modifier)
}

/**
 * 設定頁(由上到下):標題「設定」、手機端分析(模型選單、模型卡片、引擎狀態)、VPN 防護、主動防禦、說明、進階
 * (推論後端、預載、模型資料夾、重新掃描、本機 RAM)。整頁可捲動。
 */
@Composable
fun SettingsScreen(
    state: SettingsUiState,
    engine: LlmState,
    defense: DefenseState,
    vpn: VpnState,
    actions: SettingsActions,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = YiZhiSpacing.gutter),
    ) {
        Spacer(Modifier.height(YiZhiSpacing.s))
        RuleHeader(title = "設定", titleStyle = YiZhiType.pageTitle, titleModifier = Modifier.testTag("settings_title"))
        Spacer(Modifier.height(YiZhiSpacing.section))
        Section("手機端分析") {
            YzText("使用的模型", style = YiZhiType.label)
            ModelPicker(state.pickerLabel, state.options, actions.onSelectModel)
            state.models.forEach { card ->
                ModelCard(
                    card = card,
                    onDownload = { actions.onDownload(card.id) },
                    onCancel = { actions.onCancelDownload(card.id) },
                    onDelete = { actions.onDelete(card.id) },
                )
            }
            EngineRow(engine, actions.onEngineAction)
        }
        Spacer(Modifier.height(YiZhiSpacing.section))
        Section("VPN 防護") {
            VpnContent(vpn, actions.onToggleVpn, actions.onRemoveVpn)
        }
        Spacer(Modifier.height(YiZhiSpacing.section))
        Section("主動防禦") {
            DefenseContent(state, defense, vpnActive = VpnRules.isActive(vpn), actions.onToggleDefense, actions.onSaveDns)
        }
        Spacer(Modifier.height(YiZhiSpacing.section))
        Section("說明") {
            InstructionsRow(actions.onOpenInstructions)
        }
        Spacer(Modifier.height(YiZhiSpacing.section))
        Section("進階") {
            AdvancedContent(state, actions)
        }
        Spacer(Modifier.height(YiZhiSpacing.section))
    }
}

@Composable
private fun Section(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.m)) {
        RuleHeader(title)
        content()
    }
}

/** 「使用說明」一列,點了進使用說明頁。上下各一條細線。 */
@Composable
private fun InstructionsRow(onOpen: () -> Unit) {
    Column {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    role = Role.Button,
                    onClick = onOpen,
                )
                .heightIn(min = YiZhiSize.secondaryButton)
                .yzTag("settings_instructions"),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            YzText("使用說明", Modifier.weight(1f), style = YiZhiType.bodyStrong)
            YzIcon(YzIcons.ChevronRight)
        }
        HorizontalRule(YiZhiLine.hairline)
    }
}

@Composable
private fun AdvancedContent(state: SettingsUiState, actions: SettingsActions) {
    YzText("推論後端", style = YiZhiType.label)
    SegmentedChoice(
        segments = listOf(
            YzSegment("GPU（預設）", "settings_backend_gpu"),
            YzSegment("CPU", "settings_backend_cpu"),
        ),
        selectedIndex = if (state.backend == BackendChoice.CPU) 1 else 0,
        onSelect = { actions.onBackend(if (it == 1) BackendChoice.CPU else BackendChoice.GPU) },
    )
    ToggleRow(
        text = "App 啟動時預載入模型",
        checked = state.preloadOnStart,
        onCheckedChange = actions.onPreload,
        modifier = Modifier.yzTag("settings_preload"),
    )
    YzText("模型資料夾", style = YiZhiType.label)
    SelectionContainer {
        Column(verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs)) {
            YzText(state.modelsDir, Modifier.testTag("settings_model_folder"), style = YiZhiType.small)
            YzText(state.adbHint, Modifier.testTag("settings_adb_hint"), style = YiZhiType.small)
        }
    }
    SmallButton("重新掃描", actions.onRescan, Modifier.yzTag("settings_rescan"))
    YzText(state.ramText, Modifier.testTag("settings_ram"), style = YiZhiType.small)
}

private const val POLL_INTERVAL_MS = 1000L
