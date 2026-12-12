package com.example.one_fraud_vision.ui.home

import android.os.SystemClock
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.example.one_fraud_vision.ui.HistoryEntry
import com.example.one_fraud_vision.ui.ModelStatus
import com.example.one_fraud_vision.ui.analysis.UiState
import com.example.one_fraud_vision.ui.design.BrandNameplate
import com.example.one_fraud_vision.ui.design.HistoryRow
import com.example.one_fraud_vision.ui.design.InputBox
import com.example.one_fraud_vision.ui.design.Manicule
import com.example.one_fraud_vision.ui.design.NoticeBox
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.ProcessingIndicator
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.TextLinkButton
import com.example.one_fraud_vision.ui.design.YiZhiSize
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzDropdownMenu
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.useStackedLayout
import com.example.one_fraud_vision.ui.design.yzTag

/** 首頁要向外要求的動作。畫面本身不碰相機、相簿、剪貼簿,由外層接線。 */
class HomeActions(
    val onInputChange: (String) -> Unit,
    val onCheck: () -> Unit,
    val onPickGallery: () -> Unit,
    val onTakePhoto: () -> Unit,
    val onScanQr: () -> Unit,
    val onPaste: () -> Unit,
    val onCancel: () -> Unit,
    val onModelStatusClick: () -> Unit,
    val onAllHistory: () -> Unit,
    val onOpenEntry: (HistoryEntry) -> Unit,
    val onOpenBackendSettings: () -> Unit = {},
)

/**
 * 首頁(檢查)。由上到下:品牌銘牌、主問句、輸入框、三顆來源鈕、「檢查」大按鈕(分析中換成處理中與取消)、
 * 分享提示、模型狀態(模型沒就緒才有)、最近檢查(有紀錄才有)。
 */
@Composable
fun HomeScreen(
    inputText: String,
    state: UiState,
    modelStatus: ModelStatus?,
    recent: List<HistoryEntry>,
    actions: HomeActions,
    modifier: Modifier = Modifier,
) {
    val focus = LocalFocusManager.current
    val running = state is UiState.Running
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = YiZhiSpacing.gutter),
        verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.s),
    ) {
        Spacer(Modifier.height(YiZhiSpacing.s))
        val taps = remember { TapSequence() }
        BrandNameplate(
            Modifier
                .yzTag("home_nameplate")
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                ) { if (taps.onTap(SystemClock.elapsedRealtime())) actions.onOpenBackendSettings() }
                .semantics {
                    customActions = listOf(
                        CustomAccessibilityAction("開啟後端設定") {
                            actions.onOpenBackendSettings()
                            true
                        },
                    )
                },
        )
        YzText(
            "這是詐騙嗎？",
            Modifier.padding(vertical = YiZhiSpacing.xs).testTag("home_question"),
            style = YiZhiType.question,
        )
        InputBox(
            value = inputText,
            onValueChange = actions.onInputChange,
            modifier = Modifier.fillMaxWidth(),
            placeholder = "貼上網址、簡訊或對話文字",
            enabled = !running,
            fieldModifier = Modifier.testTag("home_input"),
        )
        SourceButtons(enabled = !running, actions = actions)
        when (state) {
            is UiState.Running -> {
                ProcessingIndicator(state.stageLabel, Modifier.testTag("home_processing"))
                PressButton(
                    text = "取消",
                    onClick = actions.onCancel,
                    modifier = Modifier.fillMaxWidth().yzTag("home_cancel"),
                    kind = YzButtonKind.Secondary,
                    size = YzButtonSize.Secondary,
                )
            }
            else -> {
                PressButton(
                    text = "檢查",
                    onClick = {
                        focus.clearFocus()
                        actions.onCheck()
                    },
                    modifier = Modifier.fillMaxWidth().yzTag("home_go"),
                    size = YzButtonSize.Go,
                    icon = { Manicule(color = YiZhiTheme.colors.paper, width = 48.dp) },
                )
            }
        }
        if (state is UiState.Error) {
            NoticeBox(text = state.message, title = "檢查失敗", modifier = Modifier.yzTag("home_error"))
        }
        Row(
            modifier = Modifier.fillMaxWidth().yzTag("home_share_hint"),
            horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            YzIcon(YzIcons.Share, size = 28.dp)
            YzText("也可以從其他 App 按「分享」", style = YiZhiType.body)
        }
        if (modelStatus != null) StatusLine(modelStatus, actions.onModelStatusClick)
        if (recent.isNotEmpty()) {
            Spacer(Modifier.height(YiZhiSpacing.m))
            RuleHeader(
                title = "最近檢查",
                titleModifier = Modifier.testTag("home_recent_header"),
                trailing = {
                    TextLinkButton(
                        text = "全部紀錄",
                        onClick = actions.onAllHistory,
                        modifier = Modifier.yzTag("home_all_history"),
                        trailingIcon = YzIcons.ChevronRight,
                    )
                },
            )
            recent.forEachIndexed { index, entry ->
                HistoryRow(
                    level = entry.level,
                    title = entry.title,
                    time = entry.time,
                    modifier = Modifier.yzTag("home_recent_row"),
                    onClick = { actions.onOpenEntry(entry) },
                    showDivider = index < recent.lastIndex,
                )
            }
        }
        Spacer(Modifier.height(YiZhiSpacing.s))
    }
}

@Composable
private fun SourceButtons(enabled: Boolean, actions: HomeActions) {
    var menuOpen by remember { mutableStateOf(false) }
    val colors = YiZhiTheme.colors

    @Composable
    fun Source(text: String, icon: Int, tag: String, modifier: Modifier, onClick: () -> Unit) {
        PressButton(
            text = text,
            onClick = onClick,
            modifier = modifier.yzTag(tag),
            kind = YzButtonKind.Secondary,
            size = YzButtonSize.Source,
            enabled = enabled,
            icon = { YzIcon(icon, tint = colors.ink) },
        )
    }

    @Composable
    fun Photo(modifier: Modifier) {
        Box(modifier) {
            Source("截圖", YzIcons.Photo, "home_src_photo", Modifier.fillMaxWidth()) { menuOpen = true }
            YzDropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                MenuItem("從相簿選圖", YzIcons.Photo, "home_src_gallery") {
                    menuOpen = false
                    actions.onPickGallery()
                }
                MenuItem("拍照", YzIcons.Camera, "home_src_camera") {
                    menuOpen = false
                    actions.onTakePhoto()
                }
            }
        }
    }

    /** 三顆來源鈕依序排列;[cell] 是每顆的寬度規則(直排撐滿、橫排等分)。 */
    @Composable
    fun Buttons(cell: Modifier) {
        Photo(cell)
        Source("掃 QR", YzIcons.QrCode, "home_src_qr", cell, actions.onScanQr)
        Source("貼上", YzIcons.Paste, "home_src_paste", cell, actions.onPaste)
    }

    if (useStackedLayout()) {
        Column(verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs)) { Buttons(Modifier.fillMaxWidth()) }
    } else {
        Row(horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs)) { Buttons(Modifier.weight(1f)) }
    }
}

@Composable
private fun MenuItem(text: String, icon: Int, tag: String, onClick: () -> Unit) {
    DropdownMenuItem(
        text = { YzText(text, style = YiZhiType.secondaryButton) },
        onClick = onClick,
        modifier = Modifier.heightIn(min = YiZhiSize.minTap).testTag(tag),
        leadingIcon = { YzIcon(icon) },
    )
}

@Composable
private fun StatusLine(status: ModelStatus, onClick: () -> Unit) {
    val clickable = if (status.opensSettings) {
        Modifier.clickable(
            interactionSource = remember { MutableInteractionSource() },
            indication = null,
            role = Role.Button,
            onClick = onClick,
        )
    } else {
        Modifier
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(clickable)
            .heightIn(min = YiZhiSize.minTap)
            .yzTag("home_status"),
        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        YzIcon(if (status.warning) YzIcons.Warning else YzIcons.Info, size = 28.dp)
        YzText(status.text, Modifier.weight(1f), style = YiZhiType.bodyStrong)
        if (status.opensSettings) YzIcon(YzIcons.ChevronRight)
    }
}
