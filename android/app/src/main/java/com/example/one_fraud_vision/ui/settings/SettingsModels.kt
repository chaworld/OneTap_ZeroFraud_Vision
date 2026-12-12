package com.example.one_fraud_vision.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.one_fraud_vision.llm.LlmState
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.ProgressBar
import com.example.one_fraud_vision.ui.design.YiZhiLine
import com.example.one_fraud_vision.ui.design.YiZhiShapes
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
import com.example.one_fraud_vision.ui.design.yzMarker
import com.example.one_fraud_vision.ui.design.yzTag

/** 「使用的模型」下拉選單:按鈕顯示目前模型,點開列出可用模型,選了就是使用該模型。沒有可用模型時停用。 */
@Composable
internal fun ModelPicker(label: String, options: List<ModelOption>, onSelect: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxWidth()) {
        PressButton(
            text = label,
            onClick = { open = true },
            modifier = Modifier.fillMaxWidth().yzTag("settings_model_picker"),
            kind = YzButtonKind.Secondary,
            size = YzButtonSize.Secondary,
            enabled = options.isNotEmpty(),
            alignStart = true,
            trailingIcon = { YzIcon(YzIcons.ChevronsUpDown) },
        )
        YzDropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            options.forEach { option ->
                DropdownMenuItem(
                    text = { YzText(option.name, style = YiZhiType.secondaryButton) },
                    onClick = {
                        open = false
                        onSelect(option.id)
                    },
                    modifier = Modifier.heightIn(min = YiZhiSize.minTap).testTag("settings_model_option"),
                    trailingIcon = if (option.selected) {
                        { YzIcon(YzIcons.Check) }
                    } else {
                        null
                    },
                )
            }
        }
    }
}

/**
 * 模型卡片:細框、無陰影。第一列是名稱(使用中時旁邊有黑底小標籤)與大小,第二列是引擎與能力,
 * 下載中有進度條,再來是狀態文字與可用的按鈕(下載、取消、刪除)。
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ModelCard(card: ModelCardUi, onDownload: () -> Unit, onCancel: () -> Unit, onDelete: () -> Unit) {
    val colors = YiZhiTheme.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .border(YiZhiLine.thin, colors.ink, YiZhiShapes.notice)
            .padding(YiZhiSpacing.l)
            .yzMarker("settings_model_card"),
        verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.s),
    ) {
        Row(verticalAlignment = Alignment.Top) {
            FlowRow(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.s),
                verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                YzText(card.name, style = YiZhiType.label)
                if (card.inUse) InUseTag()
            }
            Spacer(Modifier.width(YiZhiSpacing.s))
            YzText(card.sizeText, style = YiZhiType.small)
        }
        YzText(card.metaText, style = YiZhiType.small)
        if (card.progress != null) ProgressBar(card.progress)
        if (!card.inUse) YzText(card.statusText, Modifier.testTag("settings_model_status"), style = YiZhiType.small)
        if (card.canDownload || card.canCancel || card.canDelete) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs),
                verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs),
            ) {
                if (card.canDownload) {
                    SmallButton("下載", onDownload, Modifier.yzTag("settings_model_download")) { YzIcon(YzIcons.CloudDownload) }
                }
                if (card.canCancel) SmallButton("取消", onCancel, Modifier.yzTag("settings_model_cancel"))
                if (card.canDelete) SmallButton("刪除", onDelete, Modifier.yzTag("settings_model_delete"))
            }
        }
    }
}

/** 黑底紙字的「使用中」小標籤。 */
@Composable
private fun InUseTag() {
    val colors = YiZhiTheme.colors
    YzText(
        "使用中",
        Modifier
            .background(colors.ink, YiZhiShapes.badge)
            .padding(horizontal = YiZhiSpacing.m, vertical = 2.dp),
        style = YiZhiType.smallStrong,
        color = colors.paper,
    )
}

/** 引擎狀態一行,加「立即載入／重新載入」鈕。 */
@Composable
internal fun EngineRow(engine: LlmState, onAction: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.s)) {
        YzText("引擎狀態", style = YiZhiType.label)
        YzText(EngineText.status(engine), Modifier.testTag("settings_engine_status"), style = YiZhiType.bodyStrong)
        SmallButton(
            EngineText.actionLabel(engine),
            onAction,
            Modifier.yzTag("settings_engine_action"),
            enabled = EngineText.actionEnabled(engine),
        )
    }
}

/** 設定頁的小按鈕:鏤空、[YzButtonSize.Small]。[icon] 顯示在文字左側。 */
@Composable
internal fun SmallButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier,
    enabled: Boolean = true,
    icon: (@Composable () -> Unit)? = null,
) {
    PressButton(
        text = text,
        onClick = onClick,
        modifier = modifier,
        kind = YzButtonKind.Secondary,
        size = YzButtonSize.Small,
        enabled = enabled,
        icon = icon,
    )
}
