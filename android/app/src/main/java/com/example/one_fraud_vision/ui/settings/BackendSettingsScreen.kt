package com.example.one_fraud_vision.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.window.Dialog
import com.example.one_fraud_vision.ui.design.BackBar
import com.example.one_fraud_vision.ui.design.InfoTicket
import com.example.one_fraud_vision.ui.design.InputBox
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.TicketRow
import com.example.one_fraud_vision.ui.design.YiZhiLine
import com.example.one_fraud_vision.ui.design.YiZhiShapes
import com.example.one_fraud_vision.ui.design.YiZhiSize
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzScreen
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.yzTag
import com.example.one_fraud_vision.ui.design.yzTagsAsResourceId

/** 隱藏的後端設定頁(首頁商標連點三下進入)。金鑰欄不顯示已存的值,只顯示末 4 碼;輸入新值才覆寫。 */
@Composable
fun BackendSettingsScreen(controller: BackendSettingsController, backLabel: String, onBack: () -> Unit) {
    val state by controller.state.collectAsState()
    YzScreen {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = YiZhiSpacing.gutter),
            verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.l),
        ) {
            BackBar(backLabel = backLabel, onBack = onBack, interceptSystemBack = true, backModifier = Modifier.testTag("backend_back"))
            RuleHeader(BackendSettingsCopy.TITLE, titleStyle = YiZhiType.pageTitle, titleModifier = Modifier.testTag("backend_page"))
            InfoTicket(
                rows = listOf(
                    TicketRow(
                        "網址",
                        state.effectiveUrl?.let { it + "\n來源：" + BackendSettingsCopy.sourceLabel(state.urlSource) }
                            ?: BackendSettingsCopy.UNSET,
                    ),
                    TicketRow("金鑰", state.maskedKey ?: BackendSettingsCopy.KEY_UNSET),
                ),
                modifier = Modifier.testTag("backend_effective"),
            )
            YzText(BackendSettingsCopy.URL_LABEL, style = YiZhiType.label)
            InputBox(
                value = state.urlText,
                onValueChange = controller::changeUrl,
                modifier = Modifier.fillMaxWidth(),
                placeholder = BackendSettingsCopy.URL_PLACEHOLDER,
                fieldModifier = Modifier.testTag("backend_url"),
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                minHeight = YiZhiSize.secondaryButton,
            )
            if (state.showInvalidUrl) StatusRow(BackendNotice(BackendSettingsCopy.INVALID_URL, false), "backend_url_error")
            YzText(BackendSettingsCopy.KEY_LABEL, style = YiZhiType.label)
            InputBox(
                value = state.keyText,
                onValueChange = controller::changeKey,
                modifier = Modifier.fillMaxWidth(),
                placeholder = BackendSettingsCopy.KEY_PLACEHOLDER,
                fieldModifier = Modifier.testTag("backend_key"),
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                minHeight = YiZhiSize.secondaryButton,
            )
            PressButton(
                text = BackendSettingsCopy.SAVE,
                onClick = controller::save,
                modifier = Modifier.fillMaxWidth().yzTag("backend_save"),
                size = YzButtonSize.Secondary,
                enabled = state.canSave,
            )
            PressButton(
                text = if (state.testing) BackendSettingsCopy.TESTING else BackendSettingsCopy.TEST,
                onClick = controller::testConnection,
                modifier = Modifier.fillMaxWidth().yzTag("backend_test"),
                kind = YzButtonKind.Secondary,
                size = YzButtonSize.Secondary,
                enabled = state.canTest,
            )
            PressButton(
                text = BackendSettingsCopy.RESET,
                onClick = controller::requestReset,
                modifier = Modifier.fillMaxWidth().yzTag("backend_reset"),
                kind = YzButtonKind.Secondary,
                size = YzButtonSize.Secondary,
            )
            state.notice?.let { StatusRow(it, "backend_notice") }
            YzText(BackendSettingsCopy.HINT, style = YiZhiType.small)
        }
    }
    if (state.confirmingReset) ConfirmResetDialog(onConfirm = controller::confirmReset, onCancel = controller::cancelReset)
}

@Composable
private fun StatusRow(notice: BackendNotice, tag: String) {
    Row(
        modifier = Modifier.fillMaxWidth().yzTag(tag),
        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        YzIcon(if (notice.ok) YzIcons.Check else YzIcons.X)
        YzText(notice.text, Modifier.weight(1f), style = YiZhiType.bodyStrong)
    }
}

@Composable
private fun ConfirmResetDialog(onConfirm: () -> Unit, onCancel: () -> Unit) {
    val colors = YiZhiTheme.colors
    Dialog(onDismissRequest = onCancel) {
        Column(
            modifier = Modifier
                .yzTagsAsResourceId()
                .fillMaxWidth()
                .background(colors.paper, YiZhiShapes.notice)
                .border(YiZhiLine.bold, colors.ink, YiZhiShapes.notice)
                .padding(YiZhiSpacing.l),
            verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
        ) {
            YzText(BackendSettingsCopy.RESET_TITLE, style = YiZhiType.noticeTitle)
            YzText(BackendSettingsCopy.RESET_BODY, style = YiZhiType.body)
            PressButton(
                text = BackendSettingsCopy.RESET,
                onClick = onConfirm,
                modifier = Modifier.fillMaxWidth().yzTag("backend_reset_confirm"),
                size = YzButtonSize.Secondary,
            )
            PressButton(
                text = "取消",
                onClick = onCancel,
                modifier = Modifier.fillMaxWidth().yzTag("backend_reset_cancel"),
                kind = YzButtonKind.Secondary,
                size = YzButtonSize.Secondary,
            )
        }
    }
}
