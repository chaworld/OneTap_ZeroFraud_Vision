package com.example.one_fraud_vision.ui.result

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import com.example.one_fraud_vision.cloud.FeedbackOutcome
import com.example.one_fraud_vision.ui.design.InputBox
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.TextLinkButton
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.yzTag
import com.example.one_fraud_vision.ui.design.yzTagsAsResourceId

/** 「回報判斷有誤」底部面板:選類型、選填備註、送出。 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FeedbackSheet(
    form: FeedbackForm,
    onSelect: (FeedbackChoice) -> Unit,
    onNoteChange: (String) -> Unit,
    onSend: () -> Unit,
    onClose: () -> Unit,
) {
    val colors = YiZhiTheme.colors
    ModalBottomSheet(
        onDismissRequest = onClose,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = colors.paper,
        contentColor = colors.ink,
    ) {
        Column(
            modifier = Modifier
                .yzTagsAsResourceId()
                .fillMaxWidth()
                .imePadding()
                .padding(horizontal = YiZhiSpacing.gutter),
        ) {
            RuleHeader(
                title = ResultFlowCopy.FEEDBACK_BUTTON,
                trailing = {
                    TextLinkButton(
                        text = form.closeLabel,
                        onClick = onClose,
                        modifier = Modifier.yzTag("feedback_close"),
                        style = YiZhiType.secondaryButton,
                    )
                },
            )
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(top = YiZhiSpacing.l, bottom = YiZhiSpacing.section),
                verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.l),
            ) {
                YzText(ResultFlowCopy.FEEDBACK_QUESTION, style = YiZhiType.label)
                FeedbackChoice.entries.forEach { option ->
                    val chosen = form.choice == option
                    PressButton(
                        text = option.label,
                        onClick = { onSelect(option) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .semantics { selected = chosen }
                            .yzTag("feedback_choice_" + option.name.lowercase()),
                        kind = if (chosen) YzButtonKind.Primary else YzButtonKind.Secondary,
                        size = YzButtonSize.Secondary,
                        enabled = !form.sending && !form.didSend,
                        icon = if (chosen) ({ YzIcon(YzIcons.Check, tint = colors.paper) }) else null,
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    YzText(ResultFlowCopy.FEEDBACK_NOTE_LABEL, Modifier.weight(1f), style = YiZhiType.label)
                    YzText(form.noteCounter, Modifier.testTag("feedback_counter"), style = YiZhiType.small)
                }
                InputBox(
                    value = form.note,
                    onValueChange = onNoteChange,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !form.sending && !form.didSend,
                    fieldModifier = Modifier.testTag("feedback_note"),
                )
                PressButton(
                    text = form.sendLabel,
                    onClick = onSend,
                    modifier = Modifier.fillMaxWidth().yzTag("feedback_send"),
                    size = YzButtonSize.Secondary,
                    enabled = form.canSend,
                )
                form.outcome?.let { outcome ->
                    Row(
                        modifier = Modifier.yzTag("feedback_status"),
                        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        YzIcon(if (outcome is FeedbackOutcome.Sent) YzIcons.Check else YzIcons.X)
                        YzText(outcome.message, Modifier.weight(1f), style = YiZhiType.bodyStrong)
                    }
                }
                YzText(ResultFlowCopy.FEEDBACK_PRIVACY, style = YiZhiType.small)
            }
        }
    }
}
