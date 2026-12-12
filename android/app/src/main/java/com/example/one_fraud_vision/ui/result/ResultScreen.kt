package com.example.one_fraud_vision.ui.result

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextDecoration
import com.example.one_fraud_vision.ui.ReasonIconKind
import com.example.one_fraud_vision.ui.ReasonIcons
import com.example.one_fraud_vision.ui.ResultCopy
import com.example.one_fraud_vision.ui.ResultTime
import com.example.one_fraud_vision.ui.analysis.ResultData
import com.example.one_fraud_vision.ui.design.AdviceRow
import com.example.one_fraud_vision.ui.design.BackBar
import com.example.one_fraud_vision.ui.design.BreakableText
import com.example.one_fraud_vision.ui.design.InfoTicket
import com.example.one_fraud_vision.ui.design.LevelPlate
import com.example.one_fraud_vision.ui.design.LevelScale
import com.example.one_fraud_vision.ui.design.NoticeBox
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.ReasonRow
import com.example.one_fraud_vision.ui.design.ResultActionBar
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.TextLinkButton
import com.example.one_fraud_vision.ui.design.TicketRow
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzIconButton
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzScreen
import com.example.one_fraud_vision.ui.design.yzMarker
import com.example.one_fraud_vision.ui.design.yzTag
import com.example.one_fraud_vision.ui.toYzLevel

/** 結果頁向外要求的動作;分享、撥號、開網頁由外層接線。 */
class ResultActions(
    val onBack: () -> Unit,
    val onShare: () -> Unit,
    val onCall165: () -> Unit,
    val onTellFamily: () -> Unit,
    val onReport165: () -> Unit,
)

/** 結果頁上回報與再確認的操作入口;預設都不做事。 */
class ResultInteractions(
    val onRecheck: () -> Unit = {},
    val onOpenFeedback: () -> Unit = {},
    val onCloseFeedback: () -> Unit = {},
    val onSelectChoice: (FeedbackChoice) -> Unit = {},
    val onNoteChange: (String) -> Unit = {},
    val onSendFeedback: () -> Unit = {},
)

private fun reasonKindIcon(kind: ReasonIconKind): Int = when (kind) {
    ReasonIconKind.LIST -> YzIcons.List
    ReasonIconKind.CALENDAR -> YzIcons.Calendar
    ReasonIconKind.BANKNOTE -> YzIcons.Banknote
    ReasonIconKind.CHAT -> YzIcons.Chat
}

/**
 * 結果頁,順序固定(STYLE_GUIDE §10):返回與分享、等級銘板、量尺、結論、(可疑才有的)提醒框、
 * 為什麼、怎麼做、這次檢查的內容。
 * 底部固定動作列依等級排主次。[shownAtMillis] 是沒有紀錄時間(剛分析完)時顯示的時間。
 */
@Composable
fun ResultScreen(
    data: ResultData,
    backLabel: String,
    shownAtMillis: Long,
    actions: ResultActions,
    flow: ResultUiState = ResultUiState(),
    interactions: ResultInteractions = ResultInteractions(),
) {
    val level = data.level.toYzLevel()
    YzScreen {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = YiZhiSpacing.gutter),
        ) {
            BackBar(
                backLabel = backLabel,
                onBack = actions.onBack,
                interceptSystemBack = true,
                backModifier = Modifier.testTag("result_back"),
                trailing = {
                    YzIconButton(
                        icon = YzIcons.Share,
                        contentDescription = "分享",
                        onClick = actions.onShare,
                        modifier = Modifier.testTag("result_share"),
                    )
                },
            )
            LevelPlate(level, Modifier.testTag("result_plate"))
            LevelScale(level, Modifier.testTag("result_scale"))
            Spacer(Modifier.height(YiZhiSpacing.s))
            BreakableText(data.conclusion, Modifier.testTag("result_conclusion"), style = YiZhiType.verdict)
            if (ResultCopy.showNoRecordNotice(level, data.decidedBy)) {
                Spacer(Modifier.height(YiZhiSpacing.l))
                NoticeBox(
                    text = ResultCopy.NOTICE_BODY,
                    title = ResultCopy.NOTICE_TITLE,
                    modifier = Modifier.yzTag("result_notice"),
                )
            }
            if (data.reasons.isNotEmpty()) {
                Spacer(Modifier.height(YiZhiSpacing.section))
                RuleHeader(ResultCopy.reasonsTitle(level))
                Spacer(Modifier.height(YiZhiSpacing.l))
                Column(Modifier.yzMarker("result_reasons"), verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.l)) {
                    data.reasons.forEach { ReasonRow(reasonKindIcon(ReasonIcons.kindOf(it)), it) }
                }
            }
            if (data.actions.isNotEmpty()) {
                Spacer(Modifier.height(YiZhiSpacing.section))
                RuleHeader(ResultCopy.ACTIONS_TITLE)
                Spacer(Modifier.height(YiZhiSpacing.l))
                Column(Modifier.yzMarker("result_advice"), verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.l)) {
                    data.actions.forEach { AdviceRow(it) }
                }
            }
            if (data.canRecheck) {
                Spacer(Modifier.height(YiZhiSpacing.section))
                RecheckSection(flow.recheck, interactions.onRecheck)
            }
            Spacer(Modifier.height(YiZhiSpacing.section))
            RuleHeader(ResultCopy.TICKET_TITLE)
            Spacer(Modifier.height(YiZhiSpacing.l))
            InfoTicket(
                rows = listOf(
                    TicketRow("檢查對象", data.target ?: "未記錄"),
                    TicketRow("時間", ResultTime.format(data.timestamp ?: shownAtMillis, shownAtMillis)),
                    TicketRow("隱私", ResultCopy.privacy(data.usedCloud), YzIcons.DeviceLock),
                ),
                modifier = Modifier.yzMarker("result_ticket"),
            )
            Spacer(Modifier.height(YiZhiSpacing.l))
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                TextLinkButton(
                    text = ResultFlowCopy.FEEDBACK_BUTTON,
                    onClick = interactions.onOpenFeedback,
                    modifier = Modifier.yzTag("result_feedback"),
                    style = YiZhiType.smallStrong.copy(textDecoration = TextDecoration.Underline),
                    leadingIcon = YzIcons.Warning,
                )
            }
            Spacer(Modifier.height(YiZhiSpacing.section))
        }
        ResultActionBar(
            level = level,
            onCall165 = actions.onCall165,
            onTellFamily = actions.onTellFamily,
            onReport165 = actions.onReport165,
        )
    }
    if (flow.feedbackOpen) {
        FeedbackSheet(
            form = flow.feedback,
            onSelect = interactions.onSelectChoice,
            onNoteChange = interactions.onNoteChange,
            onSend = interactions.onSendFeedback,
            onClose = interactions.onCloseFeedback,
        )
    }
}

/** 「請雲端再確認」:按鈕、說明、失敗原因。 */
@Composable
private fun RecheckSection(state: RecheckState, onRecheck: () -> Unit) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.m)) {
        PressButton(
            text = state.buttonLabel,
            onClick = onRecheck,
            modifier = Modifier.fillMaxWidth().yzTag("result_recheck"),
            kind = YzButtonKind.Secondary,
            size = YzButtonSize.Secondary,
            enabled = !state.running,
            icon = { YzIcon(YzIcons.Cloud) },
        )
        YzText(ResultFlowCopy.RECHECK_NOTE, Modifier.testTag("result_recheck_note"), style = YiZhiType.small)
        state.failure?.let { NoticeBox(text = it, modifier = Modifier.yzTag("result_recheck_failure")) }
    }
}
