package com.example.one_fraud_vision.ui.history

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.window.Dialog
import com.example.one_fraud_vision.ui.HistoryEntry
import com.example.one_fraud_vision.ui.design.HistoryRow
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.YiZhiLine
import com.example.one_fraud_vision.ui.design.YiZhiShapes
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.yzTag
import com.example.one_fraud_vision.ui.design.yzTagsAsResourceId

/**
 * 紀錄頁:標題「紀錄」加右上「清除全部」、雙線、紀錄列表(徽章、結論、時間);點一列開結果頁。
 * 「清除全部」要在確認對話框按「清除」才會真的清掉。[entries] 為 null 表示還在載入。
 */
@Composable
fun HistoryScreen(
    entries: List<HistoryEntry>?,
    onOpenEntry: (HistoryEntry) -> Unit,
    onClearAll: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var confirming by remember { mutableStateOf(false) }
    val list = entries.orEmpty()
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = YiZhiSpacing.gutter),
    ) {
        item {
            Spacer(Modifier.height(YiZhiSpacing.s))
            RuleHeader(
                title = "紀錄",
                titleStyle = YiZhiType.pageTitle,
                titleModifier = Modifier.testTag("history_title"),
                trailing = {
                    PressButton(
                        text = "清除全部",
                        onClick = { confirming = true },
                        modifier = Modifier.yzTag("history_clear_all"),
                        kind = YzButtonKind.Secondary,
                        size = YzButtonSize.Small,
                        enabled = list.isNotEmpty(),
                    )
                },
            )
        }
        if (entries != null && list.isEmpty()) {
            item {
                YzText(
                    "還沒有檢查紀錄",
                    Modifier.padding(vertical = YiZhiSpacing.xl).testTag("history_empty"),
                    style = YiZhiType.bodyStrong,
                )
            }
        }
        itemsIndexed(list, key = { _, entry -> entry.record.id }) { index, entry ->
            HistoryRow(
                level = entry.level,
                title = entry.title,
                time = entry.time,
                modifier = Modifier.yzTag("history_row"),
                onClick = { onOpenEntry(entry) },
                showDivider = index < list.lastIndex,
            )
        }
        item { Spacer(Modifier.height(YiZhiSpacing.l)) }
    }
    if (confirming) {
        ConfirmClearDialog(
            onConfirm = {
                confirming = false
                onClearAll()
            },
            onCancel = { confirming = false },
        )
    }
}

@Composable
private fun ConfirmClearDialog(onConfirm: () -> Unit, onCancel: () -> Unit) {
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
            YzText("清除全部紀錄？", style = YiZhiType.noticeTitle)
            YzText("清除後無法復原。", style = YiZhiType.body)
            PressButton(
                text = "清除",
                onClick = onConfirm,
                modifier = Modifier.fillMaxWidth().yzTag("history_clear_confirm"),
                size = YzButtonSize.Secondary,
            )
            PressButton(
                text = "取消",
                onClick = onCancel,
                modifier = Modifier.fillMaxWidth().yzTag("history_clear_cancel"),
                kind = YzButtonKind.Secondary,
                size = YzButtonSize.Secondary,
            )
        }
    }
}
