package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp

/**
 * 開關列:左邊文字、右邊 56×32 的開關,整列都能點,最小高 56dp。
 * 開=墨底加紙色旋鈕靠右;關=紙底加墨色旋鈕靠左。外框 3dp 墨線,深色模式自動反白。
 * 自動化測試要找這一列時,在 [modifier] 加 [yzTag]。
 */
@Composable
fun ToggleRow(
    text: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = YiZhiTheme.colors
    val trackShape = RoundedCornerShape(16.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = YiZhiSize.secondaryButton)
            .toggleable(
                value = checked,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            ),
        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        YzText(text, Modifier.weight(1f), style = YiZhiType.bodyStrong)
        Box(
            modifier = Modifier
                .size(width = 56.dp, height = 32.dp)
                .background(if (checked) colors.ink else colors.paper, trackShape)
                .border(YiZhiLine.bold, colors.ink, trackShape)
                .padding(horizontal = 4.dp),
            contentAlignment = if (checked) Alignment.CenterEnd else Alignment.CenterStart,
        ) {
            Box(
                Modifier
                    .size(18.dp)
                    .background(if (checked) colors.paper else colors.ink, CircleShape),
            )
        }
    }
}

/** 下拉選單:紙色底、3dp 墨框、無陰影;選單是獨立視窗,外層要再開一次 [yzTagsAsResourceId]。 */
@Composable
internal fun YzDropdownMenu(expanded: Boolean, onDismissRequest: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    val colors = YiZhiTheme.colors
    DropdownMenu(
        expanded = expanded,
        onDismissRequest = onDismissRequest,
        modifier = Modifier.yzTagsAsResourceId(),
        shape = YiZhiShapes.notice,
        containerColor = colors.paper,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        border = BorderStroke(YiZhiLine.bold, colors.ink),
        content = content,
    )
}

/** 二選一(或多選一)的一個選項:[label] 文字、[tag] 給自動化測試找這個選項(可省略)。 */
data class YzSegment(val label: String, val tag: String? = null)

/**
 * 並排的單選:3dp 墨框,選中項實心墨底反白(紙字),各項等寬,最小高 56dp。
 * 點已選的項不會觸發 [onSelect]。
 */
@Composable
fun SegmentedChoice(
    segments: List<YzSegment>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = YiZhiTheme.colors
    val shape = YiZhiShapes.button
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .border(YiZhiLine.bold, colors.ink, shape)
            .clip(shape),
    ) {
        segments.forEachIndexed { index, segment ->
            val selected = index == selectedIndex
            if (index > 0) Box(Modifier.width(YiZhiLine.bold).fillMaxHeight().background(colors.ink))
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .then(if (segment.tag != null) Modifier.yzTag(segment.tag) else Modifier)
                    .background(if (selected) colors.ink else Color.Transparent)
                    .selectable(
                        selected = selected,
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        role = Role.RadioButton,
                        onClick = { if (!selected) onSelect(index) },
                    )
                    .heightIn(min = YiZhiSize.secondaryButton)
                    .padding(horizontal = YiZhiSpacing.m, vertical = YiZhiSpacing.s),
                contentAlignment = Alignment.Center,
            ) {
                YzText(
                    segment.label,
                    style = YiZhiType.secondaryButton,
                    color = if (selected) colors.paper else colors.ink,
                )
            }
        }
    }
}
