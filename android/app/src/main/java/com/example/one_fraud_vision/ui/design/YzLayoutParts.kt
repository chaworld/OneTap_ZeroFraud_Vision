package com.example.one_fraud_vision.ui.design

import androidx.activity.compose.BackHandler
import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

/** 字型縮放達 1.5 倍以上時為真:並排的按鈕、銘板、量尺改成直排。 */
@Composable
fun useStackedLayout(): Boolean = YzLayoutRules.shouldStack(LocalDensity.current.fontScale)

/** 整個畫面的底:填滿、紙色背景、避開狀態列。內容用 [YiZhiSpacing.gutter] 自行留左右邊距。 */
@Composable
fun YzScreen(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(YiZhiTheme.colors.paper)
            .statusBarsPadding(),
        content = content,
    )
}

/** 品牌銘牌:兩層圓角框(外 3dp、內 1.5dp,中間留 2dp 紙色)包指標手與「一指視界」。 */
@Composable
fun BrandNameplate(modifier: Modifier = Modifier) {
    val colors = YiZhiTheme.colors
    Box(
        modifier = modifier
            .border(YiZhiLine.bold, colors.ink, YiZhiShapes.nameplate)
            .padding(YiZhiLine.bold + 2.dp),
    ) {
        Row(
            modifier = Modifier
                .border(YiZhiLine.hairline, colors.ink, YiZhiShapes.nameplateInner)
                .padding(horizontal = 14.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Manicule(width = 44.dp)
            YzText("一指視界", style = YiZhiType.nameplate)
        }
    }
}

/**
 * 雙線標題:標題文字下方一條 4dp 粗線、3dp 間距、一條 1.5dp 細線。
 * [trailing] 放在標題同一列的右側(例如「全部紀錄 ›」)。頁面標題改傳 [titleStyle] = [YiZhiType.pageTitle]。
 * [titleModifier] 套在標題文字本身(例如加 testTag)。
 */
@Composable
fun RuleHeader(
    title: String,
    modifier: Modifier = Modifier,
    titleStyle: TextStyle = YiZhiType.sectionTitle,
    titleModifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
) {
    Column(modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            YzText(title, titleModifier.weight(1f).semantics { heading() }, style = titleStyle)
            if (trailing != null) trailing()
        }
        Spacer(Modifier.height(YiZhiSpacing.m))
        HorizontalRule(YiZhiRule.heavy)
        Spacer(Modifier.height(YiZhiRule.gap))
        HorizontalRule(YiZhiRule.light)
    }
}

/** 撐滿寬度的墨色橫線,[thickness] 是線的粗細。 */
@Composable
internal fun HorizontalRule(thickness: Dp) {
    Box(Modifier.fillMaxWidth().height(thickness).background(YiZhiTheme.colors.ink))
}

/** 格線表單的一列:[label] 欄名、[value] 內容、選用的 [icon](放在內容前面)。 */
data class TicketRow(val label: String, val value: String, @DrawableRes val icon: Int? = null)

/** 格線表單:2dp 外框、1.5dp 格線,欄名寬 96dp 隨字級放大。每列合併成一個朗讀單位。 */
@Composable
fun InfoTicket(rows: List<TicketRow>, modifier: Modifier = Modifier) {
    val colors = YiZhiTheme.colors
    val labelWidth = with(LocalDensity.current) { 96.sp.toDp() }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .border(YiZhiLine.thin, colors.ink, YiZhiShapes.ticket)
            .clip(YiZhiShapes.ticket),
    ) {
        rows.forEachIndexed { index, row ->
            if (index > 0) HorizontalRule(YiZhiLine.hairline)
            Row(
                Modifier
                    .height(IntrinsicSize.Min)
                    .semantics(mergeDescendants = true) {},
            ) {
                Box(Modifier.width(labelWidth).fillMaxHeight().padding(YiZhiSpacing.m)) {
                    YzText(row.label, style = YiZhiType.label)
                }
                Box(Modifier.width(YiZhiLine.hairline).fillMaxHeight().background(colors.ink))
                Row(
                    Modifier.weight(1f).padding(YiZhiSpacing.m),
                    horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.s),
                ) {
                    if (row.icon != null) YzIcon(row.icon, Modifier.padding(top = 3.dp), size = 22.dp)
                    YzText(row.value, Modifier.weight(1f), style = YiZhiType.small)
                }
            }
        }
    }
}

/** 提醒框:3dp 框、無陰影,左側指標手;[title] 選用,只有標題時 [text] 傳空字串。 */
@Composable
fun NoticeBox(text: String, modifier: Modifier = Modifier, title: String? = null) {
    val colors = YiZhiTheme.colors
    Row(
        modifier = modifier
            .fillMaxWidth()
            .border(YiZhiLine.bold, colors.ink, YiZhiShapes.notice)
            .padding(YiZhiSpacing.l),
        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
    ) {
        Manicule(Modifier.padding(top = 6.dp), width = 36.dp)
        Column(Modifier.weight(1f)) {
            if (title != null) YzText(title, style = YiZhiType.noticeTitle)
            if (text.isNotEmpty()) YzText(text, style = YiZhiType.body)
        }
    }
}

/**
 * 頂端返回列:「‹ 上一頁名稱」加選用的右側動作 [trailing](例如 [YzIconButton] 分享)。
 * 最小高 52dp。[interceptSystemBack] 為真時,系統返回鍵與預測式返回手勢也呼叫 [onBack],行為一致。
 * [backModifier] 套在返回鈕本身(例如加 testTag)。
 */
@Composable
fun BackBar(
    backLabel: String,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    interceptSystemBack: Boolean = false,
    backModifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
) {
    if (interceptSystemBack) BackHandler(onBack = onBack)
    Row(
        modifier = modifier.fillMaxWidth().heightIn(min = YiZhiSize.topNav),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TextLinkButton(
            text = backLabel,
            onClick = onBack,
            modifier = backModifier.semantics { contentDescription = "返回$backLabel" },
            leadingIcon = YzIcons.ChevronLeft,
        )
        Spacer(Modifier.weight(1f))
        if (trailing != null) trailing()
    }
}

/**
 * 底部動作列:頂端 3dp 線,紙色底延伸到系統導覽列後方,內容自動上推。放在畫面最底、不隨內容捲動。
 * 結果頁請用 [ResultActionBar]。
 */
@Composable
fun ActionBar(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    BottomBarFrame(modifier) {
        Column(
            modifier = Modifier.padding(horizontal = YiZhiSpacing.gutter, vertical = YiZhiSpacing.m),
            verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs),
            content = content,
        )
    }
}

/** 底部列共用的外框:頂端 3dp 線,紙色底延伸到系統導覽列後方。 */
@Composable
private fun BottomBarFrame(modifier: Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(YiZhiTheme.colors.paper)
            .navigationBarsPadding(),
    ) {
        HorizontalRule(YiZhiLine.bold)
        content()
    }
}

/**
 * 結果頁動作列,主次與排法由 [YzLevel.actionLayout] 決定(STYLE_GUIDE §10):
 * 危險=主「撥打 165」、次「告訴家人」「向 165 檢舉」並排;可疑=主「告訴家人」、次「撥打 165」;安全=只有「告訴家人」。
 * 字型縮放 ≥1.5 時並排的次按鈕改直排。
 */
@Composable
fun ResultActionBar(
    level: YzLevel,
    onCall165: () -> Unit,
    onTellFamily: () -> Unit,
    onReport165: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = YiZhiTheme.colors
    val layout = level.actionLayout
    val stacked = useStackedLayout()

    @Composable
    fun ActionButton(action: YzResultAction, solid: Boolean, buttonModifier: Modifier) {
        val onClick = when (action) {
            YzResultAction.CALL_165 -> onCall165
            YzResultAction.TELL_FAMILY -> onTellFamily
            YzResultAction.REPORT_165 -> onReport165
        }
        val tint = if (solid) colors.paper else colors.ink
        PressButton(
            text = action.label,
            onClick = onClick,
            modifier = buttonModifier.yzTag(action.tag),
            kind = if (solid) YzButtonKind.Primary else YzButtonKind.Secondary,
            size = if (solid) YzButtonSize.Primary else YzButtonSize.Secondary,
            icon = {
                when (action) {
                    YzResultAction.CALL_165 -> RotaryPhone(color = tint, size = 28.dp)
                    YzResultAction.TELL_FAMILY -> YzIcon(YzIcons.Users, tint = tint)
                    YzResultAction.REPORT_165 -> YzIcon(YzIcons.Flag, tint = tint)
                }
            },
        )
    }

    ActionBar(modifier) {
        ActionButton(layout.primary, solid = true, buttonModifier = Modifier.fillMaxWidth())
        if (layout.secondary.size > 1 && !stacked) {
            Row(horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs)) {
                layout.secondary.forEach { ActionButton(it, solid = false, buttonModifier = Modifier.weight(1f)) }
            }
        } else {
            layout.secondary.forEach { ActionButton(it, solid = false, buttonModifier = Modifier.fillMaxWidth()) }
        }
    }
}

/** 底部分頁的一項:[label] 文字、[icon] 是 [YzIcons] 的圖示、[testTag] 給自動化測試找這一項(可省略)。 */
data class YzTabItem(val label: String, @DrawableRes val icon: Int, val testTag: String? = null)

/** 底部分頁列:等分,選中項實心墨底反白(紙字),最小高 58dp,頂端 3dp 線。 */
@Composable
fun TabBar(
    items: List<YzTabItem>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = YiZhiTheme.colors
    BottomBarFrame(modifier) {
        Row(
            modifier = Modifier.padding(horizontal = 6.dp, vertical = YiZhiSpacing.s),
            horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs),
        ) {
            items.forEachIndexed { index, item ->
                val selected = index == selectedIndex
                val fg = if (selected) colors.paper else colors.ink
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .then(if (item.testTag != null) Modifier.testTag(item.testTag) else Modifier)
                        .heightIn(min = YiZhiSize.tab)
                        .clip(YiZhiShapes.tab)
                        .background(if (selected) colors.ink else Color.Transparent)
                        .selectable(
                            selected = selected,
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            role = Role.Tab,
                            onClick = { onSelect(index) },
                        ),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    YzIcon(item.icon, size = 28.dp, tint = fg)
                    YzText(item.label, style = YiZhiType.tab, color = fg)
                }
            }
        }
    }
}

/**
 * 處理中:三個方塊每 0.35 秒輪流填滿,旁邊一行文字。系統關閉動畫時靜止(只填第一格)。
 */
@Composable
fun ProcessingIndicator(text: String, modifier: Modifier = Modifier) {
    val colors = YiZhiTheme.colors
    val reduceMotion by rememberReduceMotion()
    var active by remember { mutableIntStateOf(0) }
    LaunchedEffect(reduceMotion) {
        active = 0
        if (!reduceMotion) {
            while (true) {
                delay(350)
                active = (active + 1) % 3
            }
        }
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .border(YiZhiLine.bold, colors.ink, YiZhiShapes.notice)
            .padding(YiZhiSpacing.l)
            .semantics(mergeDescendants = true) { contentDescription = text },
        horizontalArrangement = Arrangement.spacedBy(14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val cellShape = RoundedCornerShape(3.dp)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            repeat(3) { index ->
                Box(
                    Modifier
                        .size(16.dp)
                        .border(YiZhiLine.thin, colors.ink, cellShape)
                        .background(if (index == active) colors.ink else Color.Transparent, cellShape),
                )
            }
        }
        YzText(text, Modifier.weight(1f), style = YiZhiType.bodyStrong)
    }
}

/** 原因清單的一列:46dp 圓圈圖示加文字,文字太長時在第一個「，」或「：」後換行。 */
@Composable
fun ReasonRow(@DrawableRes icon: Int, text: String, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = YiZhiSize.reasonIcon)
            .semantics(mergeDescendants = true) {},
        horizontalArrangement = Arrangement.spacedBy(14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(YiZhiSize.reasonIcon)
                .border(YiZhiLine.icon, YiZhiTheme.colors.ink, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            YzIcon(icon, size = 24.dp)
        }
        BreakableText(text, Modifier.weight(1f), style = YiZhiType.bodyStrong)
    }
}

/** 建議清單的一列:指標手項目符號,開頭短句(第一個「，」前、12 字內)加粗。 */
@Composable
fun AdviceRow(text: String, modifier: Modifier = Modifier) {
    val lead = boldLeadLength(text)
    val styled = buildAnnotatedString {
        if (lead > 0) {
            withStyle(SpanStyle(fontWeight = FontWeight(900))) { append(text.substring(0, lead)) }
            append(text.substring(lead))
        } else {
            append(text)
        }
    }
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
    ) {
        Manicule(Modifier.padding(top = 4.dp), width = 44.dp)
        YzText(styled, Modifier.weight(1f), style = YiZhiType.body)
    }
}

/**
 * 紀錄列:徽章(寬 80,隨字級放大)、一句結論、時間,最小高 64dp。
 * [showDivider] 在下方畫 1.5dp 分隔線;傳 [onClick] 時整列可點。
 */
@Composable
fun HistoryRow(
    level: YzLevel,
    title: String,
    time: String,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    showDivider: Boolean = true,
) {
    val rowModifier = if (onClick != null) {
        Modifier.clickable(
            interactionSource = remember { MutableInteractionSource() },
            indication = null,
            role = Role.Button,
            onClick = onClick,
        )
    } else {
        Modifier
    }
    Column(modifier.fillMaxWidth()) {
        Row(
            modifier = rowModifier
                .fillMaxWidth()
                .heightIn(min = YiZhiSize.historyRow)
                .padding(vertical = YiZhiSpacing.m)
                .semantics(mergeDescendants = true) {},
            horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LevelBadge(level, size = YzBadgeSize.Record)
            YzText(title, Modifier.weight(1f), style = YiZhiType.smallStrong)
            YzText(time, style = YiZhiType.small)
        }
        if (showDivider) HorizontalRule(YiZhiLine.hairline)
    }
}

/** 進度條:2dp 墨框,墨色填滿;[progress] 為 0 到 1。 */
@Composable
fun ProgressBar(progress: Float, modifier: Modifier = Modifier) {
    val colors = YiZhiTheme.colors
    val value = progress.coerceIn(0f, 1f)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(18.dp)
            .border(YiZhiLine.thin, colors.ink, RoundedCornerShape(9.dp))
            .padding(YiZhiLine.thin + 1.dp)
            .semantics { progressBarRangeInfo = ProgressBarRangeInfo(value, 0f..1f) },
    ) {
        Box(
            Modifier
                .fillMaxHeight()
                .fillMaxWidth(value)
                .background(colors.ink, RoundedCornerShape(6.dp)),
        )
    }
}
