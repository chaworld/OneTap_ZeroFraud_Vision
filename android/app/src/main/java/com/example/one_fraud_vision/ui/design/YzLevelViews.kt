package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** 徽章尺寸:[Normal] 高 44、[Scale] 量尺用高 40 且字小一級、[Record] 紀錄列用寬 80(隨字級放大)。 */
enum class YzBadgeSize { Normal, Scale, Record }

private fun badgeTextStyle(level: YzLevel, size: YzBadgeSize): TextStyle {
    val heavy = level.spec.fontWeight == 900
    return if (size == YzBadgeSize.Scale) {
        if (heavy) YiZhiType.scaleBadge else YiZhiType.scaleBadgeSafe
    } else {
        if (heavy) YiZhiType.badge else YiZhiType.badgeSafe
    }
}

/** 填色編碼對應的底色。 */
private fun YzFill.color(colors: YiZhiColors): Color = when (this) {
    YzFill.DANGER_SOLID -> colors.danger
    YzFill.PAPER -> colors.paper
    YzFill.GRAY -> colors.gray
}

/** 點線圓角框,給「無法判定」:圓點直徑等於 [width]、點距為 2 倍 [width],框線畫在元件邊界內側。 */
private fun Modifier.dottedBorder(color: Color, cornerRadius: Dp, width: Dp): Modifier = this.drawBehind {
    val strokePx = width.toPx()
    val half = strokePx / 2f
    drawRoundRect(
        color = color,
        topLeft = Offset(half, half),
        size = Size(size.width - strokePx, size.height - strokePx),
        cornerRadius = CornerRadius((cornerRadius.toPx() - half).coerceAtLeast(0f)),
        style = Stroke(
            width = strokePx,
            cap = StrokeCap.Round,
            pathEffect = PathEffect.dashPathEffect(floatArrayOf(0f, strokePx * 2f)),
        ),
    )
}

/**
 * 依框線編碼畫底與框(徽章與銘板共用):[fill] 是底色編碼,[width] 是網紋、細框與點線的寬,[dashedWidth] 是舊紀錄虛線的寬。
 * 網紋框自己鋪紙色與墨線,不看 [fill]。
 */
private fun Modifier.levelFrame(
    frame: YzFrame,
    fill: YzFill,
    colors: YiZhiColors,
    shape: Shape,
    radius: Dp,
    width: Dp,
    dashedWidth: Dp,
): Modifier = when (frame) {
    YzFrame.NONE -> background(fill.color(colors), shape)
    YzFrame.HATCH -> hatchFill(colors.ink, colors.paper, radius).padding(width)
    YzFrame.THIN -> background(fill.color(colors), shape).border(width, colors.ink, shape)
    YzFrame.DASHED -> background(fill.color(colors), shape).dashedBorder(colors.ink, radius, dashedWidth)
    YzFrame.DOTTED -> background(fill.color(colors), shape).dottedBorder(colors.ink, radius, width)
}

/**
 * 等級徽章。危險＝朱紅實心加「✕」;可疑＝斜線網紋粗框;安全＝細框加「✓」;舊紀錄＝虛線細框;無法判定＝灰底點線框加「?」。
 * 拿掉顏色仍可分辨。整體朗讀為「等級：危險」。
 */
@Composable
fun LevelBadge(
    level: YzLevel,
    modifier: Modifier = Modifier,
    size: YzBadgeSize = YzBadgeSize.Normal,
) {
    val colors = YiZhiTheme.colors
    val spec = level.spec
    val height = if (size == YzBadgeSize.Scale) YiZhiSize.scaleBadge else YiZhiSize.badge
    val shape = YiZhiShapes.badge
    val frame = spec.badgeFrameDp.dp
    val textColor = if (spec.fill == YzFill.DANGER_SOLID) colors.dangerOn else colors.ink
    val fontScale = LocalDensity.current.fontScale.coerceIn(1f, YzLayoutRules.STACK_FONT_SCALE)
    val widthMod = if (size == YzBadgeSize.Record) Modifier.widthIn(min = YiZhiSize.recentBadgeWidth * fontScale) else Modifier
    val contentHeight = if (spec.frame == YzFrame.HATCH) height - frame * 2 else height
    val basePad = if (size == YzBadgeSize.Record) 4.dp else 12.dp
    val innerPad = if (spec.frame == YzFrame.DOTTED) basePad + frame else basePad

    Box(
        modifier = modifier
            .then(widthMod)
            .levelFrame(spec.frame, spec.fill, colors, shape, YiZhiRadius.badge, frame, dashedWidth = frame)
            .clearAndSetSemantics { contentDescription = level.accessibilityLabel() },
        contentAlignment = Alignment.Center,
    ) {
        if (spec.frame == YzFrame.HATCH) {
            Box(Modifier.matchParentSize().background(colors.paper, YiZhiShapes.badgeInner))
        }
        Row(
            modifier = Modifier.heightIn(min = contentHeight).padding(horizontal = innerPad),
            horizontalArrangement = Arrangement.spacedBy(2.dp, Alignment.CenterHorizontally),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            when (spec.badgeGlyph) {
                "✕" -> YzIcon(YzIcons.X, size = 20.dp, tint = textColor)
                "✓" -> YzIcon(YzIcons.Check, size = 20.dp, tint = textColor)
                "?" -> YzText("?", style = badgeTextStyle(level, size), color = textColor, softWrap = false)
            }
            YzText(spec.label, style = badgeTextStyle(level, size), color = textColor, softWrap = false)
        }
    }
}

/**
 * 等級銘板:結果頁最上方的大塊。圖形 92dp 加 84sp 等級字,最小高 132dp。
 * 放不下或字型縮放 ≥1.5 時改成上下排。危險＝朱紅實心、可疑＝網紋粗框、安全＝細框、無法判定＝灰底點線框。
 */
@Composable
fun LevelPlate(level: YzLevel, modifier: Modifier = Modifier) {
    val colors = YiZhiTheme.colors
    val spec = level.spec
    val shape = YiZhiShapes.plate
    val fontScale = LocalDensity.current.fontScale
    val isDanger = spec.fill == YzFill.DANGER_SOLID
    val fg = if (isDanger) colors.dangerOn else colors.ink
    val wordStyle = if (spec.fontWeight == 900) YiZhiType.plateWord else YiZhiType.plateWordSafe
    val hasPicto = level != YzLevel.LEGACY
    val frame = spec.plateFrameDp.dp
    val inner = if (spec.frame == YzFrame.HATCH) Modifier.background(colors.paper, YiZhiShapes.plateInner) else Modifier

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .levelFrame(spec.frame, spec.fill, colors, shape, YiZhiRadius.plate, frame, dashedWidth = YiZhiLine.thin)
            .clearAndSetSemantics { contentDescription = level.accessibilityLabel() },
    ) {
        val density = LocalDensity.current
        val wordWidth = with(density) { wordStyle.fontSize.toDp() + wordStyle.letterSpacing.toDp() } * spec.label.length
        val needed = (if (hasPicto) YiZhiSize.picto + YiZhiSpacing.l else 0.dp) + wordWidth + YiZhiSpacing.xl * 2
        val stacked = hasPicto && (YzLayoutRules.shouldStack(fontScale) || needed > maxWidth)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .then(inner)
                .heightIn(min = YiZhiSize.plate - (if (spec.frame == YzFrame.HATCH) frame * 2 else 0.dp))
                .padding(horizontal = YiZhiSpacing.xl, vertical = YiZhiSpacing.xl),
            contentAlignment = Alignment.Center,
        ) {
            val picto: @Composable () -> Unit = {
                when (level) {
                    YzLevel.DANGER -> StopHandOctagon(color = fg)
                    YzLevel.SUSPICIOUS -> SuspiciousTriangle(color = fg)
                    YzLevel.SAFE -> SafeCheckCircle(color = fg)
                    YzLevel.UNDETERMINED -> QuestionCircle(color = fg)
                    YzLevel.LEGACY -> Unit
                }
            }
            if (stacked) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.s)) {
                    picto()
                    YzText(spec.label, style = wordStyle, color = fg, textAlign = TextAlign.Center)
                }
            } else {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.l, Alignment.CenterHorizontally),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    picto()
                    YzText(spec.label, style = wordStyle, color = fg)
                }
            }
        }
    }
}

// 量尺只有安全、可疑、危險;舊紀錄與無法判定不在量尺上,量尺裡沒有格子會被標成「本次」
private val ScaleOrder = listOf(YzLevel.SAFE, YzLevel.SUSPICIOUS, YzLevel.DANGER)

/**
 * 等級量尺:「安全、可疑、危險」三種徽章並排,本次等級放大到 100% 並加 3dp 外框與指示三角,
 * 其餘縮成 86%,讓長輩學會這套編碼。字型縮放 ≥1.5 時改成直排。
 */
@Composable
fun LevelScale(current: YzLevel, modifier: Modifier = Modifier) {
    val colors = YiZhiTheme.colors
    val stacked = YzLayoutRules.shouldStack(LocalDensity.current.fontScale)
    val ring = YiZhiLine.bold
    val gap = YzLayoutRules.SCALE_RING_GAP_DP.dp

    @Composable
    fun Cell(level: YzLevel, cellModifier: Modifier) {
        val isCurrent = level == current
        val scale = YzLayoutRules.scaleFactor(isCurrent)
        val ringModifier = if (isCurrent) {
            Modifier.drawBehind {
                val outset = (ring / 2 + gap + ring / 2).toPx()
                val stroke = ring.toPx()
                drawRoundRect(
                    color = colors.ink,
                    topLeft = Offset(-outset + stroke / 2f, -outset + stroke / 2f),
                    size = Size(size.width + 2 * outset - stroke, size.height + 2 * outset - stroke),
                    cornerRadius = CornerRadius(YiZhiRadius.badge.toPx() + gap.toPx()),
                    style = Stroke(stroke),
                )
            }
        } else {
            Modifier
        }
        Box(cellModifier.then(ringModifier).graphicsLayer { scaleX = scale; scaleY = scale }) {
            LevelBadge(level, Modifier.fillMaxWidth(), YzBadgeSize.Scale)
        }
    }

    val label = levelScaleAccessibilityLabel(current)
    if (!stacked) {
        Row(
            modifier = modifier
                .fillMaxWidth()
                .padding(horizontal = ring + gap)
                .clearAndSetSemantics { contentDescription = label },
            horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m + ring),
            verticalAlignment = Alignment.Top,
        ) {
            ScaleOrder.forEach { level ->
                Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                    if (level == current) PointerTriangle(color = colors.ink) else Spacer(Modifier.height(9.dp))
                    Spacer(Modifier.height(ring + gap))
                    Cell(level, Modifier.fillMaxWidth())
                    Spacer(Modifier.height(ring + gap))
                }
            }
        }
    } else {
        Column(
            modifier = modifier
                .fillMaxWidth()
                .padding(horizontal = YiZhiSpacing.xl)
                .clearAndSetSemantics { contentDescription = label },
            verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.m + ring),
        ) {
            ScaleOrder.forEach { level ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (level == current) PointerTriangle(color = colors.ink, rotation = -90f) else Spacer(Modifier.width(9.dp))
                    Spacer(Modifier.width(ring + gap))
                    Cell(level, Modifier.weight(1f))
                }
            }
        }
    }
}
