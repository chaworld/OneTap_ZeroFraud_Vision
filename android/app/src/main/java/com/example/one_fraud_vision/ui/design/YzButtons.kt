package com.example.one_fraud_vision.ui.design

import androidx.annotation.DrawableRes
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** 按鈕種類:[Primary] 實心(墨底紙字)、[Secondary] 鏤空(紙底墨字)。深色模式自動反白。 */
enum class YzButtonKind { Primary, Secondary }

/** 按鈕尺寸預設:最小高與字級,皆為最小值,字級放大時會長高。 */
enum class YzButtonSize(val minHeight: Dp, val textStyle: TextStyle) {
    /** 首頁「檢查」大按鈕,68dp */
    Go(YiZhiSize.goButton, YiZhiType.goButton),

    /** 結果頁主按鈕,66dp */
    Primary(YiZhiSize.primaryButton, YiZhiType.primaryButton),

    /** 次要按鈕、設定列,56dp */
    Secondary(YiZhiSize.secondaryButton, YiZhiType.secondaryButton),

    /** 首頁「截圖／掃 QR／貼上」來源按鈕,58dp */
    Source(YiZhiSize.sourceButton, YiZhiType.secondaryButton),

    /** 小按鈕(紀錄頁「清除全部」、結果頁「複製」),48dp */
    Small(YiZhiSize.minTap, YiZhiType.smallStrong),
}

/**
 * 按鈕:3dp 墨框加網點陰影。按下時本體往右下位移 6dp 剛好蓋住陰影(0.08 秒);
 * 停用時透明度 0.4 並拿掉陰影;系統關閉動畫時位移不做動畫。
 * 元件右側與下方會預留 6dp 給陰影,容器不可裁切。[icon] 顯示在文字左側(例如指標手)。
 * [alignStart] 為真時文字靠左、撐滿整列,[trailingIcon] 顯示在最右側(下拉選單用);預設置中,行為不變。
 */
@Composable
fun PressButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    kind: YzButtonKind = YzButtonKind.Primary,
    size: YzButtonSize = YzButtonSize.Primary,
    enabled: Boolean = true,
    icon: (@Composable () -> Unit)? = null,
    trailingIcon: (@Composable () -> Unit)? = null,
    alignStart: Boolean = false,
) {
    val colors = YiZhiTheme.colors
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val reduceMotion by rememberReduceMotion()
    val target = if (pressed && enabled) YiZhiHalftone.offset else 0.dp
    val shift = if (reduceMotion) target else animateDpAsState(target, tween(80, easing = LinearOutSlowInEasing), label = "press").value
    val solid = kind == YzButtonKind.Primary
    val face = if (solid) colors.ink else colors.paper
    val content = if (solid) colors.paper else colors.ink
    val shape = YiZhiShapes.button

    Box(
        modifier = modifier
            .alpha(if (enabled) 1f else 0.4f)
            .padding(end = YiZhiHalftone.offset, bottom = YiZhiHalftone.offset),
        propagateMinConstraints = true,
    ) {
        if (enabled) {
            Box(
                Modifier
                    .matchParentSize()
                    .halftoneShadow(colors.ink, YiZhiRadius.button, YiZhiTheme.halftoneDiameter),
            )
        }
        Box(
            modifier = Modifier
                .offset(shift, shift)
                .background(face, shape)
                .border(YiZhiLine.bold, colors.ink, shape)
                .clip(shape)
                .clickable(interactionSource = interaction, indication = null, enabled = enabled, role = Role.Button, onClick = onClick)
                .heightIn(min = size.minHeight)
                .padding(horizontal = YiZhiSpacing.m, vertical = YiZhiSpacing.s),
            contentAlignment = Alignment.Center,
        ) {
            Row(
                modifier = if (alignStart) Modifier.fillMaxWidth() else Modifier,
                horizontalArrangement = Arrangement.spacedBy(
                    YiZhiSpacing.s,
                    if (alignStart) Alignment.Start else Alignment.CenterHorizontally,
                ),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (icon != null) icon()
                YzText(text, if (alignStart) Modifier.weight(1f) else Modifier, style = size.textStyle, color = content)
                if (trailingIcon != null) trailingIcon()
            }
        }
    }
}

/**
 * 文字按鈕(返回、全部紀錄):按下變淡到 0.55,點擊區至少 48dp。
 * [leadingIcon]、[trailingIcon] 是 [YzIcons] 的圖示。
 */
@Composable
fun TextLinkButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    style: TextStyle = YiZhiType.back,
    @DrawableRes leadingIcon: Int? = null,
    @DrawableRes trailingIcon: Int? = null,
    enabled: Boolean = true,
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Row(
        modifier = modifier
            .alpha(if (pressed) 0.55f else 1f)
            .clickable(interactionSource = interaction, indication = null, enabled = enabled, role = Role.Button, onClick = onClick)
            .heightIn(min = YiZhiSize.minTap)
            .widthIn(min = YiZhiSize.minTap),
        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.xs),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (leadingIcon != null) YzIcon(leadingIcon)
        YzText(text, style = style)
        if (trailingIcon != null) YzIcon(trailingIcon)
    }
}

/** 單一圖示的按鈕(分享等),點擊區 48dp,按下變淡。[contentDescription] 給螢幕閱讀器。 */
@Composable
fun YzIconButton(
    @DrawableRes icon: Int,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    iconSize: Dp = 28.dp,
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Box(
        modifier = modifier
            .size(YiZhiSize.minTap)
            .alpha(if (pressed) 0.55f else 1f)
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        YzIcon(icon, size = iconSize, contentDescription = contentDescription)
    }
}
