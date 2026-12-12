package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * 輸入框:多行,3dp 墨框加網點陰影,最小高 88dp。空白時顯示粗游標與提示字(ink2 灰)。
 * 右側與下方會預留 6dp 給陰影。[fieldModifier] 套在文字欄本身(例如加 testTag)。
 * [singleLine]、[keyboardOptions]、[minHeight] 給單行欄位(例如 DNS 位址)用,預設值維持多行與 88dp。
 */
@Composable
fun InputBox(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    enabled: Boolean = true,
    fieldModifier: Modifier = Modifier,
    singleLine: Boolean = false,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    minHeight: Dp = YiZhiSize.input,
) {
    val colors = YiZhiTheme.colors
    val shape = YiZhiShapes.input
    Box(modifier.padding(end = YiZhiHalftone.offset, bottom = YiZhiHalftone.offset), propagateMinConstraints = true) {
        Box(
            Modifier
                .matchParentSize()
                .halftoneShadow(colors.ink, YiZhiRadius.input, YiZhiTheme.halftoneDiameter),
        )
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            enabled = enabled,
            singleLine = singleLine,
            keyboardOptions = keyboardOptions,
            textStyle = YiZhiType.placeholder.copy(color = colors.ink),
            cursorBrush = SolidColor(if (value.isEmpty()) Color.Transparent else colors.ink),
            modifier = fieldModifier
                .fillMaxWidth()
                .background(colors.paper, shape)
                .border(YiZhiLine.bold, colors.ink, shape)
                .heightIn(min = minHeight),
            decorationBox = { inner ->
                Box(Modifier.padding(horizontal = YiZhiSpacing.l, vertical = YiZhiSpacing.m)) {
                    if (value.isEmpty()) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(width = 3.dp, height = 28.dp).background(colors.ink))
                            Spacer(Modifier.width(YiZhiSpacing.xs))
                            YzText(placeholder, style = YiZhiType.placeholder, color = colors.ink2)
                        }
                    }
                    inner()
                }
            },
        )
    }
}
