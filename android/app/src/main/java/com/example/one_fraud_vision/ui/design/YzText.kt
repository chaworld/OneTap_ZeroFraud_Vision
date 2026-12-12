package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow

/** 一指視界的文字:預設 ink 色與內文字級,顏色另給 [color],字級用 [YiZhiType] 的具名樣式。 */
@Composable
fun YzText(
    text: String,
    modifier: Modifier = Modifier,
    style: TextStyle = YiZhiType.body,
    color: Color = YiZhiTheme.colors.ink,
    textAlign: TextAlign? = null,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    onTextLayout: ((TextLayoutResult) -> Unit)? = null,
) {
    YzText(AnnotatedString(text), modifier, style, color, textAlign, maxLines, overflow, softWrap, onTextLayout)
}

/** 帶樣式區段的 [YzText],給「開頭短句加粗」這類混排。 */
@Composable
fun YzText(
    text: AnnotatedString,
    modifier: Modifier = Modifier,
    style: TextStyle = YiZhiType.body,
    color: Color = YiZhiTheme.colors.ink,
    textAlign: TextAlign? = null,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    onTextLayout: ((TextLayoutResult) -> Unit)? = null,
) {
    val resolved = if (textAlign != null) style.copy(color = color, textAlign = textAlign) else style.copy(color = color)
    BasicText(
        text = text,
        modifier = modifier,
        style = resolved,
        onTextLayout = onTextLayout,
        overflow = overflow,
        softWrap = softWrap,
        maxLines = maxLines,
    )
}

/**
 * 斷句文字:單行放得下就原樣顯示,放不下時在第一個「，」或「：」後面換行([breakAtFirstClause])。
 * 用在結論句、原因清單,避免標點被擠到行首。
 */
@Composable
fun BreakableText(
    text: String,
    modifier: Modifier = Modifier,
    style: TextStyle = YiZhiType.verdict,
    color: Color = YiZhiTheme.colors.ink,
    textAlign: TextAlign? = null,
) {
    var broken by remember(text) { mutableStateOf(false) }
    YzText(
        text = if (broken) breakAtFirstClause(text) else text,
        modifier = modifier,
        style = style,
        color = color,
        textAlign = textAlign,
        onTextLayout = { layout -> if (!broken && layout.lineCount > 1) broken = true },
    )
}
