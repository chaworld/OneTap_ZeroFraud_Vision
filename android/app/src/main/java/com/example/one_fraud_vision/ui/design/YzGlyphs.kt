package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

private fun pathOf(data: String, fillType: PathFillType = PathFillType.NonZero): Path =
    PathParser().parsePathString(data).toPath().apply { this.fillType = fillType }

private val StopHandPath = pathOf(
    "M30 4H70L96 30V70L70 96H30L4 70V30Z" +
        "M31 50V31.5A4.5 4.5 0 0 1 35.5 27H35.5A4.5 4.5 0 0 1 40 31.5V50Z" +
        "M42 50V23.5A4.5 4.5 0 0 1 46.5 19H46.5A4.5 4.5 0 0 1 51 23.5V50Z" +
        "M53 50V25.5A4.5 4.5 0 0 1 57.5 21H57.5A4.5 4.5 0 0 1 62 25.5V50Z" +
        "M64 50V32.25A4.25 4.25 0 0 1 68.25 28H68.25A4.25 4.25 0 0 1 72.5 32.25V50Z" +
        "M31 50H72.5V62C72.5 74 65 81 54 81H50C41 81 36 77 31 70L20 56C18 53 19 49 22 48C25 47 27 48 29 50Z",
    PathFillType.EvenOdd,
)

private val WarnTrianglePath = pathOf("M50 8L95 88H5Z")

private val WarnQuestionPath = pathOf(
    "M38 47C38 38 44 34 51 34C58 34 63 38 63 45C63 52 57 54 53 57C51 58.5 51 60 51 63",
)

private val SafeCheckPath = pathOf("M29 51L44 66L72 36")

private val QuestionMarkPath = pathOf(
    "M37 42C37 32 43 27 51 27C59 27 64 32 64 40C64 47 58 50 54 53C52 54.5 51 56 51 59",
)

private val RotaryPhonePath = pathOf(
    "M2 11.5C2 6 30 6 30 11.5V13.5C30 14.3 29.3 15 28.5 15H24C23.2 15 22.5 14.3 22.5 13.5V11.8" +
        "C19 10.6 13 10.6 9.5 11.8V13.5C9.5 14.3 8.8 15 8 15H3.5C2.7 15 2 14.3 2 13.5Z" +
        "M10 15.5H22L27.5 27C27.8 27.6 27.4 28.2 26.8 28.2H5.2C4.6 28.2 4.2 27.6 4.5 27Z" +
        "M11.7 21.6a4.3 4.3 0 1 0 8.6 0a4.3 4.3 0 1 0-8.6 0Z" +
        "M14.4 21.6a1.6 1.6 0 1 0 3.2 0a1.6 1.6 0 1 0-3.2 0Z",
    PathFillType.EvenOdd,
)

private val ManiculeCurve = Path().apply {
    moveTo(14f, 12.5f)
    cubicTo(18f, 10.5f, 22f, 12f, 24f, 15f)
}

private val PointerPath = Path().apply {
    moveTo(0f, 0f)
    lineTo(16f, 0f)
    lineTo(8f, 9f)
    close()
}

/**
 * 指標手:只指向下一步或重點(按鈕左側、建議清單項目符號、提醒框前綴、品牌銘牌)。
 * 比例 2:1,[width] 為寬;鏤空處透出底色(以 BlendMode.Clear 移植 SVG mask)。
 */
@Composable
fun Manicule(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.ink,
    width: Dp = 44.dp,
) {
    Canvas(
        modifier = modifier
            .size(width = width, height = width / 2)
            .graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen },
    ) {
        val k = size.width / 64f
        scale(k, k, pivot = Offset.Zero) {
            drawRoundRect(color, Offset(0f, 6f), Size(12f, 21f), CornerRadius(1.5f))
            drawRoundRect(color, Offset(10f, 6f), Size(22f, 22f), CornerRadius(7f))
            drawRoundRect(color, Offset(22f, 6f), Size(40f, 8.5f), CornerRadius(4.25f))
            drawRect(Color.Black, Offset(5f, 6f), Size(1.8f, 21f), blendMode = BlendMode.Clear)
            val knuckle = Stroke(width = 1.4f)
            drawRoundRect(Color.Black, Offset(25f, 14.6f), Size(13f, 6.4f), CornerRadius(3.2f), knuckle, blendMode = BlendMode.Clear)
            drawRoundRect(color, Offset(25.7f, 15.3f), Size(11.6f, 5f), CornerRadius(2.5f))
            drawRoundRect(Color.Black, Offset(24f, 21f), Size(11.5f, 6.4f), CornerRadius(3.2f), knuckle, blendMode = BlendMode.Clear)
            drawRoundRect(color, Offset(24.7f, 21.7f), Size(10.1f, 5f), CornerRadius(2.5f))
            drawPath(ManiculeCurve, Color.Black, style = Stroke(width = 1.4f, cap = StrokeCap.Round), blendMode = BlendMode.Clear)
        }
    }
}

/** 危險圖形:八角形加停止手掌,手掌鏤空透出底色。預設白色(畫在朱紅銘板上)。 */
@Composable
fun StopHandOctagon(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.dangerOn,
    size: Dp = YiZhiSize.picto,
) {
    Canvas(modifier.size(size)) {
        val k = this.size.width / 100f
        scale(k, k, pivot = Offset.Zero) { drawPath(StopHandPath, color) }
    }
}

/** 可疑圖形:粗框三角形加問號。 */
@Composable
fun SuspiciousTriangle(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.ink,
    size: Dp = YiZhiSize.picto,
) {
    Canvas(modifier.size(size)) {
        val k = this.size.width / 100f
        scale(k, k, pivot = Offset.Zero) {
            drawPath(WarnTrianglePath, color, style = Stroke(width = 8f, join = StrokeJoin.Round))
            drawPath(WarnQuestionPath, color, style = Stroke(width = 7.5f, cap = StrokeCap.Round))
            drawCircle(color, radius = 5f, center = Offset(51f, 74f))
        }
    }
}

/** 安全圖形:細圓圈加粗勾。 */
@Composable
fun SafeCheckCircle(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.ink,
    size: Dp = YiZhiSize.picto,
) {
    Canvas(modifier.size(size)) {
        val k = this.size.width / 100f
        scale(k, k, pivot = Offset.Zero) {
            drawCircle(color, radius = 44f, center = Offset(50f, 50f), style = Stroke(width = 4f))
            drawPath(SafeCheckPath, color, style = Stroke(width = 8f, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}

/** 無法判定圖形:細圓圈加粗問號(畫法比照 [SafeCheckCircle])。 */
@Composable
fun QuestionCircle(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.ink,
    size: Dp = YiZhiSize.picto,
) {
    Canvas(modifier.size(size)) {
        val k = this.size.width / 100f
        scale(k, k, pivot = Offset.Zero) {
            drawCircle(color, radius = 44f, center = Offset(50f, 50f), style = Stroke(width = 4f))
            drawPath(QuestionMarkPath, color, style = Stroke(width = 8f, cap = StrokeCap.Round, join = StrokeJoin.Round))
            drawCircle(color, radius = 5f, center = Offset(51f, 70f))
        }
    }
}

/** 轉盤電話,給「撥打 165」按鈕。 */
@Composable
fun RotaryPhone(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.ink,
    size: Dp = 32.dp,
) {
    Canvas(modifier.size(size)) {
        val k = this.size.width / 32f
        scale(k, k, pivot = Offset.Zero) { drawPath(RotaryPhonePath, color) }
    }
}

/**
 * 等級量尺的指示三角(16×9,尖端朝下)。[rotation] 以度為單位順時針轉動,
 * 直排量尺時轉 -90 使尖端朝右。[width] 為未旋轉時的寬。
 */
@Composable
fun PointerTriangle(
    modifier: Modifier = Modifier,
    color: Color = YiZhiTheme.colors.ink,
    width: Dp = 16.dp,
    rotation: Float = 0f,
) {
    val height = width * 9f / 16f
    val sideways = rotation % 180f != 0f
    val box = if (sideways) Modifier.size(height, width) else Modifier.size(width, height)
    Canvas(modifier.then(box)) {
        val k = width.toPx() / 16f
        withTransform({
            translate(size.width / 2f, size.height / 2f)
            rotate(rotation, pivot = Offset.Zero)
            scale(k, k, pivot = Offset.Zero)
            translate(-8f, -4.5f)
        }) { drawPath(PointerPath, color) }
    }
}
