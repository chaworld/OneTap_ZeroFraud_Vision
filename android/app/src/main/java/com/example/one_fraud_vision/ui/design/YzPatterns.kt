package com.example.one_fraud_vision.ui.design

import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * 網點陰影:畫在元件底層,往右下位移 [offset],被裁成與元件相同的圓角。
 * 只給可以按的元件;停用時不要套用。位移的 6dp 會畫出元件邊界外,容器不可裁切。
 */
fun Modifier.halftoneShadow(
    color: Color,
    cornerRadius: Dp = YiZhiRadius.button,
    diameter: Dp = YiZhiHalftone.dotDiameter,
    pitch: Dp = YiZhiHalftone.pitch,
    offset: Dp = YiZhiHalftone.offset,
): Modifier = this.drawBehind {
    val pitchPx = pitch.toPx()
    val radiusPx = diameter.toPx() / 2f
    val shift = offset.toPx()
    translate(left = shift, top = shift) {
        clipPath(roundedBounds(cornerRadius)) {
            var y = pitchPx / 2f
            while (y < size.height) {
                var x = pitchPx / 2f
                while (x < size.width) {
                    drawCircle(color = color, radius = radiusPx, center = Offset(x, y))
                    x += pitchPx
                }
                y += pitchPx
            }
        }
    }
}

/**
 * 斜線網紋底(只給「可疑」):先鋪紙色,再畫 45° 墨線(／方向),裁成 [cornerRadius] 圓角。
 * 文字底下不可墊網紋,內層請另外疊一層紙白底。
 */
fun Modifier.hatchFill(
    ink: Color,
    paper: Color,
    cornerRadius: Dp,
    stripe: Dp = YiZhiHatch.stripe,
    gap: Dp = YiZhiHatch.gap,
): Modifier = this.drawBehind {
    val stripePx = stripe.toPx()
    val periodPx = (stripe + gap).toPx()
    val reach = size.width + size.height
    clipPath(roundedBounds(cornerRadius)) {
        drawRect(color = paper)
        translate(left = size.width / 2f, top = size.height / 2f) {
            rotate(degrees = YiZhiHatch.angle, pivot = Offset.Zero) {
                var x = -reach
                while (x < reach) {
                    drawRect(color = ink, topLeft = Offset(x, -reach), size = Size(stripePx, reach * 2f))
                    x += periodPx
                }
            }
        }
    }
}

/** 與目前繪製範圍同大小、[cornerRadius] 圓角的裁切路徑。 */
private fun DrawScope.roundedBounds(cornerRadius: Dp): Path = Path().apply {
    addRoundRect(RoundRect(0f, 0f, size.width, size.height, CornerRadius(cornerRadius.toPx())))
}

/** 虛線圓角框,給「舊紀錄」徽章:框線畫在元件邊界內側。 */
fun Modifier.dashedBorder(
    color: Color,
    cornerRadius: Dp,
    width: Dp = YiZhiLine.hairline,
    dash: Dp = 6.dp,
    gap: Dp = 4.dp,
): Modifier = this.drawBehind {
    val strokePx = width.toPx()
    val half = strokePx / 2f
    drawRoundRect(
        color = color,
        topLeft = Offset(half, half),
        size = Size(size.width - strokePx, size.height - strokePx),
        cornerRadius = CornerRadius((cornerRadius.toPx() - half).coerceAtLeast(0f)),
        style = Stroke(width = strokePx, pathEffect = PathEffect.dashPathEffect(floatArrayOf(dash.toPx(), gap.toPx()))),
    )
}
