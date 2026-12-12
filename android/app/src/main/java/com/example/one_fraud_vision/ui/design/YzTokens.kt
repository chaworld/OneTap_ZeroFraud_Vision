package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/** 一指視界「黑白說明書」五個色彩 token;深色模式 ink 與 paper 對調,朱紅不變。 */
@Immutable
data class YiZhiColors(
    /** 文字、框線、網點、實心按鈕底 */
    val ink: Color,
    /** 背景、按鈕面 */
    val paper: Color,
    /** 只給輸入框提示字 */
    val ink2: Color,
    /** 「危險」銘板與徽章的實心底,兩種模式相同 */
    val danger: Color,
    /** 危險底上的文字與圖形 */
    val dangerOn: Color,
    /** 「無法判定」銘板與徽章的灰底;上面的文字與框線用 ink。淺色模式淺灰、深色模式深灰,兩種模式都和 paper 分得開 */
    val gray: Color,
)

/** 淺色模式色彩(STYLE_GUIDE §2)。 */
val LightYiZhiColors = YiZhiColors(
    ink = Color(0xFF000000),
    paper = Color(0xFFFFFFFF),
    ink2 = Color(0xFF333333),
    danger = Color(0xFFC8102E),
    dangerOn = Color(0xFFFFFFFF),
    gray = Color(0xFFD9D9D9),
)

/** 深色模式色彩:ink 與 paper 對調,朱紅不變,灰底改深灰。 */
val DarkYiZhiColors = YiZhiColors(
    ink = Color(0xFFFFFFFF),
    paper = Color(0xFF000000),
    ink2 = Color(0xFFCCCCCC),
    danger = Color(0xFFC8102E),
    dangerOn = Color(0xFFFFFFFF),
    gray = Color(0xFF4D4D4D),
)

internal val LocalYiZhiColors = staticCompositionLocalOf { LightYiZhiColors }
internal val LocalYiZhiDark = staticCompositionLocalOf { false }

/** 間距(1pt = 1dp)。 */
object YiZhiSpacing {
    val gutter = 20.dp
    val xs = 4.dp
    val s = 8.dp
    val m = 12.dp
    val l = 16.dp
    val xl = 20.dp
    val section = 24.dp
}

/** 框線粗細。 */
object YiZhiLine {
    val hairline = 1.5.dp
    val thin = 2.dp
    val icon = 2.5.dp
    val bold = 3.dp
    val heavy = 4.dp
}

/** 圓角。 */
object YiZhiRadius {
    val plate = 20.dp
    val plateInner = 12.dp
    val input = 16.dp
    val notice = 16.dp
    val button = 14.dp
    val ticket = 14.dp
    val nameplate = 14.dp
    val nameplateInner = 9.dp
    val tab = 12.dp
    val badge = 10.dp
    val badgeInner = 5.dp
}

/** 點擊區與元件尺寸,皆為最小值,字級放大時會長高,不要寫死高度。 */
object YiZhiSize {
    val minTap = 48.dp
    val sourceButton = 58.dp
    val goButton = 68.dp
    val primaryButton = 66.dp
    val secondaryButton = 56.dp
    val tab = 58.dp
    val input = 88.dp
    val plate = 132.dp
    val picto = 92.dp
    val badge = 44.dp
    val scaleBadge = 40.dp
    val recentBadgeWidth = 80.dp
    val reasonIcon = 46.dp
    val ticketLabelWidth = 96.dp
    val topNav = 52.dp
    val contentMaxWidth = 640.dp
    val historyRow = 64.dp
}

/** 雙線標題:粗線、間距、細線。 */
object YiZhiRule {
    val heavy = 4.dp
    val gap = 3.dp
    val light = 1.5.dp
}

/** 網點陰影參數:5dp 方格,淺色黑點 2.6dp,深色白點 2.2dp,往右下位移 6dp。 */
object YiZhiHalftone {
    val pitch = 5.dp
    val dotDiameter = 2.6.dp
    val darkDotDiameter = 2.2.dp
    val offset = 6.dp
}

/** 斜線網紋參數:45° 的「／」,墨線 3dp、紙色間隔 3.5dp,銘板框 9dp、徽章框 5dp。 */
object YiZhiHatch {
    val stripe = 3.dp
    val gap = 3.5.dp
    const val angle = 45.0f
    val plateFrame = 9.dp
    val badgeFrame = 5.dp
}

/** 各元件的圓角形狀。 */
object YiZhiShapes {
    val plate = RoundedCornerShape(YiZhiRadius.plate)
    val plateInner = RoundedCornerShape(YiZhiRadius.plateInner)
    val input = RoundedCornerShape(YiZhiRadius.input)
    val notice = RoundedCornerShape(YiZhiRadius.notice)
    val button = RoundedCornerShape(YiZhiRadius.button)
    val ticket = RoundedCornerShape(YiZhiRadius.ticket)
    val nameplate = RoundedCornerShape(YiZhiRadius.nameplate)
    val nameplateInner = RoundedCornerShape(YiZhiRadius.nameplateInner)
    val tab = RoundedCornerShape(YiZhiRadius.tab)
    val badge = RoundedCornerShape(YiZhiRadius.badge)
    val badgeInner = RoundedCornerShape(YiZhiRadius.badgeInner)
}
