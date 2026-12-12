package com.example.one_fraud_vision.ui.design

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.unit.Dp

private val YiZhiTypography = Typography(
    displayLarge = YiZhiType.plateWord,
    displayMedium = YiZhiType.question,
    displaySmall = YiZhiType.pageTitle,
    headlineLarge = YiZhiType.verdict,
    headlineMedium = YiZhiType.sectionTitle,
    headlineSmall = YiZhiType.noticeTitle,
    titleLarge = YiZhiType.primaryButton,
    titleMedium = YiZhiType.bodyStrong,
    titleSmall = YiZhiType.secondaryButton,
    bodyLarge = YiZhiType.body,
    bodyMedium = YiZhiType.small,
    bodySmall = YiZhiType.smallStrong,
    labelLarge = YiZhiType.label,
    labelMedium = YiZhiType.badge,
    labelSmall = YiZhiType.tab,
)

private val YiZhiMaterialShapes = Shapes(
    extraSmall = YiZhiShapes.badgeInner,
    small = YiZhiShapes.badge,
    medium = YiZhiShapes.button,
    large = YiZhiShapes.plate,
    extraLarge = YiZhiShapes.plate,
)

/**
 * 一指視界主題:套用黑白說明書色彩、Noto Sans TC 字級與圓角,預設跟隨系統明暗。
 * 畫面最外層包一次即可,元件從 [YiZhiTheme.colors] 取色。
 */
@Composable
fun YiZhiTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val c = if (darkTheme) DarkYiZhiColors else LightYiZhiColors
    val scheme = if (darkTheme) {
        darkColorScheme(
            primary = c.ink, onPrimary = c.paper, secondary = c.ink, onSecondary = c.paper,
            background = c.paper, onBackground = c.ink, surface = c.paper, onSurface = c.ink,
            error = c.danger, onError = c.dangerOn, outline = c.ink,
        )
    } else {
        lightColorScheme(
            primary = c.ink, onPrimary = c.paper, secondary = c.ink, onSecondary = c.paper,
            background = c.paper, onBackground = c.ink, surface = c.paper, onSurface = c.ink,
            error = c.danger, onError = c.dangerOn, outline = c.ink,
        )
    }
    CompositionLocalProvider(LocalYiZhiColors provides c, LocalYiZhiDark provides darkTheme) {
        MaterialTheme(colorScheme = scheme, typography = YiZhiTypography, shapes = YiZhiMaterialShapes, content = content)
    }
}

/** 取得目前主題的色彩與是否為深色。 */
object YiZhiTheme {
    /** 目前的 ink / paper / ink2 / danger / dangerOn。 */
    val colors: YiZhiColors
        @Composable @ReadOnlyComposable get() = LocalYiZhiColors.current

    /** 目前是否為深色模式。 */
    val isDark: Boolean
        @Composable @ReadOnlyComposable get() = LocalYiZhiDark.current

    /** 網點直徑:淺色 2.6dp 黑點,深色 2.2dp 白點。 */
    val halftoneDiameter: Dp
        @Composable @ReadOnlyComposable get() = if (LocalYiZhiDark.current) YiZhiHalftone.darkDotDiameter else YiZhiHalftone.dotDiameter
}
