package com.example.one_fraud_vision.ui.design

/**
 * 設計層的風險等級。與資料層的風險等級分開,由畫面把資料層結果對應過來。
 * [LEGACY] 是改版前沒有等級的「舊紀錄」;[UNDETERMINED] 是資料不足、無法判定(灰底點線框),不在安全/可疑/危險的量尺上。
 */
enum class YzLevel { DANGER, SUSPICIOUS, SAFE, LEGACY, UNDETERMINED }

/** 等級的填色編碼:朱紅實心、紙色、灰色。 */
enum class YzFill { DANGER_SOLID, PAPER, GRAY }

/** 等級的框線編碼:無框、斜線網紋粗框、細實線、虛線、點線。 */
enum class YzFrame { NONE, HATCH, THIN, DASHED, DOTTED }

/**
 * 一個等級的視覺規格(STYLE_GUIDE §7),純數值,不依賴 Compose。
 * @property label 徽章與銘板上的字
 * @property badgeGlyph 徽章前綴符號,危險「✕」、安全「✓」、無法判定「?」,其餘沒有
 * @property fill 填色
 * @property frame 框線種類
 * @property fontWeight 字重:危險、可疑與無法判定 Black 900,安全與舊紀錄 Bold 700
 * @property plateFrameDp 銘板框寬(dp):可疑網紋 9、無法判定點線 9、安全細框 2,其餘 0
 * @property badgeFrameDp 徽章框寬(dp):可疑網紋 5、無法判定點線 5、安全細框 1.5、舊紀錄虛線 1.5,危險 0
 * @property tagline 這個等級固定的一句白話說法
 */
data class YzLevelSpec(
    val label: String,
    val badgeGlyph: String?,
    val fill: YzFill,
    val frame: YzFrame,
    val fontWeight: Int,
    val plateFrameDp: Float,
    val badgeFrameDp: Float,
    val tagline: String,
)

private val DangerSpec = YzLevelSpec("危險", "✕", YzFill.DANGER_SOLID, YzFrame.NONE, 900, 0f, 0f, "幾乎確定是詐騙，立刻停手")
private val SuspiciousSpec = YzLevelSpec("可疑", null, YzFill.PAPER, YzFrame.HATCH, 900, 9f, 5f, "有疑點，先不要操作")
private val SafeSpec = YzLevelSpec("安全", "✓", YzFill.PAPER, YzFrame.THIN, 700, 2f, 1.5f, "沒有發現風險")
private val LegacySpec = YzLevelSpec("舊紀錄", null, YzFill.PAPER, YzFrame.DASHED, 700, 0f, 1.5f, "改版前的紀錄，沒有等級")
private val UndeterminedSpec = YzLevelSpec("無法判定", "?", YzFill.GRAY, YzFrame.DOTTED, 900, 9f, 5f, "資料不足,無法判斷")

/** 這個等級的視覺規格。 */
val YzLevel.spec: YzLevelSpec
    get() = when (this) {
        YzLevel.DANGER -> DangerSpec
        YzLevel.SUSPICIOUS -> SuspiciousSpec
        YzLevel.SAFE -> SafeSpec
        YzLevel.LEGACY -> LegacySpec
        YzLevel.UNDETERMINED -> UndeterminedSpec
    }

/** 螢幕閱讀器朗讀的等級標籤,例如「等級：危險」。 */
fun YzLevel.accessibilityLabel(): String = "等級：" + spec.label

/** 等級量尺的整體朗讀標籤,例如「等級量尺：安全、可疑、危險。這次是危險」。 */
fun levelScaleAccessibilityLabel(current: YzLevel): String =
    "等級量尺：安全、可疑、危險。這次是" + current.spec.label

/** 版面規則的純數值,供畫面與測試共用。 */
object YzLayoutRules {
    /** 系統字型縮放達到這個值,銘板與量尺改直排(STYLE_GUIDE §12)。 */
    const val STACK_FONT_SCALE = 1.5f

    /** 量尺中「本次」徽章的縮放比例。 */
    const val SCALE_CURRENT = 1f

    /** 量尺中其餘徽章的縮放比例。 */
    const val SCALE_OTHER = 0.86f

    /** 量尺中「本次」徽章的 3dp 外框與徽章之間的間距(dp),STYLE_GUIDE §8 規定 padding(6.dp)。 */
    const val SCALE_RING_GAP_DP = 6f

    /** 字型縮放是否大到需要改成直排。 */
    fun shouldStack(fontScale: Float): Boolean = fontScale >= STACK_FONT_SCALE

    /** 量尺中某個徽章的縮放比例。 */
    fun scaleFactor(isCurrent: Boolean): Float = if (isCurrent) SCALE_CURRENT else SCALE_OTHER
}
