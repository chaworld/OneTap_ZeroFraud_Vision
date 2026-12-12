@file:OptIn(ExperimentalTextApi::class)

package com.example.one_fraud_vision.ui.design

import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp
import com.example.one_fraud_vision.R

/** Noto Sans TC 子集可變字型(wght 500–900),只用 Medium 500、Bold 700、Black 900。 */
val NotoSansTC = FontFamily(
    listOf(500, 700, 900).map { weight ->
        Font(R.font.noto_sans_tc_subset, FontWeight(weight), variationSettings = FontVariation.Settings(FontVariation.weight(weight)))
    },
)

/**
 * 一個字級的純數值規格(不依賴 Compose),供 [YiZhiType] 轉成 TextStyle,也供 JVM 測試核對。
 * @property sizeSp 字級,同 pt
 * @property weight 字重 500 / 700 / 900
 * @property trackingEm 字距(em),實際字距 = 字級 × 字距
 * @property lineHeightMultiple 行高是字級的倍數,null 用字型預設
 */
data class YzTypeSpec(
    val name: String,
    val sizeSp: Int,
    val weight: Int,
    val trackingEm: Float,
    val lineHeightMultiple: Float?,
) {
    /** 轉成套用 Noto Sans TC 的 Compose TextStyle。 */
    fun toTextStyle(): TextStyle = TextStyle(
        fontFamily = NotoSansTC,
        fontWeight = FontWeight(weight),
        fontSize = sizeSp.sp,
        letterSpacing = (sizeSp * trackingEm).sp,
        lineHeight = if (lineHeightMultiple != null) (sizeSp * lineHeightMultiple).sp else TextUnit.Unspecified,
        lineHeightStyle = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.None),
    )
}

/** STYLE_GUIDE §4 字級表的數值(24 列)。 */
object YiZhiTypeSpec {
    val question = YzTypeSpec("question", 50, 900, 0.02f, 1.12f)
    val pageTitle = YzTypeSpec("pageTitle", 40, 900, 0.02f, 1.15f)
    val plateWord = YzTypeSpec("plateWord", 84, 900, 0.08f, null)
    val plateWordSafe = YzTypeSpec("plateWordSafe", 84, 700, 0.08f, null)
    val verdict = YzTypeSpec("verdict", 30, 900, 0.01f, 1.32f)
    val goButton = YzTypeSpec("goButton", 28, 900, 0.3f, null)
    val primaryButton = YzTypeSpec("primaryButton", 25, 900, 0.08f, null)
    val sectionTitle = YzTypeSpec("sectionTitle", 24, 900, 0.06f, null)
    val nameplate = YzTypeSpec("nameplate", 21, 900, 0.12f, null)
    val noticeTitle = YzTypeSpec("noticeTitle", 21, 900, 0.0f, 1.4f)
    val placeholder = YzTypeSpec("placeholder", 20, 500, 0.0f, 1.5f)
    val back = YzTypeSpec("back", 20, 700, 0.0f, null)
    val bodyStrong = YzTypeSpec("bodyStrong", 19, 700, 0.0f, 1.45f)
    val body = YzTypeSpec("body", 19, 500, 0.0f, 1.55f)
    val bodyBlack = YzTypeSpec("bodyBlack", 19, 900, 0.0f, 1.55f)
    val secondaryButton = YzTypeSpec("secondaryButton", 19, 700, 0.0f, null)
    val small = YzTypeSpec("small", 18, 500, 0.0f, 1.45f)
    val smallStrong = YzTypeSpec("smallStrong", 18, 700, 0.0f, 1.35f)
    val label = YzTypeSpec("label", 18, 900, 0.0f, 1.45f)
    val badge = YzTypeSpec("badge", 18, 900, 0.08f, null)
    val badgeSafe = YzTypeSpec("badgeSafe", 18, 700, 0.08f, null)
    val scaleBadge = YzTypeSpec("scaleBadge", 17, 900, 0.08f, null)
    val scaleBadgeSafe = YzTypeSpec("scaleBadgeSafe", 17, 700, 0.08f, null)
    val tab = YzTypeSpec("tab", 17, 700, 0.0f, null)

    /** 全部字級,順序同 STYLE_GUIDE §4。 */
    val all: List<YzTypeSpec> = listOf(
        question, pageTitle, plateWord, plateWordSafe, verdict, goButton, primaryButton, sectionTitle,
        nameplate, noticeTitle, placeholder, back, bodyStrong, body, bodyBlack, secondaryButton,
        small, smallStrong, label, badge, badgeSafe, scaleBadge, scaleBadgeSafe, tab,
    )
}

/** 字級表(對應 DSType),畫面一律用這些具名樣式。顏色另由 YzText 或 color 參數指定。 */
object YiZhiType {
    val question = YiZhiTypeSpec.question.toTextStyle()
    val pageTitle = YiZhiTypeSpec.pageTitle.toTextStyle()
    val plateWord = YiZhiTypeSpec.plateWord.toTextStyle()
    val plateWordSafe = YiZhiTypeSpec.plateWordSafe.toTextStyle()
    val verdict = YiZhiTypeSpec.verdict.toTextStyle()
    val goButton = YiZhiTypeSpec.goButton.toTextStyle()
    val primaryButton = YiZhiTypeSpec.primaryButton.toTextStyle()
    val sectionTitle = YiZhiTypeSpec.sectionTitle.toTextStyle()
    val nameplate = YiZhiTypeSpec.nameplate.toTextStyle()
    val noticeTitle = YiZhiTypeSpec.noticeTitle.toTextStyle()
    val placeholder = YiZhiTypeSpec.placeholder.toTextStyle()
    val back = YiZhiTypeSpec.back.toTextStyle()
    val bodyStrong = YiZhiTypeSpec.bodyStrong.toTextStyle()
    val body = YiZhiTypeSpec.body.toTextStyle()
    val bodyBlack = YiZhiTypeSpec.bodyBlack.toTextStyle()
    val secondaryButton = YiZhiTypeSpec.secondaryButton.toTextStyle()
    val small = YiZhiTypeSpec.small.toTextStyle()
    val smallStrong = YiZhiTypeSpec.smallStrong.toTextStyle()
    val label = YiZhiTypeSpec.label.toTextStyle()
    val badge = YiZhiTypeSpec.badge.toTextStyle()
    val badgeSafe = YiZhiTypeSpec.badgeSafe.toTextStyle()
    val scaleBadge = YiZhiTypeSpec.scaleBadge.toTextStyle()
    val scaleBadgeSafe = YiZhiTypeSpec.scaleBadgeSafe.toTextStyle()
    val tab = YiZhiTypeSpec.tab.toTextStyle()
}
