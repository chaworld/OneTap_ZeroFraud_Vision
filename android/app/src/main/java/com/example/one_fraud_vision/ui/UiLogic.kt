package com.example.one_fraud_vision.ui

import com.example.one_fraud_vision.core.DecisionSource
import com.example.one_fraud_vision.core.RiskLevel
import java.time.DayOfWeek
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale

/** ShareReceiverActivity 傳給 MainActivity 的 extras 鍵名。 */
object ShareExtras {
    const val TEXT = "shared_text"
    const val IMAGES = "shared_images"
    const val SOURCE = "shared_source"
}

object ShareText {
    /** 合併分享的主旨與內文;兩者皆空白回 null,相同時只留一份。 */
    fun compose(subject: String?, text: String?): String? {
        val s = subject?.trim().orEmpty()
        val t = text?.trim().orEmpty()
        return when {
            s.isEmpty() && t.isEmpty() -> null
            s.isEmpty() -> t
            t.isEmpty() -> s
            s == t -> s
            else -> s + "\n" + t
        }
    }
}

object HistoryLevel {
    /** 新欄位 riskLevel 優先,對不上才用舊欄位 finalRating;都對不上回 null。 */
    fun resolve(riskLevel: String?, finalRating: String?): RiskLevel? =
        RiskLevel.parse(riskLevel) ?: RiskLevel.parse(finalRating)
}

object DecisionLabel {
    fun of(source: DecisionSource): String = when (source) {
        DecisionSource.BLACKLIST -> "165 黑名單"
        DecisionSource.INJECTION_RULE -> "規則:提示注入"
        DecisionSource.IMPERSONATION_RULE -> "規則:冒名帳務通知"
        DecisionSource.LLM -> "模型依規則判斷"
        DecisionSource.RULE_FALLBACK -> "規則保守判定"
        DecisionSource.CLOUD -> "雲端判讀"
        DecisionSource.CLOUD_FAILED -> "雲端判讀失敗，保守判定"
        DecisionSource.INSUFFICIENT_INPUT -> "資料不足，無法判定"
    }
}

object HistoryPreview {
    /** 換行壓成空白,超過 maxChars 字就截斷並加「…」。 */
    fun of(text: String?, maxChars: Int): String {
        val flat = text.orEmpty().replace(Regex("\\s+"), " ").trim()
        return if (flat.length <= maxChars) flat else flat.take(maxChars) + "…"
    }
}

object RelativeTime {
    private val clock = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT)
    private val monthDay = DateTimeFormatter.ofPattern("M/d", Locale.ROOT)
    private val fullDate = DateTimeFormatter.ofPattern("yyyy/M/d", Locale.ROOT)

    /** 同一天「HH:mm」、前一天「昨天」、2–6 天前「週X」、其餘同年「M/d」、不同年「yyyy/M/d」;未來時間同一天「HH:mm」否則「M/d」。 */
    fun format(timestamp: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()): String {
        val moment = Instant.ofEpochMilli(timestamp).atZone(zone)
        val today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
        val date = moment.toLocalDate()
        val daysAgo = ChronoUnit.DAYS.between(date, today)
        return when {
            daysAgo == 0L -> moment.format(clock)
            daysAgo < 0L -> moment.format(monthDay)
            daysAgo == 1L -> "昨天"
            daysAgo <= 6L -> weekday(date.dayOfWeek)
            date.year == today.year -> moment.format(monthDay)
            else -> moment.format(fullDate)
        }
    }

    private fun weekday(day: DayOfWeek): String = when (day) {
        DayOfWeek.MONDAY -> "週一"
        DayOfWeek.TUESDAY -> "週二"
        DayOfWeek.WEDNESDAY -> "週三"
        DayOfWeek.THURSDAY -> "週四"
        DayOfWeek.FRIDAY -> "週五"
        DayOfWeek.SATURDAY -> "週六"
        DayOfWeek.SUNDAY -> "週日"
    }
}

object LevelWord {
    fun of(level: RiskLevel?): String = when (level) {
        RiskLevel.LOW -> "安全"
        RiskLevel.MEDIUM -> "可疑"
        RiskLevel.HIGH -> "危險"
        RiskLevel.UNDETERMINED -> "無法判定"
        null -> "舊紀錄"
    }
}

object HistoryTitle {
    private const val PREVIEW_CHARS = 40

    /** 取結論、詐騙類型、內容預覽中第一個非空白者;都沒有回空字串。 */
    fun of(conclusion: String?, scamType: String?, preview: String?): String =
        conclusion?.trim()?.takeIf { it.isNotEmpty() }
            ?: scamType?.trim()?.takeIf { it.isNotEmpty() }
            ?: HistoryPreview.of(preview, PREVIEW_CHARS)
}
