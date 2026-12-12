package com.example.one_fraud_vision.ui

import com.example.one_fraud_vision.core.DecisionSource
import com.example.one_fraud_vision.core.RiskLevel
import com.example.one_fraud_vision.data.local.model.AnalysisRecord
import com.example.one_fraud_vision.ui.design.YzLevel
import com.example.one_fraud_vision.ui.design.spec
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale

/** 資料層的風險等級對應到設計層等級;沒有等級的舊紀錄是 [YzLevel.LEGACY]。 */
fun RiskLevel?.toYzLevel(): YzLevel = when (this) {
    RiskLevel.HIGH -> YzLevel.DANGER
    RiskLevel.MEDIUM -> YzLevel.SUSPICIOUS
    RiskLevel.LOW -> YzLevel.SAFE
    RiskLevel.UNDETERMINED -> YzLevel.UNDETERMINED
    null -> YzLevel.LEGACY
}

/** 原因清單前面的圓圈圖示種類;畫面再對應到實際圖示。 */
enum class ReasonIconKind { LIST, CALENDAR, BANKNOTE, CHAT }

object ReasonIcons {
    private val listWords = listOf("165", "名單")
    private val calendarWords = listOf("日期", "天", "註冊")
    private val banknoteWords = listOf("匯款", "付款", "轉帳", "錢")

    /** 依理由文字挑圖示,先符合者優先:165／名單→清單、日期／天／註冊→日曆、匯款／付款／轉帳／錢→鈔票、其餘→對話。 */
    fun kindOf(reason: String): ReasonIconKind = when {
        listWords.any { it in reason } -> ReasonIconKind.LIST
        calendarWords.any { it in reason } -> ReasonIconKind.CALENDAR
        banknoteWords.any { it in reason } -> ReasonIconKind.BANKNOTE
        else -> ReasonIconKind.CHAT
    }
}

/** 結果頁「這次檢查的內容」的時間欄。 */
object ResultTime {
    private val clock = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT)
    private val monthDayClock = DateTimeFormatter.ofPattern("M/d HH:mm", Locale.ROOT)
    private val fullDateClock = DateTimeFormatter.ofPattern("yyyy/M/d HH:mm", Locale.ROOT)

    /** 同一天「今天 HH:mm」、前一天「昨天 HH:mm」、其餘同年「M/d HH:mm」、不同年「yyyy/M/d HH:mm」。 */
    fun format(timestamp: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()): String {
        val moment = Instant.ofEpochMilli(timestamp).atZone(zone)
        val today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
        val date = moment.toLocalDate()
        return when {
            date == today -> "今天 " + moment.format(clock)
            ChronoUnit.DAYS.between(date, today) == 1L -> "昨天 " + moment.format(clock)
            date.year == today.year -> moment.format(monthDayClock)
            else -> moment.format(fullDateClock)
        }
    }
}

/** 結果頁的固定文案與顯示條件。 */
object ResultCopy {
    const val NOTICE_TITLE = "沒有查到紀錄，不代表安全"
    const val NOTICE_BODY = "新出現的詐騙，名單可能還來不及收錄。"
    const val ACTIONS_TITLE = "現在該怎麼做"
    const val TICKET_TITLE = "這次檢查的內容"
    const val PRIVACY = "在手機上判定，內容沒有上傳"
    const val PRIVACY_CLOUD = "已將遮蔽個資後的文字送雲端判讀"

    /** 隱私列文案:有上雲要誠實講,沒上雲維持原文案。 */
    fun privacy(usedCloud: Boolean): String = if (usedCloud) PRIVACY_CLOUD else PRIVACY

    /** 「為什麼危險／可疑／安全」。 */
    fun reasonsTitle(level: YzLevel): String = when (level) {
        YzLevel.DANGER -> "為什麼危險"
        YzLevel.SUSPICIOUS -> "為什麼可疑"
        YzLevel.SAFE -> "為什麼安全"
        YzLevel.LEGACY -> "判斷的原因"
        YzLevel.UNDETERMINED -> "為什麼無法判斷"
    }

    /** 只有「可疑」、且不是名單命中時,才提醒「沒有查到紀錄,不代表安全」(STYLE_GUIDE §10);「無法判定」本身就在講資料不足,不再提醒。 */
    fun showNoRecordNotice(level: YzLevel, decidedBy: DecisionSource?): Boolean =
        level == YzLevel.SUSPICIOUS && decidedBy != DecisionSource.BLACKLIST
}

/** 撥打、檢舉的固定目標。 */
object ResultLinks {
    const val DIAL_URI = "tel:165"
    const val REPORT_URL = "https://165.npa.gov.tw/"
}

/** 「告訴家人」與頁首分享用的文字。 */
object ShareMessage {
    private const val APP_NAME = "一指視界"

    /** 依序是:App 名、等級、結論、檢查對象、為什麼、怎麼做;沒有的段落整段略過。 */
    fun compose(
        level: YzLevel,
        conclusion: String,
        target: String?,
        reasons: List<String>,
        actions: List<String>,
    ): String = buildString {
        append("【").append(APP_NAME).append("】檢查結果\n")
        append("等級：").append(level.spec.label).append('\n')
        append("結論：").append(conclusion)
        if (!target.isNullOrBlank()) append("\n檢查對象：").append(target)
        appendSection(ResultCopy.reasonsTitle(level), reasons)
        appendSection(ResultCopy.ACTIONS_TITLE, actions)
    }

    /** 空一行後接「標題：」與逐項「・」;沒有項目時整段略過。 */
    private fun StringBuilder.appendSection(title: String, items: List<String>) {
        if (items.isEmpty()) return
        append("\n\n").append(title).append("：")
        items.forEach { append("\n・").append(it) }
    }
}

/** 紀錄列要顯示的內容。[record] 保留原紀錄,點下去開結果頁用。 */
data class HistoryEntry(val record: AnalysisRecord, val level: YzLevel, val title: String, val time: String)

object HistoryEntries {
    fun of(record: AnalysisRecord, now: Long, zone: ZoneId = ZoneId.systemDefault()): HistoryEntry = HistoryEntry(
        record = record,
        level = HistoryLevel.resolve(record.riskLevel, record.finalRating).toYzLevel(),
        title = HistoryTitle.of(record.conclusion, record.scamType, record.maskedText ?: record.originalInput),
        time = RelativeTime.format(record.timestamp, now, zone),
    )
}
