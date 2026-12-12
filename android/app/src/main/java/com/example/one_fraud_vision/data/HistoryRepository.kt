package com.example.one_fraud_vision.data

import android.content.Context
import com.example.one_fraud_vision.core.DecisionSource
import com.example.one_fraud_vision.core.HistoryUrlSanitizer
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.core.LevelDefaults
import com.example.one_fraud_vision.core.RiskLevel
import com.example.one_fraud_vision.data.local.AppDatabase
import com.example.one_fraud_vision.data.local.model.AnalysisRecord
import com.example.one_fraud_vision.pipeline.AnalysisOutcome
import com.example.one_fraud_vision.pipeline.HistoryWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** 歷史紀錄的純規則,不碰資料庫,可直接在 JVM 單元測試。 */
object HistoryRules {
    /** 同一網域的攔截紀錄,距上一筆未滿此毫秒數就不重複寫入。 */
    const val BLOCK_DEDUP_WINDOW_MS = 600_000L

    /** 分析對象:第一個網址(去掉 query、fragment 與帳密);沒有網址時,有圖寫「截圖 N 張」,否則「文字訊息」。 */
    fun target(urls: List<String>, imagePaths: List<String>): String = when {
        urls.isNotEmpty() -> HistoryUrlSanitizer.sanitized(urls.first())
        imagePaths.isNotEmpty() -> "截圖 ${imagePaths.size} 張"
        else -> "文字訊息"
    }

    /** latestTimestamp 為同網域最新一筆攔截紀錄的時間(沒有則 null);距 atMillis 滿 10 分鐘才寫。 */
    fun shouldWriteBlockEvent(latestTimestamp: Long?, atMillis: Long): Boolean =
        latestTimestamp == null || atMillis - latestTimestamp >= BLOCK_DEDUP_WINDOW_MS
}

class HistoryRepository(context: Context) : HistoryWriter {
    private val appContext = context.applicationContext
    private val dao by lazy { AppDatabase.getDatabase(appContext).analysisRecordDao() }

    override suspend fun save(outcome: AnalysisOutcome): Long = withContext(Dispatchers.IO) {
        val verdict = outcome.verdict
        val record = AnalysisRecord(
            outcome.maskedText.take(PREVIEW_CHARS),
            verdict.level.label,
            "",
            System.currentTimeMillis()
        )
        record.riskLevel = verdict.level.label
        record.maskedText = outcome.maskedText
        record.reasons = verdict.reasons.joinToString("\n")
        record.scamType = verdict.scamType
        record.advice = verdict.advice
        record.source = outcome.source.name
        record.decidedBy = verdict.decidedBy.name
        record.modelName = outcome.modelName
        record.notes = outcome.notes.joinToString("\n")
        record.conclusion = verdict.conclusion
        record.actions = verdict.actions.joinToString("\n")
        record.target = HistoryRules.target(outcome.urls, outcome.imagePaths)
        insertAndNotify(record)
    }

    suspend fun get(id: Long): AnalysisRecord? = withContext(Dispatchers.IO) { dao.getById(id) }

    suspend fun recent(limit: Int): List<AnalysisRecord> = withContext(Dispatchers.IO) { dao.getRecords(limit) }

    suspend fun clearAll() = withContext(Dispatchers.IO) {
        dao.deleteAll()
        notifyChanged()
    }

    /** 寫入一筆「裝置端攔截」紀錄;同網域 10 分鐘內已有紀錄時不寫並回 null。 */
    suspend fun saveBlockEvent(domain: String, atMillis: Long): Long? = withContext(Dispatchers.IO) {
        blockLock.withLock {
            val latest = dao.getLatestBySourceAndTarget(InputSource.DNS_BLOCK.name, domain)
            if (!HistoryRules.shouldWriteBlockEvent(latest?.timestamp, atMillis)) return@withLock null
            val record = AnalysisRecord(domain, RiskLevel.HIGH.label, "", atMillis)
            record.riskLevel = RiskLevel.HIGH.label
            record.maskedText = domain
            record.reasons = BLOCK_REASON
            record.conclusion = BLOCK_CONCLUSION
            record.actions = LevelDefaults.actions(RiskLevel.HIGH).joinToString("\n")
            record.target = domain
            record.source = InputSource.DNS_BLOCK.name
            record.decidedBy = DecisionSource.BLACKLIST.name
            insertAndNotify(record)
        }
    }

    private fun insertAndNotify(record: AnalysisRecord): Long {
        val id = dao.insert(record)
        notifyChanged()
        return id
    }

    companion object {
        private const val PREVIEW_CHARS = 100
        private const val BLOCK_CONCLUSION = "裝置端攔截：已知詐騙"
        private const val BLOCK_REASON = "網址在 165 詐騙網址名單中"

        private val blockLock = Mutex()
        private val _changes = MutableStateFlow(0L)

        /** save / clearAll / saveBlockEvent(有寫入時)之後遞增,供畫面重新載入。 */
        val changes: StateFlow<Long> = _changes.asStateFlow()

        private fun notifyChanged() = _changes.update { it + 1 }
    }
}
