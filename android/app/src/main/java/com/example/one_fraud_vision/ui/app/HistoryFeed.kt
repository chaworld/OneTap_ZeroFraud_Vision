package com.example.one_fraud_vision.ui.app

import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.produceState
import androidx.compose.ui.platform.LocalContext
import com.example.one_fraud_vision.MainApplication
import com.example.one_fraud_vision.data.HistoryRepository
import com.example.one_fraud_vision.ui.HistoryEntries
import com.example.one_fraud_vision.ui.HistoryEntry
import kotlinx.coroutines.CancellationException

/**
 * 最近 [limit] 筆紀錄,轉成紀錄列要顯示的內容。第一次載入完成前是 null;
 * 之後只要紀錄有變(分析完成、清除全部、主動防禦攔截)就自動重新載入。
 */
@Composable
fun rememberHistoryEntries(limit: Int): State<List<HistoryEntry>?> {
    val app = LocalContext.current.applicationContext as MainApplication
    return produceState<List<HistoryEntry>?>(initialValue = null, limit) {
        HistoryRepository.changes.collect {
            val records = try {
                app.historyRepository.recent(limit)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                emptyList()
            }
            val now = System.currentTimeMillis()
            value = records.map { HistoryEntries.of(it, now) }
        }
    }
}
