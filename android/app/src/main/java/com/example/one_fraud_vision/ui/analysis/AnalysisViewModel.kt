package com.example.one_fraud_vision.ui.analysis

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.one_fraud_vision.MainApplication
import com.example.one_fraud_vision.R
import com.example.one_fraud_vision.core.DecisionSource
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.core.LevelDefaults
import com.example.one_fraud_vision.core.RiskLevel
import com.example.one_fraud_vision.data.HistoryRules
import com.example.one_fraud_vision.data.local.model.AnalysisRecord
import com.example.one_fraud_vision.pipeline.AnalysisInput
import com.example.one_fraud_vision.pipeline.AnalysisOutcome
import com.example.one_fraud_vision.ui.HistoryLevel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

/** 結果卡要顯示的內容;可由即時分析結果或歷史紀錄轉出。 */
data class ResultData(
    val level: RiskLevel?,
    val scamType: String?,
    val reasons: List<String>,
    val advice: String?,
    val decidedBy: DecisionSource?,
    val notes: List<String>,
    val maskedText: String,
    val modelName: String?,
    val timings: List<Pair<String, Long>>,
    val hitUrls: List<String>,
    val imagePaths: List<String>,
    val timestamp: Long?,
    val conclusion: String,
    val actions: List<String>,
    val target: String?,
    val source: InputSource?,
    val urls: List<String>,
    /** 雲端成功回應的 report.id(回報誤判用);沒有上雲時為 null。 */
    val cloudReportId: String? = null,
    /** 沒有雲端 report.id 時回報用的穩定編號:這份結果建立時產生,之後不變(copy 也沿用)。 */
    val localReportId: String = UUID.randomUUID().toString(),
    /** 可請雲端再確認時,保存原本的分析結果(再確認要用它重送);其餘為 null。 */
    val recheckSource: AnalysisOutcome? = null
) {
    /** 回報誤判送出的編號:優先用雲端的 report.id。 */
    val reportId: String get() = cloudReportId?.takeIf { it.isNotBlank() } ?: localReportId

    /** 這份結果還能請雲端再確認(再確認成功後的新結果為 false,按鈕就會消失)。 */
    val canRecheck: Boolean get() = recheckSource?.canRecheck == true


    /** 這次有把遮蔽後文字送雲端(成功或失敗皆算)。 */
    val usedCloud: Boolean
        get() = decidedBy == DecisionSource.CLOUD || decidedBy == DecisionSource.CLOUD_FAILED

    companion object {
        fun fromOutcome(outcome: AnalysisOutcome, extraNotes: List<String> = emptyList()): ResultData {
            val verdict = outcome.verdict
            return ResultData(
                level = verdict.level,
                scamType = verdict.scamType,
                reasons = verdict.reasons,
                advice = verdict.advice,
                decidedBy = verdict.decidedBy,
                notes = outcome.notes + extraNotes,
                maskedText = outcome.maskedText,
                modelName = outcome.modelName,
                timings = outcome.timingsMs.map { it.key to it.value },
                hitUrls = outcome.blacklistHits.map { it.url },
                imagePaths = outcome.imagePaths,
                timestamp = null,
                conclusion = verdict.conclusion,
                actions = verdict.actions,
                target = HistoryRules.target(outcome.urls, outcome.imagePaths),
                source = outcome.source,
                urls = outcome.urls,
                cloudReportId = outcome.cloudReportId,
                recheckSource = outcome.takeIf { it.canRecheck && it.cloudContext != null }
            )
        }

        fun fromRecord(record: AnalysisRecord): ResultData {
            val level = HistoryLevel.resolve(record.riskLevel, record.finalRating)
            val storedActions = record.actions?.let { splitLines(it) }?.takeIf { it.isNotEmpty() }
            return ResultData(
                level = level,
                scamType = record.scamType,
                reasons = splitLines(record.reasons),
                advice = record.advice,
                decidedBy = enumOrNull<DecisionSource>(record.decidedBy),
                notes = splitLines(record.notes),
                maskedText = record.maskedText ?: record.originalInput.orEmpty(),
                modelName = record.modelName,
                timings = emptyList(),
                hitUrls = emptyList(),
                imagePaths = emptyList(),
                timestamp = record.timestamp,
                conclusion = record.conclusion?.takeIf { it.isNotBlank() }
                    ?: level?.let { LevelDefaults.conclusion(it) }
                    ?: record.scamType.orEmpty(),
                actions = storedActions
                    ?: record.advice?.takeIf { it.isNotBlank() }?.let { listOf(it) }
                    ?: level?.let { LevelDefaults.actions(it) }
                    ?: emptyList(),
                target = record.target,
                source = enumOrNull<InputSource>(record.source),
                urls = emptyList(),
                localReportId = UUID.nameUUIDFromBytes("analysis-record-${record.id}".toByteArray()).toString()
            )
        }

        private fun splitLines(s: String?): List<String> =
            s.orEmpty().split("\n").map { it.trim() }.filter { it.isNotEmpty() }

        /** 紀錄裡存的列舉名稱;null 或不認得的名稱回 null。 */
        private inline fun <reified T : Enum<T>> enumOrNull(name: String?): T? =
            try {
                name?.let { enumValueOf<T>(it) }
            } catch (e: IllegalArgumentException) {
                null
            }
    }
}

/** 分析中顯示的文字:管線傳來的進度文字優先,空白時維持原本的顯示。 */
object AnalysisProgress {
    fun label(progress: String?, fallback: String): String = progress?.trim()?.takeIf { it.isNotEmpty() } ?: fallback
}

sealed interface UiState {
    data object Idle : UiState
    data class Running(val stageLabel: String) : UiState
    data class Result(val data: ResultData) : UiState
    data class Error(val message: String) : UiState
}

class AnalysisViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as MainApplication
    private val _state = MutableStateFlow<UiState>(UiState.Idle)
    val state: StateFlow<UiState> = _state.asStateFlow()
    private var job: Job? = null

    /** 相機拍照寫入中的檔案路徑(App 轉向重建時還原用)。 */
    var cameraPath: String? = null

    /** 首頁輸入框的文字;切換分頁或轉向都保留。 */
    var inputText by mutableStateOf("")

    /** 其他 App 分享進來的內容:文字先填進輸入框,再直接開始分析。 */
    fun startFromShare(input: AnalysisInput) {
        if (!input.text.isNullOrBlank()) inputText = input.text
        start(input)
    }

    fun start(input: AnalysisInput) {
        job?.cancel()
        _state.value = UiState.Running(app.getString(R.string.analysis_running))
        job = viewModelScope.launch {
            val self = coroutineContext.job
            try {
                val outcome = withContext(Dispatchers.Default) {
                    app.pipeline.run(
                        input,
                        onProgress = { text ->
                            if (self.isActive) _state.value = UiState.Running(AnalysisProgress.label(text, app.getString(R.string.analysis_running)))
                        },
                    ) { stage ->
                        if (self.isActive) _state.value = UiState.Running(stage.label)
                    }
                }
                val extra = ArrayList<String>()
                try {
                    if (outcome.saveToHistory) app.historyRepository.save(outcome)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    extra.add(app.getString(R.string.analysis_history_save_failed))
                }
                _state.value = UiState.Result(ResultData.fromOutcome(outcome, extra))
            } catch (e: CancellationException) {
                if (job === self || job == null) _state.value = UiState.Idle
                throw e
            } catch (e: OutOfMemoryError) {
                _state.value = UiState.Error(app.getString(R.string.analysis_error_oom))
            } catch (e: Exception) {
                val reason = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
                _state.value = UiState.Error(app.getString(R.string.analysis_error, reason))
            }
        }
    }

    fun cancel() {
        job?.cancel()
        job = null
        _state.value = UiState.Idle
    }

    /** 畫面已經接手分析結果(開了結果頁):狀態回到閒置,輸入框清空,回首頁才不會重複跳轉。 */
    fun consumeResult() {
        if (_state.value is UiState.Result) {
            _state.value = UiState.Idle
            inputText = ""
        }
    }
}
