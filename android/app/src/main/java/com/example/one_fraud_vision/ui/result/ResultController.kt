package com.example.one_fraud_vision.ui.result

import com.example.one_fraud_vision.cloud.FeedbackKind
import com.example.one_fraud_vision.cloud.FeedbackOutcome
import com.example.one_fraud_vision.pipeline.AnalysisOutcome
import com.example.one_fraud_vision.ui.analysis.ResultData
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** 再確認的狀態:執行中不能再按;失敗時 [failure] 是白話原因(原結果不變)。 */
data class RecheckState(val running: Boolean = false, val failure: String? = null) {
    val buttonLabel: String get() = if (running) ResultFlowCopy.RECHECK_RUNNING else ResultFlowCopy.RECHECK_BUTTON
}

/** 結果頁上兩個互動流程(回報、再確認)的整體狀態。 */
data class ResultUiState(
    val feedbackOpen: Boolean = false,
    val feedback: FeedbackForm = FeedbackForm(),
    val recheck: RecheckState = RecheckState(),
)

/**
 * 結果頁的回報與再確認流程。不碰 Android:雲端呼叫與換畫面都由建構參數注入,JVM 測試用 fake。
 * [show] 帶入目前顯示的結果;換了一份結果就把狀態重置。
 */
class ResultController(
    private val scope: CoroutineScope,
    private val recheckCall: suspend (AnalysisOutcome) -> AnalysisOutcome,
    private val submitCall: suspend (String, FeedbackKind, String?) -> FeedbackOutcome,
    private val onReplaced: (ResultData) -> Unit,
) {
    private val _state = MutableStateFlow(ResultUiState())
    val state: StateFlow<ResultUiState> = _state.asStateFlow()
    private var current: ResultData? = null

    fun show(data: ResultData) {
        if (current === data) return
        current = data
        _state.value = ResultUiState()
    }

    fun openFeedback() = _state.update { it.copy(feedbackOpen = true) }

    /** 關閉表單:不在送出中就把表單清空,下次打開是全新的。 */
    fun closeFeedback() = _state.update {
        if (it.feedback.sending) it.copy(feedbackOpen = false) else it.copy(feedbackOpen = false, feedback = FeedbackForm())
    }

    fun selectChoice(choice: FeedbackChoice) = _state.update { it.copy(feedback = it.feedback.select(choice)) }

    fun changeNote(text: String) = _state.update { it.copy(feedback = it.feedback.withNote(text)) }

    fun sendFeedback() {
        val data = current ?: return
        val form = _state.value.feedback
        val choice = form.choice
        if (!form.canSend || choice == null) return
        _state.update { it.copy(feedback = it.feedback.begin()) }
        scope.launch {
            val result = try {
                submitCall(data.reportId, choice.kind, form.note)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                FeedbackOutcome.Failed(ResultFlowCopy.FEEDBACK_FALLBACK_FAILURE)
            }
            if (current === data) _state.update { it.copy(feedback = it.feedback.finish(result)) }
        }
    }

    /** 請雲端再確認。成功:以新結果取代畫面;失敗:原結果不變,顯示失敗原因。 */
    fun recheck() {
        val data = current ?: return
        val source = data.recheckSource
        if (!data.canRecheck || source == null || _state.value.recheck.running) return
        _state.update { it.copy(recheck = RecheckState(running = true)) }
        scope.launch {
            val result = try {
                recheckCall(source)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                source.copy(recheckFailure = ResultFlowCopy.RECHECK_FALLBACK_FAILURE)
            }
            if (current !== data) return@launch
            val failure = result.recheckFailure
            if (failure != null) {
                _state.update { it.copy(recheck = RecheckState(running = false, failure = failure)) }
            } else {
                val replaced = ResultData.fromOutcome(result).copy(timestamp = data.timestamp)
                current = replaced
                _state.value = ResultUiState()
                onReplaced(replaced)
            }
        }
    }
}
