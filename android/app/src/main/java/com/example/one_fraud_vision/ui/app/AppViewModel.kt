package com.example.one_fraud_vision.ui.app

import android.app.Application
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.one_fraud_vision.MainApplication
import com.example.one_fraud_vision.pipeline.AnalysisInput
import com.example.one_fraud_vision.ui.analysis.ResultData
import com.example.one_fraud_vision.ui.nav.AppTab
import com.example.one_fraud_vision.ui.nav.NavState
import com.example.one_fraud_vision.ui.result.ResultController
import com.example.one_fraud_vision.ui.settings.BackendSettingsController
import com.example.one_fraud_vision.ui.settings.ConfigBackendPort
import com.example.one_fraud_vision.ui.settings.SettingsController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** 整個 App 的導航狀態,以及「分享進來、等首頁接手分析」的一次性請求。轉向重建時保留。 */
class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as MainApplication
    private val _nav = MutableStateFlow(NavState())
    val nav: StateFlow<NavState> = _nav.asStateFlow()

    /** 設定頁的狀態與動作。放在這裡,轉向重建時模型清單與下載進度不用重頭載入。 */
    val settings: SettingsController by lazy { SettingsController(app, viewModelScope) }

    /** 結果頁的回報與再確認流程;再確認成功時把畫面上的結果換成新結果。 */
    val resultFlow: ResultController by lazy {
        ResultController(
            scope = viewModelScope,
            recheckCall = { app.pipeline.recheck(it) },
            submitCall = { id, kind, note -> app.feedbackService.submit(id, kind, note) },
            onReplaced = { data -> _nav.update { it.replaceResult(data) } },
        )
    }

    /** 隱藏的後端設定頁表單。 */
    val backendSettings: BackendSettingsController by lazy {
        BackendSettingsController(viewModelScope, ConfigBackendPort(app.backendConfig, app.backendHealth))
    }

    private val pendingInput = MutableStateFlow<AnalysisInput?>(null)

    /** 分享進來的待分析內容;首頁接手後呼叫 [takePending] 清掉。 */
    val pending: StateFlow<AnalysisInput?> = pendingInput.asStateFlow()

    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 1)

    /** 要用短訊息告訴使用者的事(例如找不到那筆紀錄)。 */
    val messages: SharedFlow<String> = _messages.asSharedFlow()

    fun selectTab(tab: AppTab) = _nav.update { it.selectTab(tab) }

    fun openResult(data: ResultData, origin: AppTab) = _nav.update { it.openResult(data, origin) }

    fun openInstructions() = _nav.update { it.openInstructions() }

    fun openBackendSettings() {
        backendSettings.open()
        _nav.update { it.openBackendSettings() }
    }

    fun back() = _nav.update { it.back() }

    /** 分享進來:切回「檢查」分頁並等首頁接手分析。 */
    fun postPending(input: AnalysisInput) {
        pendingInput.value = input
        selectTab(AppTab.CHECK)
    }

    /** 取用並清空,避免轉向或重建後重跑。 */
    fun takePending(): AnalysisInput? {
        val current = pendingInput.value ?: return null
        return if (pendingInput.compareAndSet(current, null)) current else null
    }

    /** 通知點進來:依紀錄編號開結果頁,返回時回「檢查」分頁。 */
    fun openRecordById(id: Int) {
        viewModelScope.launch {
            try {
                val record = app.historyRepository.get(id.toLong())
                if (record != null) openResult(ResultData.fromRecord(record), AppTab.CHECK)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "讀取紀錄 $id 失敗", e)
                _messages.tryEmit("讀不到這筆紀錄")
            }
        }
    }

    private companion object {
        const val TAG = "AppViewModel"
    }
}
