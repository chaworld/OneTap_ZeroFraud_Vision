package com.example.one_fraud_vision

import android.app.Application
import android.util.Log
import com.example.one_fraud_vision.cloud.AndroidBackendConfig
import com.example.one_fraud_vision.cloud.BackendConfig
import com.example.one_fraud_vision.cloud.BackendHealth
import com.example.one_fraud_vision.cloud.BitmapImageDownscaler
import com.example.one_fraud_vision.cloud.FeedbackService
import com.example.one_fraud_vision.cloud.HttpCloudAnalyzer
import com.example.one_fraud_vision.data.BlacklistRepository
import com.example.one_fraud_vision.data.HistoryRepository
import com.example.one_fraud_vision.defense.BlockEventRecorder
import com.example.one_fraud_vision.defense.DefenseController
import com.example.one_fraud_vision.input.BitmapImageBytesProvider
import com.example.one_fraud_vision.input.FaceRedactor
import com.example.one_fraud_vision.input.MlKitOcrEngine
import com.example.one_fraud_vision.input.MlKitQrDecoder
import com.example.one_fraud_vision.llm.LiteRtLlm
import com.example.one_fraud_vision.llm.LlmPrefs
import com.example.one_fraud_vision.llm.LocalLlm
import com.example.one_fraud_vision.llm.ModelDownloader
import com.example.one_fraud_vision.logging.AndroidAnalysisLogger
import com.example.one_fraud_vision.pipeline.AnalysisPipeline
import com.example.one_fraud_vision.pipeline.RepositoryBlacklistLookup
import com.example.one_fraud_vision.util.NotificationHelper
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class MainApplication : Application() {
    lateinit var localLlm: LocalLlm
    val appScope = CoroutineScope(
        SupervisorJob() + Dispatchers.Default +
            CoroutineExceptionHandler { _, e -> Log.e("MainApplication", "背景工作失敗", e) }
    )
    val blacklistRepository: BlacklistRepository by lazy { BlacklistRepository(this) }
    val historyRepository: HistoryRepository by lazy { HistoryRepository(this) }
    private val analysisLogger = AndroidAnalysisLogger()

    /** 後端網址與金鑰;每次請求都重新讀取,設定頁改了不用重啟。 */
    val backendConfig: BackendConfig by lazy { AndroidBackendConfig.create(this) }
    val feedbackService: FeedbackService by lazy { FeedbackService(backendConfig) }
    val backendHealth: BackendHealth by lazy { BackendHealth(backendConfig) }
    val pipeline: AnalysisPipeline by lazy { createPipeline(cloudEnabled = true) }

    /**
     * 建立分析管線。[cloudEnabled] = false 是「不呼叫雲端」模式(Debug 跑分用):需要上雲時一律當作雲端失敗、不送請求。
     * 每次呼叫都建新的管線;ML Kit 等元件各自延遲建立。
     */
    fun createPipeline(cloudEnabled: Boolean): AnalysisPipeline =
        AnalysisPipeline(
            ocr = MlKitOcrEngine(),
            qr = MlKitQrDecoder(),
            images = BitmapImageBytesProvider(),
            llm = localLlm,
            blacklist = RepositoryBlacklistLookup(blacklistRepository),
            cloud = HttpCloudAnalyzer(backendConfig, imageDownscaler = BitmapImageDownscaler(), logger = analysisLogger),
            logger = analysisLogger,
            appVersion = BuildConfig.VERSION_NAME,
            faceRedactor = FaceRedactor(),
            history = historyRepository,
            cloudEnabled = cloudEnabled
        )

    override fun onCreate() {
        super.onCreate()
        NotificationHelper(this).createNotificationChannel()
        val llmPrefs = LlmPrefs(this)
        // 先收尾 App 不在時已完成的下載(改名正式檔),再建立 LLM,它的初始狀態才看得到新檔。
        ModelDownloader(this, llmPrefs).finalizeCompleted()
        localLlm = LiteRtLlm(this, llmPrefs, appScope)
        if (llmPrefs.preloadOnStart) localLlm.preload()
        // 主動防禦攔到的網域寫進紀錄。要在 restoreIfEnabled 之前接好,重啟後恢復的防護才不會漏記。
        DefenseController.recorder = BlockEventRecorder { domain, atMillis ->
            appScope.launch(Dispatchers.IO) { historyRepository.saveBlockEvent(domain, atMillis) }
        }
        appScope.launch(Dispatchers.IO) {
            blacklistRepository.ensureSeeded()
            // 防護已在跑、資料庫剛從空變滿時,記憶體裡的名單要重讀,否則首次開防護名單是空的。
            DefenseController.reloadBlocklist(this@MainApplication)
        }
        DefenseController.restoreIfEnabled(this)
    }
}
