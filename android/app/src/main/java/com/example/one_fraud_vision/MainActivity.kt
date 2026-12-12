package com.example.one_fraud_vision

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequest
import androidx.work.WorkManager
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.pipeline.AnalysisInput
import com.example.one_fraud_vision.ui.ShareExtras
import com.example.one_fraud_vision.ui.analysis.AnalysisViewModel
import com.example.one_fraud_vision.ui.app.AppViewModel
import com.example.one_fraud_vision.ui.app.YiZhiApp
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.worker.ScamUrlUpdateWorker
import java.util.concurrent.TimeUnit

/** 唯一的畫面:Compose 外殼。也負責接住分享進來的內容與通知點進來的紀錄編號。 */
class MainActivity : ComponentActivity() {

    private val appViewModel: AppViewModel by viewModels()
    private val analysisViewModel: AnalysisViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        setContent {
            YiZhiTheme {
                YiZhiApp(appViewModel, analysisViewModel)
            }
        }

        scheduleScamUrlUpdate()
        // 轉向等重建時 intent 仍是同一個,只在全新啟動時處理,避免重跑分析。
        if (savedInstanceState == null) handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        if (intent == null) return

        if (intent.hasExtra(RECORD_ID)) {
            val recordId = intent.getIntExtra(RECORD_ID, -1)
            intent.removeExtra(RECORD_ID)
            if (recordId != -1) appViewModel.openRecordById(recordId)
        }

        if (intent.hasExtra(ShareExtras.SOURCE)) {
            val text = intent.getStringExtra(ShareExtras.TEXT)
            val images = intent.getStringArrayListExtra(ShareExtras.IMAGES).orEmpty()
            val source = try {
                InputSource.valueOf(intent.getStringExtra(ShareExtras.SOURCE).orEmpty())
            } catch (e: IllegalArgumentException) {
                if (images.isNotEmpty()) InputSource.SHARE_IMAGE else InputSource.SHARE_TEXT
            }
            intent.removeExtra(ShareExtras.TEXT)
            intent.removeExtra(ShareExtras.IMAGES)
            intent.removeExtra(ShareExtras.SOURCE)
            if (!text.isNullOrBlank() || images.isNotEmpty()) {
                appViewModel.postPending(AnalysisInput(text, images, source))
            }
        }
    }

    private fun scheduleScamUrlUpdate() {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = PeriodicWorkRequest.Builder(ScamUrlUpdateWorker::class.java, 1, TimeUnit.DAYS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            "scamUrlUpdateWork",
            ExistingPeriodicWorkPolicy.KEEP,
            request
        )
    }

    private companion object {
        const val RECORD_ID = "record_id"
    }
}
