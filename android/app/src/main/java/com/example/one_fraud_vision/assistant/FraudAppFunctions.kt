package com.example.one_fraud_vision.assistant

import android.app.PendingIntent
import android.content.Intent
import androidx.annotation.RequiresApi
import androidx.appfunctions.AppFunctionDeclaration
import androidx.appfunctions.AppFunctionInvalidArgumentException
import androidx.appfunctions.AppFunctionSerializable
import androidx.appfunctions.AppFunctionService
import androidx.appfunctions.AppFunctionServiceEntryPoint
import com.example.one_fraud_vision.MainActivity
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.ui.ShareExtras
import java.util.concurrent.atomic.AtomicInteger

/**
 * 給系統助理(Gemini)呼叫的 AppFunction。使用者說「分析螢幕」時,助理把畫面上看到的文字與網址傳進來,
 * 這裡只整理輸入並回傳開啟一指視界的 PendingIntent;真正的分析在 App 內跑既有管線(含個資遮蔽)。
 *
 * AppFunction 本身不能開畫面,只能回傳 PendingIntent 讓助理啟動。KSP 會產生具體類別
 * [FraudAppFunctionService] 與 assets 下的 schema XML,AndroidManifest 註冊的是產生的類別。
 */
@RequiresApi(36)
@AppFunctionServiceEntryPoint(
    serviceName = "FraudAppFunctionService",
    appFunctionXmlFileName = "fraud_app_function_service",
)
abstract class BaseFraudAppFunctionService : AppFunctionService() {

    /**
     * 檢查使用者目前螢幕上的內容是不是詐騙。使用者說「分析螢幕」「這是不是詐騙」「幫我看這則訊息」時呼叫。
     * 先讀取使用者畫面上可見的訊息、貼文或網頁內容,把文字逐字放進 screenText(不要摘要或改寫),
     * 畫面上有網址時另外放進 url。回傳的 openApp 會打開一指視界並開始分析,請直接啟動它。
     *
     * @param screenText 使用者螢幕上可見的文字,逐字抄錄;沒有文字時傳空字串。
     * @param url 畫面上的網址;沒有時省略。
     * @return 開啟一指視界分析畫面的結果。
     */
    @AppFunctionDeclaration(isDescribedByKDoc = true)
    suspend fun analyzeScreen(screenText: String, url: String? = null): ScreenAnalysisLaunch {
        val text = when (val r = ScreenAnalysisRequest.compose(screenText, url)) {
            is ScreenAnalysisRequest.Result.Ok -> r.text
            ScreenAnalysisRequest.Result.Empty ->
                throw AppFunctionInvalidArgumentException("screenText 與 url 至少要有一個不是空的")
        }
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(ShareExtras.TEXT, text)
            putExtra(ShareExtras.SOURCE, InputSource.VOICE_ASSISTANT.name)
        }
        // 每次呼叫用不同 requestCode,避免系統把上一次的 PendingIntent(與舊文字)拿來重用。
        val pending = PendingIntent.getActivity(
            this,
            REQUEST_CODES.incrementAndGet(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return ScreenAnalysisLaunch(
            message = "已交給一指視界分析,開啟後會顯示風險等級與理由。",
            openApp = pending,
        )
    }

    private companion object {
        val REQUEST_CODES = AtomicInteger(0)
    }
}

/**
 * 分析螢幕的回傳結果。
 *
 * @property message 給使用者看的簡短說明。
 * @property openApp 開啟一指視界並開始分析的 PendingIntent,請直接啟動。
 */
@AppFunctionSerializable(isDescribedByKDoc = true)
data class ScreenAnalysisLaunch(
    val message: String,
    val openApp: PendingIntent,
)
