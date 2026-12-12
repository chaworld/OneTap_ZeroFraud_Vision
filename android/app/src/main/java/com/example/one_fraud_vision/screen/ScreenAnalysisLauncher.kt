package com.example.one_fraud_vision.screen

import android.content.Context
import android.content.Intent
import com.example.one_fraud_vision.MainActivity
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.ui.ShareExtras

/** 把螢幕文字交給 MainActivity 走既有分享流程(AppViewModel.postPending → 自動開始分析)。 */
object ScreenAnalysisLauncher {

    fun intent(context: Context, text: String?): Intent =
        Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            if (!text.isNullOrBlank()) {
                putExtra(ShareExtras.TEXT, text)
                putExtra(ShareExtras.SOURCE, InputSource.SCREEN_READER.name)
            }
        }
}
