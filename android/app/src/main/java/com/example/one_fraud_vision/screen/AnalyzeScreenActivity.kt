package com.example.one_fraud_vision.screen

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import com.example.one_fraud_vision.R

/**
 * 桌面上名為「分析螢幕」的捷徑(備援口令「OK Google 打開分析螢幕」)。
 * 取無障礙服務留下的前一個畫面快照,交給 MainActivity 分析後立刻結束,本身不顯示畫面。
 */
class AnalyzeScreenActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (!ScreenReaderService.running) {
            Toast.makeText(this, R.string.screen_reader_enable_hint, Toast.LENGTH_LONG).show()
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            finish()
            return
        }

        val snapshot = ScreenSnapshotStore.shared.fresh()
        if (snapshot == null) {
            Toast.makeText(this, R.string.screen_reader_no_snapshot, Toast.LENGTH_LONG).show()
        }
        startActivity(ScreenAnalysisLauncher.intent(this, snapshot?.text))
        ScreenSnapshotStore.shared.clear()
        finish()
    }
}
