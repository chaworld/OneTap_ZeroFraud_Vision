package com.example.one_fraud_vision.ui.system

import android.content.ActivityNotFoundException
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.core.content.FileProvider
import com.example.one_fraud_vision.ui.ResultLinks
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** 交給系統其他 App 處理的動作。畫面只呼叫這裡,Intent 的細節集中在一處。 */
object SystemActions {
    private const val SHARE_CHOOSER_TITLE = "分享檢查結果"

    /** 撥打 165:只開撥號畫面並帶入號碼,不直接撥出。 */
    fun dial165Intent(): Intent = Intent(Intent.ACTION_DIAL, Uri.parse(ResultLinks.DIAL_URI))

    /** 向 165 檢舉:開 165 反詐騙官網。 */
    fun report165Intent(): Intent = Intent(Intent.ACTION_VIEW, Uri.parse(ResultLinks.REPORT_URL))

    /** 系統分享選單,內容是純文字。 */
    fun shareIntent(text: String): Intent {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        return Intent.createChooser(send, SHARE_CHOOSER_TITLE)
    }

    /** 啟動 [intent];沒有 App 能處理時顯示 [failMessage]。 */
    fun launch(context: Context, intent: Intent, failMessage: String) {
        try {
            context.startActivity(intent)
        } catch (e: ActivityNotFoundException) {
            Toast.makeText(context, failMessage, Toast.LENGTH_SHORT).show()
        }
    }

    /** 讀剪貼簿的文字;沒有文字回 null。 */
    fun clipboardText(context: Context): String? {
        val clip = clipboard(context).primaryClip ?: return null
        if (clip.itemCount == 0) return null
        return clip.getItemAt(0).coerceToText(context)?.toString()?.takeIf { it.isNotBlank() }
    }

    private fun clipboard(context: Context): ClipboardManager =
        context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    /** 建一個相機拍照用的暫存檔,回傳 (檔案, 給相機的 content Uri);失敗丟例外。 */
    fun newCameraTarget(context: Context): Pair<File, Uri> {
        val dir = File(context.cacheDir, "camera").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(dir, "$stamp.jpg")
        val uri = FileProvider.getUriForFile(context, context.packageName + ".fileprovider", file)
        return file to uri
    }

    /**
     * 即時相機掃 QR(Google code scanner,不需要相機權限)。掃到內容呼叫 [onResult];
     * 使用者取消不呼叫;掃描器無法使用(沒有 Google Play 服務等)呼叫 [onFailure]。
     */
    fun scanQr(context: Context, onResult: (String) -> Unit, onFailure: () -> Unit) {
        val options = GmsBarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .enableAutoZoom()
            .build()
        GmsBarcodeScanning.getClient(context, options).startScan()
            .addOnSuccessListener { barcode ->
                val raw = barcode.rawValue?.takeIf { it.isNotBlank() }
                if (raw != null) onResult(raw) else onFailure()
            }
            .addOnFailureListener { onFailure() }
    }
}
