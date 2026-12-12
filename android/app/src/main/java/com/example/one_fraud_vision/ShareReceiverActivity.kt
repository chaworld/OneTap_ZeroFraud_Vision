package com.example.one_fraud_vision

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.core.content.IntentCompat
import androidx.lifecycle.lifecycleScope
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.ui.ImageImport
import com.example.one_fraud_vision.ui.ShareExtras
import com.example.one_fraud_vision.ui.ShareText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** 接收其他 App 的分享(文字/圖片/多張圖片),把圖片複製進私有目錄後交給 MainActivity。 */
class ShareReceiverActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val incoming = intent
        val text = ShareText.compose(
            incoming.getStringExtra(Intent.EXTRA_SUBJECT),
            incoming.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
        )
        val uris = readUris(incoming)

        lifecycleScope.launch {
            val paths = if (uris.isEmpty()) emptyList()
            else withContext(Dispatchers.IO) { ImageImport.copyAll(applicationContext, uris) }

            if (text == null && paths.isEmpty()) {
                Toast.makeText(applicationContext, R.string.share_nothing, Toast.LENGTH_SHORT).show()
                finish()
                return@launch
            }
            val source = if (paths.isNotEmpty()) InputSource.SHARE_IMAGE else InputSource.SHARE_TEXT
            val main = Intent(this@ShareReceiverActivity, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                if (text != null) putExtra(ShareExtras.TEXT, text)
                putStringArrayListExtra(ShareExtras.IMAGES, ArrayList(paths))
                putExtra(ShareExtras.SOURCE, source.name)
            }
            startActivity(main)
            finish()
        }
    }

    private fun readUris(incoming: Intent): List<Uri> {
        val result = ArrayList<Uri>()
        when (incoming.action) {
            Intent.ACTION_SEND ->
                IntentCompat.getParcelableExtra(incoming, Intent.EXTRA_STREAM, Uri::class.java)?.let { result.add(it) }
            Intent.ACTION_SEND_MULTIPLE ->
                IntentCompat.getParcelableArrayListExtra(incoming, Intent.EXTRA_STREAM, Uri::class.java)
                    ?.let { result.addAll(it) }
        }
        return result.take(ImageImport.MAX_IMAGES)
    }
}
