package com.example.one_fraud_vision.ui

import android.content.Context
import android.net.Uri
import com.example.one_fraud_vision.pipeline.MAX_ANALYSIS_IMAGES
import java.io.File
import java.util.UUID

/** 把外部 Uri(權限會過期)複製成 App 私有 cacheDir/shared/<uuid>.jpg。須在背景執行緒呼叫。 */
object ImageImport {
    const val MAX_IMAGES = MAX_ANALYSIS_IMAGES
    private const val SHARED_DIR = "shared"
    private const val MAX_AGE_MS = 24L * 60 * 60 * 1000

    fun copyAll(context: Context, uris: List<Uri>): List<String> {
        val dir = File(context.cacheDir, SHARED_DIR)
        dir.mkdirs()
        deleteOld(dir)
        val result = ArrayList<String>()
        for (uri in uris) {
            if (result.size >= MAX_IMAGES) break
            val target = File(dir, UUID.randomUUID().toString() + ".jpg")
            try {
                val input = context.contentResolver.openInputStream(uri) ?: continue
                input.use { src -> target.outputStream().use { dst -> src.copyTo(dst) } }
                if (target.length() > 0) result.add(target.absolutePath) else target.delete()
            } catch (e: Exception) {
                target.delete()
            }
        }
        return result
    }

    private fun deleteOld(dir: File) {
        val cutoff = System.currentTimeMillis() - MAX_AGE_MS
        dir.listFiles()?.forEach { if (it.isFile && it.lastModified() < cutoff) it.delete() }
    }
}
