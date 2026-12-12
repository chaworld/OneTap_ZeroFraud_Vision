package com.example.one_fraud_vision.llm

import android.app.DownloadManager
import android.content.Context
import android.net.Uri
import android.os.StatFs
import com.example.one_fraud_vision.R
import java.io.File
import java.util.Locale

enum class DownloadPhase { NONE, QUEUED, RUNNING, FAILED }

data class DownloadProgress(val phase: DownloadPhase, val downloadedBytes: Long, val totalBytes: Long) {
    companion object {
        val NONE = DownloadProgress(DownloadPhase.NONE, 0L, 0L)
    }
}

/**
 * 以系統 DownloadManager 下載模型到 getExternalFilesDir("models")/<檔名>.download,
 * 完成後核對大小、相符才改成正式檔名。狀態全存在 LlmPrefs,所以 App 重啟後仍可收尾。
 */
class ModelDownloader(
    context: Context,
    private val prefs: LlmPrefs,
    private val onChanged: () -> Unit = {}
) {
    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager

    /** 開始下載;回傳 null 代表已排入下載,否則是給使用者看的錯誤訊息。 */
    fun start(spec: ModelSpec): String? {
        val dir = modelsDir(appContext) ?: return appContext.getString(R.string.dl_err_storage)
        if (!dir.isDirectory && !dir.mkdirs()) return appContext.getString(R.string.dl_err_storage)
        cancelInternal(spec)
        val needBytes = spec.sizeBytes + FREE_SPACE_MARGIN_BYTES
        val freeBytes = StatFs(dir.path).availableBytes
        if (freeBytes < needBytes) {
            return appContext.getString(R.string.dl_err_space, gb(needBytes), gb(freeBytes))
        }
        return try {
            val request = DownloadManager.Request(Uri.parse(ModelCatalog.downloadUrl(spec)))
                .setTitle(spec.displayName)
                .setDescription(appContext.getString(R.string.dl_notification_desc))
                .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                .setAllowedOverMetered(true)
                .setAllowedOverRoaming(true)
                .setDestinationInExternalFilesDir(appContext, MODELS_DIR_NAME, spec.fileName + ModelCatalog.TEMP_SUFFIX)
            prefs.setDownloadError(spec.id, null)
            prefs.setDownloadId(spec.id, manager.enqueue(request))
            null
        } catch (e: Exception) {
            appContext.getString(R.string.dl_err_enqueue, e.message ?: e.javaClass.simpleName)
        }
    }

    fun progress(spec: ModelSpec): DownloadProgress {
        val id = prefs.downloadId(spec.id)
        if (id == LlmPrefs.NO_DOWNLOAD) return DownloadProgress.NONE
        return queryRow(id)?.let { row ->
            when (row.status) {
                DownloadManager.STATUS_PENDING -> DownloadProgress(DownloadPhase.QUEUED, row.downloaded, row.total)
                DownloadManager.STATUS_FAILED -> DownloadProgress(DownloadPhase.FAILED, row.downloaded, row.total)
                else -> DownloadProgress(DownloadPhase.RUNNING, row.downloaded, row.total)
            }
        } ?: DownloadProgress.NONE
    }

    /**
     * 處理已完成但尚未改名的下載(App 啟動、設定頁輪詢時呼叫)。
     * 有任何模型檔變動就呼叫 onChanged 並回傳 true。
     */
    fun finalizeCompleted(): Boolean {
        var changed = false
        for (spec in ModelCatalog.builtIn) {
            val id = prefs.downloadId(spec.id)
            if (id == LlmPrefs.NO_DOWNLOAD) continue
            val row = queryRow(id)
            when {
                row == null -> {
                    prefs.clearDownloadId(spec.id)
                    changed = true
                }
                row.status == DownloadManager.STATUS_SUCCESSFUL -> {
                    finishSuccess(spec, id)
                    changed = true
                }
                row.status == DownloadManager.STATUS_FAILED -> {
                    manager.remove(id)
                    tempFile(spec)?.delete()
                    prefs.clearDownloadId(spec.id)
                    prefs.setDownloadError(spec.id, appContext.getString(R.string.dl_err_failed, row.reason))
                    changed = true
                }
            }
        }
        if (changed) onChanged()
        return changed
    }

    fun cancel(spec: ModelSpec) {
        cancelInternal(spec)
        onChanged()
    }

    /** 刪除模型檔(含進行中的下載與暫存檔)。 */
    fun delete(model: LocalModel) {
        model.spec?.let { cancelInternal(it) }
        model.file.delete()
        onChanged()
    }

    private fun finishSuccess(spec: ModelSpec, downloadId: Long) {
        val temp = tempFile(spec)
        val target = finalFile(spec)
        if (temp != null && target != null && ModelCatalog.isComplete(temp, spec)) {
            target.delete()
            if (temp.renameTo(target)) {
                prefs.setDownloadError(spec.id, null)
            } else {
                temp.delete()
                prefs.setDownloadError(spec.id, appContext.getString(R.string.dl_err_rename))
            }
        } else {
            val actual = temp?.takeIf { it.isFile }?.length() ?: 0L
            temp?.delete()
            prefs.setDownloadError(spec.id, appContext.getString(R.string.dl_err_size_mismatch, actual, spec.sizeBytes))
        }
        manager.remove(downloadId)
        prefs.clearDownloadId(spec.id)
    }

    private fun cancelInternal(spec: ModelSpec) {
        val id = prefs.downloadId(spec.id)
        if (id != LlmPrefs.NO_DOWNLOAD) manager.remove(id)
        prefs.clearDownloadId(spec.id)
        prefs.setDownloadError(spec.id, null)
        tempFile(spec)?.delete()
    }

    private fun tempFile(spec: ModelSpec): File? =
        modelsDir(appContext)?.let { File(it, spec.fileName + ModelCatalog.TEMP_SUFFIX) }

    private fun finalFile(spec: ModelSpec): File? =
        modelsDir(appContext)?.let { File(it, spec.fileName) }

    private class Row(val status: Int, val reason: Int, val downloaded: Long, val total: Long)

    private fun queryRow(id: Long): Row? {
        manager.query(DownloadManager.Query().setFilterById(id)).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return Row(
                status = cursor.getInt(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS)),
                reason = cursor.getInt(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON)),
                downloaded = cursor.getLong(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR)),
                total = cursor.getLong(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_TOTAL_SIZE_BYTES))
            )
        }
    }

    private fun gb(bytes: Long): String = String.format(Locale.US, "%.2f", bytes / BYTES_PER_GB)

    companion object {
        const val MODELS_DIR_NAME = "models"
        const val FREE_SPACE_MARGIN_BYTES = 200L * 1024 * 1024
        const val BYTES_PER_GB = 1024.0 * 1024.0 * 1024.0

        fun modelsDir(context: Context): File? = context.getExternalFilesDir(MODELS_DIR_NAME)
    }
}
