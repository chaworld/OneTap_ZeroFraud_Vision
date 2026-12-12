package com.example.one_fraud_vision.llm

import android.content.Context

class LlmPrefs(context: Context) {
    private val sp = context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE)

    var selectedModelId: String?
        get() = sp.getString(KEY_SELECTED, null)
        set(value) {
            sp.edit().apply { if (value == null) remove(KEY_SELECTED) else putString(KEY_SELECTED, value) }.apply()
        }

    var backend: BackendChoice
        get() = BackendChoice.fromPref(sp.getString(KEY_BACKEND, null))
        set(value) {
            sp.edit().putString(KEY_BACKEND, value.prefValue).apply()
        }

    /** GPU 初始化哨兵:值為正在初始化的模型 id。必須同步寫入(commit),原生崩潰時才不會遺失。 */
    var gpuInitInProgress: String?
        get() = sp.getString(KEY_GPU_INIT, null)
        set(value) {
            sp.edit().apply { if (value == null) remove(KEY_GPU_INIT) else putString(KEY_GPU_INIT, value) }.commit()
        }

    var preloadOnStart: Boolean
        get() = sp.getBoolean(KEY_PRELOAD, true)
        set(value) {
            sp.edit().putBoolean(KEY_PRELOAD, value).apply()
        }

    fun downloadId(modelId: String): Long = sp.getLong(KEY_DOWNLOAD_ID + modelId, NO_DOWNLOAD)

    fun setDownloadId(modelId: String, id: Long) {
        sp.edit().putLong(KEY_DOWNLOAD_ID + modelId, id).apply()
    }

    fun clearDownloadId(modelId: String) {
        sp.edit().remove(KEY_DOWNLOAD_ID + modelId).apply()
    }

    fun downloadError(modelId: String): String? = sp.getString(KEY_DOWNLOAD_ERROR + modelId, null)

    fun setDownloadError(modelId: String, message: String?) {
        sp.edit().apply {
            if (message == null) remove(KEY_DOWNLOAD_ERROR + modelId) else putString(KEY_DOWNLOAD_ERROR + modelId, message)
        }.apply()
    }

    /** 回傳目前生效的模型;沒有選擇但恰好一個可用模型時自動選它並記下來。 */
    fun resolveSelected(usable: List<LocalModel>): LocalModel? {
        val picked = ModelCatalog.pickModel(selectedModelId, usable)
        if (picked != null && picked.id != selectedModelId) selectedModelId = picked.id
        return picked
    }

    companion object {
        const val NO_DOWNLOAD = -1L
        private const val FILE_NAME = "llm_prefs"
        private const val KEY_SELECTED = "selectedModelId"
        private const val KEY_BACKEND = "backend"
        private const val KEY_GPU_INIT = "gpu_init_in_progress"
        private const val KEY_PRELOAD = "preloadOnStart"
        private const val KEY_DOWNLOAD_ID = "downloadId_"
        private const val KEY_DOWNLOAD_ERROR = "downloadError_"
    }
}
