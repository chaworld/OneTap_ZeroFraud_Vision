package com.example.one_fraud_vision.llm

import java.io.File

data class ModelSpec(
    val id: String,
    val displayName: String,
    val repo: String,
    val fileName: String,
    val sizeBytes: Long,
    val supportsVision: Boolean,
    val extraContext: Map<String, Any> = emptyMap(),
    val disableThinking: Boolean = false
)

/** 磁碟上的一個 .litertlm 檔。spec 為 null 代表使用者自行放入的自訂模型。 */
data class LocalModel(
    val id: String,
    val displayName: String,
    val file: File,
    val supportsVision: Boolean,
    val spec: ModelSpec?
) {
    val isCustom: Boolean get() = spec == null
}

object ModelCatalog {
    const val MODEL_EXTENSION = ".litertlm"
    const val TEMP_SUFFIX = ".download"
    private const val CUSTOM_ID_PREFIX = "custom:"

    val builtIn: List<ModelSpec> = listOf(
        ModelSpec(
            id = "gemma4-e2b",
            displayName = "Gemma 4 E2B",
            repo = "litert-community/gemma-4-E2B-it-litert-lm",
            fileName = "gemma-4-E2B-it.litertlm",
            sizeBytes = 2588147712L,
            supportsVision = true
        ),
        ModelSpec(
            id = "gemma4-e4b",
            displayName = "Gemma 4 E4B",
            repo = "litert-community/gemma-4-E4B-it-litert-lm",
            fileName = "gemma-4-E4B-it.litertlm",
            sizeBytes = 3659530240L,
            supportsVision = true
        ),
        ModelSpec(
            id = "qwen35-4b",
            displayName = "Qwen3.5 4B",
            repo = "litert-community/Qwen3.5-4B",
            fileName = "Qwen3.5-4B_mixed_int4.litertlm",
            sizeBytes = 2754070624L,
            supportsVision = false,
            // 未查證的嘗試:關閉思考模式。解析端本來就會剝掉 <think>,所以無效也無害。
            extraContext = mapOf("enable_thinking" to false),
            disableThinking = true
        )
    )

    fun findSpec(id: String?): ModelSpec? = builtIn.firstOrNull { it.id == id }

    fun downloadUrl(spec: ModelSpec): String =
        "https://huggingface.co/${spec.repo}/resolve/main/${spec.fileName}"

    /** 掃描資料夾內的 .litertlm;.download 暫存檔與其他副檔名一律忽略。 */
    fun scan(dir: File?): List<LocalModel> {
        if (dir == null || !dir.isDirectory) return emptyList()
        val files = dir.listFiles() ?: return emptyList()
        return files
            .filter { it.isFile && it.name.endsWith(MODEL_EXTENSION, ignoreCase = true) }
            .sortedBy { it.name }
            .map { file ->
                val spec = builtIn.firstOrNull { it.fileName == file.name }
                if (spec != null) {
                    LocalModel(spec.id, spec.displayName, file, spec.supportsVision, spec)
                } else {
                    LocalModel(
                        CUSTOM_ID_PREFIX + file.name,
                        file.name.dropLast(MODEL_EXTENSION.length),
                        file,
                        supportsVision = false,
                        spec = null
                    )
                }
            }
    }

    fun isComplete(file: File, spec: ModelSpec): Boolean =
        file.isFile && file.length() == spec.sizeBytes

    /** 內建模型必須大小吻合才算可用;自訂模型只要檔案存在。 */
    fun isUsable(model: LocalModel): Boolean =
        model.spec?.let { isComplete(model.file, it) } ?: model.file.isFile

    /** 已選的模型若可用就用它;否則只剩一個可用模型時自動選它;其餘回 null。 */
    fun pickModel(selectedId: String?, usable: List<LocalModel>): LocalModel? =
        usable.firstOrNull { it.id == selectedId } ?: usable.singleOrNull()
}
