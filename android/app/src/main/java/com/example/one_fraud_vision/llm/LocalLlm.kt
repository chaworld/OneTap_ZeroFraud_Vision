package com.example.one_fraud_vision.llm

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

sealed interface LlmState {
    data object NoModel : LlmState                      // 沒有已下載/已選的模型
    data object Idle : LlmState                         // 有模型、尚未載入
    data class Loading(val modelId: String) : LlmState
    data class Ready(
        val modelId: String, val displayName: String,
        val supportsVision: Boolean, val backend: String,
        val loadMillis: Long, val warmupMillis: Long
    ) : LlmState
    data class Error(val modelId: String?, val message: String) : LlmState
}

interface LocalLlm {
    val state: StateFlow<LlmState>
    /** 非阻塞:Idle 時開始載入;Loading/Ready 時不動作 */
    fun preload()
    /** Idle 時觸發載入並等待;回 true = Ready。逾時或 Error 回 false */
    suspend fun awaitReady(timeoutMs: Long): Boolean
    /** 每次呼叫用全新 Conversation;未 Ready 拋 IllegalStateException;images 非空但不支援 vision 拋 UnsupportedOperationException */
    suspend fun generate(systemPrompt: String, userText: String, images: List<ByteArray> = emptyList()): String
    /** 設定(模型或後端)變更或下載完成後呼叫:關閉現有引擎;依新設定重算 state(無可用模型→NoModel;有→Idle),若之前是 Ready/Loading 或預載開關開啟則立刻重新載入 */
    fun reload()
}

/** W1 提供的佔位實作:state 恆為 NoModel,awaitReady 回 false,generate 拋 IllegalStateException */
class UnavailableLlm : LocalLlm {
    override val state: StateFlow<LlmState> = MutableStateFlow<LlmState>(LlmState.NoModel)

    override fun preload() {}

    override fun reload() {}

    override suspend fun awaitReady(timeoutMs: Long): Boolean = false

    override suspend fun generate(systemPrompt: String, userText: String, images: List<ByteArray>): String {
        throw IllegalStateException("尚未載入地端模型")
    }
}
