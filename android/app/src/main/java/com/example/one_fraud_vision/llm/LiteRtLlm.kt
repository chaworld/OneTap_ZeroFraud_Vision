package com.example.one_fraud_vision.llm

import android.content.Context
import com.google.ai.edge.litertlm.Backend
import com.google.ai.edge.litertlm.Content
import com.google.ai.edge.litertlm.Contents
import com.google.ai.edge.litertlm.ConversationConfig
import com.google.ai.edge.litertlm.Engine
import com.google.ai.edge.litertlm.EngineConfig
import com.google.ai.edge.litertlm.ExperimentalApi
import com.google.ai.edge.litertlm.Message
import com.google.ai.edge.litertlm.SamplerConfig
import com.google.ai.edge.litertlm.ThinkingConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.Executors

/**
 * LiteRT-LM 實作。Engine 活在整個 process 內(熱啟動):generate 結束只關 Conversation,
 * 只有 reload() 才會關 Engine。所有引擎操作都在單一執行緒 dispatcher 上,並以 Mutex 串行化。
 */
@OptIn(ExperimentalApi::class)
class LiteRtLlm(
    context: Context,
    private val prefs: LlmPrefs,
    private val scope: CoroutineScope
) : LocalLlm {

    private val appContext = context.applicationContext
    private val dispatcher = Executors.newSingleThreadExecutor { r -> Thread(r, "litertlm-engine") }.asCoroutineDispatcher()
    private val mutex = Mutex()
    private val lock = Any()

    private val _state = MutableStateFlow<LlmState>(LlmState.NoModel)
    override val state: StateFlow<LlmState> = _state.asStateFlow()

    // generation 由 lock 保護;engine / loadedModel / extrasEnabled 只在持有 mutex 時存取。
    private var generation = 0
    private var engine: Engine? = null
    private var loadedModel: LocalModel? = null
    private var extrasEnabled = true

    init {
        _state.value = if (resolveModel() == null) LlmState.NoModel else LlmState.Idle
    }

    override fun preload() {
        beginLoad()
    }

    override suspend fun awaitReady(timeoutMs: Long): Boolean {
        beginLoad()
        val finalState = withTimeoutOrNull(timeoutMs) {
            state.first { it is LlmState.Ready || it is LlmState.Error || it is LlmState.NoModel }
        }
        return finalState is LlmState.Ready
    }

    override fun reload() {
        val wasActive = _state.value.let { it is LlmState.Ready || it is LlmState.Loading || it is LlmState.Error }
        synchronized(lock) { generation++ }
        scope.launch(dispatcher) {
            mutex.withLock {
                releaseEngineLocked()
                _state.value = if (resolveModel() == null) LlmState.NoModel else LlmState.Idle
            }
            if (wasActive || prefs.preloadOnStart) beginLoad()
        }
    }

    override suspend fun generate(systemPrompt: String, userText: String, images: List<ByteArray>): String {
        val snapshot = _state.value
        if (snapshot !is LlmState.Ready) throw IllegalStateException("地端模型尚未就緒")
        if (images.isNotEmpty() && !snapshot.supportsVision) {
            throw UnsupportedOperationException("目前模型(${snapshot.displayName})不支援圖片輸入")
        }
        return mutex.withLock {
            val readyEngine = engine
            val model = loadedModel
            if (readyEngine == null || model == null || _state.value !is LlmState.Ready) {
                throw IllegalStateException("地端模型尚未就緒")
            }
            withContext(dispatcher) { runGeneration(readyEngine, model, systemPrompt, userText, images) }
        }
    }

    /** Idle 時把狀態切到 Loading 並在引擎執行緒上開始載入。回傳是否真的開始。 */
    private fun beginLoad(): Boolean {
        val job: Pair<LocalModel, Int> = synchronized(lock) {
            if (_state.value !is LlmState.Idle) return@synchronized null
            val model = resolveModel()
            if (model == null) {
                _state.value = LlmState.NoModel
                return@synchronized null
            }
            _state.value = LlmState.Loading(model.id)
            model to generation
        } ?: return false
        scope.launch(dispatcher) { load(job.first, job.second) }
        return true
    }

    private suspend fun load(model: LocalModel, gen: Int) {
        mutex.withLock {
            // 排隊期間 reload() 又被呼叫過:這次載入作廢,交給 reload 之後的那一輪。
            if (synchronized(lock) { gen != generation }) return
            releaseEngineLocked()
            val sentinel = prefs.gpuInitInProgress
            if (sentinel != null) prefs.gpuInitInProgress = null
            val decision = decideBackend(
                preferred = prefs.backend,
                openClAvailable = hasOpenClLibrary { java.io.File(it).exists() },
                gpuCrashSentinelPresent = sentinel == model.id
            )
            if (decision.persistCpu) prefs.backend = BackendChoice.CPU
            var choice = decision.backend
            var fellBack = false
            while (true) {
                try {
                    _state.value = openEngine(model, choice, fellBack, decision.label)
                    return
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    val next = nextBackendAfterFailure(choice)
                    if (next == null) {
                        _state.value = LlmState.Error(model.id, describeFailure(t, choice, fellBack))
                        return
                    }
                    choice = next
                    fellBack = true
                }
            }
        }
    }

    private fun openEngine(model: LocalModel, choice: BackendChoice, fellBack: Boolean, baseLabel: String): LlmState.Ready {
        val vision = model.supportsVision
        val config = EngineConfig(
            modelPath = model.file.absolutePath,
            backend = toBackend(choice),
            visionBackend = if (vision) toBackend(choice) else null,
            maxNumTokens = MAX_NUM_TOKENS,
            maxNumImages = if (vision) 1 else null,
            // GPU 編譯快取放這裡,冷啟動時重用。
            cacheDir = appContext.cacheDir.absolutePath
        )
        // GPU 原生崩潰(SIGSEGV)Kotlin 接不住:先同步寫哨兵,成功或丟 Kotlin 例外後才清除。
        // 若 process 在中途被殺,下次 load 會看到哨兵並改用 CPU。
        if (choice == BackendChoice.GPU) prefs.gpuInitInProgress = model.id
        try {
            val newEngine = Engine(config)
            try {
                val loadStart = System.nanoTime()
                newEngine.initialize()
                val loadMillis = (System.nanoTime() - loadStart) / NANOS_PER_MILLI
                val warmStart = System.nanoTime()
                warmup(newEngine, model)
                val warmupMillis = (System.nanoTime() - warmStart) / NANOS_PER_MILLI
                engine = newEngine
                loadedModel = model
                return LlmState.Ready(
                    modelId = model.id,
                    displayName = model.displayName,
                    supportsVision = vision,
                    backend = if (fellBack) backendLabel(choice, true) else baseLabel,
                    loadMillis = loadMillis,
                    warmupMillis = warmupMillis
                )
            } catch (t: Throwable) {
                runCatching { newEngine.close() }
                throw t
            }
        } finally {
            if (choice == BackendChoice.GPU) prefs.gpuInitInProgress = null
        }
    }

    /** 暖機:先用完整設定(取樣參數 + extraContext);若設定本身被拒絕就改用最簡設定並記住。 */
    private fun warmup(target: Engine, model: LocalModel) {
        extrasEnabled = true
        try {
            runWarmup(target, model, useExtras = true)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            runWarmup(target, model, useExtras = false)
            extrasEnabled = false
        }
    }

    private fun runWarmup(target: Engine, model: LocalModel, useExtras: Boolean) {
        val conversation = target.createConversation(conversationConfig(model, WARMUP_SYSTEM, useExtras))
        try {
            conversation.sendMessage(WARMUP_PROMPT)
        } finally {
            runCatching { conversation.close() }
        }
    }

    private suspend fun runGeneration(
        target: Engine,
        model: LocalModel,
        systemPrompt: String,
        userText: String,
        images: List<ByteArray>
    ): String {
        val parts = ArrayList<Content>(images.size + 1)
        images.forEach { parts.add(Content.ImageBytes(it)) }
        parts.add(Content.Text(userText))
        val conversation = target.createConversation(conversationConfig(model, systemPrompt, extrasEnabled))
        val answer = StringBuilder()
        try {
            conversation.sendMessageAsync(Contents.of(parts)).collect { answer.append(it.textContent()) }
        } catch (e: CancellationException) {
            runCatching { conversation.cancelProcess() }
            throw e
        } finally {
            runCatching { conversation.close() }
        }
        return answer.toString()
    }

    private fun conversationConfig(model: LocalModel, systemPrompt: String, useExtras: Boolean): ConversationConfig {
        if (!useExtras) return ConversationConfig(systemInstruction = Contents.of(systemPrompt))
        val base = ConversationConfig(
            systemInstruction = Contents.of(systemPrompt),
            samplerConfig = SamplerConfig(topK = 40, topP = 0.95, temperature = 0.2, seed = 42),
            extraContext = model.spec?.extraContext ?: emptyMap(),
            maxOutputToken = MAX_OUTPUT_TOKENS
        )
        return if (model.spec?.disableThinking == true) {
            base.copy(thinkingConfig = ThinkingConfig(enableThinking = false))
        } else {
            base
        }
    }

    private fun toBackend(choice: BackendChoice): Backend = when (choice) {
        BackendChoice.GPU -> Backend.GPU()
        BackendChoice.CPU -> Backend.CPU()
    }

    private fun releaseEngineLocked() {
        runCatching { engine?.close() }
        engine = null
        loadedModel = null
    }

    /** 目前設定下該載入的模型;沒有可用模型回 null。 */
    private fun resolveModel(): LocalModel? {
        val models = ModelCatalog.scan(ModelDownloader.modelsDir(appContext))
        return prefs.resolveSelected(models.filter { ModelCatalog.isUsable(it) })
    }

    private fun describeFailure(t: Throwable, choice: BackendChoice, fellBack: Boolean): String {
        val detail = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
        return if (fellBack) "GPU 與 CPU 皆載入失敗:$detail" else "${choice.prefValue} 載入失敗:$detail"
    }

    private fun Message.textContent(): String =
        contents.contents.filterIsInstance<Content.Text>().joinToString(separator = "") { it.text }

    private companion object {
        const val MAX_NUM_TOKENS = 4096
        const val MAX_OUTPUT_TOKENS = 1024
        const val NANOS_PER_MILLI = 1_000_000L
        const val WARMUP_SYSTEM = "你是簡短回答的助理。"
        const val WARMUP_PROMPT = "請只回覆:OK"
    }
}
