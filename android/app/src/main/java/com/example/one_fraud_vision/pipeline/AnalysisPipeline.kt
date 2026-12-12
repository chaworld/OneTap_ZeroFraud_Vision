package com.example.one_fraud_vision.pipeline

import com.example.one_fraud_vision.cloud.CloudAnalyzer
import com.example.one_fraud_vision.cloud.CloudReport
import com.example.one_fraud_vision.cloud.CloudResult
import com.example.one_fraud_vision.cloud.EscalationContext
import com.example.one_fraud_vision.cloud.EscalationTrigger
import com.example.one_fraud_vision.cloud.NoCloudAnalyzer
import com.example.one_fraud_vision.cloud.RuleHit
import com.example.one_fraud_vision.core.BlacklistHit
import com.example.one_fraud_vision.core.FinalVerdict
import com.example.one_fraud_vision.core.ImpersonationDetector
import com.example.one_fraud_vision.core.ImpersonationFinding
import com.example.one_fraud_vision.core.InjectionDetector
import com.example.one_fraud_vision.core.InjectionFinding
import com.example.one_fraud_vision.core.InputSource
import com.example.one_fraud_vision.core.LlmOutputParser
import com.example.one_fraud_vision.core.LlmVerdict
import com.example.one_fraud_vision.core.LocalEvidence
import com.example.one_fraud_vision.core.LookalikeDomain
import com.example.one_fraud_vision.core.PiiMasker
import com.example.one_fraud_vision.core.PromptContext
import com.example.one_fraud_vision.core.QrPayload
import com.example.one_fraud_vision.core.RiskAggregator
import com.example.one_fraud_vision.core.RiskLevel
import com.example.one_fraud_vision.core.RulePrompt
import com.example.one_fraud_vision.core.ScamPatternMatcher
import com.example.one_fraud_vision.core.ScamRuleSeverity
import com.example.one_fraud_vision.core.TextSufficiency
import com.example.one_fraud_vision.core.UrlExtractor
import com.example.one_fraud_vision.core.UrlQueryRedactor
import com.example.one_fraud_vision.logging.AnalysisLogger
import com.example.one_fraud_vision.logging.NoOpAnalysisLogger
import com.example.one_fraud_vision.llm.LlmState
import com.example.one_fraud_vision.llm.LocalLlm
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Base64

enum class Stage(val label: String) {
    READING_IMAGE("讀取圖片文字"),
    IMAGE_UNDERSTANDING("模型理解圖片"),
    MASKING("遮蔽個資"),
    BLACKLIST("比對 165 黑名單"),
    INJECTION("檢查提示注入"),
    WAITING_MODEL("等待模型就緒"),
    JUDGING("模型依規則判斷"),
    CLOUD("雲端判讀中"),
    DONE("完成")
}

data class AnalysisInput(val text: String?, val imagePaths: List<String>, val source: InputSource)

data class AnalysisOutcome(
    val verdict: FinalVerdict,
    val maskedText: String,
    val urls: List<String>,
    val blacklistHits: List<BlacklistHit>,
    val injection: InjectionFinding,
    val usedImageUnderstanding: Boolean,
    val modelName: String?,
    val notes: List<String>,
    val timingsMs: Map<String, Long>,
    val llmRaw: String?,
    val source: InputSource,
    val imagePaths: List<String>,
    /** 非 null = 這次把遮蔽後文字送了雲端(成功或失敗皆是),值是上雲原因。 */
    val escalation: EscalationTrigger? = null,
    /** 送雲端用的請求內容:有上雲時是實際送出的請求;可再確認的地端結案報告是可重送的請求;其餘為 null。 */
    val cloudContext: EscalationContext? = null,
    /**
     * true = 可以請雲端再確認([AnalysisPipeline.recheck]):high 話術規則在手機端攔截結案的報告(對齊 iOS retryContext),
     * 以及強注入在手機端結案的報告。
     */
    val canRecheck: Boolean = false,
    /** 雲端成功回應時的 report.id(回報誤判用);沒有上雲或雲端失敗時為 null。 */
    val cloudReportId: String? = null,
    /** false = 不存歷史(圖中沒有文字又無法先模糊人臉,對齊 iOS historyKey 為 nil)。 */
    val saveToHistory: Boolean = true,
    /** [AnalysisPipeline.recheck] 失敗時的白話原因(原結果不變);其餘為 null。 */
    val recheckFailure: String? = null,
    val impersonation: ImpersonationFinding = ImpersonationFinding.NONE,
    /** OCR 低信心閘門是否成立(再確認時沿用:安全改判無法判定)。 */
    val lowOcrConfidence: Boolean = false
)

/** OCR 結果。[meanConfidence] 是整張圖的平均辨識信心(0..1);引擎沒給或算不出來時為 null(null = 不觸發低信心閘門)。 */
data class OcrResult(val text: String, val meanConfidence: Float?)

interface OcrEngine {
    suspend fun recognize(imagePath: String): String

    /** 附辨識信心的版本。沒有信心值的引擎(含測試假物件)用預設實作:信心為 null。 */
    suspend fun recognizeDetailed(imagePath: String): OcrResult =
        OcrResult(text = recognize(imagePath), meanConfidence = null)
}

/**
 * OCR 平均信心低於這個值,且文字全來自圖片時,最終結果若為「低」改判「無法判定」。
 * 初值,待資料校準。
 */
const val OCR_LOW_CONFIDENCE = 0.5f

object OcrConfidence {
    /**
     * 以行文字長度加權的平均信心。輸入是 (行文字, 信心值);null、NaN、無限大、≤0 的信心值整筆忽略,
     * 沒有任何有效值(或有效行的文字都是空的)時回 null。
     */
    fun weightedMean(lines: List<Pair<String, Float?>>): Float? {
        var weighted = 0.0
        var total = 0L
        for ((text, confidence) in lines) {
            if (confidence == null || !confidence.isFinite() || confidence <= 0f) continue
            weighted += confidence.toDouble() * text.length
            total += text.length
        }
        return if (total == 0L) null else (weighted / total).toFloat()
    }
}

class AnalysisPipeline(
    private val ocr: OcrEngine,
    private val qr: QrDecoder,
    private val images: ImageBytesProvider,
    private val llm: LocalLlm,
    private val blacklist: BlacklistLookup,
    private val readyTimeoutMs: Long = 60_000,
    private val generateTimeoutMs: Long = 120_000,
    private val cloud: CloudAnalyzer = NoCloudAnalyzer,
    private val logger: AnalysisLogger = NoOpAnalysisLogger,
    /** 上雲請求帶的 App 版本(由建構處注入,管線本身不依賴 BuildConfig,才能在 JVM 測試)。 */
    private val appVersion: String? = null,
    /**
     * 圖中讀不到文字時送圖上雲前的人臉處理。null = 不支援送圖(圖片讀不出文字時照舊在手機端判無法判定);
     * 非 null 但回傳 null = 無法安全處理圖片,不上雲、手機端結案且不存歷史。
     */
    private val faceRedactor: FaceRedaction? = null,
    /** [recheck] 成功後存新結果用;null = 不存。[run] 不使用(由呼叫端決定要不要存)。 */
    private val history: HistoryWriter? = null,
    /** false = 「不呼叫雲端」模式(Debug 跑分用):需要上雲時一律當作雲端失敗,不送任何請求。 */
    private val cloudEnabled: Boolean = true
) {
    suspend fun run(
        input: AnalysisInput,
        /** 給使用者看的進度文字(例如送圖上雲前已模糊幾張人臉);[Stage] 之外的補充。 */
        onProgress: (String) -> Unit = {},
        onStage: (Stage) -> Unit = {}
    ): AnalysisOutcome {
        val hasImages = input.imagePaths.isNotEmpty()
        require(hasImages || !input.text.isNullOrBlank()) { "沒有可分析的文字或圖片" }

        val notes = ArrayList<String>()
        val timings = LinkedHashMap<String, Long>()
        var modelName: String? = null

        suspend fun <T> timed(stage: Stage, block: suspend () -> T): T {
            onStage(stage)
            logger.log("階段開始:${stage.label}")
            val start = System.nanoTime()
            try {
                return block()
            } finally {
                val ms = (System.nanoTime() - start) / NANOS_PER_MILLI
                timings[stage.label] = ms
                logger.log("階段結束:${stage.label} 耗時 $ms ms")
            }
        }

        val imagePaths = input.imagePaths.take(MAX_ANALYSIS_IMAGES)
        logger.log("分析開始 來源=${input.source.name} 有文字=${!input.text.isNullOrBlank()} 圖片數=${input.imagePaths.size}")
        if (input.imagePaths.size > MAX_ANALYSIS_IMAGES) {
            notes.add("最多分析 $MAX_ANALYSIS_IMAGES 張圖片,其餘 ${input.imagePaths.size - MAX_ANALYSIS_IMAGES} 張未分析")
        }
        var qrFound = false
        var paymentQr = false
        val qrTexts = ArrayList<String>()
        val ocrSamples = ArrayList<Pair<String, Float?>>()

        // a/b. 讀圖:每張圖的 QR(依類型處理)與 OCR 以換行合併成一段,各張之間用分隔線
        val sections = ArrayList<String>()
        if (hasImages) {
            timed(Stage.READING_IMAGE) {
                for (path in imagePaths) {
                    val imageParts = ArrayList<String>()
                    try {
                        for (raw in qr.decode(path).filter { it.isNotBlank() }) {
                            // 只有網址與裸網域走網址檢查;其他類型(Wi-Fi 先遮密碼)當文字分析
                            val payload = QrPayload.classify(raw)
                            qrFound = true
                            if (payload.isPayment) paymentQr = true
                            val text = if (payload.usesUrlCheck) payload.raw else payload.analysisText
                            imageParts.add(text)
                            qrTexts.add(text)
                            logger.log("QR 類型=${payload.kind}")
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        notes.add("QR 解碼失敗:${describe(e)}")
                        logger.log("QR 解碼失敗", e)
                    }
                    try {
                        val ocrResult = ocr.recognizeDetailed(path)
                        if (ocrResult.text.isNotBlank()) {
                            imageParts.add(ocrResult.text)
                            ocrSamples.add(ocrResult.text to ocrResult.meanConfidence)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        notes.add("文字辨識失敗:${describe(e)}")
                        logger.log("文字辨識失敗", e)
                    }
                    imageParts.joinToString("\n").trim().takeIf { it.isNotEmpty() }?.let { sections.add(it) }
                }
            }
        }
        val parts = ArrayList<String>()
        input.text?.takeIf { it.isNotBlank() }?.let { parts.add(it) }
        if (sections.isNotEmpty()) parts.add(sections.joinToString(IMAGE_TEXT_SEPARATOR))
        var combined = parts.joinToString("\n")
        logger.log("輸入/OCR/QR 合併後字數=${combined.length}(未遮蔽原文不進 log)")
        var urls = UrlExtractor.extract(combined)

        // c. 文字不足時才讓模型看圖(會碰原圖的步驟)。引擎一次只收 1 張圖,所以逐張轉寫後以分隔線合併。
        var usedImageUnderstanding = false
        var visionFailed = false
        if (hasImages && !TextSufficiency.isJudgeable(combined, urls)) {
            val state = llm.state.value
            if (state is LlmState.Ready && state.supportsVision) {
                val description = timed(Stage.IMAGE_UNDERSTANDING) { transcribeAll(imagePaths, notes) }
                if (description.isNotBlank()) {
                    combined = if (combined.isEmpty()) description else combined + "\n" + description
                    urls = UrlExtractor.extract(combined)
                    usedImageUnderstanding = true
                    modelName = state.displayName
                }
            } else if (state is LlmState.Ready) {
                notes.add("目前模型不支援圖片理解,僅使用 OCR 結果")
            } else {
                notes.add("模型未就緒,未做圖片理解")
            }
            visionFailed = !usedImageUnderstanding
        }
        // 每一張圖都讀不到任何文字(也沒有使用者輸入的文字)
        val ocrWasEmpty = hasImages && input.text.isNullOrBlank() && combined.isBlank()

        // d~f. 遮蔽、黑名單、注入偵測
        val masked = timed(Stage.MASKING) { PiiMasker.mask(combined) }
        logger.log("遮蔽後文字(${masked.maskedText.length} 字)全文:${masked.maskedText}")
        val matches = timed(Stage.BLACKLIST) { blacklist.matchSourced(urls) }
        val hits = matches.map { it.hit }
        logger.log(
            "黑名單命中 ${hits.size} 筆:" +
                matches.joinToString { "${UrlQueryRedactor.redactedUrl(it.hit.url)}→${it.hit.matchedEntry}(${it.origin})" }
        )
        val injection = timed(Stage.INJECTION) { InjectionDetector.detect(combined) }
        // matched 是原文片段,先過遮蔽再進 log
        val maskedSnippets = injection.matched.map { PiiMasker.mask(it).maskedText }
        logger.log("注入偵測 detected=${injection.detected} strong=${injection.strong} 命中pattern=$maskedSnippets")
        // 冒名帳務通知檢查用未遮蔽的 combined(要看得到寄件網域);log 只記命中的關鍵字與網域,不記原文
        val impersonation = ImpersonationDetector.detect(combined, urls)
        logger.log(
            "冒名檢查 detected=${impersonation.detected} 機構=${impersonation.brands} 帳務=${impersonation.billing} " +
                "連結線索=${impersonation.linkCues.filter { it !in urls }} 免費信箱=${impersonation.freeMailDomains}"
        )
        // 仿冒網域只看 host,log 只記 host 與種類
        val lookalike = LookalikeDomain.check(urls)
        val lookalikeReasons = lookalike.hits.take(MAX_LOOKALIKE_REASONS).map { it.summary }
        logger.log("仿冒網域 ${lookalike.hits.size} 筆 嚴重度=${lookalike.severity ?: "-"} ${lookalike.hits.map { "${it.kind}:${it.host}" }}")
        // 話術規則比對遮蔽後的文字(對齊 iOS matchScamPatterns(masked));log 只記規則 id 與嚴重度,不記命中片段
        val scamHits = ScamPatternMatcher.match(masked.maskedText)
        val scamHighHits = scamHits.filter { it.severity == ScamRuleSeverity.HIGH }
        val scamPatternReasons = scamHits.map { RiskAggregator.scamPatternReason(it) }.distinct()
        logger.log("話術規則 ${scamHits.size} 筆 ${scamHits.map { "${it.ruleId}/${it.severity.wire}" }}")

        // 地端證據標記:只放固定 id,不含使用者原文;上雲時當作 ruleHits 提示,也隨結果保存
        val evidence = ArrayList<LocalEvidence>()
        if (hits.isNotEmpty()) evidence.add(LocalEvidence.BLACKLIST_HIT)
        if (injection.strong) evidence.add(LocalEvidence.INJECTION_STRONG)
        else if (injection.detected) evidence.add(LocalEvidence.INJECTION_WEAK)
        if (impersonation.detected) evidence.add(LocalEvidence.IMPERSONATION_HIT)
        if (lookalike.hits.isNotEmpty()) evidence.add(LocalEvidence.LOOKALIKE_DOMAIN)
        scamHits.forEach { evidence.add(it.toEvidence()) }
        if (qrTexts.any { UrlExtractor.extract(it).isNotEmpty() }) evidence.add(LocalEvidence.QR_URL)
        if (visionFailed) evidence.add(LocalEvidence.VISION_FAILED)
        // OCR 低信心:有圖片、沒有使用者輸入的文字(文字只能來自圖片)、平均信心低於門檻
        val ocrMean = OcrConfidence.weightedMean(ocrSamples)
        val lowOcrConfidence = hasImages && input.text.isNullOrBlank() && ocrMean != null && ocrMean < OCR_LOW_CONFIDENCE
        if (lowOcrConfidence) {
            evidence.add(LocalEvidence.OCR_LOW_CONFIDENCE)
            logger.log("OCR 平均信心 $ocrMean 低於 $OCR_LOW_CONFIDENCE,最終為低時改判無法判定")
        }

        val maskedUrls = UrlExtractor.extract(masked.maskedText)
        fun makeContext(verdict: LlmVerdict?, image: RedactedImage?): EscalationContext = EscalationContext(
            inputKind = inputKind(hasImages, qrFound, input.text, maskedUrls),
            maskedText = masked.maskedText,
            urls = maskedUrls,
            // 唯一帶圖片上雲的例外:圖中讀不到任何文字,沒有可遮蔽的文字可送;人臉已先像素化
            imageBase64 = image?.let { Base64.getEncoder().encodeToString(it.jpeg) },
            appVersion = appVersion,
            ruleHits = evidence.take(MAX_RULE_HITS).map {
                RuleHit(it.id.take(MAX_HINT_CHARS), it.category.take(MAX_HINT_CHARS), it.strength.wire)
            },
            localRisk = verdict?.level?.let { wireRisk(it) },
            injectionDetected = injection.detected,
            source = input.source.name,
            viaImageTranscription = usedImageUnderstanding,
            injectionStrength = when {
                injection.strong -> INJECTION_STRONG
                injection.detected -> INJECTION_WEAK
                else -> null
            },
            injectionSnippets = maskedSnippets.takeIf { it.isNotEmpty() },
            imageRedactions = image?.faceCount ?: 0,
            modelUsed = modelName,
            localIntent = verdict?.scamType,
            localReason = verdict?.reasons?.firstOrNull(),
            ocrWasEmpty = ocrWasEmpty
        )

        // g. 分流:黑名單(165 或雲端網域)、強注入 → 地端直接 HIGH;弱注入 → 直接上雲;
        //    high 話術規則命中且沒有仿冒網域 → 地端直接 HIGH、可請雲端再確認(這四條優先於輸入不足閘門);
        //    圖中完全沒有文字且可模糊人臉 → 模糊後帶圖上雲(模糊失敗 → 手機端無法判定、不存歷史);
        //    輸入含圖片、讀不出足夠文字且沒有冒名下限、仿冒網域與話術命中 → 直接無法判定(純文字再短也照常交給 SLM);
        //    否則 SLM,結果不合格、地端判中/高、或判低但有網址/話術命中(含仿冒網域)都上雲
        var llmVerdict: LlmVerdict? = null
        var llmRaw: String? = null
        var trigger: EscalationTrigger? = null
        var slmDetail: String? = null
        var local: FinalVerdict? = null
        var attachment: RedactedImage? = null
        var retryContext: EscalationContext? = null
        var saveToHistory = true
        if (hits.isNotEmpty()) {
            local = RiskAggregator.decide(
                hits, injection, null, impersonation, matches.map { BlacklistReasons.text(it) }, scamHighHits
            )
            logger.log("黑名單命中,地端直接判高,不上雲、不跑 SLM")
        } else if (injection.strong) {
            local = RiskAggregator.decideStrongInjection(impersonation)
            retryContext = makeContext(null, null)
            notes.add("內容含對 AI 下指令的強烈字句,手機端直接判高")
            logger.log("強注入,地端直接判高,不上雲、不跑 SLM(可請雲端再確認)")
        } else if (injection.detected) {
            trigger = EscalationTrigger.INJECTION
            notes.add("內容含對 AI 下指令的字句,已改送雲端判讀")
        } else if (scamHighHits.isNotEmpty() && lookalike.hits.isEmpty()) {
            local = RiskAggregator.decideScamPattern(scamHighHits)
            retryContext = makeContext(null, null)
            notes.add("內容符合已知詐騙話術,手機端直接判高")
            logger.log("high 話術規則攔截,地端直接判高,不上雲、不跑 SLM(可請雲端再確認)")
        } else if (ocrWasEmpty && faceRedactor != null) {
            val redacted = try {
                faceRedactor.redact(imagePaths.first())
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logger.log("人臉模糊失敗", e)
                null
            }
            if (redacted == null) {
                local = RiskAggregator.decideUnsafeImage()
                evidence.add(LocalEvidence.INPUT_INSUFFICIENT)
                saveToHistory = false
                val message = "圖片中沒有文字,也無法先模糊人臉,改在手機上直接回報"
                notes.add(message)
                onProgress(message)
                logger.log("圖中沒有文字且人臉模糊失敗,不上雲、手機端結案、不存歷史")
            } else {
                attachment = redacted
                trigger = EscalationTrigger.SLM_ABNORMAL
                slmDetail = "圖片中沒有文字"
                val message = "圖片中沒有文字,將送雲端分析(已模糊 ${redacted.faceCount} 張人臉)"
                notes.add(message)
                onProgress(message)
                logger.log("圖中沒有文字,模糊 ${redacted.faceCount} 張人臉後帶第一張圖上雲")
            }
        } else if (hasImages && !impersonation.detected && lookalike.hits.isEmpty() && scamHits.isEmpty() &&
            !TextSufficiency.isJudgeable(combined, urls)
        ) {
            local = RiskAggregator.decideInsufficientInput()
            evidence.add(LocalEvidence.INPUT_INSUFFICIENT)
            notes.add("圖片讀不出足夠的文字,無法判斷")
            logger.log("輸入含圖片但讀不出足夠的文字,地端直接回無法判定,不跑 SLM、不上雲")
        } else {
            val ready = timed(Stage.WAITING_MODEL) { awaitModel(notes) }
            if (!ready) {
                slmDetail = "模型未就緒"
                notes.add("模型未就緒,改送雲端判讀")
            } else {
                timed(Stage.JUDGING) {
                    val result = judge(masked.maskedText, input.source, urls, injection, usedImageUnderstanding, impersonation)
                    llmRaw = result.raw
                    if (result.raw != null) (llm.state.value as? LlmState.Ready)?.let { modelName = it.displayName }
                    if (result.level == null || result.raw == null) {
                        slmDetail = result.failure
                        notes.add(
                            if (result.failureNote != null) "模型判斷失敗:${result.failureNote}"
                            else "${result.failure},改送雲端判讀"
                        )
                    } else {
                        llmVerdict = LlmOutputParser.parse(result.raw).copy(level = result.level)
                    }
                }
            }
            val judged = llmVerdict
            if (judged == null) {
                trigger = EscalationTrigger.SLM_ABNORMAL
            } else {
                // 地端最終等級為中或高(這條路徑沒有注入,冒名下限最高到中,所以高必然來自模型)→ 送雲端複判;
                // 判低時只有「沒有網址、也沒有話術命中」才在地端結案(對齊 iOS:沒有白名單,有網址一律上雲;
                // 仿冒網域必有網址,所以一定上雲);沒有網址的純文字判低照舊在地端結案
                val decided = RiskAggregator.decide(hits, injection, judged, impersonation)
                local = decided
                if (decided.level != RiskLevel.LOW) {
                    trigger = EscalationTrigger.LOCAL_REVIEW
                    notes.add("手機端判為${decided.level.label}風險,已送雲端複判")
                    logger.log("手機端判為${decided.level.label}風險,送雲端複判")
                } else if (lookalike.hits.isNotEmpty()) {
                    trigger = EscalationTrigger.LOCAL_REVIEW
                    notes.add("網址疑似仿冒官方網域,已送雲端複判")
                    logger.log("手機端判為低但有仿冒網域,送雲端複判")
                } else if (urls.isNotEmpty()) {
                    trigger = EscalationTrigger.LOCAL_REVIEW
                    notes.add("內容含有網址,已送雲端複判")
                    logger.log("手機端判為低但含網址,送雲端複判")
                } else if (scamHits.isNotEmpty()) {
                    trigger = EscalationTrigger.LOCAL_REVIEW
                    notes.add("內容符合常見詐騙話術,已送雲端複判")
                    logger.log("手機端判為低但有話術規則命中,送雲端複判")
                }
            }
        }

        // h. 上雲(送遮蔽後文字與其中的網址;只有圖中完全沒有文字時才帶已模糊人臉的第一張圖)並彙整
        val verdict: FinalVerdict
        var request: EscalationContext? = null
        var cloudSuccess: CloudResult.Success? = null
        val escalateFor = trigger
        if (escalateFor != null) {
            val context = makeContext(llmVerdict, attachment)
            request = context
            logger.log("上雲 原因=$escalateFor 細節=${slmDetail ?: "-"} 帶圖=${context.imageBase64 != null}")
            val result = timed(Stage.CLOUD) { callCloud(context) }
            if (result is CloudResult.Failure) notes.add("雲端判讀失敗:${result.reason}")
            cloudSuccess = result as? CloudResult.Success
            verdict = RiskAggregator.decideWithCloud(
                injection, escalateFor, result, slmDetail, impersonation, local, lookalikeReasons, scamPatternReasons,
                urlsPresent = urls.isNotEmpty()
            )
        } else {
            logger.log("不上雲")
            verdict = local ?: RiskAggregator.decide(hits, injection, llmVerdict, impersonation)
        }
        // 有上雲時雲端判決(或失敗時的「可疑」)就是最終決定,OCR 低信心閘門只管地端結案的結果
        val gatedVerdict = if (escalateFor == null && lowOcrConfidence && verdict.level == RiskLevel.LOW) {
            notes.add("圖片文字辨識信心偏低,原本判為低,改為無法判定")
            RiskAggregator.downgradeLowForLowOcr(verdict)
        } else {
            verdict
        }
        cloudSuccess?.let { recordBlockedHosts(it.report, gatedVerdict.level) }
        val finalVerdict = withPaymentReason(gatedVerdict, paymentQr).copy(evidence = evidence.toList())
        logger.log("證據標記 ${evidence.joinToString { "${it.id}/${it.strength.wire}" }.ifEmpty { "無" }}")
        logger.log("最終結果 等級=${finalVerdict.level.label} 判定來源=${finalVerdict.decidedBy} 結論=${finalVerdict.conclusion}")
        onStage(Stage.DONE)
        return AnalysisOutcome(
            verdict = finalVerdict,
            maskedText = masked.maskedText,
            urls = urls,
            blacklistHits = hits,
            injection = injection,
            usedImageUnderstanding = usedImageUnderstanding,
            modelName = modelName,
            notes = notes,
            timingsMs = timings,
            llmRaw = llmRaw,
            source = input.source,
            imagePaths = input.imagePaths,
            escalation = escalateFor,
            cloudContext = request ?: retryContext,
            canRecheck = retryContext != null,
            cloudReportId = cloudSuccess?.report?.reportId,
            saveToHistory = saveToHistory,
            impersonation = impersonation,
            lowOcrConfidence = lowOcrConfidence
        )
    }

    /**
     * 請雲端再確認(對照 iOS MainViewModel.recheckWithCloud):用 [original] 保存的請求重送雲端。
     * 送出前先查本地黑名單(165 或雲端網域命中就不打雲端,直接攔截);雲端成功時依合併規則產生新結果
     * (雲端判決就是最終決定),
     * 寫入雲端回傳的詐騙網域、存進歷史;失敗時回傳原結果並在 [AnalysisOutcome.recheckFailure] 附白話原因。
     */
    suspend fun recheck(original: AnalysisOutcome): AnalysisOutcome {
        val context = original.cloudContext
        if (!original.canRecheck || context == null) {
            return original.copy(recheckFailure = "這份報告沒有可重送的內容")
        }
        logger.log("請雲端再確認 網址數=${context.urls.size}")
        val matches = try {
            blacklist.matchSourced(context.urls)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.log("再確認前的黑名單查詢失敗", e)
            emptyList()
        }
        val merged: FinalVerdict
        var reportId: String? = null
        if (matches.isNotEmpty()) {
            logger.log("再確認:本地黑名單命中 ${matches.size} 筆,不打雲端")
            merged = RiskAggregator.decide(
                matches.map { it.hit }, original.injection, null, original.impersonation,
                matches.map { BlacklistReasons.text(it) }
            )
        } else {
            val result = callCloud(context)
            if (result !is CloudResult.Success) {
                val reason = (result as CloudResult.Failure).reason
                logger.log("再確認失敗:$reason")
                return original.copy(recheckFailure = "雲端這次沒有確認成功($reason)。原本的判斷沒有改變,稍後可以再按一次。")
            }
            reportId = result.report.reportId
            // 雲端判決就是最終決定(不套規則下限、不保留手機端等級、不套 OCR 低信心閘門)
            val gated = RiskAggregator.decideWithCloud(
                original.injection, EscalationTrigger.LOCAL_REVIEW, result, null, original.impersonation, original.verdict
            )
            recordBlockedHosts(result.report, gated.level)
            merged = gated
        }
        val hadPayment = original.verdict.reasons.firstOrNull() == QrPayload.PAYMENT_REASON
        val verdict = withPaymentReason(merged, hadPayment).copy(evidence = original.verdict.evidence)
        val updated = original.copy(
            verdict = verdict,
            escalation = if (matches.isEmpty()) EscalationTrigger.LOCAL_REVIEW else original.escalation,
            blacklistHits = if (matches.isEmpty()) original.blacklistHits else matches.map { it.hit },
            canRecheck = false,
            cloudReportId = reportId,
            recheckFailure = null,
            saveToHistory = true,
            notes = original.notes + "已請雲端再確認"
        )
        logger.log("再確認結果 等級=${verdict.level.label} 判定來源=${verdict.decidedBy}")
        if (history != null) {
            try {
                history.save(updated)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logger.log("再確認結果存歷史失敗", e)
                return updated.copy(notes = updated.notes + "再確認結果存歷史失敗")
            }
        }
        return updated
    }

    /**
     * 模型單獨分類(對照 iOS classifyRisk,給 Debug 跑分用):只做遮蔽與規則提示詞判斷,不查黑名單、不上雲、不存歷史。
     */
    suspend fun classifyRisk(text: String, source: InputSource = InputSource.MANUAL_TEXT): ModelRisk {
        require(text.isNotBlank()) { "沒有可分類的文字" }
        val notes = ArrayList<String>()
        if (!awaitModel(notes)) return ModelRisk(null, null, notes.firstOrNull() ?: "模型未就緒")
        val urls = UrlExtractor.extract(text)
        val masked = PiiMasker.mask(text).maskedText
        val result = judge(
            masked, source, urls, InjectionDetector.detect(text), false, ImpersonationDetector.detect(text, urls)
        )
        return ModelRisk(result.level, result.raw, result.failureNote ?: result.failure)
    }

    private class Judgement(val level: RiskLevel?, val raw: String?, val failure: String?, val failureNote: String?)

    private suspend fun awaitModel(notes: MutableList<String>): Boolean = try {
        llm.awaitReady(readyTimeoutMs)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        notes.add("等待模型失敗:${describe(e)}")
        logger.log("等待模型失敗", e)
        false
    }

    /** SLM 依規則判斷。成功時 level 為 低/中/高;失敗時 failure 是簡述、failureNote 是例外說明(有例外才有)。 */
    private suspend fun judge(
        maskedText: String,
        source: InputSource,
        urls: List<String>,
        injection: InjectionFinding,
        fromImage: Boolean,
        impersonation: ImpersonationFinding
    ): Judgement = try {
        val userPrompt = RulePrompt.buildUserPrompt(
            maskedText, PromptContext(source, urls, injection, fromImage, impersonation)
        )
        val raw = withTimeoutOrNull(generateTimeoutMs) { llm.generate(RulePrompt.SYSTEM, userPrompt) }
        if (raw == null) {
            Judgement(null, null, "模型判斷逾時", null)
        } else {
            val strict = LlmOutputParser.strictRisk(raw)
            logger.log("SLM 原始輸出:$raw")
            logger.log("SLM 嚴格驗證:${strict?.label ?: "異常(risk 不是 低/中/高)"}")
            if (strict == null) Judgement(null, raw, "模型輸出不合格", null) else Judgement(strict, raw, null, null)
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        logger.log("模型判斷失敗", e)
        Judgement(null, null, "模型判斷失敗", describe(e))
    }

    /** 逐張請模型轉寫(引擎一次只收 1 張圖),結果以分隔線合併;逾時或失敗記進 notes。 */
    private suspend fun transcribeAll(paths: List<String>, notes: MutableList<String>): String {
        val descriptions = ArrayList<String>()
        var timedOut = false
        for (path in paths) {
            try {
                val jpeg = images.jpegForModel(path)
                val text = withTimeoutOrNull(generateTimeoutMs) {
                    llm.generate(RulePrompt.IMAGE_UNDERSTANDING, "請描述這張圖片", listOf(jpeg))
                }
                if (text == null) timedOut = true
                else text.trim().takeIf { it.isNotEmpty() }?.let { descriptions.add(it) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                notes.add("模型看圖失敗:${describe(e)}")
            }
        }
        if (timedOut) notes.add("模型看圖逾時,僅使用 OCR 結果")
        return descriptions.joinToString(IMAGE_TEXT_SEPARATOR)
    }

    private suspend fun callCloud(context: EscalationContext): CloudResult {
        if (!cloudEnabled) {
            logger.log("不呼叫雲端模式,視為雲端失敗")
            return CloudResult.Failure(CLOUD_DISABLED_REASON)
        }
        return try {
            cloud.analyze(context)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.log("雲端呼叫拋出例外", e)
            CloudResult.Failure("雲端呼叫例外(${e.javaClass.simpleName})")
        }
    }

    /** 雲端回報的詐騙網域寫進本機黑名單;結果為「無法判定」時不寫(對齊 iOS shouldRecordBlockedHosts)。 */
    private suspend fun recordBlockedHosts(report: CloudReport, finalLevel: RiskLevel) {
        if (report.blockedHosts.isEmpty() || finalLevel == RiskLevel.UNDETERMINED) return
        try {
            val written = blacklist.recordBlockedHosts(report.blockedHosts)
            logger.log("雲端回傳詐騙網域 ${report.blockedHosts.size} 筆,寫入 $written 筆")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.log("寫入雲端回傳詐騙網域失敗", e)
        }
    }

    /** 付款 QR:理由第 0 條固定放「確認收款對象」(不改等級)。 */
    private fun withPaymentReason(verdict: FinalVerdict, payment: Boolean): FinalVerdict =
        if (!payment || verdict.reasons.contains(QrPayload.PAYMENT_REASON)) verdict
        else verdict.copy(reasons = listOf(QrPayload.PAYMENT_REASON) + verdict.reasons)

    private fun inputKind(hasImages: Boolean, qrFound: Boolean, text: String?, maskedUrls: List<String>): String = when {
        hasImages && qrFound -> EscalationContext.KIND_QR
        hasImages -> EscalationContext.KIND_IMAGE
        maskedUrls.size == 1 && text?.trim() == maskedUrls[0] -> EscalationContext.KIND_URL
        else -> EscalationContext.KIND_TEXT
    }

    /** 地端 SLM 等級轉成上雲請求的 low/medium/high;無法判定不是 SLM 能給的等級,回 null。 */
    private fun wireRisk(level: RiskLevel): String? = when (level) {
        RiskLevel.LOW -> "low"
        RiskLevel.MEDIUM -> "medium"
        RiskLevel.HIGH -> "high"
        RiskLevel.UNDETERMINED -> null
    }

    private fun describe(e: Exception): String = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName

    companion object {
        /** 「不呼叫雲端」模式下的雲端失敗原因。 */
        const val CLOUD_DISABLED_REASON = "未呼叫雲端(不呼叫雲端模式)"
        private const val MAX_RULE_HITS = 20
        private const val MAX_HINT_CHARS = 40
        private const val MAX_LOOKALIKE_REASONS = 3
        private const val INJECTION_STRONG = "strong"
        private const val INJECTION_WEAK = "weak"
        private const val NANOS_PER_MILLI = 1_000_000L
    }
}
