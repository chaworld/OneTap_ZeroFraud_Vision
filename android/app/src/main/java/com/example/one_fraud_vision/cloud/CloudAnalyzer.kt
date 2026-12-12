package com.example.one_fraud_vision.cloud

import com.example.one_fraud_vision.core.RiskLevel

/** 手機端規則命中的提示(未經驗證,後端只用來讓判讀更謹慎)。[severity] 是 [com.example.one_fraud_vision.core.EvidenceStrength.wire]。 */
data class RuleHit(val id: String, val category: String, val severity: String)

/**
 * 送給雲端的內容(欄位與 iOS 的 EscalationContext 一致,JSON 為 camelCase)。隱私規則:[maskedText] 一定是 PiiMasker 遮蔽後的文字、
 * [urls] 從遮蔽後文字抽出;[imageBase64] 只在呼叫端確定圖中沒有可遮蔽的文字、且人臉已處理時才帶,其餘情況為 null。
 * [schemaVersion]、[appVersion] 是請求格式資訊;其餘是手機端的提示([ruleHits]、[localRisk]、[injectionDetected] 等),未經後端驗證。
 * [localRisk] 是 low/medium/high,手機端沒有 SLM 結果時為 null。[source] 是輸入來源、[injectionStrength] 是注入強弱,字串值由呼叫端決定。
 */
data class EscalationContext(
    val inputKind: String,
    val maskedText: String,
    val urls: List<String>,
    val imageBase64: String? = null,
    val schemaVersion: Int = 1,
    val appVersion: String? = null,
    val ruleHits: List<RuleHit> = emptyList(),
    val localRisk: String? = null,
    val injectionDetected: Boolean? = null,
    val source: String? = null,
    val viaImageTranscription: Boolean? = null,
    val injectionStrength: String? = null,
    val injectionSnippets: List<String>? = null,
    val imageRedactions: Int = 0,
    val modelUsed: String? = null,
    val localIntent: String? = null,
    val localReason: String? = null,
    val ocrWasEmpty: Boolean = false,
    val blacklistedURLs: List<String> = emptyList()
) {
    companion object {
        const val KIND_URL = "url"
        const val KIND_QR = "qr"
        const val KIND_IMAGE = "image"
        const val KIND_TEXT = "text"
    }
}

/** 為什麼要上雲:弱注入痕跡(直接上雲、不跑 SLM;強注入在地端直接判高)、地端 SLM 結果異常,或地端模型判中或高(送雲端複判)。 */
enum class EscalationTrigger { INJECTION, SLM_ABNORMAL, LOCAL_REVIEW }

/**
 * 雲端回報。[noRecord] 是 report.noRecord(查無紀錄,不代表安全);[verdict]、[confidence] 是 detail.verdict、detail.confidence 原字串。
 * [noRecord] 為 true 或 [verdict] 為 "unknown" 時合併規則不讓雲端降級;[confidence] 是 LLM 自述,只記錄、不參與決策。
 */
data class CloudReport(
    val level: RiskLevel,
    val headline: String?,
    val reasons: List<String>,
    val advice: List<String>,
    val subject: String?,
    val noRecord: Boolean = false,
    val verdict: String? = null,
    val confidence: String? = null,
    /** report.id,回報誤判([FeedbackService.submit])時用。 */
    val reportId: String? = null,
    /** report.createdAt 的 epoch 毫秒;後端沒給時為 null。 */
    val createdAtMillis: Long? = null,
    /** 後端回報的詐騙網域(blockedHosts),呼叫端可寫進本機黑名單;沒有時為空。 */
    val blockedHosts: List<String> = emptyList()
)

sealed interface CloudResult {
    data class Success(val report: CloudReport) : CloudResult

    /** 任何無法取得可用雲端結果的情況;[reason] 是給人看的簡短原因(不含使用者原文),[failure] 是分類後的失敗(例外包裝時為 null)。 */
    data class Failure(val reason: String, val failure: BackendFailure? = null) : CloudResult
}

interface CloudAnalyzer {
    /** 不得拋出例外(CancellationException 除外):所有失敗都回 [CloudResult.Failure]。 */
    suspend fun analyze(context: EscalationContext): CloudResult
}

/** 沒有設定雲端時使用:一律視為上雲失敗。 */
object NoCloudAnalyzer : CloudAnalyzer {
    override suspend fun analyze(context: EscalationContext): CloudResult = CloudResult.Failure("尚未設定雲端")
}
