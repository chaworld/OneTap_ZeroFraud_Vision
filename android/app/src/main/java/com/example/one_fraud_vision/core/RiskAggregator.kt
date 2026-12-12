package com.example.one_fraud_vision.core

import com.example.one_fraud_vision.cloud.CloudReport
import com.example.one_fraud_vision.cloud.CloudResult
import com.example.one_fraud_vision.cloud.EscalationTrigger

object RiskAggregator {

    private const val INJECTION_REASON = "訊息含對 AI 下指令的字句(疑似提示注入)"
    private const val IMPERSONATION_REASON = "冒用機構名義的帳務通知,附連結或要你登入查詢"
    private const val FALLBACK_REASON = "模型未能判斷,建議謹慎查證"
    private const val INSUFFICIENT_IMAGE_REASON = "圖片讀不出足夠的文字"
    private const val LOW_OCR_REASON = "圖片文字辨識品質偏低,無法確認是否安全"
    private const val UNSAFE_IMAGE_REASON = "圖片中沒有可辨識的文字,也無法安全處理後送出"
    private const val UNSAFE_IMAGE_CONCLUSION = "這張圖片無法自動檢查"
    private val UNSAFE_IMAGE_ACTIONS = listOf(
        "先不要點圖片裡的連結或掃描其中的 QR Code,也不要照指示操作。",
        "改成貼上可疑的網址或文字,再檢查一次。",
        "不確定時請撥 165 反詐騙專線詢問。"
    )
    private const val BLACKLIST_CONCLUSION = "網址在 165 詐騙名單中，不要點連結"
    private const val INJECTION_CONCLUSION = "內容符合已知詐騙手法，不要照做"
    private const val IMPERSONATION_CONCLUSION = "疑似冒名的帳務通知，不要點信中連結"
    /** high 話術地端攔截的結論與行動建議(對齊 iOS OnDeviceAnalyzer.makeBlockedReport,沒有黑名單網址時)。 */
    const val SCAM_PATTERN_CONCLUSION = "內容符合已知詐騙手法，不要照做"
    val SCAM_PATTERN_ACTIONS = listOf(
        "不要點連結、不要加對方指定的 LINE。",
        "不要給驗證碼或密碼，也不要照指示轉帳或操作 ATM。",
        "已經匯款或洩漏資料，立刻撥打 165。"
    )

    /** 判低但有網址而上雲、雲端失敗時的結論與行動建議(對齊 iOS BackendFailure.makeReport 的 .other,等級「可疑」)。 */
    const val CLOUD_FAILED_URL_CONCLUSION = "這次沒有檢查成功，請保持警覺"
    val CLOUD_FAILED_URL_ACTIONS = listOf(
        "先不要點連結，也不要提供個人資料或驗證碼。",
        "稍後再檢查一次。",
        "不確定時請撥 165 反詐騙專線詢問。"
    )

    /** 話術規則命中的理由(對齊 iOS:「話術符合已知詐騙手法：<類別>」)。 */
    fun scamPatternReason(hit: ScamPatternHit): String = "話術符合已知詐騙手法：${hit.category}"
    private val IMPERSONATION_ACTIONS = listOf(
        "不要點訊息裡的連結，也不要登入或付款。",
        "自己打開官方 App 或撥官方客服電話查詢。"
    )

    /** 等級被哪條規則的下限抬高(模型/雲端等級低於該下限才算被抬高)。 */
    private enum class RaisedBy { NONE, INJECTION, IMPERSONATION }

    private fun injectionFloor(injection: InjectionFinding): RiskLevel = when {
        injection.strong -> RiskLevel.HIGH
        injection.detected -> RiskLevel.MEDIUM
        else -> RiskLevel.LOW
    }

    private fun impersonationFloor(impersonation: ImpersonationFinding): RiskLevel =
        if (impersonation.detected) RiskLevel.MEDIUM else RiskLevel.LOW

    /** 冒名與注入下限相同時算冒名(文案較具體);注入下限比較高時維持注入的行為。 */
    private fun raisedBy(injectionFloor: RiskLevel, impersonationFloor: RiskLevel, level: RiskLevel): RaisedBy = when {
        impersonationFloor.ordinal > level.ordinal && injectionFloor.ordinal <= impersonationFloor.ordinal ->
            RaisedBy.IMPERSONATION
        injectionFloor.ordinal > level.ordinal -> RaisedBy.INJECTION
        else -> RaisedBy.NONE
    }

    /** 被規則下限抬高時用該規則的結論;沒被抬高時用模型/雲端自己的結論([own]),沒有才用等級預設。 */
    private fun conclusionFor(raised: RaisedBy, final: RiskLevel, own: String?): String = when (raised) {
        RaisedBy.IMPERSONATION -> IMPERSONATION_CONCLUSION
        RaisedBy.INJECTION -> if (final == RiskLevel.HIGH) INJECTION_CONCLUSION else LevelDefaults.conclusion(final)
        RaisedBy.NONE -> own ?: LevelDefaults.conclusion(final)
    }

    /** 取捨同 [conclusionFor];被注入下限抬高時用等級預設的行動建議。 */
    private fun actionsFor(raised: RaisedBy, final: RiskLevel, own: List<String>): List<String> = when (raised) {
        RaisedBy.IMPERSONATION -> IMPERSONATION_ACTIONS
        RaisedBy.INJECTION -> LevelDefaults.actions(final)
        RaisedBy.NONE -> own.ifEmpty { LevelDefaults.actions(final) }
    }

    private fun impersonationReasons(impersonation: ImpersonationFinding): List<String> {
        if (!impersonation.detected) return emptyList()
        val freeMail = impersonation.freeMailDomains.firstOrNull()
        return listOfNotNull(IMPERSONATION_REASON, freeMail?.let { "自稱機構卻使用免費信箱($it)" })
    }

    /** 模型/雲端給的文字顯示前一律先移除規則編號與提示詞內部名稱;程式自己寫死的文字不經這裡。 */
    private fun sanitized(llm: LlmVerdict): LlmVerdict = llm.copy(
        scamType = OutputSanitizer.clean(llm.scamType),
        reasons = OutputSanitizer.cleanAll(llm.reasons),
        advice = OutputSanitizer.clean(llm.advice),
        conclusion = OutputSanitizer.clean(llm.conclusion),
        actions = OutputSanitizer.cleanAll(llm.actions)
    )

    private fun sanitized(report: CloudReport): CloudReport = report.copy(
        headline = OutputSanitizer.clean(report.headline),
        reasons = OutputSanitizer.cleanAll(report.reasons),
        advice = OutputSanitizer.cleanAll(report.advice)
    )

    /**
     * 強注入(黑名單未命中)在地端直接判高:不跑 SLM、不上雲,理由只有注入理由(冒名命中時再加冒名理由),
     * 不加「模型未能判斷」。
     */
    fun decideStrongInjection(impersonation: ImpersonationFinding = ImpersonationFinding.NONE): FinalVerdict =
        FinalVerdict(
            RiskLevel.HIGH, listOf(INJECTION_REASON) + impersonationReasons(impersonation), null, null,
            DecisionSource.INJECTION_RULE, INJECTION_CONCLUSION, LevelDefaults.actions(RiskLevel.HIGH)
        )

    /**
     * high 話術規則命中、沒有黑名單命中與仿冒網域時,在地端直接判高(對齊 iOS highHits 地端結案):
     * 不跑 SLM、不上雲,理由逐條列出命中的話術類別。可請雲端再確認(呼叫端保留可重送的請求)。
     * 判定來源用 [DecisionSource.RULE_FALLBACK](規則判定);沒有專屬的來源值。
     */
    fun decideScamPattern(highHits: List<ScamPatternHit>): FinalVerdict {
        require(highHits.isNotEmpty() && highHits.all { it.severity == ScamRuleSeverity.HIGH }) { "只接受 high 話術命中" }
        return FinalVerdict(
            RiskLevel.HIGH, highHits.map { scamPatternReason(it) }, highHits.first().category, null,
            DecisionSource.RULE_FALLBACK, SCAM_PATTERN_CONCLUSION, SCAM_PATTERN_ACTIONS
        )
    }

    /**
     * 輸入不足閘門(只給含圖片的輸入:黑名單、強弱注入都沒命中,冒名下限為低,圖片讀出的文字又不夠判斷):
     * 直接「無法判定」,不跑 SLM、不上雲。純文字不走這裡,使用者打的字再短也照常交給 SLM。
     */
    fun decideInsufficientInput(): FinalVerdict =
        FinalVerdict(
            RiskLevel.UNDETERMINED, listOf(INSUFFICIENT_IMAGE_REASON),
            null, null, DecisionSource.INSUFFICIENT_INPUT,
            LevelDefaults.conclusion(RiskLevel.UNDETERMINED), LevelDefaults.actions(RiskLevel.UNDETERMINED)
        )

    /**
     * OCR 低信心閘門:最終結果為低時改成「無法判定」(辨識品質不夠,不能確認安全);中、高與其他等級原樣回傳。
     * 判定來源不變,理由換成辨識品質偏低(原本「看起來正常」的理由不再適用)。
     */
    fun downgradeLowForLowOcr(verdict: FinalVerdict): FinalVerdict =
        if (verdict.level != RiskLevel.LOW) verdict
        else verdict.copy(
            level = RiskLevel.UNDETERMINED, reasons = listOf(LOW_OCR_REASON), scamType = null, advice = null,
            conclusion = LevelDefaults.conclusion(RiskLevel.UNDETERMINED),
            actions = LevelDefaults.actions(RiskLevel.UNDETERMINED)
        )

    /**
     * 圖中讀不到任何文字、又沒辦法先模糊人臉(偵測或編碼失敗):不送雲端,手機端直接「無法判定」,
     * 呼叫端不存歷史(對齊 iOS RiskReport.imageCannotBeChecked)。
     */
    fun decideUnsafeImage(): FinalVerdict =
        FinalVerdict(
            RiskLevel.UNDETERMINED, listOf(UNSAFE_IMAGE_REASON), null, null, DecisionSource.INSUFFICIENT_INPUT,
            UNSAFE_IMAGE_CONCLUSION, UNSAFE_IMAGE_ACTIONS
        )

    /**
     * [blacklistReasons] 非 null 時取代預設的「命中 165 詐騙網址黑名單」理由(呼叫端依命中來源產生的文字,
     * 網址須已去掉 query)。[scamHighHits] 是同時命中的 high 話術規則:只在黑名單命中時補上理由(對齊 iOS highAlongside),
     * 其餘情況不影響結果。
     */
    fun decide(
        hits: List<BlacklistHit>,
        injection: InjectionFinding,
        llm: LlmVerdict?,
        impersonation: ImpersonationFinding = ImpersonationFinding.NONE,
        blacklistReasons: List<String>? = null,
        scamHighHits: List<ScamPatternHit> = emptyList()
    ): FinalVerdict {
        val model = llm?.let { sanitized(it) }
        val reasons = ArrayList<String>()

        if (hits.isNotEmpty()) {
            if (blacklistReasons != null) reasons.addAll(blacklistReasons.take(3))
            else for (h in hits.take(3)) reasons.add("命中 165 詐騙網址黑名單:${h.url}")
            if (injection.detected) reasons.add(INJECTION_REASON)
            scamHighHits.filter { it.severity == ScamRuleSeverity.HIGH }.forEach { reasons.add(scamPatternReason(it)) }
            if (model != null) reasons.addAll(model.reasons)
            return FinalVerdict(
                RiskLevel.HIGH, reasons, model?.scamType ?: "已知詐騙網址",
                model?.advice ?: "請勿點擊連結或提供任何個人資料", DecisionSource.BLACKLIST,
                BLACKLIST_CONCLUSION, LevelDefaults.actions(RiskLevel.HIGH)
            )
        }

        val injectionFloor = injectionFloor(injection)
        val impersonationFloor = impersonationFloor(impersonation)
        val floor = RiskLevel.max(injectionFloor, impersonationFloor)
        if (injection.detected) reasons.add(INJECTION_REASON)
        reasons.addAll(impersonationReasons(impersonation))

        val llmLevel = model?.level
        if (model != null && llmLevel != null) {
            reasons.addAll(model.reasons)
            val final = RiskLevel.max(floor, llmLevel)
            val raised = raisedBy(injectionFloor, impersonationFloor, llmLevel)
            val by = when (raised) {
                RaisedBy.IMPERSONATION -> DecisionSource.IMPERSONATION_RULE
                RaisedBy.INJECTION -> DecisionSource.INJECTION_RULE
                RaisedBy.NONE -> DecisionSource.LLM
            }
            val conclusion = conclusionFor(raised, final, model.conclusion?.takeIf { it.isNotBlank() })
            val actions = actionsFor(raised, final, model.actions)
            return FinalVerdict(final, reasons, model.scamType, model.advice, by, conclusion, actions)
        }

        reasons.add(FALLBACK_REASON)
        val final = RiskLevel.max(floor, RiskLevel.MEDIUM)
        val by = if (floor == RiskLevel.HIGH) DecisionSource.INJECTION_RULE else DecisionSource.RULE_FALLBACK
        val conclusion = if (by == DecisionSource.INJECTION_RULE) INJECTION_CONCLUSION else LevelDefaults.conclusion(final)
        return FinalVerdict(final, reasons, null, null, by, conclusion, LevelDefaults.actions(final))
    }

    /**
     * 上雲後的彙整(黑名單未命中)。規則(使用者 2026-11-29 拍板):
     * - 雲端成功:雲端判決就是最終決定。等級、結論、行動建議都照雲端(雲端沒給文字才用等級預設),
     *   注入、冒名、仿冒網域、話術規則、手機端等級都不再抬高或保留;注入與冒名只補在理由裡供參考。
     * - 雲端失敗(含不呼叫雲端模式):一律判「可疑」(等級中),不論上雲原因與手機端等級。
     *   理由列出失敗原因、上雲原因與命中的規則線索。
     * [slmDetail] 是 SLM 異常的簡述(只用於理由文字)。[local]、[urlsPresent] 保留給呼叫端相容,不影響結果。雲端文字顯示前先過 [OutputSanitizer]。
     */
    @Suppress("UNUSED_PARAMETER")
    fun decideWithCloud(
        injection: InjectionFinding,
        trigger: EscalationTrigger,
        cloud: CloudResult,
        slmDetail: String? = null,
        impersonation: ImpersonationFinding = ImpersonationFinding.NONE,
        local: FinalVerdict? = null,
        lookalikeReasons: List<String> = emptyList(),
        scamPatternReasons: List<String> = emptyList(),
        urlsPresent: Boolean = false
    ): FinalVerdict {
        return when (cloud) {
            is CloudResult.Success -> {
                val report = sanitized(cloud.report)
                val final = report.level
                val reasons = ArrayList<String>()
                if (injection.detected) reasons.add(INJECTION_REASON)
                reasons.addAll(impersonationReasons(impersonation))
                reasons.addAll(report.reasons)
                val conclusion = report.headline?.takeIf { it.isNotBlank() } ?: LevelDefaults.conclusion(final)
                val actions = report.advice.take(MAX_CLOUD_ACTIONS).ifEmpty { LevelDefaults.actions(final) }
                FinalVerdict(
                    final, reasons, null, report.advice.firstOrNull(), DecisionSource.CLOUD, conclusion, actions
                )
            }
            is CloudResult.Failure -> {
                val triggerReason = when (trigger) {
                    EscalationTrigger.INJECTION -> "上雲原因:$INJECTION_REASON"
                    EscalationTrigger.SLM_ABNORMAL -> "上雲原因:地端模型未給出有效結果" + (slmDetail?.let { "($it)" } ?: "")
                    EscalationTrigger.LOCAL_REVIEW -> "上雲原因:送雲端複判"
                }
                val reasons = ArrayList<String>()
                reasons.add("雲端判讀失敗(${cloud.reason}),沒有雲端確認前一律視為可疑")
                reasons.add(triggerReason)
                if (injection.detected && trigger != EscalationTrigger.INJECTION) reasons.add(INJECTION_REASON)
                reasons.addAll(impersonationReasons(impersonation))
                reasons.addAll(lookalikeReasons)
                reasons.addAll(scamPatternReasons)
                FinalVerdict(
                    RiskLevel.MEDIUM, reasons, null, null, DecisionSource.CLOUD_FAILED,
                    CLOUD_FAILED_URL_CONCLUSION, CLOUD_FAILED_URL_ACTIONS
                )
            }
        }
    }

    private const val MAX_CLOUD_ACTIONS = 4
}
