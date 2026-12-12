package com.example.one_fraud_vision.core

enum class RiskLevel(val label: String) {
    /** 不在風險量尺上;只由閘門產生(輸入不足、OCR 低信心、SLM 與雲端都失敗);ordinal 比大小時視為最低,任何有等級的證據都會蓋過它。 */
    UNDETERMINED("無法判定"),
    LOW("低"), MEDIUM("中"), HIGH("高");

    companion object {
        fun max(a: RiskLevel, b: RiskLevel): RiskLevel = if (a.ordinal >= b.ordinal) a else b

        private val undeterminedNames = setOf("無法判定", "undetermined")
        private val lowNames = setOf("低", "低風險", "low", "low risk", "安全")
        private val mediumNames = setOf("中", "中風險", "medium", "medium risk", "潛在風險")
        private val highNames = setOf("高", "高風險", "high", "high risk", "高度風險", "極度危險")

        /** 接受 低/中/高、低風險/中風險/高風險、low/medium/high(不分大小寫)、舊四級:安全→LOW、潛在風險→MEDIUM、高度風險/極度危險→HIGH、無法判定/UNDETERMINED→UNDETERMINED;其餘回 null */
        fun parse(s: String?): RiskLevel? {
            val t = s?.trim()?.lowercase() ?: return null
            return when (t) {
                in undeterminedNames -> UNDETERMINED
                in lowNames -> LOW
                in mediumNames -> MEDIUM
                in highNames -> HIGH
                else -> null
            }
        }
    }
}

enum class PiiType(val placeholder: String) {
    PHONE("[電話]"), NATIONAL_ID("[身分證字號]"), CREDIT_CARD("[信用卡號]"),
    BANK_ACCOUNT("[帳號]"), EMAIL("[Email]"),
    /** 網址 query 參數裡被遮蔽的值(與被去除的 fragment) */
    URL_PARAMETER("[網址參數]")
}

data class MaskResult(val maskedText: String, val counts: Map<PiiType, Int>)

data class InjectionFinding(val strong: Boolean, val matched: List<String>) {
    val detected: Boolean get() = matched.isNotEmpty()
}

/** 冒名帳務通知的偵測結果:機構名義 + 帳務事由 + (連結/登入線索 或 免費信箱) 同時出現才算 detected。 */
data class ImpersonationFinding(
    val brands: List<String>,
    val billing: List<String>,
    val linkCues: List<String>,
    val freeMailDomains: List<String>
) {
    val detected: Boolean
        get() = brands.isNotEmpty() && billing.isNotEmpty() &&
            (linkCues.isNotEmpty() || freeMailDomains.isNotEmpty())

    companion object {
        val NONE = ImpersonationFinding(emptyList(), emptyList(), emptyList(), emptyList())
    }
}

data class BlacklistHit(val url: String, val matchedEntry: String)

data class LlmVerdict(
    val level: RiskLevel?, val scamType: String?, val reasons: List<String>,
    val advice: String?, val raw: String, val parsedOk: Boolean,
    val conclusion: String? = null, val actions: List<String> = emptyList()
)

enum class DecisionSource {
    BLACKLIST, INJECTION_RULE, IMPERSONATION_RULE, LLM, RULE_FALLBACK, CLOUD, CLOUD_FAILED, INSUFFICIENT_INPUT
}

data class FinalVerdict(
    val level: RiskLevel, val reasons: List<String>, val scamType: String?,
    val advice: String?, val decidedBy: DecisionSource,
    val conclusion: String, val actions: List<String>,   // actions 保證非空
    val evidence: List<LocalEvidence> = emptyList()
)

object LevelDefaults {
    private val highActions = listOf(
        "不要點連結、不要回覆，也不要匯款。",
        "已經輸入過資料，立刻聯絡銀行並撥打 165。"
    )
    private val mediumActions = listOf(
        "先不要付款，也不要提供個人資料。",
        "打給對方公開的客服電話確認，或撥打 165 查證。"
    )
    private val lowActions = listOf("對方之後若要你匯款、給驗證碼或點連結，再檢查一次。")
    private val undeterminedActions = listOf(
        "重新拍一張清楚的截圖,或直接貼上訊息文字再檢查一次",
        "對方要你轉帳、給驗證碼或下載 App 時,先停下來打 165 查證"
    )

    fun conclusion(level: RiskLevel): String = when (level) {
        RiskLevel.HIGH -> "幾乎確定是詐騙，立刻停手"
        RiskLevel.MEDIUM -> "有疑點，先不要操作"
        RiskLevel.LOW -> "沒有發現明顯的詐騙特徵"
        RiskLevel.UNDETERMINED -> "資料不足,目前無法判斷"
    }

    fun actions(level: RiskLevel): List<String> = when (level) {
        RiskLevel.HIGH -> highActions
        RiskLevel.MEDIUM -> mediumActions
        RiskLevel.LOW -> lowActions
        RiskLevel.UNDETERMINED -> undeterminedActions
    }
}

enum class InputSource(val label: String) {
    SHARE_TEXT("分享文字"), SHARE_IMAGE("分享圖片/截圖"), CAMERA("拍照"),
    GALLERY("相簿圖片"), MANUAL_TEXT("手動輸入"),
    DNS_BLOCK("裝置端攔截"),
    // 語音助理(Gemini)經 AppFunction 轉述使用者畫面上的文字;不是原文,可能有漏字或改寫
    VOICE_ASSISTANT("語音助理轉述的螢幕內容"),
    // 說「OK Google 分析螢幕」後,由無障礙服務讀取的前一個畫面文字(原文,但不含圖片內容)
    SCREEN_READER("語音喚起讀取的螢幕文字")
}

data class PromptContext(
    val source: InputSource,
    val urls: List<String>,
    val injection: InjectionFinding,
    val fromImageUnderstanding: Boolean,   // true = 文字來自模型看圖轉寫,非 OCR/原文
    val impersonation: ImpersonationFinding = ImpersonationFinding.NONE
)
