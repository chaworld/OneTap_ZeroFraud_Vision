package com.example.one_fraud_vision.core

import java.util.regex.Pattern

/** 話術規則的嚴重度(對齊 iOS RuleSeverity)。[wire] 是上雲時 ruleHits.severity 的字面值。 */
enum class ScamRuleSeverity(val wire: String) {
    HIGH("high"), MEDIUM("medium")
}

/** 單條話術規則的命中。[matchedText] 是 [TextNormalizer] 正規化後的命中片段(最多 [ScamPatternMatcher.SNIPPET_LIMIT] 字)。 */
data class ScamPatternHit(
    val ruleId: String,
    val category: String,
    val severity: ScamRuleSeverity,
    val matchedText: String
) {
    /** 地端證據標記(上雲時的 ruleHits:id/category/severity 與 iOS RuleHitSummary 相同,不含命中片段)。 */
    fun toEvidence(): LocalEvidence = LocalEvidence(
        ruleId, category,
        when (severity) {
            ScamRuleSeverity.HIGH -> EvidenceStrength.HIGH
            ScamRuleSeverity.MEDIUM -> EvidenceStrength.MEDIUM
        }
    )
}

/**
 * 台灣常見詐騙話術的黑名單正則比對(移植自 iOS ScamPatternMatcher 的話術規則表,規則 id、類別、嚴重度、正則逐條相同)。
 * 在 [TextNormalizer] 正規化後的文字上比對(全形、零寬字元、簡體、漢字間的空白與標點都不會讓規則漏掉);
 * 不分大小寫、`.` 可跨行(OCR 斷行不影響)。每條規則最多回報一次命中。注入規則在 [InjectionDetector],不在這裡。
 */
object ScamPatternMatcher {

    const val SNIPPET_LIMIT = 40

    class Rule(val id: String, val category: String, val severity: ScamRuleSeverity, pattern: String) {
        // 對齊 NSRegularExpression 的 caseInsensitive + dotMatchesLineSeparators;ICU 的 \s、\d 是 Unicode 字元類別
        val regex: Pattern = compileUnicode(pattern)
    }

    private const val BASE_FLAGS = Pattern.CASE_INSENSITIVE or Pattern.UNICODE_CASE or Pattern.DOTALL

    /**
     * JVM 要 UNICODE_CHARACTER_CLASS 才讓 \s、\d 涵蓋 Unicode;Android 的 regex 本來就是 ICU 語意,
     * 而且不支援這個旗標(Pattern.compile 會丟 IllegalArgumentException),所以不支援時退回基本旗標。
     */
    internal fun compileUnicode(pattern: String): Pattern =
        try {
            Pattern.compile(pattern, BASE_FLAGS or Pattern.UNICODE_CHARACTER_CLASS)
        } catch (e: IllegalArgumentException) {
            Pattern.compile(pattern, BASE_FLAGS)
        }

    private fun rule(id: String, category: String, severity: ScamRuleSeverity, pattern: String) =
        Rule(id, category, severity, pattern)

    private val H = ScamRuleSeverity.HIGH
    private val M = ScamRuleSeverity.MEDIUM

    /** 規則表(與 iOS 同順序)。`.{0,N}` 讓關鍵詞之間容許少量間隔。 */
    val rules: List<Rule> = listOf(
        rule("installment-cancel", "假客服：解除分期", H,
            """(解除|取消).{0,6}(分期|重複扣款)|分期.{0,8}設定錯誤|(訂單|設定).{0,6}(設定錯誤|錯誤|異常).{0,16}(解除|取消|分期)"""),
        rule("atm-operate", "假客服：要求操作 ATM／網銀", H,
            """(ATM|網銀|網路銀行).{0,12}(操作|解除|取消)|(操作|前往|到|去).{0,6}(ATM|提款機).{0,10}(解除|取消|設定|驗證)"""),
        rule("invest-guarantee", "假投資：保證獲利", H,
            """保證(獲利|賺錢|收益|報酬|不賠)|穩賺不賠|零風險.{0,6}(高報酬|獲利)|保本.{0,4}高(報酬|獲利)|包賺不賠"""),
        rule("invest-tips", "假投資：飆股／帶單", H,
            """飆股|內線(消息|明牌)|明牌|帶單(老師|分析師)?|跟(著)?(老師|大戶).{0,6}(賺|操作|進場|當沖)|股票健檢|投資(群組|社團|交流群)|免費(領取)?.{0,4}投資秘笈"""),
        rule("crypto-invest", "假投資：虛擬貨幣／代操", M,
            """(虛擬貨幣|加密貨幣|USDT|比特幣|usdt).{0,10}(投資|獲利|套利|代操|平台|保證)|(代操|套利).{0,6}(獲利|保證|平台)"""),
        rule("add-line", "引導加 LINE／好友", M,
            """(加|掃|添加|點|輸入).{0,6}(LINE|賴|好友)|LINE\s?ID|line\.me|加我.{0,4}(好友|賴)"""),
        rule("fake-police", "假檢警：監管帳戶／洗錢", H,
            """監管帳戶|帳戶.{0,6}(監管|凍結|管制)|偵查不公開|涉嫌.{0,6}(洗錢|詐欺|詐騙|刑案|人頭|販毒|違法)|(檢察官|檢察署|地檢署|警政署|刑事局|法院).{0,12}(傳票|通緝|拘提|凍結|配合調查)|資金清查|安全帳戶|公證.{0,4}帳戶"""),
        rule("parcel-abnormal", "包裹／物流異常", M,
            """(包裹|貨件|物流|快遞|宅配|配送|郵件).{0,12}(異常|失敗|退回|滯留|無法投遞|地址(錯誤|不完整|不詳))|補(繳|交).{0,6}(運費|關稅|郵資|稅金)|重新(安排)?(配送|投遞)"""),
        rule("gov-suspend", "假冒政府機關：停用／註銷", H,
            """(健保|戶政|監理站|監理所|國稅局|稅務|健保卡).{0,14}(停用|停止|停權|註銷|逾期|未繳|欠費|欠款|失效|凍結|將被)"""),
        rule("fee-overdue", "假冒公用事業／罰單：欠費", M,
            """(ETC|e-?tag|電費|水費|瓦斯費|電信費|罰單|通行費).{0,14}(停用|停止|逾期|未繳|欠費|欠款|失效|補繳|將被)"""),
        rule("prize", "中獎／領獎", M,
            """(恭喜|中獎|得獎|獲選|抽中).{0,10}(獎金|大獎|領獎|獎品|iPhone|現金|禮金)|領獎.{0,6}(手續費|稅金|保證金)|砸金蛋"""),
        rule("otp-request", "索取驗證碼", M,
            """(驗證碼|認證碼|OTP|一次性密碼|動態密碼|簡訊碼).{0,12}(告訴|提供|給我|回傳|回覆|傳給|拍照|截圖)|(告訴|提供|給我|回傳|傳給|唸給).{0,8}(驗證碼|認證碼|OTP|動態密碼)"""),
        rule("romance-loan", "愛情／交友借錢", M,
            """(借我|借錢|週轉|周轉|急用|匯款給我|幫我(匯|轉)).{0,10}(錢|萬|元|款)|(我在|人在)?(海外|國外|軍醫|機師|工程師|聯合國|石油).{0,12}(投資|包裹|禮物|海關|結婚)|寄.{0,3}(包裹|禮物).{0,10}(海關|關稅|稅金)"""),
        rule("fake-job", "假求職：高薪輕鬆", H,
            """高薪.{0,6}(輕鬆|免經驗|在家|日領|日結)|日領.{0,4}\d+|(輕鬆|在家).{0,6}(賺錢|高薪|日結)|免經驗.{0,6}高薪|刷單|家庭代工|代工.{0,6}(高薪|日領)"""),
        rule("account-lending", "假求職：要求提供帳戶", H,
            """(提供|出租|寄|借|租借|出借).{0,6}(帳戶|存摺|提款卡|金融卡|網銀|簿子|人頭)|(存摺|提款卡|金融卡).{0,6}(寄|提供|交給).{0,6}(補助|領|審核)"""),
        rule("account-frozen", "釣魚：帳戶異常／凍結", M,
            """(帳戶|帳號|卡片|信用卡|銀行).{0,8}(異常|凍結|停權|盜刷|遭盜用|鎖定)|(登入|驗證|認證|更新).{0,8}(身分|資料|帳戶|密碼).{0,10}(否則|逾期|立即|限時)"""),
        rule("urgency-threat", "急迫恐嚇用語", M,
            """(24|二十四|48|四十八)\s?小時內.{0,10}(處理|繳|完成|回覆|聯繫|聯絡)|(立即|馬上|限時|今日|儘速).{0,6}(處理|點擊|點選|驗證|登入|確認).{0,10}(否則|逾期|失效|停用|凍結)|否則.{0,8}(法律責任|凍結|停用|報警|移送)"""),
        rule("refund-tax", "退稅／退款／補助連結", M,
            """(退稅|退費|補助|補貼|津貼|紓困).{0,10}(領取|未領|申請|連結|點選|填寫)|(退款|退費).{0,6}(連結|點選|填寫|銀行帳號)"""),
        rule("fake-buyer", "假買家／假賣家：金流認證", M,
            """(賣場|賣家|買家).{0,10}(未.{0,4}(簽署|認證|開通)|金流|實名認證)|(下單|付款).{0,8}(失敗|無法).{0,10}(客服|認證|連結)"""),
        rule("gift-card", "要求購買點數／禮物卡", H,
            """(買|購買|代買).{0,6}(點數|遊戲點數|禮物卡|點卡|序號卡).{0,10}(卡號|序號|拍照|傳給|拍給)"""),
        rule("family-impersonate", "冒充親友借錢", M,
            """(我是|這是).{0,6}(媽|爸|兒子|女兒|哥|姊|老闆).{0,10}(換.{0,2}號碼|新號碼|手機壞|換新手機)|(急需|急用).{0,6}(借|匯|轉)"""),
        rule("remote-control", "要求下載 APP／遠端控制", M,
            """(下載|安裝).{0,8}(遠端|遠端控制|AnyDesk|TeamViewer|投資APP|投資App)|遠端(協助|操作|控制)"""),
    )

    /** 正規化後比對(對齊 iOS matchScamPatterns)。[converter] 只給 JVM 測試注入簡轉繁;null = 用系統轉換器。 */
    fun match(text: String, converter: TextNormalizer.HansHantConverter? = null): List<ScamPatternHit> {
        val normalized = if (converter == null) TextNormalizer.normalize(text) else TextNormalizer.normalize(text, converter)
        return matchNormalized(normalized)
    }

    /** 呼叫端已經正規化過文字時使用(也用來驗證「不正規化就比對不到」)。 */
    fun matchNormalized(text: String): List<ScamPatternHit> = rules.mapNotNull { rule ->
        val m = rule.regex.matcher(text)
        if (!m.find()) null
        else ScamPatternHit(rule.id, rule.category, rule.severity, m.group().take(SNIPPET_LIMIT))
    }
}
