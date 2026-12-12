package com.example.one_fraud_vision.core

object ImpersonationDetector {

    // 判定採「三類訊號同時出現」:機構名義(brands)+ 帳務事由(billing)+ 連結/登入線索(linkCues)或免費信箱(freeMailDomains)。
    // 單看任何一類都太常見(「去郵局寄信」「本月電費帳單」),所以缺一類就不算命中,避免一般通知被誤抬。
    //
    // 比對在 NFKC 正規化後的原文上做(全形英數、全形 @ 轉半形);拉丁字母不分大小寫;
    // 回傳的是命中的關鍵字本身(不是原文片段),去重並依第一次出現在文中的位置排序。
    private val brands = listOf(
        "遠通電收", "遠通", "FETC", "eTag", "高公局", "監理站", "監理服務網", "監理所", "交通部",
        "中華郵政", "郵局", "健保署", "國稅局", "財政部", "台電", "台灣電力", "自來水",
        "中華電信", "台灣大哥大", "遠傳", "蝦皮", "momo", "PChome", "露天",
        "黑貓", "宅急便", "新竹物流", "7-ELEVEN", "統一超商", "全家", "萊爾富",
        "Apple", "iCloud", "Netflix", "悠遊卡", "一卡通", "街口", "全支付", "銀行", "信用卡中心"
    )

    private val billing = listOf(
        "代扣", "扣款", "扣繳", "繳費", "補繳", "未繳", "欠費", "逾期", "罰單", "罰鍰",
        "停車費", "停車紀錄", "通行費", "帳單", "帳務", "付款", "退款", "退費",
        "帳戶異常", "帳戶停用", "帳戶凍結", "更新付款", "驗證身分", "包裹", "配送失敗"
    )

    private val linkCueWords = listOf(
        "官方網站", "官網", "點此", "點擊", "點選", "請至", "連結", "網址",
        "登入", "登錄", "立即查看", "http"
    )

    private val freeMailList = setOf(
        "gmail.com", "yahoo.com", "yahoo.com.tw", "hotmail.com", "outlook.com",
        "icloud.com", "proton.me", "163.com", "qq.com"
    )

    // 只認 "@" 緊接的網域;整段網域抓完再比對清單,所以 gmail.com.evil.top 不會被當成 gmail.com
    private val atDomain = Regex("@([a-z0-9\\-]+(?:\\.[a-z0-9\\-]+)+)", RegexOption.IGNORE_CASE)

    /** 依第一次出現在 [text] 的位置排序;沒出現的不回傳。位置相同時維持清單順序(sortedBy 為穩定排序)。 */
    private fun hits(text: String, keywords: List<String>): List<String> =
        keywords.map { it to text.indexOf(it, ignoreCase = true) }
            .filter { it.second >= 0 }
            .sortedBy { it.second }
            .map { it.first }

    fun detect(text: String, urls: List<String>): ImpersonationFinding {
        val t = TextNormalizer.normalize(text)
        val linkCues = (hits(t, linkCueWords) + urls).distinct()
        val freeMail = atDomain.findAll(t)
            .map { it.groupValues[1].lowercase() }
            .filter { it in freeMailList }
            .distinct()
            .toList()
        return ImpersonationFinding(hits(t, brands), hits(t, billing), linkCues, freeMail)
    }
}
