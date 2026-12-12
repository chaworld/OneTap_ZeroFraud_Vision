package com.example.one_fraud_vision.data.blacklist

private const val DAY_MS = 24L * 60 * 60 * 1000

/** 165 名單的三個官方資料來源。[id] 是資料集 nid,也用在快取檔名與狀態鍵。 */
enum class Scam165Source(
    val id: String,
    val label: String,
    /** 寫進 scam_urls.siteName 的來源前綴;160055 沒有前綴。 */
    val siteNamePrefix: String,
    val refreshIntervalMs: Long,
    val timeoutMs: Int,
    val downloadUrl: String
) {
    /** nid=160055 假投資(博弈)網站,內政部 CSV,已停止更新所以 30 天確認一次。 */
    INVESTMENT(
        "160055", "假投資", "", 30 * DAY_MS, 30_000,
        "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/033197D4-70F4-45EB-9FB8-6D83532B999A/resource/A00B1802-6A4A-42B4-B842-B66A2D937DAE/download"
    ),

    /** nid=176455 遭停止解析涉詐網站,內政部 CSV(約 10 MB)。 */
    SUSPENDED(
        "176455", "停止解析", "【停止解析】", DAY_MS, 60_000,
        "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/E2DD99C7-DFE8-4504-8A28-B0779D6FB5E3/download"
    ),

    /** nid=165027 數產署停止解析網址清單,JSON 陣列。 */
    MODA("165027", "數產署", "【數產署】", DAY_MS, 30_000, "https://www-api.moda.gov.tw/OpenData/Files/16352");

    companion object {
        /** 合併時的優先順序(站名都有內容時,先列者勝出)。 */
        val priority: List<Scam165Source> = listOf(INVESTMENT, MODA, SUSPENDED)

        fun fromId(id: String?): Scam165Source? = values().firstOrNull { it.id == id }

        /**
         * 從資料庫列還原來源與不含前綴的站名。[sourceId] 優先;沒有時看 siteName 前綴;
         * 都沒有的(含舊版資料)視為 160055。
         */
        fun decode(sourceId: String?, storedSiteName: String?): Pair<Scam165Source, String> {
            val stored = storedSiteName.orEmpty()
            val byId = fromId(sourceId)
            if (byId != null) return byId to stored.removePrefix(byId.siteNamePrefix)
            for (s in values()) {
                if (s.siteNamePrefix.isNotEmpty() && stored.startsWith(s.siteNamePrefix)) {
                    return s to stored.removePrefix(s.siteNamePrefix)
                }
            }
            return INVESTMENT to stored
        }
    }
}

/** 解析後的一筆名單資料(host 已正規化)。siteName 不含來源前綴。 */
data class Scam165Entry(
    val host: String,
    val siteName: String,
    val reportCount: Int,
    val source: Scam165Source
) {
    /** 寫進 scam_urls.siteName 的值(來源前綴 + 站名)。 */
    val storedSiteName: String get() = source.siteNamePrefix + siteName
}

enum class Scam165ParseError { EMPTY, NOT_CSV, MISSING_URL_COLUMN, NOT_JSON }

sealed class Scam165Parse {
    data class Ok(val entries: List<Scam165Entry>) : Scam165Parse()
    data class Failed(val error: Scam165ParseError) : Scam165Parse()
}

/** 某個來源的更新狀態(時間皆為 epoch millis)。 */
data class Scam165SourceState(
    val lastSuccess: Long? = null,
    val lastFailure: Long? = null,
    val etag: String? = null,
    val lastModified: String? = null,
    /** 快取檔解析後的筆數,用來判斷「筆數驟減」。 */
    val entryCount: Int = 0
)

/** 資料庫中的一列(給重建與查詢用,與 Room 解耦)。 */
data class Scam165Row(val url: String, val source: String?, val siteName: String?)
