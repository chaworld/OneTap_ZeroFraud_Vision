package com.example.one_fraud_vision.pipeline

import com.example.one_fraud_vision.core.BlacklistHit
import com.example.one_fraud_vision.core.HistoryUrlSanitizer
import com.example.one_fraud_vision.core.RiskLevel
import com.example.one_fraud_vision.data.BlacklistRepository
import com.example.one_fraud_vision.data.blacklist.BlacklistMatch
import com.example.one_fraud_vision.data.blacklist.BlacklistOrigin
import com.example.one_fraud_vision.data.blacklist.Scam165Source

/** 一次分析最多處理幾張圖(分享、相簿、管線共用;對齊 iOS SharedInbox.maxImages)。 */
const val MAX_ANALYSIS_IMAGES = 5

/** 多張截圖的文字之間的分隔線(對齊 iOS MainViewModel.imageTextSeparator)。 */
const val IMAGE_TEXT_SEPARATOR = "\n\n――――――――\n\n"

interface QrDecoder { suspend fun decode(imagePath: String): List<String> }
interface ImageBytesProvider { suspend fun jpegForModel(imagePath: String): ByteArray }

/**
 * 黑名單查詢。[match] 是既有簽章;[matchSourced] 多帶命中來源(預設把所有命中當成 165 假投資名單,
 * 與 iOS 沒有來源資訊時的處理相同);[recordBlockedHosts] 寫入雲端回傳的詐騙網域(預設不寫)。
 * 正式版用 [RepositoryBlacklistLookup] 包 [BlacklistRepository]。
 */
interface BlacklistLookup {
    suspend fun match(urls: List<String>): List<BlacklistHit>

    suspend fun matchSourced(urls: List<String>): List<BlacklistMatch> =
        match(urls).map { BlacklistMatch(it, BlacklistOrigin.Scam165(Scam165Source.INVESTMENT, "")) }

    suspend fun recordBlockedHosts(hosts: List<String>): Int = 0
}

/** 正式版黑名單:165 三來源 + 雲端回傳網域。 */
class RepositoryBlacklistLookup(private val repository: BlacklistRepository) : BlacklistLookup {
    override suspend fun match(urls: List<String>): List<BlacklistHit> = repository.match(urls)
    override suspend fun matchSourced(urls: List<String>): List<BlacklistMatch> = repository.matchWithOrigin(urls)
    override suspend fun recordBlockedHosts(hosts: List<String>): Int = repository.recordCloudBlockedHosts(hosts)
}

/** 人臉像素化後的圖片。 */
class RedactedImage(val jpeg: ByteArray, val faceCount: Int)

/** 送圖上雲前的人臉處理。回 null = 無法確認人臉已處理(解碼、偵測或編碼失敗),呼叫端不得送圖。 */
fun interface FaceRedaction {
    suspend fun redact(imagePath: String): RedactedImage?
}

/** 歷史紀錄寫入(正式版是 HistoryRepository);[AnalysisPipeline.recheck] 成功後用它存新結果。 */
fun interface HistoryWriter {
    suspend fun save(outcome: AnalysisOutcome): Long
}

/**
 * 模型單獨分類的結果(對照 iOS classifyRisk)。[level] 只會是 低/中/高,模型未就緒、逾時或輸出不合格時為 null,
 * 原因在 [failure];[raw] 是模型原始輸出(有呼叫成功才有)。
 */
data class ModelRisk(val level: RiskLevel?, val raw: String?, val failure: String?)

/** 黑名單命中的理由文字,依來源區分(對齊 iOS Scam165Sources.reasonText 與 makeBlockedReport)。 */
object BlacklistReasons {
    /** 仿冒對象最多顯示的字數(含刪節號) */
    const val MAX_IMPERSONATED_NAME_LENGTH = 30

    /** 網址先去掉 query、fragment 與帳密才放進理由(理由會存進歷史)。 */
    fun text(match: BlacklistMatch): String {
        val subject = HistoryUrlSanitizer.sanitized(match.hit.url)
        return when (val origin = match.origin) {
            is BlacklistOrigin.Cloud -> "先前雲端判定為詐騙網址：$subject"
            is BlacklistOrigin.Scam165 -> when (origin.source) {
                Scam165Source.INVESTMENT -> "網址 $subject 在 165 詐騙網址名單中"
                Scam165Source.SUSPENDED -> "這個網址已被刑事局依法聲請停止解析（165 涉詐網站）"
                Scam165Source.MODA -> {
                    val base = "這個網址在數位發展部停止解析的詐騙網址清單中"
                    val name = origin.siteName.trim()
                    if (name.isEmpty()) {
                        base
                    } else {
                        val shown = if (name.length > MAX_IMPERSONATED_NAME_LENGTH) {
                            name.take(MAX_IMPERSONATED_NAME_LENGTH - 1) + "…"
                        } else {
                            name
                        }
                        "$base（仿冒對象：$shown）"
                    }
                }
            }
        }
    }
}
