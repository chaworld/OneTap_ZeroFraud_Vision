package com.example.one_fraud_vision.ui.settings

import com.example.one_fraud_vision.data.BlacklistStats
import com.example.one_fraud_vision.defense.DefenseState
import com.example.one_fraud_vision.llm.DownloadPhase
import com.example.one_fraud_vision.llm.LlmState
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** 模型大小的顯示:十進位 GB(1 GB = 10 億位元組),與 Hugging Face、iOS 版一致,取小數兩位。 */
object GbText {
    private const val BYTES_PER_GB = 1_000_000_000.0

    fun of(bytes: Long): String = String.format(Locale.US, "%.2f", bytes / BYTES_PER_GB)
}

/**
 * 一個模型目前的原始狀態,由 [SettingsController] 從磁碟、下載管理員與偏好組出來。
 * [builtIn] 為真代表內建清單裡的模型(可下載);假代表使用者自行放入的自訂模型。
 * [localBytes] 為 null 代表磁碟上沒有這個檔;[selected] 只在 [usable] 為真時才可能為真。
 */
data class ModelRow(
    val id: String,
    val displayName: String,
    val builtIn: Boolean,
    val sizeBytes: Long,
    val supportsVision: Boolean,
    val phase: DownloadPhase,
    val downloadedBytes: Long,
    val totalBytes: Long,
    val localBytes: Long?,
    val usable: Boolean,
    val selected: Boolean,
    val error: String?,
)

/** 模型卡片要顯示的內容。[progress] 非 null 時畫進度條(0 到 1)。 */
data class ModelCardUi(
    val id: String,
    val name: String,
    val sizeText: String,
    val metaText: String,
    val statusText: String,
    val progress: Float?,
    val inUse: Boolean,
    val canDownload: Boolean,
    val canCancel: Boolean,
    val canDelete: Boolean,
)

object ModelCards {
    fun of(row: ModelRow): ModelCardUi {
        val queued = row.phase == DownloadPhase.QUEUED
        val running = row.phase == DownloadPhase.RUNNING
        val downloading = queued || running
        val total = if (row.totalBytes > 0) row.totalBytes else row.sizeBytes
        val fraction = if (total > 0) (row.downloadedBytes.toDouble() / total).coerceIn(0.0, 1.0) else 0.0
        val percent = if (total > 0) (row.downloadedBytes * 100 / total).toInt().coerceIn(0, 100) else 0
        val inUse = row.usable && row.selected
        val status = when {
            queued -> "等待下載…"
            running -> "下載中 $percent%（${GbText.of(row.downloadedBytes)}/${GbText.of(total)} GB）"
            inUse -> "使用中"
            row.usable -> "已下載"
            row.localBytes != null && row.builtIn ->
                "檔案不完整（${GbText.of(row.localBytes)} GB，應為 ${GbText.of(row.sizeBytes)} GB）"
            row.error != null -> "下載失敗：${row.error}"
            else -> "未下載"
        }
        return ModelCardUi(
            id = row.id,
            name = row.displayName,
            sizeText = "${GbText.of(row.sizeBytes)} GB",
            metaText = if (row.supportsVision) "LiteRT-LM·可讀圖" else "LiteRT-LM·純文字",
            statusText = status,
            progress = if (running) fraction.toFloat() else null,
            inUse = inUse,
            canDownload = row.builtIn && !downloading && !row.usable,
            canCancel = downloading,
            canDelete = !downloading && row.localBytes != null,
        )
    }
}

/** 「使用的模型」下拉選單一個選項。 */
data class ModelOption(val id: String, val name: String, val selected: Boolean)

object ModelPickerText {
    /** 選單按鈕上的字:有選定模型就是它的名稱;沒有可用模型與有可用模型但未選,各有一句提示。 */
    fun label(selectedName: String?, optionCount: Int): String = when {
        selectedName != null -> selectedName
        optionCount == 0 -> "尚無可用模型"
        else -> "請選擇模型"
    }
}

object EngineText {
    fun status(state: LlmState): String = when (state) {
        is LlmState.NoModel -> "尚未選擇模型"
        is LlmState.Idle -> "尚未載入"
        is LlmState.Loading -> "載入中…"
        is LlmState.Ready -> "就緒：${state.displayName} · ${state.backend} · " +
            "載入 ${seconds(state.loadMillis)} 秒 · 暖機 ${seconds(state.warmupMillis)} 秒"
        is LlmState.Error -> "錯誤：${state.message}"
    }

    /** 尚未載入時叫「立即載入」,其餘叫「重新載入」。 */
    fun actionLabel(state: LlmState): String = if (state is LlmState.Idle) "立即載入" else "重新載入"

    /** 沒有模型或正在載入時不能按。 */
    fun actionEnabled(state: LlmState): Boolean = state !is LlmState.NoModel && state !is LlmState.Loading

    private fun seconds(millis: Long): String = String.format(Locale.US, "%.1f", millis / 1000.0)
}

object DefenseText {
    fun status(state: DefenseState): String = when (state) {
        is DefenseState.Off -> "已關閉"
        is DefenseState.Starting -> "啟動中…"
        is DefenseState.On -> "已開啟"
        is DefenseState.Error -> state.message.ifBlank { "主動防禦發生錯誤" }
    }

    /** 啟動中與已開啟時,按鈕是「關閉」;已關閉與出錯時,按鈕是「開啟」(出錯時可重試)。 */
    fun isRunning(state: DefenseState): Boolean = state is DefenseState.Starting || state is DefenseState.On

    fun toggleLabel(state: DefenseState): String = if (isRunning(state)) "關閉主動防禦" else "開啟主動防禦"

    const val DESCRIPTION = "開啟後，已知的詐騙網站在整支手機都會被擋下，不只在這個 App。"
    const val PRIVATE_DNS_NOTICE = "手機若設了「私人 DNS」指定主機名稱，防護不會生效。請到系統設定把私人 DNS 改成「自動」或「關閉」。"
    const val CONSENT_DENIED = "未允許 VPN，主動防禦沒有開啟"
}

object UpstreamDnsText {
    const val INVALID = "請輸入正確的 IPv4 位址，例如 1.1.1.1"
    const val SAVED = "已儲存"

    fun feedback(saved: Boolean): String = if (saved) SAVED else INVALID
}

object BlacklistInfoText {
    private val date = DateTimeFormatter.ofPattern("yyyy-MM-dd", Locale.ROOT)

    /** [stats] 為 null 代表還在讀取;從未線上更新過(沒有更新時間)顯示「內建名單」。 */
    fun of(stats: BlacklistStats?, zone: ZoneId = ZoneId.systemDefault()): String = when {
        stats == null -> "165 黑名單 讀取中…"
        stats.lastUpdatedMillis == null -> "165 黑名單 ${stats.count} 筆 · 內建名單"
        else -> "165 黑名單 ${stats.count} 筆 · 更新於 " +
            Instant.ofEpochMilli(stats.lastUpdatedMillis).atZone(zone).format(date)
    }
}

object ModelFolderText {
    const val UNAVAILABLE = "無法取得模型資料夾"

    fun adbHint(packageName: String, fileName: String): String =
        "也可用 adb 直接放入模型檔：\nadb push $fileName /sdcard/Android/data/$packageName/files/models/"

    fun ram(totalGb: String): String = "本機 RAM：$totalGb GB"
}
