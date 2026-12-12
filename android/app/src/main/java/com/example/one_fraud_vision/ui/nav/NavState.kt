package com.example.one_fraud_vision.ui.nav

import com.example.one_fraud_vision.ui.analysis.ResultData

/** 底部三個分頁。[label] 同時是從結果頁返回時顯示的上一頁名稱。 */
enum class AppTab(val label: String) {
    CHECK("檢查"),
    HISTORY("紀錄"),
    SETTINGS("設定"),
}

/** 蓋在分頁上的全螢幕頁面(沒有底部分頁列)。 */
sealed interface AppRoute {
    /** 結果頁;[origin] 是點進來的分頁,返回時回到它。 */
    data class Result(val data: ResultData, val origin: AppTab) : AppRoute

    /** 使用說明,從設定分頁進入。 */
    data object Instructions : AppRoute

    /** 隱藏的後端設定,從首頁商標連點三下進入。 */
    data object BackendSettings : AppRoute
}

/** 返回列顯示的上一頁名稱。 */
fun AppRoute.backLabel(): String = when (this) {
    is AppRoute.Result -> origin.label
    AppRoute.Instructions -> AppTab.SETTINGS.label
    AppRoute.BackendSettings -> AppTab.CHECK.label
}

/**
 * 目前在哪個分頁、有沒有蓋著全螢幕頁面。純資料,不碰 Android。
 * 畫面內的返回列與系統返回鍵都呼叫 [back],行為相同。
 */
data class NavState(val tab: AppTab = AppTab.CHECK, val route: AppRoute? = null) {
    fun selectTab(target: AppTab): NavState = NavState(target, null)

    fun openResult(data: ResultData, origin: AppTab): NavState = NavState(origin, AppRoute.Result(data, origin))

    fun openInstructions(): NavState = NavState(AppTab.SETTINGS, AppRoute.Instructions)

    fun openBackendSettings(): NavState = NavState(AppTab.CHECK, AppRoute.BackendSettings)

    /** 結果頁的結果被新結果取代(雲端再確認成功);目前不是結果頁就不變。 */
    fun replaceResult(data: ResultData): NavState {
        val current = route as? AppRoute.Result ?: return this
        return copy(route = current.copy(data = data))
    }

    /** 有全螢幕頁面就關掉它;在其他分頁就回「檢查」分頁;已在「檢查」首頁則不變(交給系統離開 App)。 */
    fun back(): NavState = when {
        route != null -> NavState(tab, null)
        tab != AppTab.CHECK -> NavState(AppTab.CHECK, null)
        else -> this
    }

    /** 系統返回鍵要不要由 App 接手:還有地方可以退時為真。 */
    val canGoBack: Boolean get() = route != null || tab != AppTab.CHECK
}
