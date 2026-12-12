package com.example.one_fraud_vision.screen

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import com.example.one_fraud_vision.R
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import android.view.inputmethod.InputMethodManager

/**
 * 「OK Google 分析螢幕」的無障礙服務(單機展示用,不需 Gemini 審核)。
 *
 * 1. 平常:前景是一般 App 時,節流後把畫面文字快照存進 [ScreenSnapshotStore](只在記憶體)。
 * 2. 觸發:語音助理(Gemini)視窗出現「圍繞螢幕分析的回答」(Gemini 不顯示使用者的話,只能看回答,
 *    見 [GeminiReplyTrigger])時,優先讀助理底下那個 App 視窗的文字,讀不到就用快照;
 *    按返回關掉助理,再開一指視界分析。
 *
 * 密碼欄位一律略過。無障礙服務屬系統綁定的服務,可以從背景啟動 Activity。
 */
class ScreenReaderService : AccessibilityService() {

    private val handler = Handler(Looper.getMainLooper())
    private val store = ScreenSnapshotStore.shared
    private var homePackages: Set<String> = emptySet()
    private var ignoredPackages: Set<String> = emptySet()
    private var pendingSnapshotPackage: String? = null
    private val gate = AssistantTriggerGate(TRIGGER_COOLDOWN_MS, SystemClock::elapsedRealtime)
    private var lastForegroundPkg: String? = null
    private var voiceCue: VoiceCue? = null

    private val snapshotRunnable = Runnable {
        val pkg = pendingSnapshotPackage ?: return@Runnable
        pendingSnapshotPackage = null
        val root = rootInActiveWindow ?: return@Runnable
        if (root.packageName?.toString() != pkg) return@Runnable
        store.put(pkg, collect(root))
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        running = true
        homePackages = buildHomePackages()
        ignoredPackages = buildIgnoredPackages()
        voiceCue = VoiceCue(this)
        // 服務(重新)連上時使用者可能已經停在某個 App 上,不會再有切換事件:主動抓一次
        val pkg = rootInActiveWindow?.packageName?.toString()
        if (pkg != null && pkg !in ignoredPackages && pkg !in ASSISTANT_PACKAGES) {
            lastForegroundPkg = pkg
            pendingSnapshotPackage = pkg
            handler.postDelayed(snapshotRunnable, SNAPSHOT_DELAY_MS)
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        val pkg = event.packageName?.toString() ?: return
        if (pkg in ASSISTANT_PACKAGES) {
            // 規則(基準、每輪一次、冷卻)見 AssistantTriggerGate
            val isStateChanged = event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
            if (gate.onAssistantEvent(isStateChanged) { matchingTexts(event) }) trigger()
            return
        }
        // 前景換成一般 App、桌面或一指視界自己:助理這一輪結束,下次出現可再觸發。
        // 輸入法、systemui 的視窗變化不算(它們可能在助理還開著時出現)。
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
            (pkg !in ignoredPackages || pkg == packageName || pkg in homePackages)
        ) {
            gate.endSession()
            // 桌面也記:回到桌面後喚起助理,不該拿之前 App 的快照充數
            if (pkg != packageName) lastForegroundPkg = pkg
        }
        if (pkg in ignoredPackages) return
        // 節流:畫面持續變動時只在停下 SNAPSHOT_DELAY_MS 後抓一次
        pendingSnapshotPackage = pkg
        handler.removeCallbacks(snapshotRunnable)
        handler.postDelayed(snapshotRunnable, SNAPSHOT_DELAY_MS)
    }

    override fun onInterrupt() = Unit

    override fun onUnbind(intent: Intent?): Boolean {
        running = false
        handler.removeCallbacksAndMessages(null)
        store.clear()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        running = false
        voiceCue?.shutdown()
        voiceCue = null
        super.onDestroy()
    }

    /**
     * Gemini 浮層不顯示使用者說的話(實機確認),只顯示回答,所以掃整個助理視窗找
     * 「圍繞螢幕分析的回答」([GeminiReplyTrigger]);若日後版本會顯示使用者的話,[TriggerPhrase] 也接得住。
     * 助理出現當下就已存在的文字不算(由 [AssistantTriggerGate] 記基準),避免舊回答誤觸發。
     */
    private fun matchingTexts(event: AccessibilityEvent): Set<String> {
        val root = event.source?.window?.root ?: return emptySet()
        val out = HashSet<String>()
        forEachNode(root, TRIGGER_SCAN_LIMIT) { n ->
            for (t in listOf(n.text, n.contentDescription)) {
                if (GeminiReplyTrigger.matches(t) || TriggerPhrase.matches(t)) out.add(t.toString())
            }
        }
        return out
    }

    private fun trigger() {
        // 已排程的快照不要在清空後又寫回
        handler.removeCallbacks(snapshotRunnable)
        pendingSnapshotPackage = null

        val text = when (val under = readUnderlyingApp()) {
            is Underlying.Text -> under.text
            // 助理底下是桌面:使用者沒在看任何 App,不拿舊快照充數
            Underlying.Home -> null
            // 讀不到底下視窗:快照屬於助理出現前最後一個前景 App 才用(不看時間,靜止畫面不會更新快照)
            Underlying.Unknown -> store.forPackage(lastForegroundPkg)?.text
        }
        Log.i(TAG, "trigger: ${if (text == null) "no screen text" else "${text.length} chars"}")
        performGlobalAction(GLOBAL_ACTION_BACK)
        // 代替 Gemini 回一句(使用者把助理語音關成靜音,這句走無障礙聲道照樣聽得到)
        // 沒讀到畫面文字就照實說,不要說「正在分析」卻停在首頁
        voiceCue?.speak(getString(if (text != null) R.string.screen_reader_voice_cue else R.string.screen_reader_voice_no_text))
        handler.postDelayed({
            startActivity(ScreenAnalysisLauncher.intent(this, text))
            store.clear()
        }, LAUNCH_DELAY_MS)
    }

    /**
     * 助理浮在上面時,底下的 App 視窗可能仍在 windows 清單裡(需要 flagRetrieveInteractiveWindows)。
     * 實機(Pixel 11 / Android 17)Gemini 浮層時清單只有 systemui 與 Gemini,讀不到底下 App,
     * 實際靠的是快照([ScreenSnapshotStore.forPackage]);這裡留給會列出底下視窗的機型。
     */
    private sealed interface Underlying {
        data class Text(val text: String) : Underlying
        data object Home : Underlying
        data object Unknown : Underlying
    }

    /** windows 依 Z 軸由上到下;跳過助理後遇到的第一個 App 視窗就是使用者原本在看的畫面。 */
    private fun readUnderlyingApp(): Underlying {
        val candidates = try { windows } catch (e: Exception) { emptyList() }
        for (w in candidates) {
            if (w.type != AccessibilityWindowInfo.TYPE_APPLICATION) continue
            val root = w.root ?: continue
            val pkg = root.packageName?.toString() ?: continue
            if (pkg in ASSISTANT_PACKAGES) continue
            if (pkg in homePackages) return Underlying.Home
            if (pkg in ignoredPackages) continue
            val text = collect(root)
            return if (text.isNotBlank()) Underlying.Text(text) else Underlying.Unknown
        }
        return Underlying.Unknown
    }

    private fun collect(root: AccessibilityNodeInfo): String {
        val out = ScreenTextCollector()
        val stack = ArrayDeque<AccessibilityNodeInfo>().apply { addLast(root) }
        var visited = 0
        while (stack.isNotEmpty() && visited < COLLECT_NODE_LIMIT && !out.isFull) {
            val n = stack.removeLast()
            visited++
            if (!n.isPassword) {
                out.add(n.text)
                if (n.text.isNullOrBlank()) out.add(n.contentDescription)
            }
            // 反向推入,讓輸出保持由上到下的閱讀順序
            for (i in n.childCount - 1 downTo 0) n.getChild(i)?.let { stack.addLast(it) }
        }
        return out.result()
    }

    private fun forEachNode(root: AccessibilityNodeInfo, limit: Int, action: (AccessibilityNodeInfo) -> Unit) {
        val stack = ArrayDeque<AccessibilityNodeInfo>().apply { addLast(root) }
        var visited = 0
        while (stack.isNotEmpty() && visited < limit) {
            val n = stack.removeLast()
            visited++
            if (!n.isPassword) action(n)
            for (i in 0 until n.childCount) n.getChild(i)?.let { stack.addLast(it) }
        }
    }

    /** 自己、系統 UI、桌面、輸入法的畫面不當成「使用者正在看的內容」。 */
    private fun buildIgnoredPackages(): Set<String> {
        val set = hashSetOf(packageName, "com.android.systemui", "android")
        set.addAll(homePackages)
        getSystemService(InputMethodManager::class.java)?.enabledInputMethodList?.forEach { set.add(it.packageName) }
        return set
    }

    /** 需要 manifest 的 <queries> HOME 宣告,Android 11+ 才查得到。 */
    private fun buildHomePackages(): Set<String> {
        val home = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        return packageManager.queryIntentActivities(home, 0).map { it.activityInfo.packageName }.toSet()
    }

    companion object {
        private const val TAG = "ScreenReaderService"

        /** Gemini 浮層多半屬於 Google App;另列 Gemini App 與舊版 Assistant。 */
        val ASSISTANT_PACKAGES = setOf(
            "com.google.android.googlequicksearchbox",
            "com.google.android.apps.bard",
            "com.google.android.apps.googleassistant",
        )

        private const val SNAPSHOT_DELAY_MS = 600L
        private const val TRIGGER_COOLDOWN_MS = 8_000L
        /** 返回鍵先關掉助理,再開一指視界;太早開可能被同一個返回鍵關掉。使用者要求 0.05 秒。 */
        private const val LAUNCH_DELAY_MS = 50L
        private const val COLLECT_NODE_LIMIT = 1500
        /** 助理浮層節點不多(實機約數十個),上限只防異常大的樹 */
        private const val TRIGGER_SCAN_LIMIT = 400

        /** 服務是否已連上;捷徑 Activity 用來判斷要不要引導使用者去開無障礙設定。 */
        @Volatile var running: Boolean = false
            private set
    }
}
