package com.example.one_fraud_vision.defense

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.example.one_fraud_vision.MainActivity
import com.example.one_fraud_vision.R

/**
 * 本機 VPN,只接管 DNS:虛擬網卡只有一個私有 /32 位址,路由只加「假 DNS 位址」/32,
 * 因此系統只會把 DNS 查詢送進來,其餘流量完全不經過這裡。封包處理在 [DnsVpnEngine]。
 */
class DefenseVpnService : VpnService() {
    @Volatile
    private var engine: DnsVpnEngine? = null

    @Volatile
    private var ready = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == DefenseController.ACTION_STOP) {
            DefenseController.publish(DefenseState.Off)
            teardown()
            return START_NOT_STICKY
        }
        if (engine != null) {
            enterForeground()
            DefenseController.publish(if (ready) DefenseState.On else DefenseState.Starting)
            return START_STICKY
        }
        DefenseController.setEnabled(this, true)
        DefenseController.publish(DefenseState.Starting)
        val tun = try {
            establishTun()
        } catch (e: Exception) {
            Log.w(TAG, "建立 VPN 通道失敗", e)
            null
        }
        val foregroundOk = enterForeground()
        if (tun == null || !foregroundOk) {
            tun?.close()
            val message = if (tun == null) {
                DefenseRules.tunnelFailureMessage(consentMissing = DefenseController.prepareIntent(this) != null)
            } else {
                MSG_NO_FOREGROUND
            }
            DefenseController.publish(DefenseState.Error(message))
            stopSelf()
            return START_NOT_STICKY
        }
        startEngine(tun)
        return START_STICKY
    }

    private fun establishTun(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.defense_session_name))
            .setMtu(TUN_MTU)
            .setBlocking(true)
            .addAddress(TUN_ADDRESS, 32)
            .addDnsServer(DNS_ADDRESS)
            .addRoute(DNS_ADDRESS, 32)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        builder.addDisallowedApplication(packageName)
        return builder.establish()
    }

    private fun startEngine(tun: ParcelFileDescriptor) {
        val app = applicationContext
        val forwarder = UdpDnsForwarder(
            upstream = { DefenseController.upstreamAddress(app) },
            protect = { socket -> protect(socket) }
        )
        val newEngine = DnsVpnEngine(
            channel = TunPacketChannel(tun),
            blocklist = { DnsBlocklistStore.current },
            forward = forwarder::forward,
            onBlocked = { domain, at -> DefenseController.recorder?.onBlocked(domain, at) },
            onError = { message, cause -> Log.w(TAG, message, cause) }
        )
        engine = newEngine
        Thread({ runEngine(newEngine, app) }, "defense-dns").apply { isDaemon = true }.start()
    }

    private fun runEngine(running: DnsVpnEngine, app: Context) {
        var failure: Exception? = null
        try {
            DnsBlocklistStore.reload(app)
            if (!running.stopRequested) {
                ready = true
                DefenseController.publish(DefenseState.On)
                running.run()
            }
        } catch (e: Exception) {
            Log.w(TAG, "DNS 過濾中止", e)
            failure = e
        } finally {
            running.close()
        }
        // 由 onDestroy / onRevoke 要求停止時 engine 已被清掉,狀態由它們負責;否則是自己中斷,要回報錯誤
        if (engine !== running) return
        DefenseController.publish(DefenseState.Error(if (failure != null) MSG_LOAD_FAILED else MSG_TUNNEL_LOST))
        teardown()
    }

    override fun onRevoke() {
        DefenseController.setEnabled(this, false)
        DefenseController.publish(DefenseState.Off)
        teardown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdownEngine()
        DefenseController.publish(DefenseRules.stateAfterServiceEnds(DefenseController.state.value))
        super.onDestroy()
    }

    /**
     * 停掉引擎(它會關掉虛擬網卡)、收掉前景通知並結束服務。建立 VPN 後系統會綁住本服務,
     * 此時 stopSelf 不會觸發 [onDestroy],所以收尾不能只靠 onDestroy。
     */
    private fun teardown() {
        shutdownEngine()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun shutdownEngine() {
        ready = false
        engine?.stop()
        engine = null
        DnsBlocklistStore.clear()
    }

    /** 以前景服務執行並顯示常駐通知;先試 systemExempted(VPN 專用),被拒再退 specialUse。 */
    private fun enterForeground(): Boolean {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return tryStartForeground("") { startForeground(NOTIFICATION_ID, notification) }
        }
        return FOREGROUND_TYPES.any { type ->
            tryStartForeground("(type=$type)") { startForeground(NOTIFICATION_ID, notification, type) }
        }
    }

    private fun tryStartForeground(label: String, start: () -> Unit): Boolean =
        try {
            start()
            true
        } catch (e: Exception) {
            Log.w(TAG, "startForeground$label 失敗", e)
            false
        }

    private fun buildNotification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID, getString(R.string.defense_channel_name), NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.defense_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_defense_shield)
            .setContentTitle(getString(R.string.defense_notification_title))
            .setContentText(getString(R.string.defense_notification_text))
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private companion object {
        const val TAG = "DefenseVpnService"
        const val CHANNEL_ID = "defense_service"
        const val NOTIFICATION_ID = 0x0D45
        const val TUN_ADDRESS = "10.111.0.2"
        const val DNS_ADDRESS = "10.111.0.1"

        /** 虛擬網卡只走 DNS,放大 MTU 讓上游較大的 EDNS 回應(≤ 4096 位元組)不必分片。 */
        const val TUN_MTU = 8192
        const val MSG_NO_FOREGROUND = "系統不允許以前景服務執行主動防禦"
        const val MSG_LOAD_FAILED = "黑名單載入失敗,主動防禦已停止"
        const val MSG_TUNNEL_LOST = "VPN 通道中斷,主動防禦已停止"

        val FOREGROUND_TYPES = intArrayOf(
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        )
    }
}
