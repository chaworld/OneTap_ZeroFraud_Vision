package com.example.one_fraud_vision.defense

import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * DNS 過濾的封包迴圈:從 [channel] 讀封包,命中 [blocklist] 的 DNS 查詢直接回 NXDOMAIN 並呼叫 [onBlocked],
 * 其餘 DNS 查詢交給 [forward] 轉送上游後把回應寫回,其他封包丟棄。不依賴 Android。
 *
 * [run] 會阻塞呼叫它的執行緒直到 [stop] 或通道關閉,結束時關閉通道並停掉轉送執行緒。
 */
internal class DnsVpnEngine(
    private val channel: PacketChannel,
    private val blocklist: () -> DnsBlocklist,
    private val forward: (ByteArray) -> ByteArray?,
    private val onBlocked: (domain: String, atMillis: Long) -> Unit,
    private val clock: () -> Long = System::currentTimeMillis,
    private val onError: (message: String, cause: Throwable?) -> Unit = { _, _ -> }
) {
    @Volatile
    private var running = true

    private val executor = ThreadPoolExecutor(
        FORWARD_THREADS, FORWARD_THREADS, 30, TimeUnit.SECONDS,
        LinkedBlockingQueue(FORWARD_QUEUE),
        NamedDaemonThreadFactory,
        ThreadPoolExecutor.DiscardPolicy()
    ).apply { allowCoreThreadTimeOut(true) }

    val stopRequested: Boolean get() = !running

    fun stop() {
        running = false
    }

    fun run() {
        val buf = ByteArray(READ_BUFFER)
        try {
            while (running) {
                val n = try {
                    channel.read(buf)
                } catch (e: IOException) {
                    if (running) onError("讀取 VPN 通道失敗", e)
                    break
                }
                if (n < 0) break
                if (n == 0) continue
                try {
                    handle(buf, n)
                } catch (e: Exception) {
                    onError("處理封包失敗,已丟棄", e)
                }
            }
        } finally {
            close()
        }
    }

    /** 關閉通道並停掉轉送執行緒;可重複呼叫。 */
    fun close() {
        running = false
        executor.shutdownNow()
        try {
            channel.close()
        } catch (e: IOException) {
            onError("關閉 VPN 通道失敗", e)
        }
    }

    private fun handle(buf: ByteArray, length: Int) {
        val query = DnsPacketCodec.parseQuery(buf, length) ?: return
        if (blocklist().isBlocked(query.domain)) {
            write(DnsPacketCodec.buildBlockedResponse(query))
            onBlockedSafely(query.domain)
        } else {
            executor.execute { forwardAndReply(query) }
        }
    }

    private fun forwardAndReply(query: DnsQueryPacket) {
        try {
            val dnsResponse = forward(query.dns) ?: return
            val packet = DnsPacketCodec.buildUdpResponse(query, dnsResponse, 0, dnsResponse.size) ?: return
            write(packet)
        } catch (e: Exception) {
            onError("轉送 DNS 查詢失敗", e)
        }
    }

    private fun write(packet: ByteArray) {
        try {
            channel.write(packet, 0, packet.size)
        } catch (e: IOException) {
            if (running) onError("寫回 VPN 通道失敗", e)
        }
    }

    private fun onBlockedSafely(domain: String) {
        try {
            onBlocked(domain, clock())
        } catch (e: Exception) {
            onError("攔截事件回報失敗", e)
        }
    }

    private object NamedDaemonThreadFactory : ThreadFactory {
        private val count = AtomicInteger()

        override fun newThread(r: Runnable): Thread =
            Thread(r, "defense-fwd-${count.incrementAndGet()}").apply { isDaemon = true }
    }

    private companion object {
        const val READ_BUFFER = 32768
        const val FORWARD_THREADS = 16
        const val FORWARD_QUEUE = 64
    }
}
