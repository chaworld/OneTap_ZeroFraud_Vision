package com.example.one_fraud_vision.defense

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * 把一個 DNS 查詢用 UDP 轉給上游並等回應。每次查詢用獨立的 socket,送出前先交給 [protect]
 * (VpnService.protect)讓它繞過 VPN,避免轉送封包又被自己攔回來。不依賴 Android。
 */
internal class UdpDnsForwarder(
    private val upstream: () -> InetAddress,
    private val protect: (DatagramSocket) -> Boolean,
    private val port: Int = 53,
    private val timeoutMs: Int = 5000
) {
    /** 回傳上游的 DNS 回應;逾時、socket 保護失敗或網路錯誤回 null(由用戶端自行重試)。 */
    fun forward(query: ByteArray): ByteArray? {
        if (query.size < 2) return null
        DatagramSocket().use { socket ->
            if (!protect(socket)) return null
            socket.connect(upstream(), port)
            socket.send(DatagramPacket(query, query.size))
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            val buf = ByteArray(RESPONSE_BUFFER)
            while (true) {
                val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0) return null
                socket.soTimeout = remainingMs.toInt()
                val packet = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(packet)
                } catch (e: SocketTimeoutException) {
                    return null
                }
                if (packet.length >= buf.size) return null
                if (isResponseTo(query, buf, packet.length)) return buf.copyOf(packet.length)
            }
        }
    }

    private fun isResponseTo(query: ByteArray, response: ByteArray, length: Int): Boolean =
        length >= 12 &&
            response[0] == query[0] && response[1] == query[1] &&
            (response[2].toInt() and 0x80) != 0

    companion object {
        /** 回應緩衝;DNS over UDP 的實務上限(EDNS 通常 ≤ 4096)。收滿視為超長而丟棄。 */
        const val RESPONSE_BUFFER = 4096
    }
}
