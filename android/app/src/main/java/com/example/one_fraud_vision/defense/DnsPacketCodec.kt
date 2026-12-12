package com.example.one_fraud_vision.defense

/** 從虛擬網卡讀到的 IPv4/UDP/53 DNS 查詢。[dns] 是 DNS 訊息的拷貝,不與讀取緩衝共用。 */
internal class DnsQueryPacket(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dns: ByteArray,
    /** 小寫、不含結尾點的 QNAME(根網域為空字串)。 */
    val domain: String,
    /** 問題段在 [dns] 內的結束位置(不含)。 */
    val questionEnd: Int
)

/** IPv4 / UDP / DNS 封包的解析與組裝(純 Kotlin,不依賴 Android)。 */
internal object DnsPacketCodec {
    private const val IPV4_HEADER = 20
    private const val UDP_HEADER = 8
    private const val DNS_HEADER = 12
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val MAX_NAME_WIRE = 255

    /**
     * 解析 [length] 個位元組的 IP 封包。只接受未分片、目的埠 53、QR=0、OPCODE=0、問題數=1 的
     * IPv4/UDP DNS 查詢;任何不合格、截斷或格式錯誤都回 null,不拋例外。
     * 問題段的 QNAME 不允許壓縮指標(第一個名稱前面沒有可指的東西,合法用戶端不會壓縮)。
     */
    fun parseQuery(buf: ByteArray, length: Int): DnsQueryPacket? {
        if (length < IPV4_HEADER || length > buf.size) return null
        val versionIhl = u8(buf, 0)
        if (versionIhl ushr 4 != 4) return null
        val ihl = (versionIhl and 0x0F) * 4
        if (ihl < IPV4_HEADER || ihl > length) return null
        val totalLen = u16(buf, 2)
        if (totalLen < ihl + UDP_HEADER || totalLen > length) return null
        // 低 14 位 = MF 旗標 + 分片位移;分片的查詢不處理(DF 位元 0x4000 不影響)
        if (u16(buf, 6) and 0x3FFF != 0) return null
        if (u8(buf, 9) != PROTO_UDP) return null

        val udp = ihl
        if (u16(buf, udp + 2) != DNS_PORT) return null
        val udpLen = u16(buf, udp + 4)
        if (udpLen < UDP_HEADER + DNS_HEADER || ihl + udpLen > totalLen) return null

        val dnsOff = udp + UDP_HEADER
        val dnsLen = udpLen - UDP_HEADER
        val flags = u16(buf, dnsOff + 2)
        if (flags and 0x8000 != 0) return null
        if ((flags ushr 11) and 0x0F != 0) return null
        if (u16(buf, dnsOff + 4) != 1) return null

        val dnsEnd = dnsOff + dnsLen
        var pos = dnsOff + DNS_HEADER
        val name = StringBuilder()
        var wireLen = 1
        while (true) {
            if (pos >= dnsEnd) return null
            val labelLen = u8(buf, pos)
            if (labelLen == 0) {
                pos++
                break
            }
            if (labelLen and 0xC0 != 0) return null
            if (pos + 1 + labelLen > dnsEnd) return null
            wireLen += 1 + labelLen
            if (wireLen > MAX_NAME_WIRE) return null
            if (name.isNotEmpty()) name.append('.')
            for (i in 0 until labelLen) name.append(asciiLower(buf[pos + 1 + i]))
            pos += 1 + labelLen
        }
        if (pos + 4 > dnsEnd) return null

        return DnsQueryPacket(
            srcIp = buf.copyOfRange(12, 16),
            dstIp = buf.copyOfRange(16, 20),
            srcPort = u16(buf, udp),
            dstPort = DNS_PORT,
            dns = buf.copyOfRange(dnsOff, dnsEnd),
            domain = name.toString(),
            questionEnd = pos + 4 - dnsOff
        )
    }

    /** 攔截回應:同 ID、QR=1、RA=1、RCODE=3(NXDOMAIN)、無答案,並回帶原問題段;包成 IPv4/UDP 封包。 */
    fun buildBlockedResponse(q: DnsQueryPacket): ByteArray {
        val question = q.questionEnd - DNS_HEADER
        val dns = ByteArray(DNS_HEADER + question)
        dns[0] = q.dns[0]
        dns[1] = q.dns[1]
        val rd = u16(q.dns, 2) and 0x0100
        put16(dns, 2, 0x8000 or rd or 0x0080 or 3)
        put16(dns, 4, 1)
        System.arraycopy(q.dns, DNS_HEADER, dns, DNS_HEADER, question)
        return buildUdpResponse(q, dns, 0, dns.size)!!
    }

    /** 把上游 DNS 回應 [payload] 包成回給原查詢者的 IPv4/UDP 封包;超過 IPv4 長度上限回 null。 */
    fun buildUdpResponse(q: DnsQueryPacket, payload: ByteArray, off: Int, len: Int): ByteArray? {
        val total = IPV4_HEADER + UDP_HEADER + len
        if (total > 0xFFFF) return null
        val out = ByteArray(total)
        out[0] = 0x45
        put16(out, 2, total)
        put16(out, 6, 0x4000)
        out[8] = 64
        out[9] = PROTO_UDP.toByte()
        System.arraycopy(q.dstIp, 0, out, 12, 4)
        System.arraycopy(q.srcIp, 0, out, 16, 4)
        put16(out, 10, ipv4HeaderChecksum(out, 0, IPV4_HEADER))
        put16(out, 20, q.dstPort)
        put16(out, 22, q.srcPort)
        put16(out, 24, UDP_HEADER + len)
        System.arraycopy(payload, off, out, IPV4_HEADER + UDP_HEADER, len)
        put16(out, 26, udpChecksum(out, IPV4_HEADER, total))
        return out
    }

    /** 回傳 IPv4 標頭(從 [off] 起 [headerLen] 位元組)的校驗和欄位「應有的值」;計算時把原欄位當 0。 */
    fun ipv4HeaderChecksum(buf: ByteArray, off: Int, headerLen: Int): Int {
        var sum = 0L
        var i = 0
        while (i < headerLen) {
            if (i != 10) sum += u16(buf, off + i)
            i += 2
        }
        return fold(sum).inv() and 0xFFFF
    }

    /**
     * 回傳 UDP 校驗和欄位「應有的值」(含偽標頭;計算時把原欄位當 0;結果 0 依 RFC 768 改為 0xFFFF)。
     * [buf] 是完整 IPv4 封包,UDP 區段為 [udpOff] 到 [totalLen]。
     */
    fun udpChecksum(buf: ByteArray, udpOff: Int, totalLen: Int): Int {
        val udpLen = totalLen - udpOff
        var sum = 0L
        for (i in 12 until 20 step 2) sum += u16(buf, i)
        sum += PROTO_UDP
        sum += udpLen
        var i = 0
        while (i + 1 < udpLen) {
            if (i != 6) sum += u16(buf, udpOff + i)
            i += 2
        }
        if (udpLen % 2 == 1) sum += u8(buf, udpOff + udpLen - 1) shl 8
        val result = fold(sum).inv() and 0xFFFF
        return if (result == 0) 0xFFFF else result
    }

    private fun fold(value: Long): Int {
        var s = value
        while (s ushr 16 != 0L) s = (s and 0xFFFF) + (s ushr 16)
        return s.toInt()
    }

    private fun asciiLower(b: Byte): Char {
        val c = b.toInt() and 0xFF
        return if (c in 'A'.code..'Z'.code) (c + 32).toChar() else c.toChar()
    }

    private fun u8(b: ByteArray, i: Int): Int = b[i].toInt() and 0xFF

    private fun u16(b: ByteArray, i: Int): Int = (u8(b, i) shl 8) or u8(b, i + 1)

    private fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v ushr 8).toByte()
        b[i + 1] = v.toByte()
    }
}
