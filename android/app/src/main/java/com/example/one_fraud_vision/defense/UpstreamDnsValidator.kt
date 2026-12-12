package com.example.one_fraud_vision.defense

/** 上游 DNS 位址的驗證與轉換(純邏輯)。只接受嚴格的 IPv4 點分十進位。 */
internal object UpstreamDnsValidator {

    /** 合法回 4 個位元組;不合法回 null。不修剪空白,呼叫端自行 trim。 */
    fun parseIpv4(text: String): ByteArray? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val p = parts[i]
            if (p.isEmpty() || p.length > 3) return null
            if (p.any { it !in '0'..'9' }) return null
            if (p.length > 1 && p[0] == '0') return null
            val v = p.toInt()
            if (v > 255) return null
            out[i] = v.toByte()
        }
        val first = out[0].toInt() and 0xFF
        // 0.x.x.x(此網路)與 224 以上(群播、保留、廣播)不可能是 DNS 伺服器
        if (first == 0 || first >= 224) return null
        return out
    }

    fun isValidIpv4(text: String): Boolean = parseIpv4(text) != null
}
