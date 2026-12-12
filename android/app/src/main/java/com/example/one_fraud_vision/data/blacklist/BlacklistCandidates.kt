package com.example.one_fraud_vision.data.blacklist

import com.example.one_fraud_vision.core.UrlExtractor

/** 把網址拆成「host 與各層上層網域」候選,供資料庫精確比對。 */
object BlacklistCandidates {
    private val secondLevelSuffixes = setOf(
        "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw", "mil.tw", "co.tw",
        "co.uk", "org.uk", "com.cn", "net.cn", "com.hk", "co.jp", "com.au", "com.sg", "com.my", "co.kr"
    )
    private val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun hostsFor(url: String): List<String> {
        val host = UrlExtractor.hostOf(url) ?: return emptyList()
        if (ipv4.matches(host)) return listOf(host)
        val labels = host.split('.').filter { it.isNotEmpty() }
        if (labels.size < 2) return emptyList()
        val out = ArrayList<String>()
        for (start in 0..labels.size - 2) {
            val candidate = labels.subList(start, labels.size).joinToString(".")
            if (candidate in secondLevelSuffixes) continue
            out.add(candidate)
        }
        return out
    }
}
