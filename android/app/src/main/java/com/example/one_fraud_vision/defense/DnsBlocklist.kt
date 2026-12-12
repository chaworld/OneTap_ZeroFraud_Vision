package com.example.one_fraud_vision.defense

import com.example.one_fraud_vision.core.BlacklistMatcher
import com.example.one_fraud_vision.data.blacklist.BlacklistCandidates

/**
 * DNS 層的黑名單:只收「純網域」條目(整個網域與其子網域都擋)。
 * 比對語意沿用既有黑名單:條目經 [BlacklistMatcher.normalizeEntry] 正規化(小寫、去 www.、去結尾點),
 * 查詢網域經 [BlacklistCandidates.hostsFor] 展開成「本身與各層上層網域」(含其二級後綴略過規則)。
 * 帶路徑的條目(example.com/x)與 re: 正規表示式條目在 DNS 層看不到路徑,無法精確比對,一律略過,
 * 以免把整個正常網域(例如共用主機)誤擋。
 */
internal class DnsBlocklist private constructor(private val domains: Set<String>) {

    val size: Int get() = domains.size

    fun isBlocked(qname: String): Boolean =
        domains.isNotEmpty() && BlacklistCandidates.hostsFor(qname).any { it in domains }

    companion object {
        val EMPTY = DnsBlocklist(emptySet())

        fun fromEntries(entries: Collection<String>): DnsBlocklist {
            val set = HashSet<String>(entries.size * 2)
            for (raw in entries) {
                val norm = BlacklistMatcher.normalizeEntry(raw) ?: continue
                if (norm.startsWith("re:") || norm.indexOf('/') >= 0) continue
                set.add(norm)
            }
            return DnsBlocklist(set)
        }
    }
}
