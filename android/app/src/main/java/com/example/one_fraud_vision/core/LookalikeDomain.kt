package com.example.one_fraud_vision.core

/**
 * 仿冒網域偵測(移植自 iOS LookalikeDomain)。全部在裝置端比對,不使用網路。
 * punycode / mixedScript / govImpersonation / similar / embedded 為 HIGH;brandName / brandInLabel 為 MEDIUM。
 * 官方網域本身與其子網域一律不報。
 */
object LookalikeDomain {

    data class Official(val domain: String, val name: String)

    enum class Kind { PUNYCODE, MIXED_SCRIPT, GOV_IMPERSONATION, SIMILAR, EMBEDDED, BRAND_NAME, BRAND_IN_LABEL }

    enum class Severity { HIGH, MEDIUM }

    data class Hit(
        val kind: Kind,
        val host: String,
        /** 被仿冒的官方網域;punycode、混用文字系統沒有 */
        val officialDomain: String?,
        val brandName: String?
    ) {
        val severity: Severity
            get() = if (kind == Kind.BRAND_NAME || kind == Kind.BRAND_IN_LABEL) Severity.MEDIUM else Severity.HIGH

        /** 給日誌看的一句話 */
        val summary: String
            get() {
                val name = brandName.orEmpty()
                val domain = officialDomain.orEmpty()
                return when (kind) {
                    Kind.PUNYCODE -> "網域 $host 含 punycode(xn--)，可能是用相似字偽裝"
                    Kind.MIXED_SCRIPT -> "網域 $host 同一段混用不同文字系統，可能是用相似字偽裝"
                    Kind.GOV_IMPERSONATION -> "網域 $host 不是 .gov.tw，卻含有 gov.tw 字樣"
                    Kind.SIMILAR -> "網域 $host 和「$name」官方網域 $domain 很像"
                    Kind.EMBEDDED -> "網域 $host 把「$name」官方網域 $domain 拆開放進自己的名稱裡"
                    Kind.BRAND_NAME -> "網域 $host $BRAND_REASON($name:$domain)"
                    Kind.BRAND_IN_LABEL ->
                        "網域 $host 含有「${shortName(name)}」的名稱，但不是官方網域($domain)"
                }
            }
    }

    /** [severity]:有任何 HIGH 就是 HIGH,只有品牌名稱類是 MEDIUM,沒有命中為 null */
    data class LookalikeResult(val hits: List<Hit>) {
        val severity: Severity?
            get() = when {
                hits.isEmpty() -> null
                hits.any { it.severity == Severity.HIGH } -> Severity.HIGH
                else -> Severity.MEDIUM
            }
    }

    const val BRAND_REASON = "用了品牌名稱，但不是台灣官方網域"
    const val MAX_DISTANCE = 2
    const val SHORT_DOMAIN_LENGTH = 8
    const val MIN_BRAND_TOKEN_LENGTH = 5
    private val genericBrandTokens = setOf("family")

    val officialDomains: List<Official> = listOf(
        Official("gov.tw", "政府機關"),
        Official("post.gov.tw", "中華郵政"),
        Official("mof.gov.tw", "財政部"),
        Official("npa.gov.tw", "警政署"),
        Official("165.npa.gov.tw", "165 反詐騙"),
        Official("shopee.tw", "蝦皮"),
        Official("momoshop.com.tw", "momo 購物網"),
        Official("pchome.com.tw", "PChome"),
        Official("line.me", "LINE"),
        Official("cathaybk.com.tw", "國泰世華銀行"),
        Official("ctbcbank.com", "中國信託"),
        Official("esunbank.com", "玉山銀行"),
        Official("taiwanpay.com.tw", "台灣 Pay"),
        Official("7-11.com.tw", "7-ELEVEN"),
        Official("family.com.tw", "全家便利商店"),
        Official("tcat.com.tw", "黑貓宅急便"),
        Official("kerrytj.com", "嘉里大榮物流")
    )

    // MARK: - 對外介面

    /** 檢查多個網址(可不含 scheme),同一個 host 同一類同一官方網域只留一筆 */
    fun check(urls: List<String>): LookalikeResult {
        val seen = HashSet<String>()
        val hits = ArrayList<Hit>()
        for (url in urls) {
            val host = normalizeHost(url) ?: continue
            for (hit in checkHost(host)) {
                if (seen.add("${hit.host}|${hit.kind}|${hit.officialDomain.orEmpty()}")) hits.add(hit)
            }
        }
        return LookalikeResult(hits)
    }

    fun check(url: String): LookalikeResult = check(listOf(url))

    /** 官方名稱去掉結尾的「銀行」(中國信託銀行 → 中國信託) */
    fun shortName(name: String): String = if (name.endsWith("銀行")) name.dropLast(2) else name

    /** host 就是官方網域,或是它的子網域 */
    fun isOfficial(host: String): Boolean =
        officialDomains.any { host == it.domain || host.endsWith("." + it.domain) }

    /** 檢查一個已正規化(小寫、去 www.)的 host */
    fun checkHost(rawHost: String): List<Hit> {
        val host = rawHost.lowercase()
        val labels = host.split('.').filter { it.isNotEmpty() }
        if (labels.size < 2 || isOfficial(host)) return emptyList()

        val hits = ArrayList<Hit>()
        if (labels.any { it.startsWith("xn--") }) hits.add(Hit(Kind.PUNYCODE, host, null, null))
        if (labels.any { hasMixedScripts(it) }) hits.add(Hit(Kind.MIXED_SCRIPT, host, null, null))

        val impersonatesGov = containsGovTw(host)
        if (impersonatesGov) {
            val gov = officialDomains[0]
            hits.add(Hit(Kind.GOV_IMPERSONATION, host, gov.domain, gov.name))
        }

        val normalizedLabels = hyphenAsDot(confusableNormalized(host)).split('.').filter { it.isNotEmpty() }
        for (official in officialDomains) {
            // 官方網域被拆開放進別的網域(gov.tw 已經由 govImpersonation 回報)
            if (!(impersonatesGov && official.domain == "gov.tw")) {
                val officialLabels = hyphenAsDot(confusableNormalized(official.domain)).split('.').filter { it.isNotEmpty() }
                if (containsSequence(normalizedLabels, officialLabels)) {
                    hits.add(Hit(Kind.EMBEDDED, host, official.domain, official.name))
                    continue
                }
            }
            if (usesBrandLabel(labels, official)) {
                hits.add(Hit(Kind.BRAND_NAME, host, official.domain, official.name))
                continue
            }
            if (isSimilar(labels, official)) hits.add(Hit(Kind.SIMILAR, host, official.domain, official.name))
        }
        // 品牌代號藏在標籤裡:只在上面都沒命中時才回報(已是 high 的主機維持 high)
        if (hits.isEmpty()) {
            brandInLabelOfficial(host)?.let { hits.add(Hit(Kind.BRAND_IN_LABEL, host, it.domain, it.name)) }
        }
        return hits
    }

    // MARK: - 相似度

    /** 容易混淆的字元正規化:rn→m、vv→w、0→o、1→l(先處理兩個字元的) */
    fun confusableNormalized(text: String): String =
        text.lowercase().replace("rn", "m").replace("vv", "w").replace("0", "o").replace("1", "l")

    private fun brandLabel(official: Official): String? =
        if (official.domain.endsWith("gov.tw")) null else official.domain.split('.').first()

    private fun usesBrandLabel(labels: List<String>, official: Official): Boolean {
        val brand = brandLabel(official) ?: return false
        return labels.dropLast(1).contains(brand)
    }

    private fun isSimilar(labels: List<String>, official: Official): Boolean {
        val officialCount = official.domain.split('.').size
        val candidate = labels.takeLast(officialCount).joinToString(".")
        if (candidate == official.domain) return false
        val normalizedOfficial = confusableNormalized(official.domain)
        val limit = if (normalizedOfficial.length < SHORT_DOMAIN_LENGTH) 0 else MAX_DISTANCE
        return editDistance(codePoints(confusableNormalized(candidate)), codePoints(normalizedOfficial)) <= limit
    }

    private fun brandInLabelOfficial(host: String): Official? {
        val segments = host.split('.', '-').filter { it.isNotEmpty() }.toSet()
        return officialDomains.firstOrNull { official ->
            val token = brandLabel(official) ?: return@firstOrNull false
            token.length >= MIN_BRAND_TOKEN_LENGTH && token !in genericBrandTokens && token in segments
        }
    }

    private fun hyphenAsDot(text: String): String = text.replace('-', '.')

    private fun containsSequence(haystack: List<String>, needle: List<String>): Boolean {
        if (needle.isEmpty() || haystack.size < needle.size) return false
        for (start in 0..(haystack.size - needle.size)) {
            if (haystack.subList(start, start + needle.size) == needle) return true
        }
        return false
    }

    /** 含有 gov.tw 或 gov-tw 字樣(後面接結尾、點或連字號,gov.twin.com 這類不算) */
    private fun containsGovTw(host: String): Boolean {
        for (needle in listOf("gov.tw", "gov-tw")) {
            var from = 0
            while (true) {
                val idx = host.indexOf(needle, from)
                if (idx < 0) break
                val after = idx + needle.length
                if (after == host.length || host[after] == '.' || host[after] == '-') return true
                from = after
            }
        }
        return false
    }

    private fun codePoints(s: String): IntArray = s.codePoints().toArray()

    internal fun editDistance(a: IntArray, b: IntArray): Int {
        if (a.isEmpty()) return b.size
        if (b.isEmpty()) return a.size
        var previous = IntArray(b.size + 1) { it }
        for (i in a.indices) {
            val current = IntArray(b.size + 1)
            current[0] = i + 1
            for (j in b.indices) {
                current[j + 1] = minOf(previous[j + 1] + 1, current[j] + 1, previous[j] + if (a[i] == b[j]) 0 else 1)
            }
            previous = current
        }
        return previous[b.size]
    }

    // MARK: - 文字系統

    /** 同一段網域裡的字母來自兩種以上的文字系統 */
    internal fun hasMixedScripts(label: String): Boolean {
        val scripts = HashSet<Int>()
        label.codePoints().forEach { cp ->
            if (Character.isAlphabetic(cp)) scripts.add(scriptOf(cp))
        }
        return scripts.size >= 2
    }

    private fun scriptOf(cp: Int): Int = when (cp) {
        in 0x41..0x5A, in 0x61..0x7A, in 0x00C0..0x024F -> 1 // latin
        in 0x0400..0x052F -> 2 // cyrillic
        in 0x0370..0x03FF -> 3 // greek
        in 0x3400..0x4DBF, in 0x4E00..0x9FFF, in 0xF900..0xFAFF -> 4 // han
        in 0x3040..0x30FF -> 5 // kana
        in 0x1100..0x11FF, in 0xAC00..0xD7AF -> 6 // hangul
        else -> 7
    }

    // MARK: - host 正規化(對齊 iOS Scam165CSV.normalizeHost)

    private const val EDGE_NOISE = "?？;；,，、.。\"'“”‘’「」『』　\u200b\u200c\u200d\u2060\ufeff"

    private fun isEdgeNoise(c: Char): Boolean = c.isWhitespace() || c in EDGE_NOISE

    /** 把網址或網域正規化成小寫 host(去 www.、port、帳密);取不出或沒有點時為 null */
    internal fun normalizeHost(raw: String): String? {
        var text = raw.trim(::isEdgeNoise)
        if (text.isEmpty()) return null
        text = text.filter { it != '\t' && it != '\r' && it != '\n' }
        var host = hostname(if (text.contains("://")) text else "//$text") ?: return null
        host = host.trim('.').lowercase()
        if (host.startsWith("*.")) host = host.drop(2)
        if (host.startsWith("www.")) host = host.drop(4)
        if (host.isEmpty() || !host.contains('.')) return null
        return host
    }

    private fun hostname(url: String): String? {
        var rest = url
        val colon = rest.indexOf(':')
        if (colon > 0) {
            val candidate = rest.substring(0, colon)
            val first = candidate.first()
            if (first.code < 128 && first.isLetter() &&
                candidate.all { it.code < 128 && (it.isLetterOrDigit() || it == '+' || it == '-' || it == '.') }
            ) rest = rest.substring(colon + 1)
        }
        if (!rest.startsWith("//")) return null
        rest = rest.substring(2)
        val netloc = rest.takeWhile { it != '/' && it != '?' && it != '#' }
        if (netloc.contains('[') != netloc.contains(']')) return null
        var hostinfo = netloc
        val at = hostinfo.lastIndexOf('@')
        if (at >= 0) hostinfo = hostinfo.substring(at + 1)
        val open = hostinfo.indexOf('[')
        val name = if (open >= 0) hostinfo.substring(open + 1).takeWhile { it != ']' } else hostinfo.takeWhile { it != ':' }
        return name.ifEmpty { null }
    }
}
