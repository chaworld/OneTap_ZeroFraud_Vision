package com.example.one_fraud_vision.core

class BlacklistMatcher(entries: Collection<String>) {

    private class Entry(val normalized: String, val path: String)

    private val byHost = HashMap<String, MutableList<Entry>>()
    private val regexEntries = ArrayList<Pair<String, Regex>>()

    val size: Int

    init {
        var n = 0
        for (raw in entries) {
            val norm = normalizeEntry(raw) ?: continue
            if (norm.startsWith(REGEX_PREFIX)) {
                val re = try {
                    Regex(norm.removePrefix(REGEX_PREFIX))
                } catch (e: IllegalArgumentException) {
                    continue
                }
                regexEntries.add(norm to re)
            } else {
                val slash = norm.indexOf('/')
                val host = if (slash < 0) norm else norm.substring(0, slash)
                val path = if (slash < 0) "" else norm.substring(slash)
                byHost.getOrPut(host) { ArrayList() }.add(Entry(norm, path))
            }
            n++
        }
        size = n
    }

    fun match(urls: List<String>): List<BlacklistHit> {
        return urls.mapNotNull { matchOne(it) }
    }

    private fun matchOne(url: String): BlacklistHit? {
        val hp = UrlExtractor.hostAndPath(UrlExtractor.normalize(url))
        if (hp != null) {
            val hostPath = hp.first + hp.second
            var candidate = hp.first
            while (true) {
                val list = byHost[candidate]
                if (list != null) {
                    for (e in list) {
                        if (e.path.isEmpty() || hostPath.startsWith(e.normalized)) {
                            return BlacklistHit(url, e.normalized)
                        }
                    }
                }
                val dot = candidate.indexOf('.')
                if (dot < 0) break
                candidate = candidate.substring(dot + 1)
            }
        }
        if (regexEntries.isNotEmpty()) {
            val lower = url.trim().lowercase()
            for ((norm, re) in regexEntries) {
                if (re.containsMatchIn(lower)) return BlacklistHit(url, norm)
            }
        }
        return null
    }

    companion object {
        private const val REGEX_PREFIX = "re:"
        private val schemeRegex = Regex("^[a-z][a-z0-9+.\\-]*://")
        private val portRegex = Regex(":\\d*$")

        fun normalizeEntry(raw: String): String? {
            var s = raw.trim().trimStart('\ufeff').trim()
            if (s.isEmpty()) return null
            if (s.lowercase().startsWith(REGEX_PREFIX)) {
                val body = s.substring(REGEX_PREFIX.length)
                return if (body.isEmpty()) null else REGEX_PREFIX + body
            }
            s = schemeRegex.replace(s.lowercase(), "")
            val cut = s.indexOfFirst { it == '?' || it == '#' }
            if (cut >= 0) s = s.substring(0, cut)
            s = s.trimEnd('/')
            val slash = s.indexOf('/')
            var host = if (slash < 0) s else s.substring(0, slash)
            val path = if (slash < 0) "" else s.substring(slash)
            host = portRegex.replace(host.substringAfterLast('@'), "").trimEnd('.')
            host = host.removePrefix("www.")
            if (host.isEmpty()) return null
            return host + path
        }
    }
}
