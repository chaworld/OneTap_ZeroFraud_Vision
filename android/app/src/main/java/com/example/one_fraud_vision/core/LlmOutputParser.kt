package com.example.one_fraud_vision.core

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser

object LlmOutputParser {

    private const val MAX_ACTIONS = 3
    private val placeholders = setOf("無", "沒有", "none", "n/a", "null", "-", "—")
    private val closedThink = Regex("<think>.*?</think>", RegexOption.DOT_MATCHES_ALL)
    private val openThink = Regex("<think>.*", RegexOption.DOT_MATCHES_ALL)
    private val fence = Regex("```[A-Za-z]*")
    private val riskLine = Regex("風險(?:等級)?\\s*[:：]\\s*(極度危險|高度風險|潛在風險|低|中|高)")
    private val riskJsonField = Regex("\"risk\"\\s*:\\s*\"([^\"]+)\"")

    /** 模型只准給低/中/高;「無法判定」只有地端閘門能產生,模型寫了就當沒給等級。 */
    private fun modelLevel(s: String?): RiskLevel? = RiskLevel.parse(s)?.takeIf { it != RiskLevel.UNDETERMINED }

    fun parse(raw: String): LlmVerdict {
        var text = closedThink.replace(raw, "")
        text = openThink.replace(text, "")
        text = fence.replace(text, "").trim()

        val obj = firstJsonObject(text)
        if (obj != null) {
            val level = modelLevel(str(obj.get("risk")))
            if (level != null) {
                val reasons = ArrayList<String>()
                val arr = obj.get("reasons")
                if (arr != null && arr.isJsonArray) {
                    for (e in arr.asJsonArray) str(e)?.let { if (it.isNotBlank()) reasons.add(it) }
                }
                val advice = content(str(obj.get("advice")))
                return LlmVerdict(
                    level, content(str(obj.get("scam_type"))), reasons, advice, raw, true,
                    conclusion = content(str(obj.get("conclusion"))),
                    actions = parseActions(obj.get("actions"), advice)
                )
            }
        }
        val level = riskLine.find(text)?.let { modelLevel(it.groupValues[1]) }
            ?: riskJsonField.find(text)?.let { modelLevel(it.groupValues[1]) }
        return LlmVerdict(level, null, emptyList(), null, raw, false)
    }

    /**
     * 嚴格驗證(上雲分流用):清掉思考區塊與圍欄後,必須有 JSON 物件,且 risk 欄位 trim 後完全等於「低」「中」「高」其中之一。
     * "low"、"安全"、"低風險"、空字串、缺欄位、解析失敗一律回 null(= 異常)。不影響 [parse] 的寬鬆解析。
     */
    fun strictRisk(raw: String): RiskLevel? {
        var text = closedThink.replace(raw, "")
        text = openThink.replace(text, "")
        text = fence.replace(text, "").trim()
        val value = str(firstJsonObject(text)?.get("risk"))?.trim() ?: return null
        return when (value) {
            "低" -> RiskLevel.LOW
            "中" -> RiskLevel.MEDIUM
            "高" -> RiskLevel.HIGH
            else -> null
        }
    }

    private fun parseActions(e: JsonElement?, advice: String?): List<String> {
        val items = ArrayList<String>()
        when {
            e == null -> Unit
            e.isJsonArray -> for (item in e.asJsonArray) str(item)?.let { items.add(it) }
            e.isJsonPrimitive -> items.addAll(e.asString.split('\n'))
        }
        return items.mapNotNull { content(it) }.take(MAX_ACTIONS).ifEmpty { listOfNotNull(advice) }
    }

    /** trim 後為空白或「無」之類的佔位值時回 null,否則回 trim 後的字串。 */
    private fun content(s: String?): String? =
        s?.trim()?.takeIf { it.isNotEmpty() && it.lowercase() !in placeholders }

    private fun str(e: JsonElement?): String? =
        if (e != null && e.isJsonPrimitive) e.asString else null

    private fun firstJsonObject(text: String): JsonObject? {
        val start = text.indexOf('{')
        if (start < 0) return null
        var depth = 0
        var inString = false
        var escaped = false
        for (i in start until text.length) {
            val c = text[i]
            if (inString) {
                if (escaped) escaped = false
                else if (c == '\\') escaped = true
                else if (c == '"') inString = false
                continue
            }
            when (c) {
                '"' -> inString = true
                '{' -> depth++
                '}' -> {
                    depth--
                    if (depth == 0) {
                        return try {
                            val el = JsonParser.parseString(text.substring(start, i + 1))
                            if (el.isJsonObject) el.asJsonObject else null
                        } catch (e: Exception) {
                            null
                        }
                    }
                }
            }
        }
        return null
    }
}
