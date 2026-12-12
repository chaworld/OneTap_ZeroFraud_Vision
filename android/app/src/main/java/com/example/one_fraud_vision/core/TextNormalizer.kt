package com.example.one_fraud_vision.core

import java.text.Normalizer

/**
 * 規則比對前的文字正規化(移植自 iOS TextNormalizer)。只用來比對,不改送出的文字。
 * 步驟:NFKC → 移除零寬字元 → 簡轉繁(可注入)→ 台灣用字修正 → 刪除兩個漢字之間的空白/標點/符號。
 */
object TextNormalizer {

    /** 簡轉繁轉換器。正式環境用 android.icu 的 Hans-Hant;JVM 單元測試注入自帶小字表的 fake。 */
    fun interface HansHantConverter {
        fun convert(text: String): String
    }

    /** 取不到系統轉換器(例如 JVM 單元測試沒有 android.icu)時略過簡轉繁,維持原文。 */
    private val systemConverter: HansHantConverter by lazy {
        try {
            val transliterator = android.icu.text.Transliterator.getInstance("Hans-Hant")
            HansHantConverter { text ->
                try {
                    synchronized(transliterator) { transliterator.transliterate(text) }
                } catch (_: Throwable) {
                    text
                }
            }
        } catch (_: Throwable) {
            HansHantConverter { it }
        }
    }

    private val taiwanVariants = listOf(
        "賬" to "帳",
        "網絡" to "網路",
        "身份" to "身分",
        "回復" to "回覆"
    )

    private val separatorBetweenHan = Regex("(?<=\\p{IsHan})[\\s\\p{P}\\p{S}]+(?=\\p{IsHan})")

    fun normalize(text: String, converter: HansHantConverter = systemConverter): String {
        if (text.isEmpty()) return text
        var result = Normalizer.normalize(text, Normalizer.Form.NFKC)
        result = removeZeroWidth(result)
        result = toTraditional(result, converter)
        result = removeSeparatorsBetweenHan(result)
        return result
    }

    fun removeZeroWidth(text: String): String = text.filter { !isZeroWidth(it) }

    private fun isZeroWidth(c: Char): Boolean = c.code in 0x200B..0x200F || c.code == 0x2060 || c.code == 0xFEFF

    fun toTraditional(text: String, converter: HansHantConverter = systemConverter): String {
        var converted = converter.convert(text)
        for ((generic, taiwan) in taiwanVariants) converted = converted.replace(generic, taiwan)
        return converted
    }

    fun removeSeparatorsBetweenHan(text: String): String = separatorBetweenHan.replace(text, "")
}
