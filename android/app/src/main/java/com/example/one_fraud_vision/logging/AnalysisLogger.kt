package com.example.one_fraud_vision.logging

import android.util.Log

/** 分析流程的 log 出口。只能放遮蔽後的內容,不得放未遮蔽原文。JVM 測試用 fake 取代,免得碰 android.util.Log。 */
interface AnalysisLogger {
    fun log(message: String)
    fun log(message: String, error: Throwable)
}

object NoOpAnalysisLogger : AnalysisLogger {
    override fun log(message: String) {}
    override fun log(message: String, error: Throwable) {}
}

/** Logcat 單行上限約 4000 字,長字串要分段印。 */
object LogChunker {
    const val MAX_CHUNK = 3500

    fun split(message: String, maxChunk: Int = MAX_CHUNK): List<String> {
        if (message.length <= maxChunk) return listOf(message)
        val parts = ArrayList<String>()
        var i = 0
        while (i < message.length) {
            parts.add(message.substring(i, minOf(message.length, i + maxChunk)))
            i += maxChunk
        }
        return parts
    }
}

class AndroidAnalysisLogger(private val tag: String = TAG) : AnalysisLogger {
    override fun log(message: String) {
        val parts = LogChunker.split(message)
        parts.forEachIndexed { i, p ->
            Log.d(tag, if (parts.size > 1) "(${i + 1}/${parts.size}) $p" else p)
        }
    }

    override fun log(message: String, error: Throwable) {
        log(message)
        Log.e(tag, "例外:${error.javaClass.simpleName}", error)
    }

    companion object {
        const val TAG = "YiZhiAnalysis"
    }
}
