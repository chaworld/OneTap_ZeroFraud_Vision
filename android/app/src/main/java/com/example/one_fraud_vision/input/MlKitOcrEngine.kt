package com.example.one_fraud_vision.input

import com.example.one_fraud_vision.pipeline.OcrConfidence
import com.example.one_fraud_vision.pipeline.OcrEngine
import com.example.one_fraud_vision.pipeline.OcrResult
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.chinese.ChineseTextRecognizerOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class MlKitOcrEngine : OcrEngine {
    private val recognizer by lazy {
        TextRecognition.getClient(ChineseTextRecognizerOptions.Builder().build())
    }

    override suspend fun recognize(imagePath: String): String = recognizeDetailed(imagePath).text

    /** 走 textBlocks → lines 取每行的 confidence,以行文字長度加權平均;辨識結果沒有有效信心值時 meanConfidence 為 null。 */
    override suspend fun recognizeDetailed(imagePath: String): OcrResult {
        val bitmap = withContext(Dispatchers.IO) { BitmapLoader.load(imagePath, MAX_EDGE) }
        try {
            val result = recognizer.process(InputImage.fromBitmap(bitmap, 0)).awaitResult()
            val lines = result.textBlocks.flatMap { block -> block.lines.map { line -> line.text to line.confidence } }
            return OcrResult(text = result.text, meanConfidence = OcrConfidence.weightedMean(lines))
        } finally {
            bitmap.recycle()
        }
    }

    private companion object {
        const val MAX_EDGE = 2048
    }
}
