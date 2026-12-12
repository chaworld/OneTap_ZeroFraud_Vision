package com.example.one_fraud_vision.cloud

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Base64
import java.io.ByteArrayOutputStream

/** 後端回 413(或圖超過 3MB)時把圖縮小重送。可注入,JVM 測試用 fake。 */
fun interface ImageDownscaler {
    /** 長邊縮到 [longestSide]、JPEG 品質 [quality];無法處理回 null。 */
    fun downscale(base64: String, longestSide: Int, quality: Float): String?

    companion object {
        /** 永遠無法縮小。 */
        val None = ImageDownscaler { _, _, _ -> null }
    }
}

class BitmapImageDownscaler : ImageDownscaler {
    override fun downscale(base64: String, longestSide: Int, quality: Float): String? = try {
        val bytes = Base64.decode(base64, Base64.DEFAULT)
        val source = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        if (source == null || maxOf(source.width, source.height) <= 0) {
            null
        } else {
            val scale = minOf(1f, longestSide.toFloat() / maxOf(source.width, source.height))
            val w = maxOf(1, (source.width * scale).toInt())
            val h = maxOf(1, (source.height * scale).toInt())
            val scaled = if (scale < 1f) Bitmap.createScaledBitmap(source, w, h, true) else source
            val out = ByteArrayOutputStream()
            scaled.compress(Bitmap.CompressFormat.JPEG, (quality * 100).toInt(), out)
            Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
        }
    } catch (e: Exception) {
        null
    }
}
