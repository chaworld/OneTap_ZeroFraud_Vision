package com.example.one_fraud_vision.input

import android.graphics.Bitmap
import com.example.one_fraud_vision.pipeline.ImageBytesProvider
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class BitmapImageBytesProvider : ImageBytesProvider {
    override suspend fun jpegForModel(imagePath: String): ByteArray = withContext(Dispatchers.IO) {
        val bitmap = BitmapLoader.load(imagePath, MAX_EDGE)
        try {
            val out = ByteArrayOutputStream()
            bitmap.compress(Bitmap.CompressFormat.JPEG, QUALITY, out)
            out.toByteArray()
        } finally {
            bitmap.recycle()
        }
    }

    private companion object {
        const val MAX_EDGE = 1024
        const val QUALITY = 85
    }
}
