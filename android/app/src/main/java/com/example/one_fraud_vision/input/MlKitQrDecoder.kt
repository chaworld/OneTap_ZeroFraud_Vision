package com.example.one_fraud_vision.input

import com.example.one_fraud_vision.pipeline.QrDecoder
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class MlKitQrDecoder : QrDecoder {
    private val scanner by lazy {
        BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        )
    }

    override suspend fun decode(imagePath: String): List<String> {
        val bitmap = withContext(Dispatchers.IO) { BitmapLoader.load(imagePath, MAX_EDGE) }
        try {
            return scanner.process(InputImage.fromBitmap(bitmap, 0)).awaitResult()
                .mapNotNull { it.rawValue }
        } finally {
            bitmap.recycle()
        }
    }

    private companion object {
        const val MAX_EDGE = 2048
    }
}
