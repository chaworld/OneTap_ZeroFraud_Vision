package com.example.one_fraud_vision.input

import android.graphics.Bitmap
import com.example.one_fraud_vision.pipeline.FaceRedaction
import com.example.one_fraud_vision.pipeline.RedactedImage
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.face.FaceDetection
import com.google.mlkit.vision.face.FaceDetectorOptions
import java.io.ByteArrayOutputStream
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.roundToInt
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** 像素座標的矩形(右、下不含)。 */
data class PixelRect(val left: Int, val top: Int, val right: Int, val bottom: Int) {
    val width: Int get() = right - left
    val height: Int get() = bottom - top
}

/**
 * 人臉像素化的純計算(移植自 iOS FaceRedactor,不碰 Android API,可在 JVM 測試)。
 * 臉框每邊外擴 [EXPANSION](相對臉框寬、高),裁在圖內並取整;寬或高不足 2 的框丟棄。
 * 色塊大小 = max(2, 短邊 / [BLOCKS_ACROSS_SHORT_SIDE]),短邊約剩 5 個色塊;每個色塊填該區平均色(縮小再最近鄰放大)。
 */
object FaceRedactionMath {
    const val EXPANSION = 0.2
    const val BLOCKS_ACROSS_SHORT_SIDE = 5.0
    const val MIN_BLOCK = 2.0
    const val MIN_REGION = 2
    const val JPEG_QUALITY = 80

    /** 偵測框(左上原點的像素座標)→ 外擴 20%、裁在圖內、向外取整的範圍;太小或在圖外回 null。 */
    fun expandedRegion(
        left: Double, top: Double, right: Double, bottom: Double,
        imageWidth: Int, imageHeight: Int
    ): PixelRect? {
        val w = right - left
        val h = bottom - top
        if (w <= 0 || h <= 0 || imageWidth <= 0 || imageHeight <= 0) return null
        val l = maxOf(0.0, left - w * EXPANSION)
        val t = maxOf(0.0, top - h * EXPANSION)
        val r = minOf(imageWidth.toDouble(), right + w * EXPANSION)
        val b = minOf(imageHeight.toDouble(), bottom + h * EXPANSION)
        if (r <= l || b <= t) return null
        val rect = PixelRect(floor(l).toInt(), floor(t).toInt(), ceil(r).toInt(), ceil(b).toInt())
        return if (rect.width < MIN_REGION || rect.height < MIN_REGION) null else rect
    }

    /** 色塊邊長(像素):max(2, 短邊 / 5)。 */
    fun blockSize(width: Int, height: Int): Double = maxOf(MIN_BLOCK, minOf(width, height) / BLOCKS_ACROSS_SHORT_SIDE)

    /** 縮小後的格數(寬, 高),各至少 1。 */
    fun cellCounts(width: Int, height: Int): Pair<Int, Int> {
        val block = blockSize(width, height)
        return maxOf(1, (width / block).roundToInt()) to maxOf(1, (height / block).roundToInt())
    }

    /**
     * 就地像素化 [pixels](ARGB,列優先,寬 [width] 高 [height])的整塊區域:切成 [cellCounts] 格,
     * 每格填該格的平均色(含 alpha)。
     */
    fun pixelate(pixels: IntArray, width: Int, height: Int) {
        require(pixels.size >= width * height) { "像素數不足" }
        if (width <= 0 || height <= 0) return
        val (cols, rows) = cellCounts(width, height)
        for (row in 0 until rows) {
            val y0 = row * height / rows
            val y1 = (row + 1) * height / rows
            for (col in 0 until cols) {
                val x0 = col * width / cols
                val x1 = (col + 1) * width / cols
                if (x1 <= x0 || y1 <= y0) continue
                var a = 0L; var r = 0L; var g = 0L; var b = 0L
                for (y in y0 until y1) for (x in x0 until x1) {
                    val p = pixels[y * width + x]
                    a += (p ushr 24) and 0xFF; r += (p shr 16) and 0xFF; g += (p shr 8) and 0xFF; b += p and 0xFF
                }
                val n = ((x1 - x0) * (y1 - y0)).toLong()
                val avg = ((a / n).toInt() shl 24) or ((r / n).toInt() shl 16) or ((g / n).toInt() shl 8) or (b / n).toInt()
                for (y in y0 until y1) for (x in x0 until x1) pixels[y * width + x] = avg
            }
        }
    }
}

/**
 * 圖中讀不到文字、必須把原圖送雲端時,先在手機上找出人臉並像素化(ML Kit face detection),處理完才編碼成 JPEG。
 * 讀圖時已依 EXIF 轉正,偵測與像素化用同一組座標。解碼、偵測或編碼失敗回 null:沒辦法確認臉已處理,呼叫端就不送圖。
 */
class FaceRedactor : FaceRedaction {
    private val detector by lazy {
        FaceDetection.getClient(
            FaceDetectorOptions.Builder()
                .setPerformanceMode(FaceDetectorOptions.PERFORMANCE_MODE_ACCURATE)
                .setMinFaceSize(MIN_FACE_SIZE)
                .build()
        )
    }

    override suspend fun redact(imagePath: String): RedactedImage? {
        val source = try {
            withContext(Dispatchers.IO) { BitmapLoader.load(imagePath, MAX_EDGE) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return null
        }
        var working: Bitmap? = null
        try {
            val faces = detector.process(InputImage.fromBitmap(source, 0)).awaitResult()
            val regions = faces.mapNotNull {
                val box = it.boundingBox
                FaceRedactionMath.expandedRegion(
                    box.left.toDouble(), box.top.toDouble(), box.right.toDouble(), box.bottom.toDouble(),
                    source.width, source.height
                )
            }
            return withContext(Dispatchers.Default) {
                val bitmap = source.copy(Bitmap.Config.ARGB_8888, true) ?: return@withContext null
                working = bitmap
                for (region in regions) {
                    val pixels = IntArray(region.width * region.height)
                    bitmap.getPixels(pixels, 0, region.width, region.left, region.top, region.width, region.height)
                    FaceRedactionMath.pixelate(pixels, region.width, region.height)
                    bitmap.setPixels(pixels, 0, region.width, region.left, region.top, region.width, region.height)
                }
                val out = ByteArrayOutputStream()
                if (!bitmap.compress(Bitmap.CompressFormat.JPEG, FaceRedactionMath.JPEG_QUALITY, out)) {
                    null
                } else {
                    RedactedImage(out.toByteArray(), regions.size)
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return null
        } finally {
            working?.recycle()
            source.recycle()
        }
    }

    private companion object {
        const val MAX_EDGE = 2048
        const val MIN_FACE_SIZE = 0.05f
    }
}
