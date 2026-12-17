package dev.rustbrowser.e2e

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.View
import java.io.File
import java.io.FileOutputStream
import kotlin.math.sqrt

data class BitmapPixelStats(
    val width: Int,
    val height: Int,
    val totalPixels: Int,
    val nonTransparentPixels: Int,
    val uniqueSampledColors: Int,
    val luminanceStdDev: Double,
    val savedPngFile: File?
) {
    val isNonBlank: Boolean
        get() = totalPixels > 0 && nonTransparentPixels > 0 && uniqueSampledColors >= 2 && luminanceStdDev > 0.5
}

/**
 * Real Android `Bitmap` screenshot capture and pixel-variance verifier for Robolectric and
 * host-driven UI verification.
 */
object AndroidScreenshotCapture {

    fun captureView(view: View, artifactName: String? = null): BitmapPixelStats {
        val width = view.width.coerceAtLeast(view.measuredWidth).coerceAtLeast(1)
        val height = view.height.coerceAtLeast(view.measuredHeight).coerceAtLeast(1)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        try {
            val canvas = Canvas(bitmap)
            view.draw(canvas)
            val stats = analyzeBitmap(bitmap)
            val savedFile = if (artifactName != null) {
                savePngIfConfigured(bitmap, artifactName)
            } else {
                null
            }
            return stats.copy(savedPngFile = savedFile)
        } finally {
            bitmap.recycle()
        }
    }

    fun analyzeBitmap(bitmap: Bitmap): BitmapPixelStats {
        val width = bitmap.width
        val height = bitmap.height
        val total = width * height
        if (total <= 0) {
            return BitmapPixelStats(0, 0, 0, 0, 0, 0.0, null)
        }
        val pixels = IntArray(total)
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height)

        val stride = (total / 40_000).coerceAtLeast(1)
        var nonTransparent = 0
        val uniqueColors = HashSet<Int>(256)
        var count = 0
        var sumLum = 0.0
        var sumSqLum = 0.0

        var idx = 0
        while (idx < total) {
            val px = pixels[idx]
            val alpha = Color.alpha(px)
            if (alpha > 0) {
                nonTransparent++
            }
            if (uniqueColors.size < 4096) {
                uniqueColors.add(px)
            }
            val lum = 0.2126 * Color.red(px) + 0.7152 * Color.green(px) + 0.0722 * Color.blue(px)
            sumLum += lum
            sumSqLum += lum * lum
            count++
            idx += stride
        }

        val mean = if (count > 0) sumLum / count else 0.0
        val variance = if (count > 0) ((sumSqLum / count) - (mean * mean)).coerceAtLeast(0.0) else 0.0
        return BitmapPixelStats(
            width = width,
            height = height,
            totalPixels = total,
            nonTransparentPixels = nonTransparent,
            uniqueSampledColors = uniqueColors.size,
            luminanceStdDev = sqrt(variance),
            savedPngFile = null
        )
    }

    private fun savePngIfConfigured(bitmap: Bitmap, artifactName: String): File? {
        val dir = AndroidE2eConfig.artifactDir ?: return null
        val sanitized = artifactName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val fileName = if (sanitized.endsWith(".png")) sanitized else "$sanitized.png"
        val outFile = File(dir, fileName)
        FileOutputStream(outFile).use { fos ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
        }
        return outFile
    }
}
