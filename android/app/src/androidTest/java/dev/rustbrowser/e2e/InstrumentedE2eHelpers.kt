package dev.rustbrowser.e2e

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Rect
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import java.io.File
import java.io.FileOutputStream
import kotlin.math.sqrt

data class InstrumentedOverlap(
    val firstLabel: String,
    val secondLabel: String,
    val intersectionAreaPx: Int
)

data class InstrumentedClipping(
    val viewLabel: String,
    val viewRect: Rect,
    val rootRect: Rect
)

data class InstrumentedTouchTargetViolation(
    val viewLabel: String,
    val widthDp: Float,
    val heightDp: Float
)

data class InstrumentedTruncation(
    val viewLabel: String,
    val text: String,
    val measuredWidthPx: Float,
    val availableWidthPx: Float
)

data class InstrumentedAuditReport(
    val overlaps: List<InstrumentedOverlap>,
    val clippings: List<InstrumentedClipping>,
    val touchTargets: List<InstrumentedTouchTargetViolation>,
    val truncations: List<InstrumentedTruncation>
) {
    val isClean: Boolean
        get() = overlaps.isEmpty() && clippings.isEmpty() && touchTargets.isEmpty() && truncations.isEmpty()

    fun summary(): String =
        "InstrumentedAudit(overlaps=${overlaps.size}, clippings=${clippings.size}, " +
            "touchTargets=${touchTargets.size}, truncations=${truncations.size})"
}

data class InstrumentedBitmapStats(
    val width: Int,
    val height: Int,
    val uniqueSampledColors: Int,
    val luminanceStdDev: Double,
    val savedFile: File?
) {
    val isNonBlank: Boolean
        get() = width > 0 && height > 0 && uniqueSampledColors >= 2 && luminanceStdDev > 0.5
}

/**
 * On-device / emulator view hierarchy bounding-box overlap, clipping, touch-target, truncation,
 * and `Bitmap` screenshot capture helper for AndroidX instrumented `androidTest` runs.
 */
object InstrumentedE2eHelpers {

    private const val MIN_TOUCH_TARGET_DP = 48f
    private const val TOUCH_TARGET_TOLERANCE_DP = 0.5f

    fun auditHierarchy(root: View): InstrumentedAuditReport {
        val density = root.resources.displayMetrics.density.coerceAtLeast(1f)
        val rootRect = rectInWindow(root)
        val overlaps = mutableListOf<InstrumentedOverlap>()
        val clippings = mutableListOf<InstrumentedClipping>()
        val touchTargets = mutableListOf<InstrumentedTouchTargetViolation>()
        val truncations = mutableListOf<InstrumentedTruncation>()

        fun walk(view: View) {
            if (view.visibility != View.VISIBLE) return
            val rect = rectInWindow(view)
            val label = describe(view)

            if (rect.width() > 0 && rect.height() > 0) {
                if (rect.left < rootRect.left || rect.top < rootRect.top ||
                    rect.right > rootRect.right || rect.bottom > rootRect.bottom
                ) {
                    clippings += InstrumentedClipping(label, Rect(rect), Rect(rootRect))
                }
            }

            val interactive = view is Button || view is EditText || (view.isClickable && view !is ViewGroup)
            if (interactive && rect.width() > 0 && rect.height() > 0) {
                val wDp = rect.width() / density
                val hDp = rect.height() / density
                if (wDp + TOUCH_TARGET_TOLERANCE_DP < MIN_TOUCH_TARGET_DP ||
                    hDp + TOUCH_TARGET_TOLERANCE_DP < MIN_TOUCH_TARGET_DP
                ) {
                    touchTargets += InstrumentedTouchTargetViolation(label, wDp, hDp)
                }
            }

            if (view is TextView && view !is EditText) {
                val text = view.text?.toString().orEmpty()
                if (text.isNotEmpty() && view.width > 0) {
                    val layout = view.layout
                    var ellipsized = false
                    if (layout != null) {
                        for (line in 0 until layout.lineCount) {
                            if (layout.getEllipsisCount(line) > 0) {
                                ellipsized = true
                                break
                            }
                        }
                    }
                    val avail = (view.width - view.compoundPaddingLeft - view.compoundPaddingRight)
                        .coerceAtLeast(0).toFloat()
                    val measured = view.paint.measureText(text)
                    if (ellipsized || (view.maxLines == 1 && measured > avail + 1f)) {
                        truncations += InstrumentedTruncation(label, text, measured, avail)
                    }
                }
            }

            if (view is ViewGroup) {
                val visible = mutableListOf<Pair<View, Rect>>()
                for (i in 0 until view.childCount) {
                    val child = view.getChildAt(i)
                    if (child.visibility == View.VISIBLE) {
                        val cr = rectInWindow(child)
                        if (cr.width() > 0 && cr.height() > 0) {
                            visible += child to cr
                        }
                        walk(child)
                    }
                }
                for (i in visible.indices) {
                    for (j in i + 1 until visible.size) {
                        val inter = Rect()
                        if (inter.setIntersect(visible[i].second, visible[j].second)) {
                            val area = inter.width() * inter.height()
                            if (area > 0) {
                                overlaps += InstrumentedOverlap(
                                    firstLabel = describe(visible[i].first),
                                    secondLabel = describe(visible[j].first),
                                    intersectionAreaPx = area
                                )
                            }
                        }
                    }
                }
            }
        }

        walk(root)
        return InstrumentedAuditReport(overlaps, clippings, touchTargets, truncations)
    }

    fun captureBitmap(view: View, outputFile: File? = null): InstrumentedBitmapStats {
        val width = view.width.coerceAtLeast(1)
        val height = view.height.coerceAtLeast(1)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        try {
            val canvas = Canvas(bitmap)
            view.draw(canvas)
            val total = width * height
            val pixels = IntArray(total)
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
            val stride = (total / 40_000).coerceAtLeast(1)
            val colors = HashSet<Int>(256)
            var count = 0
            var sumLum = 0.0
            var sumSq = 0.0
            var idx = 0
            while (idx < total) {
                val px = pixels[idx]
                if (colors.size < 4096) colors.add(px)
                val lum = 0.2126 * Color.red(px) + 0.7152 * Color.green(px) + 0.0722 * Color.blue(px)
                sumLum += lum
                sumSq += lum * lum
                count++
                idx += stride
            }
            val mean = if (count > 0) sumLum / count else 0.0
            val variance = if (count > 0) ((sumSq / count) - (mean * mean)).coerceAtLeast(0.0) else 0.0
            val saved = if (outputFile != null) {
                outputFile.parentFile?.mkdirs()
                FileOutputStream(outputFile).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
                }
                outputFile
            } else {
                null
            }
            return InstrumentedBitmapStats(width, height, colors.size, sqrt(variance), saved)
        } finally {
            bitmap.recycle()
        }
    }

    private fun rectInWindow(view: View): Rect {
        val loc = IntArray(2)
        view.getLocationInWindow(loc)
        return Rect(loc[0], loc[1], loc[0] + view.width, loc[1] + view.height)
    }

    private fun describe(view: View): String {
        val desc = view.contentDescription?.toString()?.takeIf { it.isNotBlank() }
        val text = (view as? TextView)?.text?.toString()?.takeIf { it.isNotBlank() }
        return listOfNotNull(view.javaClass.simpleName, text?.let { "'$it'" }, desc?.let { "desc='$it'" })
            .joinToString(" ")
    }
}
