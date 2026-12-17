package dev.rustbrowser

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Rect
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import java.io.File
import java.io.FileOutputStream
import kotlin.math.max
import kotlin.math.min

/**
 * Reusable Android View bounding-box, overlap, clipping, text-truncation, and Bitmap screenshot
 * verifier shared by both Robolectric JVM E2E tests (`src/test`) and Android Instrumented UI
 * tests (`src/androidTest`).
 */
internal object LayoutOverlapVerifier {

    data class NodeBounds(
        val label: String,
        val className: String,
        val rect: Rect,
        val text: String?
    )

    enum class ViolationKind {
        SIBLING_OVERLAP,
        ZERO_AREA,
        CLIPPED_OUTSIDE_PARENT,
        TEXT_TRUNCATED
    }

    data class LayoutViolation(
        val kind: ViolationKind,
        val summary: String
    )

    data class ScreenshotStats(
        val width: Int,
        val height: Int,
        val nonBlankPixels: Int,
        val distinctColors: Int
    ) {
        val isRendered: Boolean
            get() = width > 0 && height > 0 && nonBlankPixels > 0
    }

    data class LayoutAuditReport(
        val nodes: List<NodeBounds>,
        val violations: List<LayoutViolation>,
        val screenshot: Bitmap?,
        val screenshotStats: ScreenshotStats?
    ) {
        val passed: Boolean
            get() = violations.isEmpty()

        fun formatViolations(): String =
            if (violations.isEmpty()) {
                "No layout violations."
            } else {
                violations.joinToString(separator = "\n") { v ->
                    "- [${v.kind}] ${v.summary}"
                }
            }
    }

    /**
     * Audits a measured and laid-out Android [rootView] for:
     * 1. Sibling bounding-box overlaps/collisions
     * 2. Zero-area visible controls
     * 3. Clipped controls extending outside their parent bounds
     * 4. Truncated/ellipsized text on visible [TextView]s (excluding [EditText])
     *
     * Optionally renders the view tree to a real `ARGB_8888` [Bitmap] and saves it to [screenshotOutFile].
     */
    fun audit(
        rootView: View,
        captureBitmap: Boolean = true,
        screenshotOutFile: File? = null,
        overlapTolerancePx: Int = 0,
        clipTolerancePx: Int = 1,
        checkTextTruncation: Boolean = true
    ): LayoutAuditReport {
        val nodes = mutableListOf<NodeBounds>()
        val violations = mutableListOf<LayoutViolation>()

        val rootRect = Rect(0, 0, rootView.width, rootView.height)
        collectAndCheck(
            view = rootView,
            offsetX = 0,
            offsetY = 0,
            parentRect = rootRect,
            parentLabel = "window",
            nodes = nodes,
            violations = violations,
            overlapTolerancePx = overlapTolerancePx,
            clipTolerancePx = clipTolerancePx,
            checkTextTruncation = checkTextTruncation
        )

        val bitmap = if (captureBitmap && rootView.width > 0 && rootView.height > 0) {
            renderViewToBitmap(rootView)
        } else {
            null
        }

        if (bitmap != null && screenshotOutFile != null) {
            screenshotOutFile.parentFile?.mkdirs()
            FileOutputStream(screenshotOutFile).use { out ->
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
            }
        }

        val stats = bitmap?.let { computeScreenshotStats(it) }
        return LayoutAuditReport(
            nodes = nodes,
            violations = violations,
            screenshot = bitmap,
            screenshotStats = stats
        )
    }

    /**
     * Dedicated verifier for tab-counter badge truncation (e.g. `"Tabs (10)"`, `"Tabs (11)"`,
     * `"Tabs (25)"` truncating to `"Tab (...)"` or `"Tabs (..."`).
     *
     * Returns a non-null [LayoutViolation] when the badge text is missing the count, contains an
     * ellipsis, reports `layout.getEllipsisCount(line) > 0`, or measures wider than the button's
     * inner content box.
     */
    fun checkTabCounterTruncation(
        tabButton: TextView,
        expectedTabCount: Int,
        widthEpsilonPx: Float = 1.0f
    ): LayoutViolation? {
        val actualText = tabButton.text?.toString().orEmpty()
        if (actualText.isBlank()) {
            return LayoutViolation(
                kind = ViolationKind.TEXT_TRUNCATED,
                summary = "Tab counter button has blank text for expected count=$expectedTabCount"
            )
        }
        if (actualText.contains("...") || actualText.contains("\u2026")) {
            return LayoutViolation(
                kind = ViolationKind.TEXT_TRUNCATED,
                summary = "Tab counter text '$actualText' contains explicit ellipsis for count=$expectedTabCount"
            )
        }
        if (!actualText.contains(expectedTabCount.toString())) {
            return LayoutViolation(
                kind = ViolationKind.TEXT_TRUNCATED,
                summary = "Tab counter text '$actualText' does not display expected count '$expectedTabCount'"
            )
        }
        return checkTextViewTruncation(
            tv = tabButton,
            label = describeView(tabButton),
            widthEpsilonPx = widthEpsilonPx
        )
    }

    /**
     * Checks a single visible [TextView] for Android Layout ellipsization or single-line text
     * overflow beyond its inner content width (`width - totalPaddingLeft - totalPaddingRight`).
     */
    fun checkTextViewTruncation(
        tv: TextView,
        label: String = describeView(tv),
        widthEpsilonPx: Float = 1.0f
    ): LayoutViolation? {
        val textStr = tv.text?.toString().orEmpty()
        if (textStr.isEmpty()) return null

        val layout = tv.layout
        if (layout != null && layout.lineCount > 0) {
            for (line in 0 until layout.lineCount) {
                if (layout.getEllipsisCount(line) > 0) {
                    return LayoutViolation(
                        kind = ViolationKind.TEXT_TRUNCATED,
                        summary = "$label text '$textStr' is ellipsized on line $line " +
                            "(ellipsisCount=${layout.getEllipsisCount(line)}, width=${tv.width}px)"
                    )
                }
            }
        }

        if (textStr.contains("...") || textStr.contains("\u2026")) {
            return LayoutViolation(
                kind = ViolationKind.TEXT_TRUNCATED,
                summary = "$label text '$textStr' contains truncated ellipsis characters"
            )
        }

        val availableWidthPx = (tv.width - tv.totalPaddingLeft - tv.totalPaddingRight).coerceAtLeast(0)
        val isSingleLine = tv.maxLines == 1
        if (isSingleLine && tv.width > 0) {
            val measuredWidthPx = tv.paint.measureText(textStr)
            if (measuredWidthPx > availableWidthPx + widthEpsilonPx) {
                return LayoutViolation(
                    kind = ViolationKind.TEXT_TRUNCATED,
                    summary = "$label single-line text '$textStr' measures %.1fpx which exceeds available inner width %dpx (viewWidth=%dpx)"
                        .format(measuredWidthPx, availableWidthPx, tv.width)
                )
            }
        }

        return null
    }

    /**
     * Renders [view] onto a fresh `ARGB_8888` [Bitmap] matching its laid-out pixel dimensions.
     */
    fun renderViewToBitmap(view: View): Bitmap {
        val w = view.width.coerceAtLeast(1)
        val h = view.height.coerceAtLeast(1)
        val bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        view.draw(canvas)
        return bitmap
    }

    fun computeScreenshotStats(bitmap: Bitmap): ScreenshotStats {
        val w = bitmap.width
        val h = bitmap.height
        val strideX = max(1, w / 64)
        val strideY = max(1, h / 64)
        var nonBlank = 0
        val colors = HashSet<Int>()
        var y = 0
        while (y < h) {
            var x = 0
            while (x < w) {
                val pixel = bitmap.getPixel(x, y)
                val alpha = (pixel ushr 24) and 0xFF
                if (alpha > 0) {
                    nonBlank++
                    colors.add(pixel)
                }
                x += strideX
            }
            y += strideY
        }
        return ScreenshotStats(
            width = w,
            height = h,
            nonBlankPixels = nonBlank,
            distinctColors = colors.size
        )
    }

    /**
     * Returns the window/root-relative [Rect] for [target] inside [root].
     */
    fun boundsRelativeToRoot(root: View, target: View): Rect {
        var left = target.left
        var top = target.top
        var current = target.parent
        while (current is View && current !== root) {
            left += current.left - current.scrollX
            top += current.top - current.scrollY
            current = current.parent
        }
        return Rect(left, top, left + target.width, top + target.height)
    }

    private fun collectAndCheck(
        view: View,
        offsetX: Int,
        offsetY: Int,
        parentRect: Rect,
        parentLabel: String,
        nodes: MutableList<NodeBounds>,
        violations: MutableList<LayoutViolation>,
        overlapTolerancePx: Int,
        clipTolerancePx: Int,
        checkTextTruncation: Boolean
    ) {
        if (view.visibility != View.VISIBLE) return

        val rect = Rect(
            offsetX + view.left,
            offsetY + view.top,
            offsetX + view.right,
            offsetY + view.bottom
        )
        val label = describeView(view)
        val text = (view as? TextView)?.text?.toString()
        nodes.add(
            NodeBounds(
                label = label,
                className = view.javaClass.simpleName,
                rect = rect,
                text = text
            )
        )

        if (rect.width() <= 0 || rect.height() <= 0) {
            violations.add(
                LayoutViolation(
                    kind = ViolationKind.ZERO_AREA,
                    summary = "$label has zero area: $rect inside $parentLabel"
                )
            )
        } else {
            val clippedLeft = rect.left < parentRect.left - clipTolerancePx
            val clippedTop = rect.top < parentRect.top - clipTolerancePx
            val clippedRight = rect.right > parentRect.right + clipTolerancePx
            val clippedBottom = rect.bottom > parentRect.bottom + clipTolerancePx
            if (clippedLeft || clippedTop || clippedRight || clippedBottom) {
                violations.add(
                    LayoutViolation(
                        kind = ViolationKind.CLIPPED_OUTSIDE_PARENT,
                        summary = "$label bounds $rect extend outside parent $parentLabel bounds $parentRect"
                    )
                )
            }
        }

        if (checkTextTruncation && view is TextView && view !is EditText) {
            val truncation = checkTextViewTruncation(view, label)
            if (truncation != null) {
                violations.add(truncation)
            }
        }

        if (view is ViewGroup) {
            val visibleChildren = mutableListOf<Pair<View, Rect>>()
            for (i in 0 until view.childCount) {
                val child = view.getChildAt(i)
                if (child.visibility != View.VISIBLE) continue
                val childRect = Rect(
                    rect.left + child.left,
                    rect.top + child.top,
                    rect.left + child.right,
                    rect.top + child.bottom
                )
                visibleChildren.add(child to childRect)
            }

            // Pairwise sibling bounding-box collision detection.
            for (i in visibleChildren.indices) {
                val (aView, aRect) = visibleChildren[i]
                for (j in i + 1 until visibleChildren.size) {
                    val (bView, bRect) = visibleChildren[j]
                    val interLeft = max(aRect.left, bRect.left)
                    val interTop = max(aRect.top, bRect.top)
                    val interRight = min(aRect.right, bRect.right)
                    val interBottom = min(aRect.bottom, bRect.bottom)
                    val overlapW = interRight - interLeft
                    val overlapH = interBottom - interTop
                    if (overlapW > overlapTolerancePx && overlapH > overlapTolerancePx) {
                        violations.add(
                            LayoutViolation(
                                kind = ViolationKind.SIBLING_OVERLAP,
                                summary = "Siblings ${describeView(aView)} $aRect and ${describeView(bView)} $bRect " +
                                    "overlap by ${overlapW}x${overlapH}px inside $label"
                            )
                        )
                    }
                }
            }

            for ((child, _) in visibleChildren) {
                collectAndCheck(
                    view = child,
                    offsetX = rect.left,
                    offsetY = rect.top,
                    parentRect = rect,
                    parentLabel = label,
                    nodes = nodes,
                    violations = violations,
                    overlapTolerancePx = overlapTolerancePx,
                    clipTolerancePx = clipTolerancePx,
                    checkTextTruncation = checkTextTruncation
                )
            }
        }
    }

    private fun describeView(view: View): String {
        val cls = view.javaClass.simpleName
        val cd = view.contentDescription?.toString()?.takeIf { it.isNotBlank() }
        val text = (view as? TextView)?.text?.toString()?.takeIf { it.isNotBlank() }
        return when {
            text != null -> "$cls('$text')"
            cd != null -> "$cls(desc='$cd')"
            else -> cls
        }
    }
}
