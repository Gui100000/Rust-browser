package dev.rustbrowser.e2e

import android.graphics.Rect
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import org.json.JSONObject

data class OverlapViolation(
    val firstLabel: String,
    val secondLabel: String,
    val firstRect: Rect,
    val secondRect: Rect,
    val intersectionAreaPx: Int
)

data class ClippingViolation(
    val viewLabel: String,
    val viewRect: Rect,
    val containerRect: Rect
)

data class TouchTargetViolation(
    val viewLabel: String,
    val widthDp: Float,
    val heightDp: Float,
    val minRequiredDp: Float
)

data class TruncationViolation(
    val viewLabel: String,
    val text: String,
    val measuredTextWidthPx: Float,
    val availableWidthPx: Float,
    val ellipsizedByLayout: Boolean
)

data class LayoutAuditReport(
    val rootBoundsPx: Rect,
    val density: Float,
    val overlaps: List<OverlapViolation>,
    val clippings: List<ClippingViolation>,
    val touchTargetViolations: List<TouchTargetViolation>,
    val truncations: List<TruncationViolation>,
    val virtualNodeOverlaps: List<OverlapViolation>,
    val virtualNodeClippings: List<ClippingViolation>
) {
    val isClean: Boolean
        get() = overlaps.isEmpty() &&
            clippings.isEmpty() &&
            touchTargetViolations.isEmpty() &&
            truncations.isEmpty() &&
            virtualNodeOverlaps.isEmpty() &&
            virtualNodeClippings.isEmpty()

    fun summary(): String = buildString {
        append("LayoutAudit(root=${rootBoundsPx.toShortString()}, density=$density, ")
        append("overlaps=${overlaps.size}, clippings=${clippings.size}, ")
        append("touchTargets=${touchTargetViolations.size}, truncations=${truncations.size}, ")
        append("a11yOverlaps=${virtualNodeOverlaps.size}, a11yClippings=${virtualNodeClippings.size})")
    }
}

/**
 * Automated Android `ViewGroup` bounding-box overlap, off-screen clipping, >=48dp touch-target,
 * text truncation/ellipsization, and FFI accessibility virtual-node bounds auditor.
 */
object AndroidLayoutAudit {

    private const val MIN_TOUCH_TARGET_DP = 48f
    private const val TOUCH_TARGET_TOLERANCE_DP = 0.5f

    fun auditViewHierarchy(
        root: View,
        density: Float = root.resources.displayMetrics.density.coerceAtLeast(1f),
        accessibilitySnapshotJson: String? = null
    ): LayoutAuditReport {
        val rootRect = rectInWindow(root)
        val overlaps = mutableListOf<OverlapViolation>()
        val clippings = mutableListOf<ClippingViolation>()
        val touchTargets = mutableListOf<TouchTargetViolation>()
        val truncations = mutableListOf<TruncationViolation>()

        walkHierarchy(
            view = root,
            rootRect = rootRect,
            density = density,
            overlaps = overlaps,
            clippings = clippings,
            touchTargets = touchTargets,
            truncations = truncations
        )

        val (a11yOverlaps, a11yClippings) = auditAccessibilitySnapshotJson(
            snapshotJson = accessibilitySnapshotJson,
            viewportWidthDp = (rootRect.width() / density),
            viewportHeightDp = (rootRect.height() / density)
        )

        return LayoutAuditReport(
            rootBoundsPx = rootRect,
            density = density,
            overlaps = overlaps,
            clippings = clippings,
            touchTargetViolations = touchTargets,
            truncations = truncations,
            virtualNodeOverlaps = a11yOverlaps,
            virtualNodeClippings = a11yClippings
        )
    }

    private fun walkHierarchy(
        view: View,
        rootRect: Rect,
        density: Float,
        overlaps: MutableList<OverlapViolation>,
        clippings: MutableList<ClippingViolation>,
        touchTargets: MutableList<TouchTargetViolation>,
        truncations: MutableList<TruncationViolation>
    ) {
        if (view.visibility != View.VISIBLE) return

        val viewRect = rectInWindow(view)
        val label = describeView(view)

        // Check off-screen clipping against root window bounds.
        if (viewRect.width() > 0 && viewRect.height() > 0) {
            if (viewRect.left < rootRect.left ||
                viewRect.top < rootRect.top ||
                viewRect.right > rootRect.right ||
                viewRect.bottom > rootRect.bottom
            ) {
                clippings += ClippingViolation(label, Rect(viewRect), Rect(rootRect))
            }
        }

        // Check >=48dp touch targets for interactive controls (Buttons, EditTexts, clickable leaves).
        val isInteractiveControl = (view is Button || view is EditText || (view.isClickable && view !is ViewGroup))
        if (isInteractiveControl && viewRect.width() > 0 && viewRect.height() > 0) {
            val widthDp = viewRect.width() / density
            val heightDp = viewRect.height() / density
            if (widthDp + TOUCH_TARGET_TOLERANCE_DP < MIN_TOUCH_TARGET_DP ||
                heightDp + TOUCH_TARGET_TOLERANCE_DP < MIN_TOUCH_TARGET_DP
            ) {
                touchTargets += TouchTargetViolation(label, widthDp, heightDp, MIN_TOUCH_TARGET_DP)
            }
        }

        // Check text ellipsization and horizontal text overflow on visible TextViews/Buttons
        // (excluding editable EditText fields where scrolling long URLs is expected).
        if (view is TextView && view !is EditText) {
            val text = view.text?.toString().orEmpty()
            if (text.isNotEmpty() && view.width > 0) {
                val layout = view.layout
                var ellipsizedByLayout = false
                if (layout != null) {
                    for (line in 0 until layout.lineCount) {
                        if (layout.getEllipsisCount(line) > 0) {
                            ellipsizedByLayout = true
                            break
                        }
                    }
                }
                val availableWidthPx = (view.width - view.compoundPaddingLeft - view.compoundPaddingRight)
                    .coerceAtLeast(0)
                    .toFloat()
                val measuredWidthPx = view.paint.measureText(text)
                // Flag either explicit layout ellipsization OR single-line text exceeding available width.
                val overflowsHorizontally = view.maxLines == 1 && measuredWidthPx > availableWidthPx + 1.0f
                if (ellipsizedByLayout || overflowsHorizontally) {
                    truncations += TruncationViolation(
                        viewLabel = label,
                        text = text,
                        measuredTextWidthPx = measuredWidthPx,
                        availableWidthPx = availableWidthPx,
                        ellipsizedByLayout = ellipsizedByLayout
                    )
                }
            }
        }

        if (view is ViewGroup) {
            val visibleChildren = mutableListOf<Pair<View, Rect>>()
            for (i in 0 until view.childCount) {
                val child = view.getChildAt(i)
                if (child.visibility == View.VISIBLE) {
                    val childRect = rectInWindow(child)
                    if (childRect.width() > 0 && childRect.height() > 0) {
                        visibleChildren += child to childRect
                    }
                    walkHierarchy(
                        view = child,
                        rootRect = rootRect,
                        density = density,
                        overlaps = overlaps,
                        clippings = clippings,
                        touchTargets = touchTargets,
                        truncations = truncations
                    )
                }
            }

            // Pairwise sibling bounding-box overlap check within this ViewGroup.
            for (i in visibleChildren.indices) {
                val (firstView, firstRect) = visibleChildren[i]
                for (j in i + 1 until visibleChildren.size) {
                    val (secondView, secondRect) = visibleChildren[j]
                    val intersection = Rect()
                    if (intersection.setIntersect(firstRect, secondRect)) {
                        val area = intersection.width() * intersection.height()
                        if (area > 0) {
                            overlaps += OverlapViolation(
                                firstLabel = describeView(firstView),
                                secondLabel = describeView(secondView),
                                firstRect = Rect(firstRect),
                                secondRect = Rect(secondRect),
                                intersectionAreaPx = area
                            )
                        }
                    }
                }
            }
        }
    }

    /**
     * Audits virtual FFI accessibility node bounds from `AccessibilitySnapshot` JSON for
     * unintended sibling/interactive overlaps and out-of-viewport clipping.
     */
    fun auditAccessibilitySnapshotJson(
        snapshotJson: String?,
        viewportWidthDp: Float,
        viewportHeightDp: Float
    ): Pair<List<OverlapViolation>, List<ClippingViolation>> {
        if (snapshotJson.isNullOrBlank()) return emptyList<OverlapViolation>() to emptyList()
        val overlaps = mutableListOf<OverlapViolation>()
        val clippings = mutableListOf<ClippingViolation>()

        val root = try {
            JSONObject(snapshotJson)
        } catch (_: Throwable) {
            return emptyList<OverlapViolation>() to emptyList()
        }
        val nodesArr = root.optJSONArray("nodes") ?: return emptyList<OverlapViolation>() to emptyList()
        val viewportRect = Rect(0, 0, viewportWidthDp.toInt().coerceAtLeast(1), viewportHeightDp.toInt().coerceAtLeast(1))

        data class NodeBox(val label: String, val rect: Rect, val interactive: Boolean)
        val boxes = mutableListOf<NodeBox>()
        for (i in 0 until nodesArr.length()) {
            val node = nodesArr.optJSONObject(i) ?: continue
            val bounds = node.optJSONObject("bounds") ?: continue
            val x = bounds.optDouble("x", Double.NaN)
            val y = bounds.optDouble("y", Double.NaN)
            val w = bounds.optDouble("width", Double.NaN)
            val h = bounds.optDouble("height", Double.NaN)
            if (!x.isFinite() || !y.isFinite() || !w.isFinite() || !h.isFinite() || w <= 0.0 || h <= 0.0) {
                continue
            }
            val rect = Rect(x.toInt(), y.toInt(), (x + w).toInt(), (y + h).toInt())
            val role = node.optString("role", "generic")
            val label = node.optString("label", "node#$i").ifBlank { "$role#$i" }
            val clickable = node.optBoolean("clickable", false)
            val focusable = node.optBoolean("focusable", false)
            val interactive = clickable || focusable

            if (rect.left < 0 || rect.top < 0 || rect.right > viewportRect.right + 1 || rect.bottom > viewportRect.bottom + 1) {
                clippings += ClippingViolation("a11y:$label", rect, viewportRect)
            }
            if (interactive) {
                boxes += NodeBox("a11y:$label", rect, true)
            }
        }

        for (i in boxes.indices) {
            for (j in i + 1 until boxes.size) {
                val a = boxes[i]
                val b = boxes[j]
                val inter = Rect()
                if (inter.setIntersect(a.rect, b.rect)) {
                    val area = inter.width() * inter.height()
                    if (area > 0) {
                        overlaps += OverlapViolation(a.label, b.label, a.rect, b.rect, area)
                    }
                }
            }
        }

        return overlaps to clippings
    }

    private fun rectInWindow(view: View): Rect {
        val loc = IntArray(2)
        view.getLocationInWindow(loc)
        return Rect(loc[0], loc[1], loc[0] + view.width, loc[1] + view.height)
    }

    private fun describeView(view: View): String {
        val simple = view.javaClass.simpleName
        val desc = view.contentDescription?.toString()?.takeIf { it.isNotBlank() }
        val text = (view as? TextView)?.text?.toString()?.takeIf { it.isNotBlank() }
        return when {
            desc != null && text != null -> "$simple('$text', desc='$desc')"
            text != null -> "$simple('$text')"
            desc != null -> "$simple(desc='$desc')"
            else -> simple
        }
    }
}
