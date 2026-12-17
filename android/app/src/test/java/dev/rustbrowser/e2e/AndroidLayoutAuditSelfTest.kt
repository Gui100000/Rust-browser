package dev.rustbrowser.e2e

import android.app.Activity
import android.graphics.Color
import android.text.TextUtils
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Harness self-tests proving that [AndroidLayoutAudit] and [AndroidScreenshotCapture] reliably
 * detect synthetic overlaps, off-screen clipping, sub-48dp touch targets, text truncation,
 * overlapping virtual accessibility nodes, and blank vs non-blank bitmaps, while passing clean
 * layouts.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w360dp-h640dp-mdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AndroidLayoutAuditSelfTest {

    @Test
    fun overlapDetectorCatchesSyntheticSiblingOverlapAndPassesCleanLayout() {
        val controller = Robolectric.buildActivity(Activity::class.java).setup()
        val activity = controller.get()

        // 1) Clean non-overlapping horizontal LinearLayout with >=48dp buttons
        val cleanContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.WHITE)
        }
        val cleanA = Button(activity).apply {
            text = "Back"
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
        }
        val cleanB = Button(activity).apply {
            text = "Next"
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
        }
        cleanContainer.addView(cleanA, LinearLayout.LayoutParams(120, 60))
        cleanContainer.addView(cleanB, LinearLayout.LayoutParams(120, 60))
        activity.setContentView(cleanContainer)
        MainActivityHarness.forceMeasureAndLayout(activity, 360, 640)

        val cleanReport = AndroidLayoutAudit.auditViewHierarchy(cleanContainer, density = 1f)
        assertTrue("Clean layout should have zero overlaps: ${cleanReport.summary()}", cleanReport.overlaps.isEmpty())
        assertTrue("Clean layout should have zero clippings: ${cleanReport.summary()}", cleanReport.clippings.isEmpty())
        assertTrue("Clean layout should have zero touch target violations: ${cleanReport.summary()}", cleanReport.touchTargetViolations.isEmpty())

        // 2) Synthetic overlapping siblings inside a FrameLayout
        val overlapContainer = FrameLayout(activity)
        val first = Button(activity).apply { text = "One" }
        val second = Button(activity).apply { text = "Two" }
        overlapContainer.addView(first, FrameLayout.LayoutParams(120, 60))
        overlapContainer.addView(second, FrameLayout.LayoutParams(120, 60).apply { leftMargin = 40 })
        activity.setContentView(overlapContainer)
        MainActivityHarness.forceMeasureAndLayout(activity, 360, 640)

        val overlapReport = AndroidLayoutAudit.auditViewHierarchy(overlapContainer, density = 1f)
        assertFalse("Synthetic overlap MUST be detected", overlapReport.overlaps.isEmpty())
        assertTrue(
            "Expected overlap area >= 4800px^2, got ${overlapReport.overlaps.first().intersectionAreaPx}",
            overlapReport.overlaps.first().intersectionAreaPx >= 4800
        )

        controller.destroy()
    }

    @Test
    fun clippingAndTouchTargetDetectorsCatchSyntheticViolations() {
        val controller = Robolectric.buildActivity(Activity::class.java).setup()
        val activity = controller.get()

        val container = FrameLayout(activity)
        val tinyBtn = Button(activity).apply { text = "X" }
        val clippedBtn = Button(activity).apply { text = "Offscreen" }
        container.addView(tinyBtn, FrameLayout.LayoutParams(32, 32))
        container.addView(clippedBtn, FrameLayout.LayoutParams(120, 56).apply { leftMargin = 300 })
        activity.setContentView(container)
        MainActivityHarness.forceMeasureAndLayout(activity, 360, 640)

        val report = AndroidLayoutAudit.auditViewHierarchy(container, density = 1f)
        assertTrue(
            "Sub-48dp button (32x32dp) MUST be flagged",
            report.touchTargetViolations.any { it.viewLabel.contains("X") }
        )
        assertTrue(
            "Button extending past 360px root width MUST be flagged as clipped",
            report.clippings.any { it.viewLabel.contains("Offscreen") }
        )

        controller.destroy()
    }

    @Test
    fun truncationDetectorCatchesNarrowTabCounterAndPassesWideTabCounter() {
        val controller = Robolectric.buildActivity(Activity::class.java).setup()
        val activity = controller.get()

        // Narrow 48px container forcing "Tabs (25)" to truncate/overflow
        val narrowContainer = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
        val narrowTabsBtn = Button(activity).apply {
            text = "Tabs (25)"
            textSize = 14f
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setPadding(8, 0, 8, 0)
        }
        narrowContainer.addView(narrowTabsBtn, LinearLayout.LayoutParams(48, 48))
        activity.setContentView(narrowContainer)
        MainActivityHarness.forceMeasureAndLayout(activity, 360, 640)

        val narrowReport = AndroidLayoutAudit.auditViewHierarchy(narrowContainer, density = 1f)
        assertFalse(
            "Narrow 48px 'Tabs (25)' button MUST be flagged as truncated",
            narrowReport.truncations.isEmpty()
        )
        assertEquals("Tabs (25)", narrowReport.truncations.first().text)

        // Wide 220px container fitting "Tabs (25)" cleanly
        val wideContainer = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
        val wideTabsBtn = Button(activity).apply {
            text = "Tabs (25)"
            textSize = 12f
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setPadding(4, 0, 4, 0)
        }
        wideContainer.addView(wideTabsBtn, LinearLayout.LayoutParams(220, 56))
        activity.setContentView(wideContainer)
        MainActivityHarness.forceMeasureAndLayout(activity, 360, 640)

        val wideReport = AndroidLayoutAudit.auditViewHierarchy(wideContainer, density = 1f)
        assertTrue(
            "Wide 220px 'Tabs (25)' button should not truncate: ${wideReport.truncations}",
            wideReport.truncations.isEmpty()
        )

        controller.destroy()
    }

    @Test
    fun accessibilityNodeOverlapDetectorCatchesOverlappingVirtualNodes() {
        val overlappingJson = """
            {
              "nodes": [
                {"role": "button", "label": "Submit", "clickable": true, "bounds": {"x": 10, "y": 20, "width": 100, "height": 48}},
                {"role": "link", "label": "Cancel", "clickable": true, "bounds": {"x": 60, "y": 30, "width": 100, "height": 48}}
              ]
            }
        """.trimIndent()
        val (overlaps, clippings) = AndroidLayoutAudit.auditAccessibilitySnapshotJson(
            snapshotJson = overlappingJson,
            viewportWidthDp = 360f,
            viewportHeightDp = 640f
        )
        assertFalse("Overlapping virtual a11y nodes MUST be detected", overlaps.isEmpty())
        assertTrue("In-bounds virtual a11y nodes should not clip", clippings.isEmpty())

        val cleanJson = """
            {
              "nodes": [
                {"role": "button", "label": "Submit", "clickable": true, "bounds": {"x": 10, "y": 20, "width": 100, "height": 48}},
                {"role": "link", "label": "Cancel", "clickable": true, "bounds": {"x": 120, "y": 20, "width": 100, "height": 48}}
              ]
            }
        """.trimIndent()
        val (cleanOverlaps, cleanClippings) = AndroidLayoutAudit.auditAccessibilitySnapshotJson(
            snapshotJson = cleanJson,
            viewportWidthDp = 360f,
            viewportHeightDp = 640f
        )
        assertTrue("Non-overlapping virtual nodes should pass", cleanOverlaps.isEmpty())
        assertTrue("In-bounds virtual nodes should pass", cleanClippings.isEmpty())
    }

    @Test
    fun screenshotCaptureDistinguishesBlankFromNonBlankRenderedViews() {
        val controller = Robolectric.buildActivity(Activity::class.java).setup()
        val activity = controller.get()

        // Blank solid white view -> isNonBlank must be false
        val blankView = View(activity).apply { setBackgroundColor(Color.WHITE) }
        activity.setContentView(blankView)
        MainActivityHarness.forceMeasureAndLayout(activity, 200, 200)
        val blankStats = AndroidScreenshotCapture.captureView(blankView)
        assertFalse("Solid white view should be detected as blank", blankStats.isNonBlank)

        // Multi-colored chrome view -> isNonBlank must be true
        val richLayout = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.WHITE)
        }
        richLayout.addView(
            View(activity).apply { setBackgroundColor(Color.parseColor("#3525CD")) },
            LinearLayout.LayoutParams(200, 60)
        )
        richLayout.addView(
            View(activity).apply { setBackgroundColor(Color.parseColor("#DC2626")) },
            LinearLayout.LayoutParams(200, 60)
        )
        activity.setContentView(richLayout)
        MainActivityHarness.forceMeasureAndLayout(activity, 200, 200)
        val richStats = AndroidScreenshotCapture.captureView(richLayout)
        assertTrue(
            "Multi-color layout should be non-blank (colors=${richStats.uniqueSampledColors}, stdDev=${richStats.luminanceStdDev})",
            richStats.isNonBlank
        )

        controller.destroy()
    }
}
