package dev.rustbrowser

import android.app.Activity
import android.graphics.Color
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Self-tests proving [LayoutOverlapVerifier] reliably catches:
 * 1. Injected overlapping sibling bounding boxes
 * 2. Injected truncated `Tab (...)` / `Tabs (25)` badges
 * 3. Injected clipped and zero-area controls
 * 4. Clean non-overlapping layouts passing with a rendered non-blank Bitmap
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34])
class LayoutOverlapVerifierSelfTest {

    private fun measureAndLayout(view: View, widthPx: Int, heightPx: Int) {
        view.measure(
            View.MeasureSpec.makeMeasureSpec(widthPx, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(heightPx, View.MeasureSpec.EXACTLY)
        )
        view.layout(0, 0, widthPx, heightPx)
    }

    @Test
    fun catchesInjectedOverlappingSiblingLayout() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val container = FrameLayout(activity).apply {
            setBackgroundColor(Color.WHITE)
        }

        val btnA = Button(activity).apply {
            text = "Back"
            layoutParams = FrameLayout.LayoutParams(160, 80).apply {
                leftMargin = 10
                topMargin = 10
            }
        }
        // Intentionally overlaps btnA by 80x80px (leftMargin=90 < 170).
        val btnB = Button(activity).apply {
            text = "Forward"
            layoutParams = FrameLayout.LayoutParams(160, 80).apply {
                leftMargin = 90
                topMargin = 10
            }
        }
        container.addView(btnA)
        container.addView(btnB)
        measureAndLayout(container, 400, 200)

        val report = LayoutOverlapVerifier.audit(container, captureBitmap = true)
        assertFalse(
            "Expected LayoutOverlapVerifier to catch overlapping siblings",
            report.passed
        )
        assertTrue(
            "Expected SIBLING_OVERLAP violation, got: ${report.formatViolations()}",
            report.violations.any { it.kind == LayoutOverlapVerifier.ViolationKind.SIBLING_OVERLAP }
        )
        assertNotNull("Expected rendered screenshot bitmap", report.screenshot)
        assertTrue("Expected non-blank rendered screenshot", report.screenshotStats?.isRendered == true)
    }

    @Test
    fun catchesInjectedTruncatedTabCounterBadge() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val bar = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.WHITE)
        }

        // Case 1: Button is intentionally too narrow (42px) for "Tabs (25)" at 14sp single-line.
        val crampedTabButton = Button(activity).apply {
            text = "Tabs (25)"
            textSize = 14f
            isAllCaps = false
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setPadding(8, 0, 8, 0)
        }
        bar.addView(crampedTabButton, LinearLayout.LayoutParams(42, 96))
        measureAndLayout(bar, 200, 96)

        val truncationViolation = LayoutOverlapVerifier.checkTabCounterTruncation(
            tabButton = crampedTabButton,
            expectedTabCount = 25
        )
        assertNotNull(
            "Expected checkTabCounterTruncation to catch cramped 'Tabs (25)' badge",
            truncationViolation
        )

        val auditReport = LayoutOverlapVerifier.audit(bar, captureBitmap = false)
        assertTrue(
            "Expected full audit to report TEXT_TRUNCATED, got: ${auditReport.formatViolations()}",
            auditReport.violations.any { it.kind == LayoutOverlapVerifier.ViolationKind.TEXT_TRUNCATED }
        )

        // Case 2: Explicit "Tab (...)" ellipsized label must also be caught immediately.
        val ellipsizedBadge = TextView(activity).apply {
            text = "Tab (...)"
            textSize = 12f
            setSingleLine(true)
        }
        measureAndLayout(ellipsizedBadge, 200, 64)
        val explicitViolation = LayoutOverlapVerifier.checkTabCounterTruncation(
            tabButton = ellipsizedBadge,
            expectedTabCount = 11
        )
        assertNotNull(
            "Expected checkTabCounterTruncation to catch 'Tab (...)' string",
            explicitViolation
        )
    }

    @Test
    fun catchesInjectedZeroAreaAndClippedControls() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val container = FrameLayout(activity)

        val zeroHeightView = TextView(activity).apply {
            text = "HiddenZero"
            layoutParams = FrameLayout.LayoutParams(100, 0)
        }
        val clippedView = TextView(activity).apply {
            text = "Clipped"
            layoutParams = FrameLayout.LayoutParams(250, 60).apply {
                leftMargin = 100
                topMargin = 10
            }
        }
        container.addView(zeroHeightView)
        container.addView(clippedView)
        measureAndLayout(container, 200, 120)

        val report = LayoutOverlapVerifier.audit(container, captureBitmap = false)
        assertFalse("Expected violations for zero-area and clipped controls", report.passed)
        assertTrue(
            "Expected ZERO_AREA violation, got: ${report.formatViolations()}",
            report.violations.any { it.kind == LayoutOverlapVerifier.ViolationKind.ZERO_AREA }
        )
        assertTrue(
            "Expected CLIPPED_OUTSIDE_PARENT violation, got: ${report.formatViolations()}",
            report.violations.any { it.kind == LayoutOverlapVerifier.ViolationKind.CLIPPED_OUTSIDE_PARENT }
        )
    }

    @Test
    fun passesCleanNonOverlappingLayoutWithAdequateTabBadge() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val bar = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.WHITE)
            setPadding(12, 8, 12, 8)
        }

        val backBtn = Button(activity).apply {
            text = "<"
            textSize = 12f
            isAllCaps = false
            setSingleLine(true)
        }
        val tabsBtn = Button(activity).apply {
            text = "Tabs (25)"
            textSize = 12f
            isAllCaps = false
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setPadding(8, 0, 8, 0)
        }
        val stopBtn = Button(activity).apply {
            text = "Stop AI"
            textSize = 12f
            isAllCaps = false
            setSingleLine(true)
        }

        bar.addView(backBtn, LinearLayout.LayoutParams(96, 96).apply { marginEnd = 8 })
        bar.addView(tabsBtn, LinearLayout.LayoutParams(240, 96).apply { marginEnd = 8 })
        bar.addView(stopBtn, LinearLayout.LayoutParams(180, 96))
        measureAndLayout(bar, 600, 120)

        assertNull(
            "Clean wide tab button should not be flagged as truncated",
            LayoutOverlapVerifier.checkTabCounterTruncation(tabsBtn, expectedTabCount = 25)
        )
        val report = LayoutOverlapVerifier.audit(bar, captureBitmap = true)
        assertTrue(
            "Expected clean layout to pass audit, got:\n${report.formatViolations()}",
            report.passed
        )
        assertTrue("Expected rendered screenshot", report.screenshotStats?.isRendered == true)
    }
}
