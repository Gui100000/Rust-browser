package dev.rustbrowser

import android.graphics.Rect
import android.test.ActivityInstrumentationTestCase2
import java.io.File

/**
 * Real Android Instrumented E2E UI test suite (`android/app/src/androidTest/`) using pure Android
 * SDK instrumentation (`android.test.runner`, zero AndroidX runtime dependencies).
 *
 * Exercises the live [MainActivity] View hierarchy on an Android device or emulator, running the
 * shared [LayoutOverlapVerifier] to assert:
 * - Zero sibling bounding-box overlaps, zero-area views, or parent clipping
 * - Non-truncated tab counter badge and bottom navigation bar controls
 * - Real rendered Bitmap screenshot capture
 * - Distinct viewport hit-test bounds separated from top omnibox and bottom nav chrome
 */
@Suppress("DEPRECATION")
class AndroidBrowserInstrumentedE2ETest :
    ActivityInstrumentationTestCase2<MainActivity>(MainActivity::class.java) {

    fun testLiveActivityLayoutHasNoOverlapsAndRendersScreenshot() {
        val activity = activity
        instrumentation.waitForIdleSync()

        var report: LayoutOverlapVerifier.LayoutAuditReport? = null
        instrumentation.runOnMainSync {
            val outFile = File(activity.cacheDir, "instrumented-startup-screenshot.png")
            report = LayoutOverlapVerifier.audit(
                rootView = activity.rootLayout,
                captureBitmap = true,
                screenshotOutFile = outFile,
                checkTextTruncation = true
            )
        }

        val finalReport = requireNotNull(report)
        assertTrue(
            "Instrumented layout audit failed:\n${finalReport.formatViolations()}",
            finalReport.passed
        )
        assertTrue(
            "Expected non-blank rendered screenshot on device",
            finalReport.screenshotStats?.isRendered == true
        )
    }

    fun testViewportBoundsAreSeparatedFromTopAndBottomChrome() {
        val activity = activity
        instrumentation.waitForIdleSync()

        var topRect = Rect()
        var viewportRect = Rect()
        var bottomRect = Rect()
        instrumentation.runOnMainSync {
            topRect = LayoutOverlapVerifier.boundsRelativeToRoot(
                activity.rootLayout,
                activity.topBar
            )
            viewportRect = LayoutOverlapVerifier.boundsRelativeToRoot(
                activity.rootLayout,
                activity.viewportSurface
            )
            bottomRect = LayoutOverlapVerifier.boundsRelativeToRoot(
                activity.rootLayout,
                activity.bottomBar
            )
        }

        assertTrue("Top bar must have positive height: $topRect", topRect.height() > 0)
        assertTrue("Viewport must have positive area: $viewportRect", viewportRect.width() > 0 && viewportRect.height() > 0)
        assertTrue("Bottom bar must have positive height: $bottomRect", bottomRect.height() > 0)
        assertFalse("Top bar must not overlap viewport: $topRect vs $viewportRect", Rect.intersects(topRect, viewportRect))
        assertFalse("Bottom bar must not overlap viewport: $bottomRect vs $viewportRect", Rect.intersects(bottomRect, viewportRect))
    }

    fun testTabCounterAndModeBadgeAreVisibleOnStartup() {
        val activity = activity
        instrumentation.waitForIdleSync()

        var modeText = ""
        var tabText = ""
        instrumentation.runOnMainSync {
            modeText = activity.modeBadge.text.toString()
            tabText = activity.tabSwitcherButton.text.toString()
        }

        assertEquals("HUMAN", modeText)
        assertTrue("Expected tab counter label to start with 'Tabs (', got '$tabText'", tabText.startsWith("Tabs ("))
    }
}
