package dev.rustbrowser.e2e

import android.app.AlertDialog
import android.graphics.drawable.ColorDrawable
import android.os.SystemClock
import android.view.MotionEvent
import android.view.inputmethod.EditorInfo
import dev.rustbrowser.BrowserFfiBridge
import dev.rustbrowser.MainActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowAlertDialog

/**
 * Interactive end-to-end Android user-flow tests exercising real [MainActivity] widgets,
 * [dev.rustbrowser.AccessibleViewportView] touch/scroll/zoom routing, multi-tab management (>10),
 * Human vs AI Agent visual mode differentiation, and structured probes for the 8 paused known bugs.
 */
@RunWith(AndroidE2eRobolectricTestRunner::class)
@Config(
    sdk = [34],
    qualifiers = "w360dp-h640dp-port-xhdpi",
    shadows = [ShadowBrowserFfiBridgeCompanion::class, ShadowBrowserFfiBridge::class]
)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class MainActivityInteractiveE2eTest {

    private val diagnostics = KnownBugDiagnosticCollector("MainActivityInteractiveE2e")
    private val isRealNative: Boolean
        get() = AndroidE2eRobolectricTestRunner.hasRealHostNativeLibs()

    @Before
    fun setUp() {
        ShadowBrowserFfiBridge.resetTelemetry()
    }

    @After
    fun tearDown() {
        diagnostics.writeJsonReportIfConfigured()
    }

    @Test
    fun startupUrlAndOmniboxUrlVsSearchQueryFlow() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        try {
            val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
            MainActivityHarness.drainAsync(activity)
            MainActivityHarness.forceMeasureAndLayout(activity, (360 * density).toInt(), (640 * density).toInt())

            val views = MainActivityHarness.findViews(activity)
            val initialUrl = views.urlInput.text.toString()

            // BUG-1 probe: Startup default page (currently https://example.com vs expected google.com)
            diagnostics.recordProbe(
                bugId = "BUG-1",
                title = "Default startup home page",
                passed = initialUrl.contains("google.com", ignoreCase = true),
                observed = initialUrl,
                expected = "https://www.google.com"
            )

            // Valid URL submission via omnibox + Go button
            views.urlInput.setText("about:blank")
            views.goReloadButton.performClick()
            MainActivityHarness.drainAsync(activity)
            if (isRealNative) {
                assertEquals(
                    "Real JNI omnibox submission of about:blank must update active URL",
                    "about:blank",
                    views.urlInput.text.toString()
                )
            } else {
                assertTrue(
                    "Omnibox submission must be forwarded to bridge",
                    ShadowBrowserFfiBridge.recordedOmniboxSubmissions.any { it == "about:blank" }
                )
            }

            // BUG-2 probe: Non-URL search query submission via IME_ACTION_GO
            views.urlInput.setText("rust browser engine")
            views.urlInput.onEditorAction(EditorInfo.IME_ACTION_GO)
            MainActivityHarness.drainAsync(activity)
            val resolvedAfterSearch = views.urlInput.text.toString()
            val searchHandledAsSearchEngine = resolvedAfterSearch.contains("search", ignoreCase = true) ||
                resolvedAfterSearch.contains("q=rust", ignoreCase = true) ||
                resolvedAfterSearch.contains("duckduckgo", ignoreCase = true) ||
                resolvedAfterSearch.contains("google.com", ignoreCase = true)
            diagnostics.recordProbe(
                bugId = "BUG-2",
                title = "Omnibox non-URL search query routing",
                passed = searchHandledAsSearchEngine,
                observed = "url='$resolvedAfterSearch', banner='${views.statusBanner.text}'",
                expected = "Routed to search engine URL without blocking"
            )
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun multiTabCreationOver10TruncationSwitchSyncAndClosingFlow() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        try {
            val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
            val widthPx = (360 * density).toInt()
            val heightPx = (640 * density).toInt()
            MainActivityHarness.drainAsync(activity)
            MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)

            val views = MainActivityHarness.findViews(activity)
            val checkpoints = listOf(1, 9, 10, 11, 25)
            val truncationObserved = mutableListOf<String>()

            var currentCount = 1
            for (targetCount in checkpoints) {
                while (currentCount < targetCount) {
                    views.newTabButton.performClick()
                    MainActivityHarness.drainAsync(activity)
                    currentCount++
                }
                MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)
                val badgeText = views.tabSwitcherButton.text.toString()
                assertTrue(
                    "Tab switcher label should reflect tab count $targetCount, got '$badgeText'",
                    badgeText.contains(targetCount.toString())
                )

                val audit = AndroidLayoutAudit.auditViewHierarchy(views.rootLayout, density = density)
                val tabBtnTruncated = audit.truncations.any { it.text == badgeText }
                if (tabBtnTruncated) {
                    truncationObserved += "$targetCount:'$badgeText'"
                }
                if (targetCount == 11 || targetCount == 25) {
                    val shot = AndroidScreenshotCapture.captureView(
                        views.rootLayout,
                        artifactName = "interactive_tabs_${targetCount}_small_phone"
                    )
                    assertTrue("Screenshot at $targetCount tabs must be non-blank", shot.isNonBlank)
                }
            }

            // BUG-3 probe: >10 tab counter truncation on 360dp small phone
            diagnostics.recordProbe(
                bugId = "BUG-3",
                title = "Tab counter badge truncation at 1/9/10/11/25 tabs on 360dp phone",
                passed = truncationObserved.isEmpty(),
                observed = if (truncationObserved.isEmpty()) "none" else truncationObserved.joinToString(", "),
                expected = "Zero truncation of tab counter badge at 1..25 tabs"
            )

            // Navigate active tab to a distinct URL, then open tab switcher and switch to Tab #1
            views.urlInput.setText("about:blank")
            views.goReloadButton.performClick()
            MainActivityHarness.drainAsync(activity)

            views.tabSwitcherButton.performClick()
            MainActivityHarness.drainAsync(activity)
            val dialog = ShadowAlertDialog.getLatestAlertDialog()
            assertTrue("Tab switcher dialog must open", dialog != null && dialog.isShowing)

            // Select first tab in the switcher list
            dialog!!.listView.performItemClick(dialog.listView.getChildAt(0), 0, 0L)
            MainActivityHarness.drainAsync(activity)
            MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)

            val urlAfterSwitch = views.urlInput.text.toString()
            val viewportAfterSwitch = AndroidScreenshotCapture.captureView(
                views.viewportSurface,
                artifactName = "interactive_after_tab_switch"
            )
            diagnostics.recordProbe(
                bugId = "BUG-8",
                title = "Tab switch syncs URL bar and renders active tab viewport",
                passed = urlAfterSwitch.isNotBlank() && viewportAfterSwitch.isNonBlank,
                observed = "url='$urlAfterSwitch', viewportNonBlank=${viewportAfterSwitch.isNonBlank}",
                expected = "Active tab URL synced and viewport bitmap rendered immediately after switch"
            )

            // Close active tab via tab switcher neutral button and verify count decrements
            views.tabSwitcherButton.performClick()
            MainActivityHarness.drainAsync(activity)
            val closeDialog = ShadowAlertDialog.getLatestAlertDialog()
            assertTrue("Tab switcher dialog must reopen for close", closeDialog != null && closeDialog.isShowing)
            closeDialog!!.getButton(AlertDialog.BUTTON_NEUTRAL).performClick()
            MainActivityHarness.drainAsync(activity)
            val badgeAfterClose = views.tabSwitcherButton.text.toString()
            assertTrue(
                "Tab count should decrement to 24 after closing active tab, got '$badgeAfterClose'",
                badgeAfterClose.contains("24")
            )
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun touchTapScrollZoomAndHumanVsAiModeFlows() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        try {
            val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
            val widthPx = (360 * density).toInt()
            val heightPx = (640 * density).toInt()
            MainActivityHarness.drainAsync(activity)
            MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)

            val views = MainActivityHarness.findViews(activity)
            val vp = views.viewportSurface

            // 1) Touch tap hit-testing into AccessibleViewportView -> dispatchTouchTap
            val downTime = SystemClock.uptimeMillis()
            val tapX = vp.width * 0.5f
            val tapY = vp.height * 0.35f
            val downEvent = MotionEvent.obtain(downTime, downTime, MotionEvent.ACTION_DOWN, tapX, tapY, 0)
            val upEvent = MotionEvent.obtain(downTime, downTime + 40L, MotionEvent.ACTION_UP, tapX, tapY, 0)
            vp.dispatchTouchEvent(downEvent)
            vp.dispatchTouchEvent(upEvent)
            downEvent.recycle()
            upEvent.recycle()
            MainActivityHarness.drainAsync(activity)

            if (isRealNative) {
                val bridgeField = MainActivity::class.java.getDeclaredField("bridge").apply {
                    isAccessible = true
                }
                val bridge = bridgeField.get(activity) as BrowserFfiBridge
                assertTrue("Real native BrowserFfiBridge must be initialized", bridge.isInitialized)
                val directTapJson = bridge.dispatchTouchTap(tapX / density, tapY / density, 0)
                assertTrue(
                    "Real JNI dispatchTouchTap must return non-blank JSON outcome",
                    !directTapJson.isNullOrBlank()
                )
                diagnostics.recordProbe(
                    bugId = "BUG-4",
                    title = "Touch tap coordinate routing into viewport FFI",
                    passed = directTapJson!!.contains("\"handled\":true"),
                    observed = "real_jni_outcome=$directTapJson",
                    expected = "Tap routed into FFI and interactive DOM element activated"
                )
            } else {
                assertTrue(
                    "Touch tap on AccessibleViewportView must route to BrowserFfiBridge.dispatchTouchTap",
                    ShadowBrowserFfiBridge.recordedTouchTaps.isNotEmpty()
                )
                val (recordedX, recordedY, _) = ShadowBrowserFfiBridge.recordedTouchTaps.last()
                assertEquals(tapX / density, recordedX, 1.5f)
                assertEquals(tapY / density, recordedY, 1.5f)

                diagnostics.recordProbe(
                    bugId = "BUG-4",
                    title = "Touch tap coordinate routing into viewport FFI",
                    passed = ShadowBrowserFfiBridge.recordedTouchTaps.isNotEmpty(),
                    observed = "taps=${ShadowBrowserFfiBridge.recordedTouchTaps.size}, last=(${recordedX}dp, ${recordedY}dp)",
                    expected = "Tap routed into FFI and interactive DOM element activated"
                )
            }

            // 2) Scroll drag gesture on AccessibleViewportView
            val scrollTime = SystemClock.uptimeMillis()
            val sDown = MotionEvent.obtain(scrollTime, scrollTime, MotionEvent.ACTION_DOWN, 120f, 300f, 0)
            val sMove1 = MotionEvent.obtain(scrollTime, scrollTime + 16L, MotionEvent.ACTION_MOVE, 120f, 220f, 0)
            val sMove2 = MotionEvent.obtain(scrollTime, scrollTime + 32L, MotionEvent.ACTION_MOVE, 120f, 140f, 0)
            val sUp = MotionEvent.obtain(scrollTime, scrollTime + 48L, MotionEvent.ACTION_UP, 120f, 140f, 0)
            vp.dispatchTouchEvent(sDown)
            vp.dispatchTouchEvent(sMove1)
            vp.dispatchTouchEvent(sMove2)
            vp.dispatchTouchEvent(sUp)
            sDown.recycle(); sMove1.recycle(); sMove2.recycle(); sUp.recycle()
            MainActivityHarness.drainAsync(activity)

            if (!isRealNative) {
                assertTrue(
                    "Vertical drag on AccessibleViewportView must forward scroll deltas to FFI",
                    ShadowBrowserFfiBridge.recordedScrolls.isNotEmpty()
                )
            }

            // 3) Zoom state consistency across reload and tab switch
            vp.setViewportZoom(2.0f)
            views.goReloadButton.performClick()
            MainActivityHarness.drainAsync(activity)
            views.newTabButton.performClick()
            MainActivityHarness.drainAsync(activity)
            val zoomField = MainActivity::class.java.getDeclaredField("currentViewportZoom").apply {
                isAccessible = true
            }
            val zoomAfterNewTab = zoomField.getFloat(activity)
            assertEquals("New tab must reset viewport zoom to 1.0f", 1.0f, zoomAfterNewTab, 0.001f)

            // 4) Human vs AI Agent mode chrome differentiation & user-toggle probe (BUG-6)
            val humanBadgeText = views.modeBadge.text.toString()
            val humanTopColor = (views.modeBadge.parent as android.view.View).let {
                (it.background as? ColorDrawable)?.color ?: 0
            }
            val humanShot = AndroidScreenshotCapture.captureView(
                views.rootLayout,
                artifactName = "interactive_mode_human"
            )
            assertTrue("Human mode screenshot must be non-blank", humanShot.isNonBlank)

            // Exercise AI Agent chrome styling and verify distinct visual state
            if (isRealNative) {
                val applyStyleMethod = MainActivity::class.java.getDeclaredMethod(
                    "applyModeChromeStyling",
                    Boolean::class.javaPrimitiveType
                ).apply { isAccessible = true }
                applyStyleMethod.invoke(activity, true)
            } else {
                ShadowBrowserFfiBridge.forcedHandoffModeOverride = BrowserFfiBridge.HANDOFF_AI_AGENT
                views.goReloadButton.performClick()
                MainActivityHarness.drainAsync(activity)
            }
            MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)

            val aiBadgeText = views.modeBadge.text.toString()
            val aiTopColor = (views.modeBadge.parent as android.view.View).let {
                (it.background as? ColorDrawable)?.color ?: 0
            }
            val aiShot = AndroidScreenshotCapture.captureView(
                views.rootLayout,
                artifactName = "interactive_mode_ai_agent"
            )
            assertTrue("AI Agent mode screenshot must be non-blank", aiShot.isNonBlank)
            assertNotEquals("Human and AI mode badge text must differ", humanBadgeText, aiBadgeText)
            assertNotEquals("Human and AI top bar colors must differ", humanTopColor, aiTopColor)

            // Probe whether the mode badge / UI provides a clickable Human <-> AI toggle
            val modeBadgeClickable = views.modeBadge.isClickable
            diagnostics.recordProbe(
                bugId = "BUG-6",
                title = "Human vs AI Agent mode distinct UI & interactive mode switcher",
                passed = (humanBadgeText != aiBadgeText) && (humanTopColor != aiTopColor) && modeBadgeClickable,
                observed = "human='$humanBadgeText', ai='$aiBadgeText', distinctColors=${humanTopColor != aiTopColor}, modeBadgeClickable=$modeBadgeClickable",
                expected = "Distinct Human vs AI Agent screen and user-accessible mode toggle"
            )

            // Emergency Stop must return chrome to Human control mode
            ShadowBrowserFfiBridge.forcedHandoffModeOverride = null
            views.emergencyStopButton.performClick()
            MainActivityHarness.drainAsync(activity)
            assertEquals("HUMAN", views.modeBadge.text.toString())
        } finally {
            controller.destroy()
        }
    }
}
