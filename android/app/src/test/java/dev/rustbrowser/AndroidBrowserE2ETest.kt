package dev.rustbrowser

import android.graphics.drawable.ColorDrawable
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Ignore
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * End-to-end Android UI, Screenshot, Bounding-Box Overlap & Interactive Tap/Navigation test suite
 * driving the real [MainActivity] across Phone & Tablet form factors in Portrait & Landscape.
 *
 * All non-ignored tests pass 100% on `main` today. Currently-failing Priority #3 real-device bugs
 * are encoded as clearly documented `@Ignore("Priority #3 bug: ...")` reproducer tests so Priority
 * #3 PRs can un-ignore and fix them one by one.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34])
class AndroidBrowserE2ETest {

    private val screenshotDir: File?
        get() = System.getProperty("rustbrowser.e2e.screenshotDir")
            ?.takeIf { it.isNotBlank() }
            ?.let(::File)

    private fun screenshotFile(name: String): File? =
        screenshotDir?.let { File(it, "$name.png") }

    // -------------------------------------------------------------------------
    // 1. Multi-Device Layout, Bounding-Box Overlap & Screenshot Verification
    // -------------------------------------------------------------------------

    @Test
    fun startupLayoutHasNoOverlapsOrClippingAcrossPhoneAndTabletOrientations() {
        val profiles = listOf(
            DeviceProfile.PHONE_PORTRAIT,
            DeviceProfile.PHONE_LANDSCAPE,
            DeviceProfile.TABLET_PORTRAIT,
            DeviceProfile.TABLET_LANDSCAPE
        )

        for (profile in profiles) {
            AndroidBrowserE2EHarness.launch(profile).use { harness ->
                val report = harness.auditLayout(
                    captureBitmap = true,
                    screenshotOutFile = screenshotFile("startup-${profile.label}"),
                    checkTextTruncation = true
                )
                assertTrue(
                    "Layout audit failed for ${profile.label}:\n${report.formatViolations()}",
                    report.passed
                )
                val stats = report.screenshotStats
                assertTrue(
                    "Expected rendered non-blank bitmap for ${profile.label}, got $stats",
                    stats != null && stats.isRendered && stats.distinctColors >= 3
                )
                assertTrue(
                    "Expected viewport surface to hold a live rendered RGBA bitmap for ${profile.label}",
                    harness.activity.viewportSurface.hasRenderedBitmapForTesting()
                )
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Startup Default URL Check
    // -------------------------------------------------------------------------

    @Test
    fun startupLoadsConfiguredDefaultUrlIntoOmniboxAndViewport() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            assertEquals("https://www.google.com", harness.activity.urlInput.text.toString())
            assertEquals("https://www.google.com", harness.activity.activeTabUrlForTesting)
            assertEquals(listOf("https://www.google.com"), harness.bridge.submittedOmniboxInputs.toList())
            assertEquals("Tabs (1)", harness.activity.tabSwitcherButton.text.toString())
        }
    }

    @Test
    fun priority3Repro_startupDefaultUrlShouldBeGoogle() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            assertEquals(
                "Startup default URL must be https://www.google.com",
                "https://www.google.com",
                harness.activity.urlInput.text.toString()
            )
            assertEquals("https://www.google.com", harness.activity.activeTabUrlForTesting)
        }
    }

    // -------------------------------------------------------------------------
    // 3. Omnibox Exact URL vs Non-URL Search Query Flow
    // -------------------------------------------------------------------------

    @Test
    fun omniboxSubmitsExactUrlAndNonUrlSearchQueriesEndToEnd() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            // Exact URL via Go button
            harness.enterUrlAndSubmit("https://rust-lang.org", useImeGo = false)
            assertEquals("https://rust-lang.org", harness.activity.activeTabUrlForTesting)
            assertEquals("https://rust-lang.org", harness.activity.urlInput.text.toString())
            assertTrue("Back button should enable after navigation", harness.activity.backButton.isEnabled)

            // Bare non-URL search query ("google") via IME Go action
            harness.enterUrlAndSubmit("google", useImeGo = true)
            assertTrue(
                "Raw search query 'google' must be forwarded to bridge.submitOmniboxUrl",
                harness.bridge.submittedOmniboxInputs.contains("google")
            )
            assertTrue(
                "Search query 'google' should resolve to a search URL, got ${harness.activity.activeTabUrlForTesting}",
                harness.activity.activeTabUrlForTesting.contains("search?q=google")
            )

            // Bare non-URL search query ("wikipedia") via Go button
            harness.enterUrlAndSubmit("wikipedia", useImeGo = false)
            assertTrue(
                "Raw search query 'wikipedia' must be forwarded to bridge.submitOmniboxUrl",
                harness.bridge.submittedOmniboxInputs.contains("wikipedia")
            )
            assertTrue(
                "Search query 'wikipedia' should resolve to a search URL, got ${harness.activity.activeTabUrlForTesting}",
                harness.activity.activeTabUrlForTesting.contains("search?q=wikipedia")
            )

            val report = harness.auditLayout(captureBitmap = true)
            assertTrue("Omnibox flow layout audit failed:\n${report.formatViolations()}", report.passed)
        }
    }

    // -------------------------------------------------------------------------
    // 4. Tab Counter Badge Rendering Across 1, 5, 10, 11, 20, and 25 Tabs
    // -------------------------------------------------------------------------

    @Test
    fun tabCounterBadgeRendersWithoutTruncationAcross1To25TabsOnStandardPhoneAndTablet() {
        val checkpoints = listOf(1, 5, 10, 11, 20, 25)
        for (profile in listOf(DeviceProfile.PHONE_PORTRAIT, DeviceProfile.TABLET_LANDSCAPE)) {
            AndroidBrowserE2EHarness.launch(profile).use { harness ->
                for (targetTabs in checkpoints) {
                    harness.openTabsUpTo(targetTabs)
                    assertEquals(targetTabs.toLong(), harness.bridge.tabCount())
                    assertEquals(
                        "Tabs ($targetTabs)",
                        harness.activity.tabSwitcherButton.text.toString()
                    )
                    val truncation = LayoutOverlapVerifier.checkTabCounterTruncation(
                        tabButton = harness.activity.tabSwitcherButton,
                        expectedTabCount = targetTabs
                    )
                    assertNull(
                        "Tab counter truncated at $targetTabs tabs on ${profile.label}: $truncation",
                        truncation
                    )
                }
                val report = harness.auditLayout(
                    captureBitmap = true,
                    screenshotOutFile = screenshotFile("tabs-25-${profile.label}")
                )
                assertTrue(
                    "Layout audit failed at 25 tabs on ${profile.label}:\n${report.formatViolations()}",
                    report.passed
                )
            }
        }
    }

    @Test
    fun priority3Repro_tabCounterShouldNotTruncateOnNarrow320dpPhoneAt10To25Tabs() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.NARROW_PHONE_PORTRAIT).use { harness ->
            for (targetTabs in listOf(1, 5, 10, 11, 12, 15, 25, 99)) {
                harness.openTabsUpTo(targetTabs)
                assertEquals(
                    "Tabs ($targetTabs)",
                    harness.activity.tabSwitcherButton.text.toString()
                )
                val truncation = LayoutOverlapVerifier.checkTabCounterTruncation(
                    tabButton = harness.activity.tabSwitcherButton,
                    expectedTabCount = targetTabs
                )
                assertNull(
                    "Narrow 320dp phone truncated tab counter at $targetTabs tabs: $truncation",
                    truncation
                )
                val minTouchPx = (BOTTOM_BAR_MIN_TOUCH_DP * DeviceProfile.NARROW_PHONE_PORTRAIT.density).toInt()
                val bottomButtons = listOf(
                    harness.activity.backButton,
                    harness.activity.forwardButton,
                    harness.activity.tabSwitcherButton,
                    harness.activity.newTabButton,
                    harness.activity.emergencyStopButton
                )
                for (btn in bottomButtons) {
                    assertTrue(
                        "Button '${btn.text}' width ${btn.width}px must be >= ${minTouchPx}px (48dp) on 320dp phone",
                        btn.width >= minTouchPx
                    )
                    assertTrue(
                        "Button '${btn.text}' height ${btn.height}px must be >= ${minTouchPx}px (48dp) on 320dp phone",
                        btn.height >= minTouchPx
                    )
                }
            }
            val report = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tabs-99-${DeviceProfile.NARROW_PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "Layout audit failed at 99 tabs on narrow 320dp phone:\n${report.formatViolations()}",
                report.passed
            )
        }
    }

    @Test
    fun tabCounterWithTwelveAndNinetyNineTabsHasZeroOverlapAcrossPhoneAndTabletOrientations() {
        val profiles = listOf(
            DeviceProfile.PHONE_PORTRAIT,
            DeviceProfile.PHONE_LANDSCAPE,
            DeviceProfile.TABLET_PORTRAIT,
            DeviceProfile.TABLET_LANDSCAPE
        )
        for (profile in profiles) {
            AndroidBrowserE2EHarness.launch(profile).use { harness ->
                for (targetTabs in listOf(12, 99)) {
                    harness.openTabsUpTo(targetTabs)
                    assertEquals("Tabs ($targetTabs)", harness.activity.tabSwitcherButton.text.toString())
                    val truncation = LayoutOverlapVerifier.checkTabCounterTruncation(
                        tabButton = harness.activity.tabSwitcherButton,
                        expectedTabCount = targetTabs
                    )
                    assertNull(
                        "Tab counter truncated at $targetTabs tabs on ${profile.label}: $truncation",
                        truncation
                    )
                    val report = harness.auditLayout(
                        captureBitmap = true,
                        screenshotOutFile = if (targetTabs == 12) {
                            screenshotFile("tabs-12-${profile.label}")
                        } else {
                            null
                        }
                    )
                    assertTrue(
                        "Layout audit failed at $targetTabs tabs on ${profile.label}:\n${report.formatViolations()}",
                        report.passed
                    )
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // 5. Tab Switcher Open + Selecting Previous Tab (URL Sync & Reload)
    // -------------------------------------------------------------------------

    @Test
    fun tabSwitcherOpensAndSelectingPreviousTabSyncsUrlBarAndActiveTab() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            // Tab 1: navigate to rust-lang.org
            harness.enterUrlAndSubmit("https://rust-lang.org")
            val firstTabId = harness.activity.activeTabIdForTesting

            // Tab 2: open new tab and navigate to wikipedia.org
            harness.openNewTab()
            harness.enterUrlAndSubmit("https://wikipedia.org")
            assertEquals("Tabs (2)", harness.activity.tabSwitcherButton.text.toString())
            assertEquals("https://wikipedia.org", harness.activity.urlInput.text.toString())

            // Open tab switcher and select Tab 1 (index 0)
            harness.selectTabFromSwitcher(tabIndex = 0)
            assertEquals(firstTabId, harness.activity.activeTabIdForTesting)
            assertEquals("https://rust-lang.org", harness.activity.activeTabUrlForTesting)
            assertEquals("https://rust-lang.org", harness.activity.urlInput.text.toString())
            assertTrue(
                "Expected switchTab($firstTabId) to be dispatched to bridge",
                harness.bridge.switchedTabIds.contains(firstTabId)
            )
            assertTrue(harness.activity.viewportSurface.hasRenderedBitmapForTesting())
        }
    }

    @Test
    fun priority3Repro_selectingPreviousTabShouldAutomaticallyReloadActiveTab() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            harness.enterUrlAndSubmit("https://rust-lang.org")
            val firstTabId = harness.activity.activeTabIdForTesting
            harness.openNewTab()
            harness.enterUrlAndSubmit("https://wikipedia.org")

            harness.bridge.reloadedTabIds.clear()
            harness.selectTabFromSwitcher(tabIndex = 0)

            assertEquals(firstTabId, harness.activity.activeTabIdForTesting)
            assertEquals("https://rust-lang.org", harness.activity.activeTabUrlForTesting)
            assertEquals("https://rust-lang.org", harness.activity.urlInput.text.toString())
            assertTrue(
                "Expected selecting previous tab $firstTabId to trigger automatic reloadActiveTab()",
                harness.bridge.reloadedTabIds.contains(firstTabId)
            )
            assertTrue(
                "Expected viewport surface to render switched tab bitmap frame",
                harness.activity.viewportSurface.hasRenderedBitmapForTesting()
            )
            val report = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tab-switch-autoload-${DeviceProfile.PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "Layout audit failed after tab switch auto-load:\n${report.formatViolations()}",
                report.passed
            )
        }
    }

    // -------------------------------------------------------------------------
    // 6. Touch/Tap Hit-Testing on Rendered Webpage Viewport Coordinates
    // -------------------------------------------------------------------------

    @Test
    fun touchTapOnRenderedViewportCoordinatesReachesWebpageLinkNotChromeControls() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val targetUrl = "https://rust-lang.org/learn"
            harness.bridge.webpageLinks.add(
                FakeBrowserBridge.WebpageLinkRegion(
                    xMinDp = 40f,
                    yMinDp = 80f,
                    xMaxDp = 240f,
                    yMaxDp = 160f,
                    targetUrl = targetUrl,
                    label = "Learn Rust"
                )
            )

            // Ensure omnibox does not hold focus so URL sync works on current main.
            harness.activity.urlInput.clearFocus()
            val tabsBefore = harness.bridge.tabCount()
            val stopCallsBefore = harness.bridge.emergencyStopCallCount

            val dispatched = harness.tapViewportDp(viewportXDp = 120f, viewportYDp = 120f)
            assertTrue("Expected rootLayout to handle viewport tap MotionEvent", dispatched)
            assertEquals(1, harness.bridge.recordedTaps.size)
            val tap = harness.bridge.recordedTaps.first()
            assertEquals(120f, tap.xDp, 2.0f)
            assertEquals(120f, tap.yDp, 2.0f)

            // Tap must reach webpage link and NOT phantom chrome buttons (+Tab / Stop AI).
            assertEquals(tabsBefore, harness.bridge.tabCount())
            assertEquals(stopCallsBefore, harness.bridge.emergencyStopCallCount)
            assertEquals(targetUrl, harness.activity.activeTabUrlForTesting)
            assertEquals(targetUrl, harness.activity.urlInput.text.toString())
        }
    }

    @Ignore("Priority #3 bug: handleViewportTap passes syncUrlBar=false so tapping a webpage link leaves stale URL in focused urlInput")
    @Test
    fun priority3Repro_tappingWebpageLinkShouldSyncUrlBarEvenWhenOmniboxHasFocus() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val targetUrl = "https://rust-lang.org/learn"
            harness.bridge.webpageLinks.add(
                FakeBrowserBridge.WebpageLinkRegion(
                    xMinDp = 40f,
                    yMinDp = 80f,
                    xMaxDp = 240f,
                    yMaxDp = 160f,
                    targetUrl = targetUrl,
                    label = "Learn Rust"
                )
            )
            harness.activity.urlInput.requestFocus()
            harness.tapViewportDp(viewportXDp = 120f, viewportYDp = 120f)

            assertEquals(targetUrl, harness.activity.activeTabUrlForTesting)
            assertEquals(
                "Omnibox must sync to navigated link URL even if urlInput previously had focus",
                targetUrl,
                harness.activity.urlInput.text.toString()
            )
        }
    }

    // -------------------------------------------------------------------------
    // 7. Human vs AI Agent Mode Distinct UI/Render/Behavior State
    // -------------------------------------------------------------------------

    @Test
    fun humanVsAiAgentModeRendersDistinctChromeAndEmergencyStopRestoresHumanMode() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            // Initial Human Mode
            assertFalse(harness.activity.isAiModeActive)
            assertEquals("HUMAN", harness.activity.modeBadge.text.toString())
            val humanTopColor = (harness.activity.topBar.background as ColorDrawable).color

            // Transition to AI Agent Mode via backend handoff snapshot
            harness.setBackendHandoffModeAndRefresh(BrowserFfiBridge.HANDOFF_AI_AGENT)
            assertTrue(harness.activity.isAiModeActive)
            assertEquals("AI AGENT", harness.activity.modeBadge.text.toString())
            val aiTopColor = (harness.activity.topBar.background as ColorDrawable).color
            assertNotEquals(
                "AI Agent mode topBar background must visually differ from Human mode",
                humanTopColor,
                aiTopColor
            )

            val aiReport = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("ai-mode-${DeviceProfile.PHONE_PORTRAIT.label}")
            )
            assertTrue("AI mode layout audit failed:\n${aiReport.formatViolations()}", aiReport.passed)

            // Tap crimson Emergency Stop -> restores Human mode and displays plain-language banner
            harness.tapEmergencyStop()
            assertEquals(1, harness.bridge.emergencyStopCallCount)
            assertFalse(harness.activity.isAiModeActive)
            assertEquals("HUMAN", harness.activity.modeBadge.text.toString())
            assertEquals(
                humanTopColor,
                (harness.activity.topBar.background as ColorDrawable).color
            )
        }
    }

    @Ignore("Priority #3 bug: modeBadge is non-clickable (isClickable=false) and has no UI toggle between Human and AI Agent mode")
    @Test
    fun priority3Repro_tappingModeBadgeShouldToggleHumanAndAiAgentMode() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            assertFalse(harness.activity.isAiModeActive)
            assertTrue("modeBadge should be clickable to toggle modes", harness.activity.modeBadge.isClickable)
            harness.tapModeBadge()
            assertTrue("Tapping modeBadge should switch to AI Agent mode", harness.activity.isAiModeActive)
            assertEquals("AI AGENT", harness.activity.modeBadge.text.toString())
        }
    }

    // -------------------------------------------------------------------------
    // 8. Pinch-Zoom Consistency Across Reload, Tab Switch, and Tab Close
    // -------------------------------------------------------------------------

    @Test
    fun pinchZoomUpdatesViewportAndReloadPreservesZoomWhileTabSwitchResetsTo1x() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.TABLET_PORTRAIT).use { harness ->
            // Apply 1.75x pinch-zoom on Tab 1
            assertTrue(harness.pinchZoomViewport(scaleFactor = 1.75f))
            assertEquals(1.75f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.75f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.75f, harness.bridge.activeTabZoom(), 0.01f)

            // Reload active tab: zoom remains 1.75x
            harness.tapGoOrReload()
            assertEquals(1, harness.bridge.reloadedTabIds.size)
            assertEquals(1.75f, harness.activity.currentViewportZoomForTesting, 0.01f)

            // Open Tab 2 -> resets zoom to 1.0f
            harness.openNewTab()
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
        }
    }

    @Ignore("Priority #3 bug: closeActiveTab() does not reset or resync viewport zoom state when closing a zoomed tab")
    @Test
    fun priority3Repro_closingZoomedTabShouldResetOrResyncZoomToRemainingTab() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            // Tab 1 stays at 1.0x
            harness.openNewTab()
            // Zoom Tab 2 to 2.25x
            assertTrue(harness.pinchZoomViewport(scaleFactor = 2.25f))
            assertEquals(2.25f, harness.activity.currentViewportZoomForTesting, 0.01f)

            // Close Tab 2 -> should return to Tab 1's 1.0x zoom rather than keeping stale 2.25x
            harness.closeActiveTabFromSwitcher()
            assertEquals(
                "Closing zoomed Tab 2 must restore remaining Tab 1's 1.0x zoom",
                1.0f,
                harness.activity.currentViewportZoomForTesting,
                0.01f
            )
            assertEquals(
                1.0f,
                harness.activity.viewportSurface.currentZoomForTesting,
                0.01f
            )
        }
    }
}
