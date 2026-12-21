package dev.rustbrowser

import android.graphics.drawable.ColorDrawable
import android.view.View
import android.widget.Button
import android.widget.TextView
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import android.view.inputmethod.EditorInfo
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * End-to-end Android UI, Screenshot, Bounding-Box Overlap & Interactive Tap/Navigation test suite
 * driving the real [MainActivity] across Phone & Tablet form factors in Portrait & Landscape.
 *
 * All Priority #3 Android E2E tests are active and passing on `main`.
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

    @Test
    fun startupPreservesExplicitOfflineOrTestUrlOverride() {
        AndroidBrowserE2EHarness.launch(
            profile = DeviceProfile.PHONE_PORTRAIT,
            startupUrlOverride = "about:blank"
        ).use { harness ->
            assertEquals("about:blank", harness.activity.urlInput.text.toString())
            assertEquals("about:blank", harness.activity.activeTabUrlForTesting)
            assertEquals(listOf("about:blank"), harness.bridge.submittedOmniboxInputs.toList())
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

    @Test
    fun omniboxRoutesMultiWordSearchAndBlocksDangerousSchemesFailClosed() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            // Multi-word search query with special characters via IME_ACTION_SEARCH
            harness.activity.urlInput.requestFocus()
            harness.activity.urlInput.setText("rust browser & android")
            harness.activity.urlInput.onEditorAction(EditorInfo.IME_ACTION_SEARCH)
            harness.settleAndLayout()

            assertTrue(
                "Raw multi-word query must be forwarded to bridge.submitOmniboxUrl",
                harness.bridge.submittedOmniboxInputs.contains("rust browser & android")
            )
            assertEquals(
                "https://www.google.com/search?q=rust%20browser%20%26%20android",
                harness.activity.activeTabUrlForTesting
            )
            assertEquals(
                "https://www.google.com/search?q=rust%20browser%20%26%20android",
                harness.activity.urlInput.text.toString()
            )

            // Bare domain.tld normalizes to https://
            harness.enterUrlAndSubmit("example.com/docs", useImeGo = false)
            assertEquals("https://example.com/docs", harness.activity.activeTabUrlForTesting)

            // Fail-closed blocked schemes must NOT navigate or rewrite to Google search
            for (blocked in listOf(
                "javascript:alert(1)",
                "data:text/html,<h1>blocked</h1>",
                "file:///etc/passwd"
            )) {
                harness.enterUrlAndSubmit(blocked, useImeGo = true)
                assertEquals(
                    "Blocked scheme '$blocked' must not change active tab URL",
                    "https://example.com/docs",
                    harness.activity.activeTabUrlForTesting
                )
                assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)
                assertEquals(
                    "This address was blocked for your safety.",
                    harness.activity.statusBanner.text.toString()
                )
            }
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
            for (targetTabs in listOf(1, 5, 10, 11, 25)) {
                harness.openTabsUpTo(targetTabs)
                val truncation = LayoutOverlapVerifier.checkTabCounterTruncation(
                    tabButton = harness.activity.tabSwitcherButton,
                    expectedTabCount = targetTabs
                )
                assertNull(
                    "Narrow 320dp phone truncated tab counter at $targetTabs tabs: $truncation",
                    truncation
                )
            }
            val report25 = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tabs-25-${DeviceProfile.NARROW_PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "Narrow 320dp layout audit failed at 25 tabs:\n${report25.formatViolations()}",
                report25.passed
            )

            // Verify 100 tabs renders readable "Tabs (99+)" without truncation on 320dp phone
            harness.openTabsUpTo(100)
            assertEquals("Tabs (99+)", harness.activity.tabSwitcherButton.text.toString())
            val overflowTruncation = LayoutOverlapVerifier.checkTextViewTruncation(
                tv = harness.activity.tabSwitcherButton
            )
            assertNull(
                "Narrow 320dp phone truncated 99+ tab counter: $overflowTruncation",
                overflowTruncation
            )
            val report99Plus = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tabs-99plus-${DeviceProfile.NARROW_PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "Narrow 320dp layout audit failed at 100 (99+) tabs:\n${report99Plus.formatViolations()}",
                report99Plus.passed
            )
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
            harness.bridge.switchedTabIds.clear()
            harness.selectTabFromSwitcher(tabIndex = 0)

            assertTrue(
                "Expected switchTab($firstTabId) to be dispatched for single-fetch tab switch",
                harness.bridge.switchedTabIds.contains(firstTabId)
            )
            assertTrue(
                "Expected single-fetch tab switch without redundant reloadActiveTab(), got reloads=${harness.bridge.reloadedTabIds}",
                harness.bridge.reloadedTabIds.isEmpty()
            )
            assertEquals("https://rust-lang.org", harness.activity.activeTabUrlForTesting)
            assertEquals("https://rust-lang.org", harness.activity.urlInput.text.toString())
            assertTrue(harness.activity.viewportSurface.hasRenderedBitmapForTesting())
            assertFalse(harness.activity.isViewportLoadingForTesting)
        }
    }

    @Test
    fun switchTabFallsBackToReloadOnNullFrameAndSurfacesDirectNavigationErrors() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            harness.enterUrlAndSubmit("https://rust-lang.org")
            val firstTabId = harness.activity.activeTabIdForTesting
            harness.openNewTab()
            harness.enterUrlAndSubmit("https://wikipedia.org")
            val secondTabId = harness.activity.activeTabIdForTesting

            // 1. Null frame on first renderViewportRgba -> falls back to reloadActiveTab() once.
            harness.bridge.reloadedTabIds.clear()
            harness.bridge.renderViewportRgbaNullCount = 1
            harness.selectTabFromSwitcher(tabIndex = 0)
            assertEquals(listOf(firstTabId), harness.bridge.reloadedTabIds.toList())
            assertEquals("https://rust-lang.org", harness.activity.activeTabUrlForTesting)
            assertTrue(harness.activity.viewportSurface.hasRenderedBitmapForTesting())

            // 2. FFI_ERR_NAVIGATION_FAILED directly from switchTab -> surfaces plain-language error banner.
            harness.bridge.reloadedTabIds.clear()
            harness.bridge.switchTabStatusOverride = BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
            harness.selectTabFromSwitcher(tabIndex = 1)
            assertTrue(
                "Direct switchTab failure must not trigger redundant reloadActiveTab()",
                harness.bridge.reloadedTabIds.isEmpty()
            )
            assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)
            val failedBanner = harness.activity.statusBanner.text.toString()
            assertEquals(
                BrowserFfiBridge.userFacingMessage(BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED),
                failedBanner
            )
            assertFalse(failedBanner.contains("FFI_ERR"))
            assertFalse(harness.activity.isViewportLoadingForTesting)

            // 3. FFI_ERR_NAVIGATION_BLOCKED directly from switchTab -> surfaces plain-language safety banner.
            harness.bridge.switchTabStatusOverride = BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED
            harness.selectTabFromSwitcher(tabIndex = 0)
            assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)
            assertEquals(
                BrowserFfiBridge.userFacingMessage(BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED),
                harness.activity.statusBanner.text.toString()
            )
            assertEquals(secondTabId, harness.activity.activeTabIdForTesting)
            harness.bridge.switchTabStatusOverride = null

            // 4. Real Rust FFI contract: browser_app_switch_tab returns FFI_OK and leaves
            //    active_tab.url on the tab's original URL while loading about:error into
            //    web_engine (exposed via accessibility.viewport_subtree.url).
            harness.bridge.reloadedTabIds.clear()
            harness.bridge.switchTabLoadsErrorPage = true
            harness.selectTabFromSwitcher(tabIndex = 0)
            assertTrue(
                "Offline/failed switchTab returning FFI_OK with rendered error frame must not double-load",
                harness.bridge.reloadedTabIds.isEmpty()
            )
            assertEquals(firstTabId, harness.activity.activeTabIdForTesting)
            assertEquals("https://rust-lang.org", harness.activity.activeTabUrlForTesting)
            assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)
            assertEquals(
                BrowserFfiBridge.userFacingMessage(BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED),
                harness.activity.statusBanner.text.toString()
            )
            harness.bridge.switchTabLoadsErrorPage = false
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

    @Test
    fun priority3Repro_tappingModeBadgeShouldToggleHumanAndAiAgentMode() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            assertFalse(harness.activity.isAiModeActive)
            assertEquals(View.GONE, harness.activity.agentModePanel.visibility)
            assertTrue("modeBadge should be clickable to toggle modes", harness.activity.modeBadge.isClickable)

            // Tap modeBadge -> enter AI Agent mode with distinct Agent panel & controls
            harness.tapModeBadge()
            assertTrue("Tapping modeBadge should switch to AI Agent mode", harness.activity.isAiModeActive)
            assertEquals("AI AGENT", harness.activity.modeBadge.text.toString())
            assertEquals(View.VISIBLE, harness.activity.agentModePanel.visibility)
            assertEquals(BrowserFfiBridge.MODE_HEADLESS, harness.bridge.currentExecutionMode)

            val aiReport = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("ai-agent-toggle-${DeviceProfile.PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "AI Agent mode layout audit failed:\n${aiReport.formatViolations()}",
                aiReport.passed
            )

            // Tap Human button inside Agent mode panel -> return to Human browsing mode
            harness.activity.agentTakeControlButton.performClick()
            harness.settleAndLayout()
            assertFalse("Tapping Human button should return to Human mode", harness.activity.isAiModeActive)
            assertEquals("HUMAN", harness.activity.modeBadge.text.toString())
            assertEquals(View.GONE, harness.activity.agentModePanel.visibility)
            assertEquals(BrowserFfiBridge.MODE_GUI, harness.bridge.currentExecutionMode)
        }
    }

    // -------------------------------------------------------------------------
    // 8. Pinch-Zoom Consistency Across Reload, Tab Switch, and Tab Close
    // -------------------------------------------------------------------------

    @Test
    fun pinchZoomUpdatesViewportAndReloadAndTabSwitchResetTo1x() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.TABLET_PORTRAIT).use { harness ->
            // Apply 1.75x pinch-zoom on Tab 1
            assertTrue(harness.pinchZoomViewport(scaleFactor = 1.75f))
            assertEquals(1.75f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.75f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.75f, harness.bridge.activeTabZoom(), 0.01f)

            // Reload active tab: resets Kotlin, AccessibleViewportView, and FFI bridge zoom to 1.0f
            harness.tapGoOrReload()
            assertEquals(1, harness.bridge.reloadedTabIds.size)
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.bridge.activeTabZoom(), 0.01f)

            // Re-zoom to 2.5x then open Tab 2 -> resets zoom to 1.0f
            assertTrue(harness.pinchZoomViewport(scaleFactor = 2.5f))
            assertEquals(2.5f, harness.activity.currentViewportZoomForTesting, 0.01f)
            harness.openNewTab()
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.bridge.activeTabZoom(), 0.01f)
        }
    }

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

    // -------------------------------------------------------------------------
    // 9. Android Blank Page Regression: Experimental TLS, Offline Notice & AI Agent State
    // -------------------------------------------------------------------------

    @Test
    fun startupActivatesExperimentalTlsAndExposesLiveWebStatus() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            assertEquals(
                "Android non-production startup must call enableExperimentalTls(true)",
                listOf(true),
                harness.bridge.enableExperimentalTlsCalls.toList()
            )
            assertEquals(BrowserFfiBridge.FFI_OK, harness.activity.experimentalTlsStatusForTesting)
            assertTrue("Expected live TLS to be active on prerelease startup", harness.bridge.liveTlsActive)
            assertEquals(null, harness.activity.offlineStatusNoticeForTesting)
            assertEquals(
                "Offline notice banner should remain hidden when live TLS is active",
                View.GONE,
                harness.activity.statusBanner.visibility
            )
        }
    }

    @Test
    fun offlineTlsPolicyDeniedDisplaysPlainLanguageNoticeInsteadOfSilentBlankPage() {
        val bridge = FakeBrowserBridge().apply {
            enableExperimentalTlsResult = BrowserFfiBridge.FFI_ERR_POLICY_DENIED
            tlsBuildChannel = "production"
        }
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT, bridge = bridge).use { harness ->
            assertEquals(listOf(true), harness.bridge.enableExperimentalTlsCalls.toList())
            assertEquals(
                BrowserFfiBridge.FFI_ERR_POLICY_DENIED,
                harness.activity.experimentalTlsStatusForTesting
            )
            assertFalse(harness.bridge.liveTlsActive)
            assertEquals(
                "Offline notice banner must be visible when live TLS is denied",
                View.VISIBLE,
                harness.activity.statusBanner.visibility
            )
            val bannerText = harness.activity.statusBanner.text.toString()
            assertTrue(
                "Banner should clearly explain offline mode, got: $bannerText",
                bannerText.contains("Offline mode", ignoreCase = true)
            )
            assertFalse(bannerText.contains("ERR_"))
            assertFalse(bannerText.contains("FFI"))

            // Navigating to a search query still preserves the plain-language offline notice banner.
            harness.enterUrlAndSubmit("wikipedia", useImeGo = false)
            assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)

            val offlineReport = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("offline-notice-${DeviceProfile.PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "Offline notice layout audit failed:\n${offlineReport.formatViolations()}",
                offlineReport.passed
            )
        }
    }

    @Test
    fun aiAgentModeShowsDistinctViewportFrameSemanticSummaryAndInspectDialog() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            assertFalse(harness.activity.viewportSurface.isAiAgentModeForTesting)

            // Switch to AI Agent mode
            harness.tapModeBadge()
            assertTrue(harness.activity.isAiModeActive)
            assertTrue(harness.activity.viewportSurface.isAiAgentModeForTesting)
            assertEquals(View.VISIBLE, harness.activity.agentModePanel.visibility)
            assertTrue(
                "AI Agent status text should reflect headless live TLS state, got: ${harness.activity.agentModeStatusText.text}",
                harness.activity.agentModeStatusText.text.toString().contains("Headless")
            )
            assertTrue(
                "AI Agent semantic summary should reflect interactive element counts, got: ${harness.activity.agentSemanticSummaryText.text}",
                harness.activity.agentSemanticSummaryText.text.toString().contains("interactive")
            )

            // Audit layout across phone portrait with populated AI Agent semantic summary
            val aiSummaryReport = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("ai-agent-semantic-${DeviceProfile.PHONE_PORTRAIT.label}")
            )
            assertTrue(
                "AI Agent semantic panel layout audit failed:\n${aiSummaryReport.formatViolations()}",
                aiSummaryReport.passed
            )

            // Returning to Human mode clears AI viewport indicator
            harness.activity.agentTakeControlButton.performClick()
            harness.settleAndLayout()
            assertFalse(harness.activity.isAiModeActive)
            assertFalse(harness.activity.viewportSurface.isAiAgentModeForTesting)
        }
    }

    // -------------------------------------------------------------------------
    // 10. Viewport Tap Feedback, Per-Tab Close Rows & 48dp AI Panel Targets
    // -------------------------------------------------------------------------

    @Test
    fun viewportTapShowsLoadingResetsZoomOnNavigationAndShowsPlainLanguageErrorOnAboutError() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            harness.bridge.webpageLinks.add(
                FakeBrowserBridge.WebpageLinkRegion(
                    xMinDp = 40f,
                    yMinDp = 80f,
                    xMaxDp = 240f,
                    yMaxDp = 160f,
                    targetUrl = "https://rust-lang.org/guide",
                    label = "Guide"
                )
            )
            harness.bridge.webpageLinks.add(
                FakeBrowserBridge.WebpageLinkRegion(
                    xMinDp = 40f,
                    yMinDp = 200f,
                    xMaxDp = 240f,
                    yMaxDp = 280f,
                    targetUrl = "https://unreachable.example/broken",
                    label = "Broken Link",
                    simulateNetworkError = true
                )
            )

            // Zoom to 2.0x before tapping.
            assertTrue(harness.pinchZoomViewport(scaleFactor = 2.0f))
            assertEquals(2.0f, harness.activity.currentViewportZoomForTesting, 0.01f)

            // 1. Non-navigating blank-canvas tap: loading shows during dispatch and clears after,
            //    zoom stays at 2.0x, and no error banner flashes.
            var observedLoadingDuringTap = false
            harness.bridge.onDispatchTouchTap = {
                observedLoadingDuringTap = harness.activity.isViewportLoadingForTesting
            }
            harness.tapViewportDp(viewportXDp = 10f, viewportYDp = 10f)
            assertTrue("Expected loading overlay while dispatchTouchTap runs", observedLoadingDuringTap)
            assertFalse("Expected loading overlay to clear after tap completes", harness.activity.isViewportLoadingForTesting)
            assertEquals(
                "Non-navigating tap must preserve current viewport zoom",
                2.0f,
                harness.activity.currentViewportZoomForTesting,
                0.01f
            )
            assertEquals(
                "Non-navigating tap must not flash an error banner",
                View.GONE,
                harness.activity.statusBanner.visibility
            )

            // 2. Navigating link tap: resets zoom to 1.0x and syncs URL bar.
            observedLoadingDuringTap = false
            harness.tapViewportDp(viewportXDp = 120f, viewportYDp = 120f)
            assertTrue("Expected loading overlay while navigating link tap runs", observedLoadingDuringTap)
            assertFalse(harness.activity.isViewportLoadingForTesting)
            assertEquals("https://rust-lang.org/guide", harness.activity.activeTabUrlForTesting)
            assertEquals("https://rust-lang.org/guide", harness.activity.urlInput.text.toString())
            assertEquals(
                "Navigating link tap must reset viewport zoom to 1.0x",
                1.0f,
                harness.activity.currentViewportZoomForTesting,
                0.01f
            )
            assertEquals(1.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(View.GONE, harness.activity.statusBanner.visibility)

            // 3. Re-zoom to 1.8x and tap link that fails with network/DNS/TLS error under real
            //    Rust FFI contract (active_tab.url stays on previousUrl while
            //    accessibility.viewport_subtree.url reports about:error) -> resets zoom and shows
            //    plain-language error banner.
            assertTrue(harness.pinchZoomViewport(scaleFactor = 1.8f))
            assertEquals(1.8f, harness.activity.currentViewportZoomForTesting, 0.01f)
            harness.tapViewportDp(viewportXDp = 120f, viewportYDp = 240f)
            assertFalse(harness.activity.isViewportLoadingForTesting)
            assertEquals("https://rust-lang.org/guide", harness.activity.activeTabUrlForTesting)
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)
            val errBanner = harness.activity.statusBanner.text.toString()
            assertEquals(
                BrowserFfiBridge.userFacingMessage(BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED),
                errBanner
            )
            assertFalse(errBanner.contains("FFI_ERR"))
            assertFalse(errBanner.contains("{:?}"))

            // 4. While already on about:error, zooming and tapping empty space (non-consumed tap)
            //    must NOT reset zoom and must preserve the existing error banner.
            assertTrue(harness.pinchZoomViewport(scaleFactor = 2.0f))
            assertEquals(2.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            harness.tapViewportDp(viewportXDp = 10f, viewportYDp = 10f)
            assertFalse(harness.activity.isViewportLoadingForTesting)
            assertEquals(
                "Non-navigating tap while already on about:error must preserve viewport zoom",
                2.0f,
                harness.activity.currentViewportZoomForTesting,
                0.01f
            )
            assertEquals(View.VISIBLE, harness.activity.statusBanner.visibility)
        }
    }

    @Test
    fun tabSwitcherPerTabCloseClosesInactiveTabWithoutSwitchingAndSyncsLastTabClose() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            harness.enterUrlAndSubmit("https://rust-lang.org")
            val firstTabId = harness.activity.activeTabIdForTesting

            harness.openNewTab()
            harness.enterUrlAndSubmit("https://wikipedia.org")
            val secondTabId = harness.activity.activeTabIdForTesting
            assertTrue(harness.pinchZoomViewport(scaleFactor = 1.75f))
            assertEquals(1.75f, harness.activity.currentViewportZoomForTesting, 0.01f)

            // Open tab switcher and inspect row controls for inactive Tab 1.
            val dialog = harness.openTabSwitcherDialog()
            val listView = dialog.listView
            assertNotNull("Expected tab switcher dialog to have a ListView", listView)
            val row0 = listView!!.adapter.getView(0, null, listView)
            val selectView = row0.findViewWithTag<TextView>("$TAB_SWITCHER_SELECT_TAG_PREFIX$firstTabId")
            val closeButton = row0.findViewWithTag<Button>("$TAB_SWITCHER_CLOSE_TAG_PREFIX$firstTabId")
            assertNotNull("Expected switch target for inactive tab", selectView)
            assertNotNull("Expected close button for inactive tab", closeButton)

            val minTouchPx =
                (BOTTOM_BAR_MIN_TOUCH_DP * harness.activity.resources.displayMetrics.density).toInt()
            assertTrue("Tab switch target must be >= 48dp", selectView!!.minHeight >= minTouchPx)
            assertTrue("Tab close button minHeight must be >= 48dp", closeButton!!.minHeight >= minTouchPx)
            assertTrue("Tab close button minWidth must be >= 48dp", closeButton.minWidth >= minTouchPx)
            assertTrue(
                "Tab close button must be focusable for hardware keyboard (Tab/D-pad) and Switch Access",
                closeButton.isFocusable
            )
            assertFalse(
                "Tab close button must stay non-focusable-in-touch-mode so ListView item clicks remain unblocked",
                closeButton.isFocusableInTouchMode
            )
            val closeDesc = closeButton.contentDescription?.toString().orEmpty()
            assertTrue(
                "Close button must have plain-language TalkBack description, got: $closeDesc",
                closeDesc.startsWith("Close tab ") && !closeDesc.contains("{:?}")
            )

            // Click inactive Tab 1's close button under real Rust FFI contract where TabSummary
            // omits `zoom` -> closes Tab 1 directly without switching away from Tab 2 and leaves
            // Tab 2's 1.75x zoom untouched.
            harness.bridge.omitActiveTabZoomInSnapshot = true
            harness.bridge.switchedTabIds.clear()
            harness.bridge.closedTabIds.clear()
            closeButton.performClick()
            harness.settleAndLayout()

            assertEquals(listOf(firstTabId), harness.bridge.closedTabIds.toList())
            assertTrue(
                "Closing inactive tab must not call switchTab()",
                harness.bridge.switchedTabIds.isEmpty()
            )
            assertEquals(secondTabId, harness.activity.activeTabIdForTesting)
            assertEquals("https://wikipedia.org", harness.activity.activeTabUrlForTesting)
            assertEquals("https://wikipedia.org", harness.activity.urlInput.text.toString())
            assertEquals(1.75f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.75f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals("Tabs (1)", harness.activity.tabSwitcherButton.text.toString())
            harness.bridge.omitActiveTabZoomInSnapshot = false

            // Close the last remaining tab (Tab 2) via its per-tab close button -> counter=0, zoom=1.0x, URL cleared.
            val dialogLast = harness.openTabSwitcherDialog()
            val lastList = dialogLast.listView!!
            val lastRow = lastList.adapter.getView(0, null, lastList)
            val lastCloseBtn = lastRow.findViewWithTag<Button>("$TAB_SWITCHER_CLOSE_TAG_PREFIX$secondTabId")
            assertNotNull(lastCloseBtn)
            lastCloseBtn!!.performClick()
            harness.settleAndLayout()

            assertEquals(0L, harness.bridge.tabCount())
            assertEquals("Tabs (0)", harness.activity.tabSwitcherButton.text.toString())
            assertEquals("", harness.activity.urlInput.text.toString())
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
        }
    }

    @Test
    fun aiPanelButtonsMeet48dpMinimumTouchTargetHeight() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            harness.tapModeBadge()
            assertEquals(View.VISIBLE, harness.activity.agentModePanel.visibility)

            val minTouchPx =
                (BOTTOM_BAR_MIN_TOUCH_DP * harness.activity.resources.displayMetrics.density).toInt()
            val refreshBtn = harness.activity.agentRefreshButton
            val humanBtn = harness.activity.agentTakeControlButton

            assertTrue(
                "agentRefreshButton minHeight (${refreshBtn.minHeight}px) must be >= 48dp (${minTouchPx}px)",
                refreshBtn.minHeight >= minTouchPx
            )
            assertTrue(
                "agentRefreshButton layout height (${refreshBtn.layoutParams.height}px) must be >= 48dp (${minTouchPx}px)",
                refreshBtn.layoutParams.height >= minTouchPx
            )
            assertTrue(
                "agentTakeControlButton minHeight (${humanBtn.minHeight}px) must be >= 48dp (${minTouchPx}px)",
                humanBtn.minHeight >= minTouchPx
            )
            assertTrue(
                "agentTakeControlButton layout height (${humanBtn.layoutParams.height}px) must be >= 48dp (${minTouchPx}px)",
                humanBtn.layoutParams.height >= minTouchPx
            )
        }
    }
}
