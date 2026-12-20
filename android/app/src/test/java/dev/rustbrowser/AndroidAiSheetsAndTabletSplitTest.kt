package dev.rustbrowser

import android.view.View
import android.widget.Button
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * End-to-end Robolectric UI tests covering:
 * 1. Pre-Authorization Modal (all 5 decisions, risk badge, message-to-agent, >=48dp, TalkBack)
 * 2. Live AI Inspector & Rollback (pause/resume, directive, mandatory reason fail-closed, 1-step &
 *    N-step rollback, checkpoint restore, Emergency Stop)
 * 3. Segmented Action Log (segments, search, error analysis, delete, clear, export/import)
 * 4. Browsing Drawers (bookmarks, history, downloads, privacy adblock & grant revocation)
 * 5. Responsive Phone (<600dp) vs TabletSplitView (>=600dp) layout switching + screenshot audit.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34])
class AndroidAiSheetsAndTabletSplitTest {

    private val screenshotDir: File?
        get() = System.getProperty("rustbrowser.e2e.screenshotDir")
            ?.takeIf { it.isNotBlank() }
            ?.let(::File)

    private fun screenshotFile(name: String): File? =
        screenshotDir?.let { File(it, "$name.png") }

    @Test
    fun preAuthModalRendersAllFiveDecisionsWithTalkBackAndSubmitsMessage() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            val controller = harness.activity.preAuthModalController

            // Test all 5 decision buttons
            val decisions = listOf(
                BrowserFfiBridge.PREAUTH_ALLOW_ONCE to { controller.allowOnceButton!! },
                BrowserFfiBridge.PREAUTH_ALLOW_TIMES to { controller.allowTimesButton!! },
                BrowserFfiBridge.PREAUTH_ALLOW_FOR_SESSION to { controller.allowSessionButton!! },
                BrowserFfiBridge.PREAUTH_ALLOW_PERMANENTLY to { controller.allowPermanentlyButton!! },
                BrowserFfiBridge.PREAUTH_DENY to { controller.denyButton!! }
            )

            for ((expectedCode, buttonGetter) in decisions) {
                bridge.pendingPreAuth = FakeBrowserBridge.FakePreAuthPending(
                    origin = "https://checkout.example.com",
                    actionKind = "SubmitPaymentForm",
                    riskLevel = "High",
                    agentMessage = "Confirming $19.99 order total before proceeding."
                )
                assertTrue(controller.pollAndShowIfPending())
                assertTrue(controller.activeDialog?.isShowing == true)
                assertEquals("HIGH RISK", controller.riskBadgeView?.text?.toString())

                val btn = buttonGetter()
                assertTrue("Touch target must be >=48dp", btn.minHeight >= 48)
                assertFalse("TalkBack description must be set", btn.contentDescription.isNullOrBlank())

                controller.messageInput?.setText("Only proceed if shipping is free")
                controller.allowTimesInput?.setText("4")
                btn.performClick()

                assertNull("Dialog should dismiss after decision", controller.activeDialog)
                val recorded = bridge.submittedPreAuthDecisions.last()
                assertEquals(expectedCode, recorded.decision)
                assertEquals("https://checkout.example.com", recorded.origin)
                assertEquals("SubmitPaymentForm", recorded.actionKind)
                assertEquals("Only proceed if shipping is free", recorded.humanMessage)
                if (expectedCode == BrowserFfiBridge.PREAUTH_ALLOW_TIMES) {
                    assertEquals(4, recorded.allowTimesCount)
                }
            }
            assertEquals(5, bridge.submittedPreAuthDecisions.size)
            // 4 allow decisions create grants; Deny does not
            assertEquals(4, bridge.preAuthGrants.size)
        }
    }

    @Test
    fun aiInspectorSupportsPauseResumeDirectiveFailClosedRollbackAndCheckpointRestore() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            bridge.aiActivityStream.add("Navigated to https://shop.example.com")
            bridge.aiCheckpoints.add(
                FakeBrowserBridge.FakeCheckpoint(7L, "Before cart edit", "https://shop.example.com/cart")
            )

            val inspector = harness.activity.aiInspectorController
            inspector.showModalSheet()
            assertTrue(inspector.activeDialog?.isShowing == true)

            // Pause & Resume
            inspector.pauseResumeButton.performClick()
            assertTrue(bridge.aiInspectorPaused)
            assertEquals("Resume AI", inspector.pauseResumeButton.text.toString())

            inspector.pauseResumeButton.performClick()
            assertFalse(bridge.aiInspectorPaused)
            assertEquals("Pause AI", inspector.pauseResumeButton.text.toString())

            // Inject Directive
            inspector.directiveInput.setText("Compare prices only, do not checkout")
            inspector.sendDirectiveButton.performClick()
            assertEquals(listOf("Compare prices only, do not checkout"), bridge.aiDirectives.toList())

            // Fail-closed: blank rollback reason MUST be rejected without calling FFI
            inspector.rollbackReasonInput.setText("   ")
            inspector.rollbackOneStepButton.performClick()
            assertTrue(bridge.rollbackHistory.isEmpty())
            assertEquals(View.VISIBLE, inspector.validationMessageView.visibility)

            // Valid 1-step rollback
            inspector.rollbackReasonInput.setText("Wrong item clicked")
            inspector.rollbackOneStepButton.performClick()
            assertEquals(listOf(1 to "Wrong item clicked"), bridge.rollbackHistory.toList())

            // Valid N-step rollback
            inspector.rollbackStepsInput.setText("3")
            inspector.rollbackReasonInput.setText("Revert form edits")
            inspector.rollbackNStepsButton.performClick()
            assertEquals(3 to "Revert form edits", bridge.rollbackHistory.last())

            // Checkpoint restore (fail-closed when blank, succeeds with reason)
            val restoreBtn = findButtonByText(inspector.checkpointListContainer, "Restore")
            assertNotNull(restoreBtn)
            inspector.rollbackReasonInput.setText("")
            restoreBtn!!.performClick()
            assertTrue(bridge.restoredCheckpoints.isEmpty())

            inspector.rollbackReasonInput.setText("Return to cart checkpoint")
            restoreBtn.performClick()
            assertEquals(listOf(7L to "Return to cart checkpoint"), bridge.restoredCheckpoints.toList())

            // Crimson Emergency Stop
            inspector.emergencyStopButton.performClick()
            assertTrue(bridge.emergencyStopCallCount >= 1)
        }
    }

    @Test
    fun actionLogSheetSupportsSegmentsSearchErrorAnalysisDeleteClearAndExportImport() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            bridge.actionLogEntries.addAll(
                listOf(
                    FakeBrowserBridge.FakeActionLogEntry(
                        1L, BrowserFfiBridge.ACTION_LOG_SEGMENT_HUMAN, "Human", "navigate", "https://rust-lang.org", "Success"
                    ),
                    FakeBrowserBridge.FakeActionLogEntry(
                        2L, BrowserFfiBridge.ACTION_LOG_SEGMENT_AI_AGENT, "AI Agent", "click_checkout", "Timeout waiting for button", "Error"
                    )
                )
            )

            val logSheet = harness.activity.actionLogController
            logSheet.showModalSheet()
            assertTrue(logSheet.activeDialog?.isShowing == true)
            assertTrue(
                "Expected findings summary, got: ${logSheet.analysisSummaryView.text}",
                logSheet.analysisSummaryView.text.toString().contains("1 finding(s)")
            )

            // Filter by AI Agent segment
            logSheet.segmentButtons[BrowserFfiBridge.ACTION_LOG_SEGMENT_AI_AGENT]!!.performClick()
            assertEquals(1, logSheet.entriesContainer.childCount)

            // Export JSON & NDJSON and verify format tracking
            logSheet.exportJsonButton.performClick()
            assertFalse(logSheet.lastExportedPayload.isNullOrBlank())
            assertEquals(BrowserFfiBridge.ACTION_LOG_FORMAT_JSON, logSheet.lastExportedFormat)

            logSheet.exportNdjsonButton.performClick()
            assertFalse(logSheet.lastExportedPayload.isNullOrBlank())
            assertEquals(BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON, logSheet.lastExportedFormat)

            // Delete single entry
            val delBtn = findButtonByText(logSheet.entriesContainer, "Delete")
            assertNotNull(delBtn)
            delBtn!!.performClick()
            assertEquals(1, bridge.actionLogEntries.size)

            // Clear All
            logSheet.clearAllButton.performClick()
            assertTrue(bridge.actionLogEntries.isEmpty())

            // Import NDJSON back via UI button (uses tracked lastExportedFormat = NDJSON)
            logSheet.segmentButtons[BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL]!!.performClick()
            logSheet.importJsonButton.performClick()
            assertEquals(1, bridge.actionLogEntries.size)
        }
    }

    @Test
    fun browsingDrawerSupportsBookmarksHistoryDownloadsAndPrivacyGrantRevocation() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            bridge.browsingHistory.add(
                FakeBrowserBridge.FakeHistoryEntry(11L, "Rust Docs", "https://docs.rs")
            )
            bridge.downloads.add(
                FakeBrowserBridge.FakeDownload(21L, "release.tar.gz", "https://example.com/release.tar.gz", "in_progress")
            )
            bridge.preAuthGrants.add(
                FakeBrowserBridge.FakeGrant("grant-99", "https://shop.example.com", "Click", "AllowForSession")
            )

            val drawer = harness.activity.browsingDrawerController
            drawer.showModalSheet(BrowsingDrawerController.DrawerTab.BOOKMARKS)
            assertTrue(drawer.activeDialog?.isShowing == true)

            // Toggle bookmark on active tab
            val toggleBtn = findButtonByText(drawer.contentContainer, "Bookmark Current Page")
            assertNotNull(toggleBtn)
            toggleBtn!!.performClick()
            assertEquals(1, bridge.bookmarks.size)

            // History tab -> Clear History
            drawer.selectTab(BrowsingDrawerController.DrawerTab.HISTORY)
            val clearHistBtn = findButtonByText(drawer.contentContainer, "Clear Browsing History")
            assertNotNull(clearHistBtn)
            clearHistBtn!!.performClick()
            assertTrue(bridge.browsingHistory.isEmpty())

            // Downloads tab -> Cancel then Remove
            drawer.selectTab(BrowsingDrawerController.DrawerTab.DOWNLOADS)
            val cancelBtn = findButtonByText(drawer.contentContainer, "Cancel")
            assertNotNull(cancelBtn)
            cancelBtn!!.performClick()
            assertEquals("canceled", bridge.downloads.first().status)

            val removeDlBtn = findButtonByText(drawer.contentContainer, "Remove")
            assertNotNull(removeDlBtn)
            removeDlBtn!!.performClick()
            assertTrue(bridge.downloads.isEmpty())

            // Settings tab -> Revoke pre-auth grant
            drawer.selectTab(BrowsingDrawerController.DrawerTab.SETTINGS)
            val revokeBtn = findButtonByText(drawer.contentContainer, "Revoke")
            assertNotNull(revokeBtn)
            revokeBtn!!.performClick()
            assertTrue(bridge.preAuthGrants.isEmpty())
        }
    }

    @Test
    fun responsiveCoordinatorSwitchesBetweenPhoneSheetsAndTabletSplitViewWithoutOverlap() {
        // 1. Phone (<600dp): MobileSingleColumn with phone tools bar, side rail hidden
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val coord = harness.activity.responsiveLayoutCoordinator
            assertEquals(ResponsiveLayoutCoordinator.LayoutMode.MOBILE_SINGLE_COLUMN, coord.currentLayoutMode)
            assertEquals(View.VISIBLE, coord.phoneToolsBar.visibility)
            assertEquals(View.GONE, coord.tabletSideRail.visibility)
            assertEquals(View.VISIBLE, harness.activity.emergencyStopButton.visibility)

            val report = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("phone-oversight-chrome"),
                checkTextTruncation = true
            )
            assertTrue("Phone layout audit failed:\n${report.formatViolations()}", report.passed)
        }

        // 2. Tablet Portrait (800x1280, >=600dp): TabletSplitView with docked side rail
        AndroidBrowserE2EHarness.launch(DeviceProfile.TABLET_PORTRAIT).use { harness ->
            harness.bridge.aiActivityStream.add("Analyzing checkout table")
            harness.bridge.aiCheckpoints.add(
                FakeBrowserBridge.FakeCheckpoint(1L, "Initial page", "https://www.google.com")
            )
            val coord = harness.activity.responsiveLayoutCoordinator
            assertEquals(ResponsiveLayoutCoordinator.LayoutMode.TABLET_SPLIT_VIEW, coord.currentLayoutMode)
            assertEquals(View.GONE, coord.phoneToolsBar.visibility)
            assertEquals(View.VISIBLE, coord.tabletSideRail.visibility)
            assertEquals(View.VISIBLE, harness.activity.emergencyStopButton.visibility)

            // Switch docked rail tabs (AI -> Log -> Library -> AI)
            coord.railLogTabButton.performClick()
            assertEquals(ResponsiveLayoutCoordinator.SidePaneTab.ACTION_LOG, coord.activeSidePaneTab)
            coord.railLibraryTabButton.performClick()
            assertEquals(ResponsiveLayoutCoordinator.SidePaneTab.LIBRARY, coord.activeSidePaneTab)
            coord.railAiTabButton.performClick()
            assertEquals(ResponsiveLayoutCoordinator.SidePaneTab.AI_INSPECTOR, coord.activeSidePaneTab)

            val report = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tablet-portrait-split-view"),
                checkTextTruncation = true
            )
            assertTrue("Tablet portrait split-view audit failed:\n${report.formatViolations()}", report.passed)
        }

        // 3. Tablet Landscape (1280x800, >=1024dp): DesktopMultiPane with docked side rail
        AndroidBrowserE2EHarness.launch(DeviceProfile.TABLET_LANDSCAPE).use { harness ->
            val coord = harness.activity.responsiveLayoutCoordinator
            assertEquals(ResponsiveLayoutCoordinator.LayoutMode.DESKTOP_MULTI_PANE, coord.currentLayoutMode)
            assertEquals(View.VISIBLE, coord.tabletSideRail.visibility)
            assertEquals(View.VISIBLE, harness.activity.emergencyStopButton.visibility)

            val report = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tablet-landscape-split-view"),
                checkTextTruncation = true
            )
            assertTrue("Tablet landscape split-view audit failed:\n${report.formatViolations()}", report.passed)
        }
    }

    @Test
    fun preAuthNullAgentMessageDoesNotRenderLiteralNullAndBlankRationaleFailsClosed() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            bridge.pendingPreAuth = FakeBrowserBridge.FakePreAuthPending(
                origin = "https://bank.example.com",
                actionKind = "TransferFunds",
                riskLevel = "Critical",
                agentMessage = null
            )
            val rawJson = bridge.pendingPreAuthJson()
            assertNotNull(rawJson)
            val parsed = PreAuthModalController.parsePendingPrompt(rawJson!!)
            assertNotNull(parsed)
            assertNull("JSON null agent_message must parse to Kotlin null", parsed!!.agentMessage)

            // Blank rationale must fail closed (returns null and records no decision)
            val rejected = bridge.submitPreAuthDecisionWithMessage(
                origin = "https://bank.example.com",
                actionKind = "TransferFunds",
                decision = BrowserFfiBridge.PREAUTH_ALLOW_ONCE,
                rationale = "   "
            )
            assertNull("Blank rationale must fail closed", rejected)
            assertTrue(bridge.submittedPreAuthDecisions.isEmpty())
        }
    }

    @Test
    fun phoneToTabletTransitionDismissesOpenModalDialogsAndRebindsSideRail() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val coord = harness.activity.responsiveLayoutCoordinator
            val inspector = harness.activity.aiInspectorController

            // Open AI Inspector modal sheet while in Phone mode
            inspector.showModalSheet()
            assertTrue(inspector.activeDialog?.isShowing == true)

            // Transition to TabletSplitView using real Rust snake_case layout.mode JSON
            val tabletGeoJson = harness.bridge.updateViewportGeometryJson(
                width = 820,
                height = 1180,
                devicePixelRatio = 2.0f,
                safeTop = 0,
                safeRight = 0,
                safeBottom = 0,
                safeLeft = 0,
                orientation = BrowserFfiBridge.ORIENTATION_PORTRAIT
            )
            assertTrue(tabletGeoJson.contains("\"tablet_split_view\""))
            coord.applyGeometryJson(tabletGeoJson, widthDp = 820, heightDp = 1180)

            assertEquals(ResponsiveLayoutCoordinator.LayoutMode.TABLET_SPLIT_VIEW, coord.currentLayoutMode)
            assertFalse(
                "Open phone modal dialog must be dismissed on TabletSplitView transition",
                inspector.activeDialog?.isShowing == true
            )
            assertEquals(View.VISIBLE, coord.tabletSideRail.visibility)
            assertEquals(View.GONE, coord.phoneToolsBar.visibility)
        }
    }

    private fun findButtonByText(root: View, text: String): Button? {
        if (root is Button && root.text?.toString() == text) return root
        if (root is android.view.ViewGroup) {
            for (i in 0 until root.childCount) {
                val found = findButtonByText(root.getChildAt(i), text)
                if (found != null) return found
            }
        }
        return null
    }
}
