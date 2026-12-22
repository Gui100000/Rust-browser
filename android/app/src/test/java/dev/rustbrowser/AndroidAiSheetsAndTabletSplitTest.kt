package dev.rustbrowser

import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.drawable.ColorDrawable
import android.os.Looper
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.TextView
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.util.ArrayDeque
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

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

            // Import NDJSON back via UI import dialog (defaults to tracked lastExportedFormat = NDJSON)
            logSheet.segmentButtons[BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL]!!.performClick()
            logSheet.importJsonButton.performClick()
            val importDialog = logSheet.activeImportDialog
            assertNotNull("Import button should open import AlertDialog", importDialog)
            assertTrue(importDialog!!.isShowing)
            assertTrue(logSheet.importFormatNdjsonRadio!!.isChecked)
            importDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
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

            // History tab -> Clear History (gated behind confirmation dialog)
            drawer.selectTab(BrowsingDrawerController.DrawerTab.HISTORY)
            val clearHistBtn = findButtonByText(drawer.contentContainer, "Clear Browsing History")
            assertNotNull(clearHistBtn)
            clearHistBtn!!.performClick()
            val clearDialog = drawer.activeConfirmationDialog
            assertNotNull("Clear Browsing History must show confirmation dialog", clearDialog)
            assertTrue(clearDialog!!.isShowing)
            clearDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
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

    @Test
    fun actionLogExportPreviewCopyShareAndImportDialogAppendReplace() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            val largeDetail = "x".repeat(ActionLogSheetController.MAX_PREVIEW_CHARS + 500)
            bridge.actionLogEntries.addAll(
                listOf(
                    FakeBrowserBridge.FakeActionLogEntry(
                        1L, BrowserFfiBridge.ACTION_LOG_SEGMENT_HUMAN, "Human", "navigate", largeDetail, "Success"
                    ),
                    FakeBrowserBridge.FakeActionLogEntry(
                        2L, BrowserFfiBridge.ACTION_LOG_SEGMENT_AI_AGENT, "AI Agent", "click", "clicked submit", "Success"
                    )
                )
            )

            val logSheet = harness.activity.actionLogController
            logSheet.showModalSheet()

            // Verify >=48dp touch targets & TalkBack descriptions on Copy/Share
            assertTrue(logSheet.copyPayloadButton.minHeight >= 48)
            assertTrue(logSheet.sharePayloadButton.minHeight >= 48)
            assertFalse(logSheet.copyPayloadButton.contentDescription.isNullOrBlank())
            assertFalse(logSheet.sharePayloadButton.contentDescription.isNullOrBlank())

            // Export JSON -> preview is visible, selectable, and bounded while full payload is preserved
            logSheet.exportJsonButton.performClick()
            val fullPayload = logSheet.lastExportedPayload!!
            assertTrue(fullPayload.length > ActionLogSheetController.MAX_PREVIEW_CHARS)
            assertEquals(View.VISIBLE, logSheet.exportPreviewContainer.visibility)
            assertTrue(logSheet.exportPreviewView.isTextSelectable)
            assertTrue(logSheet.exportPreviewView.text.toString().contains("preview truncated"))
            assertTrue(logSheet.exportPreviewView.text.length < fullPayload.length)

            // Copy writes full payload to ClipboardManager
            logSheet.copyPayloadButton.performClick()
            val clipboard = harness.activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = clipboard.primaryClip
            assertNotNull(clip)
            assertEquals(fullPayload, clip!!.getItemAt(0).text.toString())

            // Share dispatches Intent.ACTION_SEND wrapped in Intent.createChooser with full payload
            logSheet.sharePayloadButton.performClick()
            val startedIntent = shadowOf(harness.activity).nextStartedActivity
            assertNotNull("Share should start chooser intent", startedIntent)
            assertEquals(Intent.ACTION_CHOOSER, startedIntent.action)
            @Suppress("DEPRECATION")
            val targetIntent = startedIntent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
            assertNotNull(targetIntent)
            assertEquals(Intent.ACTION_SEND, targetIntent!!.action)
            assertEquals("text/plain", targetIntent.type)
            assertEquals(fullPayload, targetIntent.getStringExtra(Intent.EXTRA_TEXT))

            // Share catches ActivityNotFoundException gracefully with plain-language status
            logSheet.shareIntentLauncher = { throw ActivityNotFoundException("No share handler") }
            logSheet.sharePayloadButton.performClick()
            assertTrue(logSheet.statusView.text.toString().contains("No app is available to share"))

            // Import dialog: paste from clipboard + Append mode
            val externalJson = """[{"entry_id":50,"segment":"human","action_kind":"paste_event","summary":"from clipboard"}]"""
            clipboard.setPrimaryClip(ClipData.newPlainText("test", externalJson))
            logSheet.importJsonButton.performClick()
            val appendDialog = logSheet.activeImportDialog!!
            assertTrue(appendDialog.isShowing)
            assertTrue(logSheet.importPasteButton!!.minHeight >= 48)
            logSheet.importPasteButton!!.performClick()
            assertEquals(externalJson, logSheet.importPayloadInput!!.text.toString())
            logSheet.importFormatJsonRadio!!.isChecked = true
            logSheet.importModeAppendRadio!!.isChecked = true
            appendDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(3, bridge.actionLogEntries.size)

            // Import dialog: NDJSON + Replace mode replaces all existing entries
            val replacementNdjson = """{"entry_id":99,"segment":"ai_agent","action_kind":"replaced_event","summary":"only entry"}"""
            logSheet.importJsonButton.performClick()
            val replaceDialog = logSheet.activeImportDialog!!
            logSheet.importPayloadInput!!.setText(replacementNdjson)
            logSheet.importFormatNdjsonRadio!!.isChecked = true
            logSheet.importModeReplaceRadio!!.isChecked = true
            replaceDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(1, bridge.actionLogEntries.size)
            assertEquals(99L, bridge.actionLogEntries.first().id)
        }
    }

    @Test
    fun tabletSideRailCollapsesExpandsAndPreservesStateAcrossGeometryUpdates() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.TABLET_PORTRAIT).use { harness ->
            val coord = harness.activity.responsiveLayoutCoordinator
            assertEquals(ResponsiveLayoutCoordinator.LayoutMode.TABLET_SPLIT_VIEW, coord.currentLayoutMode)
            assertFalse(coord.isTabletRailCollapsed)
            assertEquals(View.VISIBLE, coord.tabletSideRail.visibility)
            assertEquals(View.GONE, coord.phoneToolsBar.visibility)
            assertEquals(View.GONE, coord.phoneExpandRailButton.visibility)
            assertTrue("Collapse button must be >=48dp", coord.railCollapseButton.minHeight >= 48)
            assertTrue("Expand Rail button must be >=48dp", coord.phoneExpandRailButton.minHeight >= 48)

            // Collapse tablet side rail
            coord.railCollapseButton.performClick()
            assertTrue(coord.isTabletRailCollapsed)
            assertEquals(View.GONE, coord.tabletSideRail.visibility)
            assertEquals(View.VISIBLE, coord.phoneToolsBar.visibility)
            assertEquals(View.VISIBLE, coord.phoneExpandRailButton.visibility)

            // Audit layout in collapsed tablet mode
            val collapsedAudit = harness.auditLayout(
                captureBitmap = true,
                screenshotOutFile = screenshotFile("tablet-portrait-rail-collapsed"),
                checkTextTruncation = true
            )
            assertTrue("Collapsed tablet layout audit failed:\n${collapsedAudit.formatViolations()}", collapsedAudit.passed)

            // Subsequent applyGeometryJson in tablet mode preserves collapsed state
            val updatedGeoJson = harness.bridge.updateViewportGeometryJson(
                width = 820,
                height = 1280,
                devicePixelRatio = 2.0f,
                safeTop = 0,
                safeRight = 0,
                safeBottom = 0,
                safeLeft = 0,
                orientation = BrowserFfiBridge.ORIENTATION_PORTRAIT
            )
            coord.applyGeometryJson(updatedGeoJson, widthDp = 820, heightDp = 1280)
            assertTrue("Collapsed state must persist across geometry updates", coord.isTabletRailCollapsed)
            assertEquals(View.GONE, coord.tabletSideRail.visibility)
            assertEquals(View.VISIBLE, coord.phoneToolsBar.visibility)
            assertEquals(View.VISIBLE, coord.phoneExpandRailButton.visibility)

            // Expand tablet side rail again
            coord.phoneExpandRailButton.performClick()
            assertFalse(coord.isTabletRailCollapsed)
            assertEquals(View.VISIBLE, coord.tabletSideRail.visibility)
            assertEquals(View.GONE, coord.phoneToolsBar.visibility)
            assertEquals(View.GONE, coord.phoneExpandRailButton.visibility)
        }
    }

    @Test
    fun numericInputsUseTypeClassNumber() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val preAuth = harness.activity.preAuthModalController
            harness.bridge.pendingPreAuth = FakeBrowserBridge.FakePreAuthPending(
                origin = "https://shop.example.com",
                actionKind = "Click",
                riskLevel = "Medium",
                agentMessage = "Need to click next"
            )
            assertTrue(preAuth.pollAndShowIfPending())
            assertEquals(InputType.TYPE_CLASS_NUMBER, preAuth.allowTimesInput?.inputType)
            preAuth.dismiss()

            val inspector = harness.activity.aiInspectorController
            inspector.showModalSheet()
            assertEquals(InputType.TYPE_CLASS_NUMBER, inspector.rollbackStepsInput.inputType)
        }
    }

    @Test
    fun browsingDrawerHistoryClearConfirmationCancelAndConfirm() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val bridge = harness.bridge
            bridge.browsingHistory.addAll(
                listOf(
                    FakeBrowserBridge.FakeHistoryEntry(1L, "Rust Lang", "https://www.rust-lang.org"),
                    FakeBrowserBridge.FakeHistoryEntry(2L, "Docs.rs", "https://docs.rs")
                )
            )
            val drawer = harness.activity.browsingDrawerController
            drawer.showModalSheet(BrowsingDrawerController.DrawerTab.HISTORY)

            // Clicking Clear Browsing History opens confirmation dialog; Cancel preserves history
            val clearBtn = findButtonByText(drawer.contentContainer, "Clear Browsing History")!!
            clearBtn.performClick()
            val cancelDialog = drawer.activeConfirmationDialog!!
            assertTrue(cancelDialog.isShowing)
            cancelDialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("Cancel must preserve browsing history", 2, bridge.browsingHistory.size)

            // Confirming Clear History clears all entries
            clearBtn.performClick()
            val confirmDialog = drawer.activeConfirmationDialog!!
            assertTrue(confirmDialog.isShowing)
            confirmDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("Confirming dialog must clear browsing history", bridge.browsingHistory.isEmpty())
        }
    }

    @Test
    fun browsingDrawerGrantMetadataRenderingAndConfirmedRevokeAll() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val baseBridge = harness.bridge
            val revokedIds = mutableListOf<String>()
            var activeGrantIds = mutableSetOf("grant-rust-1", "grant-legacy-2")
            val richBridge = object : BrowserBridge by baseBridge {
                override fun listPreAuthGrantsJson(): String {
                    val grants = mutableListOf<String>()
                    if ("grant-rust-1" in activeGrantIds) {
                        grants.add(
                            """{
                                "grant_id": "grant-rust-1",
                                "scope": {"origin": "https://pay.example.com", "action_kind": "SubmitPayment"},
                                "duration": {"kind": "allow_times", "remaining": 2},
                                "max_risk_level": "high",
                                "consumed_uses": 1,
                                "revoked": false
                            }"""
                        )
                    }
                    if ("grant-legacy-2" in activeGrantIds) {
                        grants.add(
                            """{
                                "grant_id": "grant-legacy-2",
                                "scope": {"origin": "https://docs.example.com", "action_kind": "Navigate"},
                                "duration": "AllowForSession"
                            }"""
                        )
                    }
                    // Already-revoked grant + missing optional fields should render cleanly and not be revoked again
                    grants.add(
                        """{
                            "grant_id": "grant-revoked-3",
                            "scope": {"origin": "https://old.example.com", "action_kind": "Click"},
                            "duration": {"kind": "allow_permanently"},
                            "revoked": true
                        }"""
                    )
                    return """{"count": ${grants.size}, "grants": [${grants.joinToString(",")}]}"""
                }

                override fun revokePreAuthGrant(grantId: String): Int {
                    revokedIds.add(grantId)
                    return if (activeGrantIds.remove(grantId)) 1 else 0
                }
            }

            val directExecutor = object : AbstractExecutorService() {
                override fun shutdown() {}
                override fun shutdownNow(): MutableList<Runnable> = mutableListOf()
                override fun isShutdown(): Boolean = false
                override fun isTerminated(): Boolean = false
                override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = true
                override fun execute(command: Runnable) = command.run()
            }
            val drawer = BrowsingDrawerController(
                activity = harness.activity,
                bridge = richBridge,
                ffiExecutor = directExecutor,
                onNavigateUrl = {},
                onStatusFeedback = {}
            )
            drawer.showModalSheet(BrowsingDrawerController.DrawerTab.SETTINGS)

            // Verify metadata rendering for Rust tagged duration, risk ceiling, consumed_uses, legacy duration, and revoked flag
            val renderedTexts = collectAllTextViews(drawer.contentContainer).map { it.text.toString() }
            val rustGrantText = renderedTexts.firstOrNull { it.contains("https://pay.example.com") }
            assertNotNull("Expected Rust grant row", rustGrantText)
            assertTrue("Expected remaining uses in $rustGrantText", rustGrantText!!.contains("Allow 2 left"))
            assertTrue("Expected max risk in $rustGrantText", rustGrantText.contains("Max risk: High"))
            assertTrue("Expected consumed_uses in $rustGrantText", rustGrantText.contains("Used: 1"))

            val legacyGrantText = renderedTexts.firstOrNull { it.contains("https://docs.example.com") }
            assertNotNull("Expected legacy grant row", legacyGrantText)
            assertTrue("Expected Session duration in $legacyGrantText", legacyGrantText!!.contains("Session"))

            val revokedGrantText = renderedTexts.firstOrNull { it.contains("https://old.example.com") }
            assertNotNull("Expected revoked grant row", revokedGrantText)
            assertTrue("Expected Permanent in $revokedGrantText", revokedGrantText!!.contains("Permanent"))
            assertTrue("Expected Revoked badge in $revokedGrantText", revokedGrantText.contains("Revoked"))

            // Revoke All button >=48dp, Cancel preserves active grants
            val revokeAllBtn = findButtonByText(drawer.contentContainer, "Revoke All")
            assertNotNull("Expected Revoke All button", revokeAllBtn)
            assertTrue("Revoke All button must be >=48dp", revokeAllBtn!!.minHeight >= 48)
            revokeAllBtn.performClick()
            val cancelDialog = drawer.activeConfirmationDialog!!
            assertTrue(cancelDialog.isShowing)
            cancelDialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("Cancel must not revoke any grants", revokedIds.isEmpty())

            // Confirm Revoke All revokes only active grants and reports count
            revokeAllBtn.performClick()
            val confirmDialog = drawer.activeConfirmationDialog!!
            assertTrue(confirmDialog.isShowing)
            confirmDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(listOf("grant-rust-1", "grant-legacy-2"), revokedIds)
            assertTrue(
                "Expected revoked count in status, got: ${drawer.statusView.text}",
                drawer.statusView.text.toString().contains("Revoked 2")
            )
            assertNull("Revoke All button should hide when no active grants remain", findButtonByText(drawer.contentContainer, "Revoke All"))
        }
    }

    @Test
    fun sheetControllersAndTabletRailOffloadBridgeCallsOffUiThreadAndDiscardStaleResponses() {
        val queuedExecutor = QueuedTestExecutorService()
        val bridgeCalls = AtomicInteger(0)
        val baseBridge = FakeBrowserBridge()
        baseBridge.aiActivityStream.add("Initial stream item")
        baseBridge.actionLogEntries.add(
            FakeBrowserBridge.FakeActionLogEntry(
                1L, BrowserFfiBridge.ACTION_LOG_SEGMENT_HUMAN, "Human", "navigate", "https://example.com", "Success"
            )
        )
        baseBridge.bookmarks.add(
            FakeBrowserBridge.FakeBookmark(1L, "Rust", "https://www.rust-lang.org")
        )
        val countingBridge = object : BrowserBridge by baseBridge {
            override fun pendingPreAuthJson(): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.pendingPreAuthJson()
            }
            override fun submitPreAuthDecisionWithMessage(
                origin: String,
                actionKind: String,
                decision: Int,
                allowTimesCount: Int,
                maxRiskLevel: Int,
                rationale: String,
                humanMessage: String?
            ): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.submitPreAuthDecisionWithMessage(
                    origin, actionKind, decision, allowTimesCount, maxRiskLevel, rationale, humanMessage
                )
            }
            override fun aiInspectorSnapshotJson(): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.aiInspectorSnapshotJson()
            }
            override fun aiInspectorPause(reason: String): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.aiInspectorPause(reason)
            }
            override fun actionLogQueryJson(segmentFilter: Int, search: String?): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.actionLogQueryJson(segmentFilter, search)
            }
            override fun browsingDrawersJson(search: String?): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.browsingDrawersJson(search)
            }
            override fun listPreAuthGrantsJson(): String? {
                bridgeCalls.incrementAndGet()
                return baseBridge.listPreAuthGrantsJson()
            }
        }

        RuntimeEnvironment.setQualifiers(DeviceProfile.TABLET_PORTRAIT.qualifier)
        MainActivity.testBridgeFactory = { countingBridge }
        MainActivity.testExecutorFactory = { queuedExecutor }
        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        try {
            val activity = controller.get()
            // Drain startup tasks (including UI-posted geometry/rail refreshes) until quiescent
            while (queuedExecutor.pendingCount() > 0) {
                queuedExecutor.drainAll()
                shadowOf(Looper.getMainLooper()).idle()
            }
            bridgeCalls.set(0)

            // 1. Opening AI Inspector modal renders loading skeleton immediately with 0 UI-thread FFI calls
            val inspector = activity.aiInspectorController
            inspector.showModalSheet()
            assertEquals("Opening AI Inspector must not call bridge synchronously on UI thread", 0, bridgeCalls.get())
            assertEquals("Status: Loading...", inspector.statusBanner.text.toString())
            assertTrue("Expected queued FFI task for AI Inspector refresh", queuedExecutor.pendingCount() >= 1)

            // Dismissing the dialog before queued FFI task runs discards the stale response
            inspector.activeDialog?.dismiss()
            shadowOf(Looper.getMainLooper()).idle()
            queuedExecutor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(1, bridgeCalls.get())
            assertEquals(
                "Stale snapshot after dismissal must be discarded",
                "Status: Loading...",
                inspector.statusBanner.text.toString()
            )

            // 2. Action Log modal: rapid second refresh discards first stale response
            bridgeCalls.set(0)
            val logSheet = activity.actionLogController
            logSheet.showModalSheet()
            assertEquals("Opening Action Log must not call bridge synchronously on UI thread", 0, bridgeCalls.get())
            assertEquals("Error analysis: Loading...", logSheet.analysisSummaryView.text.toString())
            val firstLogTask = queuedExecutor.popNext()!!

            // Trigger a newer search refresh before the first task completes
            logSheet.searchInput.setText("navigate")
            logSheet.searchButton.performClick()
            assertEquals(0, bridgeCalls.get())
            val secondLogTask = queuedExecutor.popNext()!!

            // Running stale first task must NOT overwrite UI because generation advanced
            firstLogTask.run()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(
                "Stale Action Log response must be discarded",
                "Error analysis: Loading...",
                logSheet.analysisSummaryView.text.toString()
            )

            // Running latest second task populates the UI
            secondLogTask.run()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(
                "Latest Action Log response should populate analysis summary",
                logSheet.analysisSummaryView.text.toString().startsWith("Analysis:")
            )
            logSheet.activeDialog?.dismiss()

            // 3. Browsing Drawer Settings tab: both browsingDrawersJson & listPreAuthGrantsJson run off UI thread
            bridgeCalls.set(0)
            val drawer = activity.browsingDrawerController
            drawer.showModalSheet(BrowsingDrawerController.DrawerTab.SETTINGS)
            assertEquals("Opening Browsing Drawer Settings must not call bridge synchronously", 0, bridgeCalls.get())
            queuedExecutor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("Expected browsingDrawersJson + listPreAuthGrantsJson on ffiExecutor", 2, bridgeCalls.get())
            drawer.activeDialog?.dismiss()

            // 4. PreAuthModalController: poll and submit both offload onto ffiExecutor
            bridgeCalls.set(0)
            baseBridge.pendingPreAuth = FakeBrowserBridge.FakePreAuthPending(
                origin = "https://checkout.example.com",
                actionKind = "SubmitPayment",
                riskLevel = "High",
                agentMessage = "Confirm checkout"
            )
            val preAuth = activity.preAuthModalController
            preAuth.pollAndShowIfPending()
            assertEquals("pollAndShowIfPending must not block UI thread", 0, bridgeCalls.get())
            assertNull("Dialog should not open until ffiExecutor completes", preAuth.activeDialog)
            queuedExecutor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(1, bridgeCalls.get())
            assertTrue("Dialog should open after ffiExecutor completes", preAuth.activeDialog?.isShowing == true)

            bridgeCalls.set(0)
            preAuth.allowOnceButton!!.performClick()
            assertEquals("submitDecision must not block UI thread", 0, bridgeCalls.get())
            queuedExecutor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(1, bridgeCalls.get())
            assertNull("Dialog should dismiss after async decision completes", preAuth.activeDialog)

            // 5. Tablet side-rail tab switch is non-blocking on UI thread
            bridgeCalls.set(0)
            val coord = activity.responsiveLayoutCoordinator
            coord.selectSidePaneTab(ResponsiveLayoutCoordinator.SidePaneTab.ACTION_LOG)
            coord.selectSidePaneTab(ResponsiveLayoutCoordinator.SidePaneTab.LIBRARY)
            assertEquals("Switching tablet side rail tabs must not call bridge synchronously", 0, bridgeCalls.get())
            queuedExecutor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("Queued rail refreshes should have run on ffiExecutor", bridgeCalls.get() >= 1)

            // 6. RejectedExecutionException handling when executor is shut down
            queuedExecutor.shutdown()
            inspector.refresh()
            logSheet.refresh()
            drawer.refresh()
            assertFalse(preAuth.pollAndShowIfPending())
        } finally {
            controller.pause().stop().destroy()
            MainActivity.testBridgeFactory = null
            MainActivity.testExecutorFactory = null
        }
    }

    @Test
    fun themeSwitchLiveUpdatesVisibleSheetsAndTabletSideRailAcrossAllFourPalettes() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.TABLET_PORTRAIT).use { harness ->
            val activity = harness.activity
            val coord = activity.responsiveLayoutCoordinator
            val inspector = activity.aiInspectorController
            val logSheet = activity.actionLogController
            val drawer = activity.browsingDrawerController
            val preAuth = activity.preAuthModalController

            // Populate all panels & show a PreAuth dialog so we can assert live re-theming
            inspector.buildPanelView()
            logSheet.buildPanelView()
            drawer.buildPanelView()
            preAuth.showPrompt(
                PreAuthModalController.PendingPreAuthPrompt(
                    origin = "https://theme.example.com",
                    actionKind = "Click",
                    riskLevel = "Medium",
                    agentMessage = "Theme verification"
                )
            )

            // Verify live propagation via Activity.onConfigurationChanged (Light -> Dark)
            val darkConfig = Configuration(activity.resources.configuration).apply {
                uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or Configuration.UI_MODE_NIGHT_YES
            }
            activity.onConfigurationChanged(darkConfig)
            assertEquals(
                AndroidChromePalette.DARK.sheetSurface,
                (coord.tabletSideRail.background as ColorDrawable).color
            )
            assertEquals(
                AndroidChromePalette.DARK.sheetSurfaceElevated,
                (coord.phoneToolsBar.background as ColorDrawable).color
            )
            assertEquals(
                AndroidChromePalette.DARK.sheetSurface,
                (inspector.rootView.background as ColorDrawable).color
            )
            assertEquals(
                AndroidChromePalette.DARK.sheetSurface,
                (logSheet.rootView.background as ColorDrawable).color
            )
            assertEquals(
                AndroidChromePalette.DARK.sheetSurface,
                (drawer.rootView.background as ColorDrawable).color
            )
            assertEquals(
                AndroidChromePalette.DARK.sheetSurface,
                (preAuth.dialogContainer!!.background as ColorDrawable).color
            )

            // Verify explicit applyPalette across all 4 palettes
            for (palette in listOf(
                AndroidChromePalette.LIGHT,
                AndroidChromePalette.DARK,
                AndroidChromePalette.LIGHT_HIGH_CONTRAST,
                AndroidChromePalette.DARK_HIGH_CONTRAST
            )) {
                coord.applyPalette(palette)
                inspector.applyPalette(palette)
                logSheet.applyPalette(palette)
                drawer.applyPalette(palette)
                preAuth.applyPalette(palette)

                assertEquals(palette.sheetSurface, (coord.tabletSideRail.background as ColorDrawable).color)
                assertEquals(palette.sheetSurfaceElevated, (coord.phoneToolsBar.background as ColorDrawable).color)
                assertEquals(palette.sheetSurface, (inspector.rootView.background as ColorDrawable).color)
                assertEquals(palette.sheetSurface, (logSheet.rootView.background as ColorDrawable).color)
                assertEquals(palette.sheetSurface, (drawer.rootView.background as ColorDrawable).color)
                assertEquals(palette.sheetSurface, (preAuth.dialogContainer!!.background as ColorDrawable).color)
            }
            preAuth.dismiss()
        }
    }

    private class QueuedTestExecutorService : AbstractExecutorService() {
        private val queue = ArrayDeque<Runnable>()

        @Volatile
        private var shutdown = false

        override fun shutdown() {
            shutdown = true
        }

        override fun shutdownNow(): MutableList<Runnable> {
            shutdown = true
            val remaining = queue.toMutableList()
            queue.clear()
            return remaining
        }

        override fun isShutdown(): Boolean = shutdown
        override fun isTerminated(): Boolean = shutdown && queue.isEmpty()
        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = isTerminated

        override fun execute(command: Runnable) {
            if (shutdown) throw RejectedExecutionException("Executor shut down")
            queue.addLast(command)
        }

        fun pendingCount(): Int = queue.size

        fun popNext(): Runnable? = if (queue.isEmpty()) null else queue.removeFirst()

        fun drainAll() {
            while (queue.isNotEmpty()) {
                queue.removeFirst().run()
            }
        }
    }

    private fun collectAllTextViews(root: View): List<TextView> {
        val out = mutableListOf<TextView>()
        if (root is TextView) out.add(root)
        if (root is android.view.ViewGroup) {
            for (i in 0 until root.childCount) {
                out.addAll(collectAllTextViews(root.getChildAt(i)))
            }
        }
        return out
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
