package dev.rustbrowser

import android.app.AlertDialog
import android.os.Looper
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowAlertDialog
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/**
 * Verifies user-facing Android "Check for Updates" UI wiring in [MainActivity]:
 * - Privacy Settings dialog and Tab Switcher dialog both expose >=48dp "Check for Updates"
 *   buttons with plain-language TalkBack content descriptions.
 * - Clicking "Check for Updates" invokes [BrowserBridge.checkUpdateJson] and handles up-to-date,
 *   update-available, and network/verification-error states gracefully with plain-language copy
 *   (zero raw Rust `{:?}` debug formatting).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34])
class AppUpdateUiTriggerTest {

    private class DirectExecutorService : AbstractExecutorService() {
        @Volatile
        private var shutdownFlag = false

        override fun shutdown() {
            shutdownFlag = true
        }

        override fun shutdownNow(): MutableList<Runnable> {
            shutdownFlag = true
            return mutableListOf()
        }

        override fun isShutdown(): Boolean = shutdownFlag

        override fun isTerminated(): Boolean = shutdownFlag

        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = true

        override fun execute(command: Runnable) {
            if (!shutdownFlag) {
                command.run()
            }
        }
    }

    private class UpdateAwareBridge(
        private val delegate: FakeBrowserBridge = FakeBrowserBridge()
    ) : BrowserBridge by delegate {
        data class CheckCall(val channel: Int, val currentVersion: String)

        val checkCalls = CopyOnWriteArrayList<CheckCall>()
        var nextCheckResult: BrowserFfiBridge.UpdaterFfiResult =
            BrowserFfiBridge.UpdaterFfiResult(
                BrowserFfiBridge.FFI_OK,
                """{"status":"up_to_date","current_version":"0.2.0","key_id":"release-2026"}"""
            )

        override fun checkUpdateJson(
            channel: Int,
            currentVersion: String
        ): BrowserFfiBridge.UpdaterFfiResult {
            checkCalls.add(CheckCall(channel = channel, currentVersion = currentVersion))
            return nextCheckResult
        }
    }

    private fun withActivity(bridge: UpdateAwareBridge, block: (MainActivity) -> Unit) {
        MainActivity.testBridgeFactory = { bridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        try {
            shadowOf(Looper.getMainLooper()).idle()
            block(controller.get())
        } finally {
            controller.pause().stop().destroy()
            MainActivity.testBridgeFactory = null
            MainActivity.testExecutorFactory = null
        }
    }

    @Test
    fun privacySettingsCheckForUpdatesButtonTriggersUpToDateFlow() {
        val bridge = UpdateAwareBridge().apply {
            nextCheckResult = BrowserFfiBridge.UpdaterFfiResult(
                BrowserFfiBridge.FFI_OK,
                """{"status":"up_to_date","current_version":"0.2.0","key_id":"release-2026"}"""
            )
        }
        withActivity(bridge) { activity ->
            val dialog = activity.showPrivacySettingsDialog()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("Privacy Settings dialog should be showing", dialog.isShowing)

            val root = dialog.window?.decorView as ViewGroup
            val updateButton = root.findViewWithTag<Button>(MainActivity.PRIVACY_CHECK_UPDATES_BUTTON_TAG)
            val updateDesc = root.findViewWithTag<TextView>(MainActivity.PRIVACY_UPDATE_STATUS_TAG)
            assertNotNull("Privacy Settings must include Check for Updates button", updateButton)
            assertNotNull("Privacy Settings must include App Updates description", updateDesc)
            assertEquals("Check for Updates", updateButton!!.text.toString())

            val minTouchPx =
                (BOTTOM_BAR_MIN_TOUCH_DP * activity.resources.displayMetrics.density).toInt()
            assertTrue(
                "Check for Updates button minHeight must be >= 48dp",
                updateButton.minHeight >= minTouchPx
            )
            assertTrue(
                "Check for Updates button minWidth must be >= 48dp",
                updateButton.minWidth >= minTouchPx
            )
            assertFalse(
                "Check for Updates button must have TalkBack contentDescription",
                updateButton.contentDescription.isNullOrBlank()
            )

            updateButton.performClick()
            shadowOf(Looper.getMainLooper()).idle()

            assertFalse("Privacy Settings dialog should dismiss after clicking Check for Updates", dialog.isShowing)
            assertEquals("checkUpdateJson must be invoked once", 1, bridge.checkCalls.size)
            assertEquals(BrowserFfiBridge.UPDATE_CHANNEL_STABLE, bridge.checkCalls[0].channel)

            val bannerText = activity.statusBanner.text.toString()
            assertTrue(
                "Status banner should confirm app is up to date: $bannerText",
                bannerText.contains("up to date", ignoreCase = true) && bannerText.contains("0.2.0")
            )
            assertFalse("Banner must never expose raw Rust debug formatting", bannerText.contains("{:?}"))
        }
    }

    @Test
    fun tabSwitcherCheckForUpdatesButtonOpensUpdateAvailableDialog() {
        val sha = "b".repeat(64)
        val bridge = UpdateAwareBridge().apply {
            nextCheckResult = BrowserFfiBridge.UpdaterFfiResult(
                BrowserFfiBridge.FFI_OK,
                """{"status":"update_available","version":"0.3.0","channel":"stable","url":"https://github.com/Gui100000/Rust-browser/releases/download/v0.3.0/app.apk","sha256":"$sha","size_bytes":16777216}"""
            )
        }
        withActivity(bridge) { activity ->
            activity.tabSwitcherButton.performClick()
            shadowOf(Looper.getMainLooper()).idle()

            val tabDialog = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("Tab switcher dialog should open", tabDialog)
            val tabRoot = tabDialog!!.window?.decorView as ViewGroup
            val updateButton =
                tabRoot.findViewWithTag<Button>(MainActivity.TAB_SWITCHER_CHECK_UPDATES_BUTTON_TAG)
            assertNotNull("Tab switcher dialog must include Check for Updates button", updateButton)
            assertEquals("Check for Updates", updateButton!!.text.toString())

            val minTouchPx =
                (BOTTOM_BAR_MIN_TOUCH_DP * activity.resources.displayMetrics.density).toInt()
            assertTrue(
                "Tab switcher Check for Updates button minHeight must be >= 48dp",
                updateButton.minHeight >= minTouchPx
            )
            assertFalse(
                "Tab switcher Check for Updates button must have TalkBack contentDescription",
                updateButton.contentDescription.isNullOrBlank()
            )

            updateButton.performClick()
            shadowOf(Looper.getMainLooper()).idle()

            assertEquals("checkUpdateJson must be invoked once", 1, bridge.checkCalls.size)
            val updateDialog = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("Update available dialog must appear", updateDialog)
            assertTrue("Update available dialog should be showing", updateDialog!!.isShowing)
            val positive = updateDialog.getButton(AlertDialog.BUTTON_POSITIVE)
            val negative = updateDialog.getButton(AlertDialog.BUTTON_NEGATIVE)
            assertEquals("Update", positive.text.toString())
            assertEquals("Later", negative.text.toString())

            val bannerText = activity.statusBanner.text.toString()
            assertTrue(
                "Status banner should announce update version: $bannerText",
                bannerText.contains("0.3.0")
            )
            updateDialog.dismiss()
        }
    }

    @Test
    fun checkForUpdatesHandlesNetworkAndVerificationErrorsWithPlainLanguageCopy() {
        val bridge = UpdateAwareBridge()
        withActivity(bridge) { activity ->
            // 1. Verification / policy error.
            bridge.nextCheckResult = BrowserFfiBridge.UpdaterFfiResult(
                BrowserFfiBridge.FFI_ERR_POLICY_DENIED,
                null
            )
            activity.checkForAppUpdate()
            shadowOf(Looper.getMainLooper()).idle()

            val policyBanner = activity.statusBanner.text.toString()
            assertTrue(
                "PolicyDenied should explain verification failure in plain language: $policyBanner",
                policyBanner.contains("verification", ignoreCase = true)
            )
            assertFalse(policyBanner.contains("{:?}"))
            assertFalse(policyBanner.contains("PolicyDenied"))

            // 2. Network error.
            bridge.nextCheckResult = BrowserFfiBridge.UpdaterFfiResult(
                BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED,
                null
            )
            activity.checkForAppUpdate()
            shadowOf(Looper.getMainLooper()).idle()

            val netBanner = activity.statusBanner.text.toString()
            assertTrue(
                "Network error should show plain-language retry guidance: $netBanner",
                netBanner.contains("Couldn't check for updates", ignoreCase = true)
            )
            assertFalse(netBanner.contains("{:?}"))
            assertFalse(netBanner.contains("NavigationFailed"))

            // 3. Unsupported build error.
            bridge.nextCheckResult = BrowserFfiBridge.UpdaterFfiResult(
                BrowserFfiBridge.FFI_ERR_UNSUPPORTED,
                null
            )
            activity.checkForAppUpdate()
            shadowOf(Looper.getMainLooper()).idle()

            val unsupportedBanner = activity.statusBanner.text.toString()
            assertTrue(
                "Unsupported error should explain updates are not included: $unsupportedBanner",
                unsupportedBanner.contains("not included", ignoreCase = true)
            )
            assertFalse(unsupportedBanner.contains("{:?}"))
            assertEquals(3, bridge.checkCalls.size)
        }
    }
}
