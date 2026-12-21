package dev.rustbrowser

import android.content.res.Configuration
import android.graphics.drawable.ColorDrawable
import android.os.Looper
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowAlertDialog

/**
 * Verifies Android Privacy Settings & Ad & Tracker Blocker parity:
 * - JSON parsing of `adblock_available` and `adblock_enabled` from `statusSummaryJson()`.
 * - Live toggling via `BrowserBridge.setAdblockEnabled`, switch state sync, and TalkBack copy.
 * - Fail-closed unavailable UI rendering when `adblock_available == false`.
 * - Accessible `>=48dp` touch targets and light/dark `AndroidChromePalette` theming.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34])
class PrivacySettingsDialogTest {

    @Test
    fun parseAdblockStatusHandlesValidUnavailableAndMalformedJson() {
        assertEquals(
            AdblockStatus(available = true, enabled = true),
            parseAdblockStatusFromSummaryJson(
                """{"adblock_available":true,"adblock_enabled":true}"""
            )
        )
        assertEquals(
            AdblockStatus(available = true, enabled = false),
            parseAdblockStatusFromSummaryJson(
                """{"adblock_available":true,"adblock_enabled":false}"""
            )
        )
        // Fail-closed: unavailable build never reports enabled=true.
        assertEquals(
            AdblockStatus(available = false, enabled = false),
            parseAdblockStatusFromSummaryJson(
                """{"adblock_available":false,"adblock_enabled":true}"""
            )
        )
        assertEquals(
            AdblockStatus(available = false, enabled = false),
            parseAdblockStatusFromSummaryJson(null)
        )
        assertEquals(
            AdblockStatus(available = false, enabled = false),
            parseAdblockStatusFromSummaryJson("not-json")
        )
    }

    @Test
    fun togglingAdblockSwitchCallsBridgeAndUpdatesStateAndTalkBack() {
        val bridge = FakeBrowserBridge().apply {
            adblockAvailable = true
            adblockEnabled = false
        }
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT, bridge = bridge).use { harness ->
            val dialog = harness.activity.showPrivacySettingsDialog()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("Privacy Settings dialog should be showing", dialog.isShowing)

            val root = dialog.window?.decorView as? ViewGroup
            assertNotNull("Dialog decorView should be available", root)

            val toggle = root!!.findViewWithTag<Switch>(PRIVACY_ADBLOCK_SWITCH_TAG)
            val statusText = root.findViewWithTag<TextView>(PRIVACY_ADBLOCK_STATUS_TAG)
            assertNotNull("Ad & Tracker Blocker switch must exist", toggle)
            assertNotNull("Ad & Tracker Blocker status TextView must exist", statusText)

            val minTouchPx =
                (BOTTOM_BAR_MIN_TOUCH_DP * harness.activity.resources.displayMetrics.density).toInt()
            assertTrue(
                "Ad & Tracker Blocker switch minHeight must be >= 48dp",
                toggle!!.minHeight >= minTouchPx
            )
            assertTrue("Switch should be enabled when adblock is available", toggle.isEnabled)
            assertFalse("Switch should start unchecked when adblock_enabled is false", toggle.isChecked)
            assertTrue(
                "TalkBack contentDescription should describe off state",
                toggle.contentDescription.toString().contains("off", ignoreCase = true)
            )

            // Turn on Ad & Tracker Blocker.
            toggle.performClick()
            shadowOf(Looper.getMainLooper()).idle()

            assertEquals(listOf(true), bridge.setAdblockEnabledCalls.toList())
            assertTrue("Bridge adblockEnabled should now be true", bridge.adblockEnabled)
            assertTrue("Switch should be checked after enabling", toggle.isChecked)
            assertTrue(
                "Status text should reflect active blocking",
                statusText!!.text.toString().contains("Blocking ads and trackers")
            )
            assertTrue(
                "TalkBack contentDescription should reflect on state",
                toggle.contentDescription.toString().contains("on", ignoreCase = true)
            )

            // Turn off Ad & Tracker Blocker.
            toggle.performClick()
            shadowOf(Looper.getMainLooper()).idle()

            assertEquals(listOf(true, false), bridge.setAdblockEnabledCalls.toList())
            assertFalse("Bridge adblockEnabled should now be false", bridge.adblockEnabled)
            assertFalse("Switch should be unchecked after disabling", toggle.isChecked)
            assertTrue(
                "Status text should reflect disabled state",
                statusText.text.toString().contains("Off.", ignoreCase = false)
            )

            dialog.dismiss()
        }
    }

    @Test
    fun unavailableBuildDisablesSwitchAndShowsPlainLanguageNotice() {
        val bridge = FakeBrowserBridge().apply {
            adblockAvailable = false
            adblockEnabled = false
        }
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT, bridge = bridge).use { harness ->
            val dialog = harness.activity.showPrivacySettingsDialog()
            shadowOf(Looper.getMainLooper()).idle()

            val root = dialog.window?.decorView as ViewGroup
            val toggle = root.findViewWithTag<Switch>(PRIVACY_ADBLOCK_SWITCH_TAG)
            val statusText = root.findViewWithTag<TextView>(PRIVACY_ADBLOCK_STATUS_TAG)

            assertNotNull("Switch must exist even when adblock is unavailable", toggle)
            assertNotNull("Status notice must exist when adblock is unavailable", statusText)
            assertFalse("Switch must be disabled when adblock_available is false", toggle!!.isEnabled)
            assertFalse("Switch must remain unchecked when unavailable", toggle.isChecked)
            assertEquals(PRIVACY_ADBLOCK_UNAVAILABLE_NOTICE, statusText!!.text.toString())
            assertTrue(
                "TalkBack contentDescription must indicate unavailable state",
                toggle.contentDescription.toString().contains("unavailable", ignoreCase = true)
            )
            assertFalse(
                "Status notice must not contain raw Rust Debug formatting",
                statusText.text.toString().contains("{:?}")
            )
            assertTrue(
                "Opening unavailable dialog must not invoke setAdblockEnabled",
                bridge.setAdblockEnabledCalls.isEmpty()
            )

            dialog.dismiss()
        }
    }

    @Test
    fun privacySettingsAccessibleFromTabSwitcherDialogAndSupportsLightDarkPalette() {
        val bridge = FakeBrowserBridge().apply {
            adblockAvailable = true
            adblockEnabled = true
        }
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT, bridge = bridge).use { harness ->
            val tabDialog = harness.openTabSwitcherDialog()
            val tabRoot = tabDialog.window?.decorView as ViewGroup
            val privacyButton = tabRoot.findViewWithTag<Button>(TAB_SWITCHER_PRIVACY_BUTTON_TAG)
            assertNotNull("Tab switcher dialog must include Privacy Settings button", privacyButton)

            val minTouchPx =
                (BOTTOM_BAR_MIN_TOUCH_DP * harness.activity.resources.displayMetrics.density).toInt()
            assertTrue(
                "Privacy Settings button minHeight must be >= 48dp",
                privacyButton!!.minHeight >= minTouchPx
            )
            assertFalse(
                "Privacy Settings button must have TalkBack contentDescription",
                privacyButton.contentDescription.isNullOrBlank()
            )

            privacyButton.performClick()
            shadowOf(Looper.getMainLooper()).idle()

            val privacyDialog = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("Clicking Privacy Settings button must open Privacy Settings dialog", privacyDialog)
            assertTrue("Privacy Settings dialog should be showing", privacyDialog!!.isShowing)

            val root = privacyDialog.window?.decorView as ViewGroup
            val container = root.findViewWithTag<LinearLayout>(PRIVACY_SETTINGS_CONTAINER_TAG)
            val toggle = root.findViewWithTag<Switch>(PRIVACY_ADBLOCK_SWITCH_TAG)
            assertNotNull("Privacy settings container should exist", container)
            assertNotNull("Switch should exist", toggle)
            assertTrue("Switch should reflect initial adblock_enabled = true", toggle!!.isChecked)

            val expectedPalette = AndroidChromePalette.forNightMode(
                (harness.activity.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
                    Configuration.UI_MODE_NIGHT_YES
            )
            val bgColor = (container!!.background as ColorDrawable).color
            assertEquals(
                "Privacy Settings container must use AndroidChromePalette.rootSurface",
                expectedPalette.rootSurface,
                bgColor
            )

            privacyDialog.dismiss()
        }
    }

    @Test
    fun privacySettingsDialogShowsZeroTelemetryDisclosureOfflineStartAndLicensesButton() {
        val bridge = FakeBrowserBridge().apply {
            adblockAvailable = true
            adblockEnabled = true
        }
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT, bridge = bridge).use { harness ->
            val activity = harness.activity
            setOfflineStartEnabled(activity, false)
            try {
                val dialog = activity.showPrivacySettingsDialog()
                shadowOf(Looper.getMainLooper()).idle()

                val root = dialog.window?.decorView as ViewGroup
                val summary = root.findViewWithTag<TextView>(PRIVACY_SUMMARY_TEXT_TAG)
                val offlineSwitch = root.findViewWithTag<Switch>(PRIVACY_OFFLINE_START_SWITCH_TAG)
                val offlineStatus = root.findViewWithTag<TextView>(PRIVACY_OFFLINE_START_STATUS_TAG)

                assertNotNull("Zero-telemetry privacy summary must exist", summary)
                assertTrue(
                    "Privacy summary must disclose zero telemetry",
                    summary!!.text.toString().contains("Zero telemetry", ignoreCase = true)
                )
                assertTrue(
                    "Privacy summary must disclose default startup URL",
                    summary.text.toString().contains(DEFAULT_ANDROID_HOME_URL)
                )

                assertNotNull("Offline Start switch must exist", offlineSwitch)
                assertNotNull("Offline Start status must exist", offlineStatus)
                val minTouchPx =
                    (BOTTOM_BAR_MIN_TOUCH_DP * activity.resources.displayMetrics.density).toInt()
                assertTrue(
                    "Offline Start switch minHeight must be >= 48dp",
                    offlineSwitch!!.minHeight >= minTouchPx
                )
                assertFalse("Offline Start should default to off", offlineSwitch.isChecked)

                offlineSwitch.performClick()
                shadowOf(Looper.getMainLooper()).idle()
                assertTrue("Offline Start preference should persist as true", isOfflineStartEnabled(activity))
                assertTrue(
                    "Offline Start status should mention about:blank",
                    offlineStatus!!.text.toString().contains("about:blank")
                )

                offlineSwitch.performClick()
                shadowOf(Looper.getMainLooper()).idle()
                assertFalse("Offline Start preference should persist as false", isOfflineStartEnabled(activity))

                val licensesButton = dialog.getButton(android.app.AlertDialog.BUTTON_NEUTRAL)
                assertNotNull("Privacy Settings dialog must provide Open Source Licenses button", licensesButton)
                assertEquals("Open Source Licenses", licensesButton.text.toString())

                dialog.dismiss()
            } finally {
                setOfflineStartEnabled(activity, false)
            }
        }
    }

    @Test
    fun offlineStartPreferenceLaunchesOnAboutBlankInsteadOfDefaultHomeUrl() {
        val app = org.robolectric.RuntimeEnvironment.getApplication()
        setOfflineStartEnabled(app, true)
        try {
            val bridge = FakeBrowserBridge()
            AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT, bridge = bridge).use { harness ->
                assertEquals(
                    "Offline Start must launch on about:blank instead of remote default home",
                    "about:blank",
                    harness.activity.activeTabUrlForTesting
                )
            }
        } finally {
            setOfflineStartEnabled(app, false)
        }
    }
}
