package dev.rustbrowser

import android.content.Context
import android.content.res.Configuration
import android.provider.Settings
import android.view.View
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Button
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import kotlin.math.roundToInt

@RunWith(RobolectricTestRunner::class)
class MainActivityAccessibilityTest {

    @Test
    @Config(sdk = [35])
    fun dynamicStatusAndAiTextViewsHaveNullContentDescriptionAndModeBadgeReportsButtonRole() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity

            assertNull(
                "statusBanner must not override dynamic text with static contentDescription",
                activity.statusBanner.contentDescription
            )
            assertNull(
                "agentModeStatusText must not override dynamic text with static contentDescription",
                activity.agentModeStatusText.contentDescription
            )
            assertNull(
                "agentSemanticSummaryText must not override dynamic text with static contentDescription",
                activity.agentSemanticSummaryText.contentDescription
            )

            val info = AccessibilityNodeInfo.obtain()
            try {
                activity.modeBadge.onInitializeAccessibilityNodeInfo(info)
                assertEquals(
                    "modeBadge must announce as android.widget.Button",
                    Button::class.java.name,
                    info.className?.toString()
                )
            } finally {
                @Suppress("DEPRECATION")
                info.recycle()
            }
        }
    }

    @Test
    @Config(sdk = [35])
    fun aiPanelButtonsMeet48dpMinimumHeight() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            harness.tapModeBadge()

            val minTouchPx = (48 * harness.profile.density).roundToInt()
            for ((name, button) in listOf(
                "agentRefreshButton" to activity.agentRefreshButton,
                "agentTakeControlButton" to activity.agentTakeControlButton,
                "agentInspectButton" to activity.agentInspectButton
            )) {
                assertTrue(
                    "$name minHeight (${button.minimumHeight}) must be >= ${minTouchPx}px (48dp)",
                    button.minimumHeight >= minTouchPx
                )
                assertTrue(
                    "$name measured height (${button.height}) must be >= ${minTouchPx}px (48dp)",
                    button.height >= minTouchPx
                )
            }
        }
    }

    @Test
    @Config(sdk = [35])
    fun statusBannerLiveRegionMatchesSeverityAndEmergencyStopDoesNotDoubleAnnounce() {
        val app = RuntimeEnvironment.getApplication()
        val manager = app.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val shadowManager = shadowOf(manager)
        shadowManager.setEnabled(true)

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity

            // Trigger an error banner via blocked URL scheme -> ASSERTIVE live region.
            harness.enterUrlAndSubmit("javascript:alert(1)")
            assertEquals(View.VISIBLE, activity.statusBanner.visibility)
            assertEquals(
                View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE,
                activity.statusBanner.accessibilityLiveRegion
            )

            // Snapshot event count before triggering Emergency Stop.
            val eventsBeforeStop = shadowManager.sentAccessibilityEvents.size

            harness.tapEmergencyStop()
            assertEquals(View.VISIBLE, activity.statusBanner.visibility)
            assertEquals(
                View.ACCESSIBILITY_LIVE_REGION_POLITE,
                activity.statusBanner.accessibilityLiveRegion
            )
            @Suppress("DEPRECATION")
            val announcementCount = shadowManager.sentAccessibilityEvents
                .drop(eventsBeforeStop)
                .count { it.eventType == AccessibilityEvent.TYPE_ANNOUNCEMENT }
            assertEquals(
                "triggerEmergencyStop must rely on statusBanner live region without duplicate announceForAccessibility",
                0,
                announcementCount
            )
        }
    }

    @Test
    @Config(sdk = [33])
    fun syncSystemMediaPreferencesReadsHighContrastFallbackAndFontScaleOnApi33() {
        val app = RuntimeEnvironment.getApplication()
        Settings.Secure.putInt(app.contentResolver, "high_text_contrast_enabled", 1)
        Settings.Global.putFloat(app.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 0f)

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val lastPrefs = harness.bridge.setMediaPreferencesCalls.lastOrNull()
            assertNotNull("Expected setMediaPreferences to be called at startup", lastPrefs)
            assertEquals(BrowserFfiBridge.CONTRAST_MORE, lastPrefs!!.contrast)
            assertEquals(BrowserFfiBridge.REDUCED_MOTION_REDUCE, lastPrefs.reducedMotion)
            assertTrue(
                "Expected setFontScale to be called at startup",
                harness.bridge.setFontScaleCalls.isNotEmpty()
            )

            val updatedConfig = Configuration(harness.activity.resources.configuration).apply {
                fontScale = 2.0f
            }
            harness.activity.onConfigurationChanged(updatedConfig)
            harness.settleAndLayout()

            assertEquals(
                "Expected configuration fontScale change to sync to BrowserBridge.setFontScale",
                2.0f,
                harness.bridge.setFontScaleCalls.last(),
                0.001f
            )
        }
    }

    @Test
    @Config(sdk = [35])
    fun syncSystemMediaPreferencesForwardsFontScaleAndHighContrastOnApi35() {
        val app = RuntimeEnvironment.getApplication()
        Settings.Secure.putInt(app.contentResolver, "high_text_contrast_enabled", 1)

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val updatedConfig = Configuration(harness.activity.resources.configuration).apply {
                fontScale = 1.75f
            }
            harness.activity.syncSystemMediaPreferences(updatedConfig)
            harness.settleAndLayout()

            val lastPrefs = harness.bridge.setMediaPreferencesCalls.lastOrNull()
            assertNotNull(lastPrefs)
            assertEquals(BrowserFfiBridge.CONTRAST_MORE, lastPrefs!!.contrast)
            assertEquals(1.75f, harness.bridge.setFontScaleCalls.last(), 0.001f)
        }
    }
}
