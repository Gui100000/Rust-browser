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
import org.junit.Assert.assertFalse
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

    @Test
    @Config(sdk = [36])
    fun modeBadgeToggleUsesPoliteLiveRegionWithoutDeprecatedAnnouncementOnApi36() {
        val app = RuntimeEnvironment.getApplication()
        val manager = app.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val shadowManager = shadowOf(manager)
        shadowManager.setEnabled(true)

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            assertEquals(
                "modeBadge must expose polite live region on API 36",
                View.ACCESSIBILITY_LIVE_REGION_POLITE,
                activity.modeBadge.accessibilityLiveRegion
            )

            val eventsBeforeToggle = shadowManager.sentAccessibilityEvents.size
            harness.tapModeBadge()

            val eventsAfterToggle = shadowManager.sentAccessibilityEvents.drop(eventsBeforeToggle)
            @Suppress("DEPRECATION")
            assertEquals(
                "Mode toggle must not emit deprecated TYPE_ANNOUNCEMENT on API 36",
                0,
                eventsAfterToggle.count { it.eventType == AccessibilityEvent.TYPE_ANNOUNCEMENT }
            )
            val stateChangeEvents = eventsAfterToggle.filter {
                it.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED &&
                    (it.contentChangeTypes and AccessibilityEvent.CONTENT_CHANGE_TYPE_STATE_DESCRIPTION) != 0
            }
            assertTrue(
                "Mode toggle must emit TYPE_WINDOW_CONTENT_CHANGED with STATE_DESCRIPTION on API 36",
                stateChangeEvents.any { event ->
                    event.text.any { it.toString().contains("AI Agent mode enabled.") }
                }
            )

            // Repeated identical error banners must still leave statusBanner visible and assertive.
            harness.enterUrlAndSubmit("javascript:alert(1)")
            val firstText = activity.statusBanner.text.toString()
            harness.enterUrlAndSubmit("javascript:alert(1)")
            assertEquals(View.VISIBLE, activity.statusBanner.visibility)
            assertEquals(firstText, activity.statusBanner.text.toString())
            assertEquals(
                View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE,
                activity.statusBanner.accessibilityLiveRegion
            )
        }
    }

    @Test
    @Config(sdk = [36])
    fun systemBarColorAssignmentsAreGuardedOnApi36() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val window = harness.activity.window
            val palette = AndroidChromePalette.forNightMode(false)

            @Suppress("DEPRECATION")
            run {
                assertTrue(
                    "API 36 edge-to-edge must not apply legacy statusBarColor",
                    window.statusBarColor != palette.humanTopBg
                )
                assertTrue(
                    "API 36 edge-to-edge must not apply legacy navigationBarColor",
                    window.navigationBarColor != palette.bottomBarBg
                )
            }

            val controller = window.insetsController
            assertNotNull("API 36 window must expose WindowInsetsController", controller)
            assertTrue(
                "Human light mode must request light status bar icons on API 36",
                (controller!!.systemBarsAppearance and
                    android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS) != 0
            )

            // Toggling to AI Agent mode updates icon polarity without touching deprecated bar colors.
            harness.tapModeBadge()

            @Suppress("DEPRECATION")
            run {
                assertTrue(
                    "API 36 AI mode must not apply legacy statusBarColor",
                    window.statusBarColor != palette.aiTopBg
                )
            }
            assertEquals(
                "AI dark top bar must clear light status bar icon appearance on API 36",
                0,
                controller.systemBarsAppearance and
                    android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
            )
        }
    }

    @Test
    @Config(sdk = [34])
    fun systemBarColorAssignmentsStillApplyBelowApi35() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val window = harness.activity.window
            val palette = AndroidChromePalette.forNightMode(false)

            @Suppress("DEPRECATION")
            run {
                assertEquals(palette.humanTopBg, window.statusBarColor)
                assertEquals(palette.bottomBarBg, window.navigationBarColor)
            }

            harness.tapModeBadge()

            @Suppress("DEPRECATION")
            run {
                assertEquals(palette.aiTopBg, window.statusBarColor)
                assertEquals(palette.bottomBarBg, window.navigationBarColor)
            }
        }
    }

    @Test
    @Config(sdk = [35])
    fun modeBadgeMeets48dpMinWidthAndLargeFontScaleWrapsBottomBarWithoutClipping() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            val minTouchPx = (48 * harness.profile.density).roundToInt()

            assertTrue(
                "modeBadge minWidth (${activity.modeBadge.minimumWidth}) must be >= ${minTouchPx}px (48dp)",
                activity.modeBadge.minimumWidth >= minTouchPx
            )
            assertTrue(
                "topBar minimumHeight (${activity.topBar.minimumHeight}) must be >= ${minTouchPx}px (48dp)",
                activity.topBar.minimumHeight >= minTouchPx
            )
            assertTrue(
                "bottomBar minimumHeight (${activity.bottomBar.minimumHeight}) must be >= ${minTouchPx}px (48dp)",
                activity.bottomBar.minimumHeight >= minTouchPx
            )
            assertNull(
                "At default fontScale 1.0f, bottomBar should not be wrapped in HorizontalScrollView",
                activity.bottomBarScrollContainer
            )
            assertEquals(activity.rootLayout, activity.bottomBar.parent)

            // Switch to 200% font scale (WCAG 1.4.4 Resize Text).
            val largeFontConfig = Configuration(activity.resources.configuration).apply {
                fontScale = 2.0f
            }
            activity.onConfigurationChanged(largeFontConfig)
            harness.settleAndLayout()

            val scrollContainer = activity.bottomBarScrollContainer
            assertNotNull(
                "At 200% fontScale, bottomBar must be wrapped in HorizontalScrollView",
                scrollContainer
            )
            assertEquals(scrollContainer, activity.bottomBar.parent)
            assertEquals(activity.rootLayout, scrollContainer!!.parent)

            for ((name, view) in listOf(
                "modeBadge" to activity.modeBadge,
                "urlInput" to activity.urlInput,
                "goReloadButton" to activity.goReloadButton,
                "agentRefreshButton" to activity.agentRefreshButton,
                "agentTakeControlButton" to activity.agentTakeControlButton,
                "agentInspectButton" to activity.agentInspectButton,
                "backButton" to activity.backButton,
                "forwardButton" to activity.forwardButton,
                "tabSwitcherButton" to activity.tabSwitcherButton,
                "newTabButton" to activity.newTabButton,
                "emergencyStopButton" to activity.emergencyStopButton
            )) {
                assertEquals(
                    "$name must use WRAP_CONTENT height at 200% fontScale to avoid text clipping",
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    view.layoutParams.height
                )
            }
            for ((name, btn) in listOf(
                "backButton" to activity.backButton,
                "forwardButton" to activity.forwardButton,
                "tabSwitcherButton" to activity.tabSwitcherButton,
                "newTabButton" to activity.newTabButton,
                "emergencyStopButton" to activity.emergencyStopButton
            )) {
                assertEquals(
                    "$name must use WRAP_CONTENT width inside HorizontalScrollView at 200% fontScale",
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    btn.layoutParams.width
                )
            }

            // Revert to 1.0f font scale -> bottomBar returns directly to rootLayout.
            val normalFontConfig = Configuration(activity.resources.configuration).apply {
                fontScale = 1.0f
            }
            activity.onConfigurationChanged(normalFontConfig)
            harness.settleAndLayout()
            assertNull(activity.bottomBarScrollContainer)
            assertEquals(activity.rootLayout, activity.bottomBar.parent)
        }
    }

    @Test
    @Config(sdk = [33])
    fun highContrastSystemSettingActivatesHighContrastChromePalette() {
        val app = RuntimeEnvironment.getApplication()
        Settings.Secure.putInt(app.contentResolver, "high_text_contrast_enabled", 1)

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            assertTrue("isHighContrastActive must be true when system high contrast is enabled", activity.isHighContrastActive)
            val topBg = (activity.topBar.background as? android.graphics.drawable.ColorDrawable)?.color
            assertEquals(
                "Top bar must use LIGHT_HIGH_CONTRAST.humanTopBg when high contrast is active",
                AndroidChromePalette.LIGHT_HIGH_CONTRAST.humanTopBg,
                topBg
            )
        }
    }

    @Test
    @Config(sdk = [35])
    fun applyBottomBarFontScaleLayoutRequestsLayoutWhenAgentButtonHeightsChange() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            val agentButtons = listOf(
                "agentRefreshButton" to activity.agentRefreshButton,
                "agentTakeControlButton" to activity.agentTakeControlButton,
                "agentInspectButton" to activity.agentInspectButton
            )
            val minTouchPx = (48 * harness.profile.density).roundToInt()

            // Enter AI Agent mode so agentModePanel is VISIBLE and participates in layout passes.
            harness.tapModeBadge()
            harness.settleAndLayout()
            for ((name, btn) in agentButtons) {
                assertEquals(minTouchPx, btn.layoutParams.height)
                assertFalse("$name should not have pending layout before font scale change", btn.isLayoutRequested)
            }

            // Switching to large font scale mutates height to WRAP_CONTENT and calls requestLayout().
            activity.applyBottomBarFontScaleLayout(2.0f)
            for ((name, btn) in agentButtons) {
                assertEquals(
                    "$name height must switch to WRAP_CONTENT at 200% fontScale",
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    btn.layoutParams.height
                )
                assertTrue(
                    "$name must call requestLayout() when height changes to WRAP_CONTENT",
                    btn.isLayoutRequested
                )
            }

            // Settle layout, then revert to 1.0f -> height returns to touchMinPx and calls requestLayout().
            harness.settleAndLayout()
            for ((name, btn) in agentButtons) {
                assertFalse("$name should clear layout request after layout pass", btn.isLayoutRequested)
            }

            activity.applyBottomBarFontScaleLayout(1.0f)
            for ((name, btn) in agentButtons) {
                assertEquals(
                    "$name height must revert to minTouchPx at 1.0f fontScale",
                    minTouchPx,
                    btn.layoutParams.height
                )
                assertTrue(
                    "$name must call requestLayout() when height reverts to minTouchPx",
                    btn.isLayoutRequested
                )
            }
        }
    }

    @Test
    @Config(sdk = [35])
    fun manifestDisablesBackupAndResolvesSecurityAndExtractionRuleXmls() {
        val app = RuntimeEnvironment.getApplication()
        val appInfo = app.applicationInfo
        assertEquals(
            "AndroidManifest must set android:allowBackup=\"false\"",
            0,
            appInfo.flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP
        )
        val extractionResId = app.resources.getIdentifier("data_extraction_rules", "xml", app.packageName)
        val netSecResId = app.resources.getIdentifier("network_security_config", "xml", app.packageName)
        assertTrue("R.xml.data_extraction_rules must be packaged", extractionResId != 0)
        assertTrue("R.xml.network_security_config must be packaged", netSecResId != 0)
    }
}
