package dev.rustbrowser

import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Insets
import android.net.Uri
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.util.Locale
import kotlin.math.roundToInt

@RunWith(RobolectricTestRunner::class)
class AndroidImeAndFontScaleTest {

    @Test
    @Config(sdk = [36])
    fun api36ImeWindowInsetsLiftBottomBarAndRestoreSystemBarPaddingWhenHidden() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            val density = harness.profile.density
            val basePadPx = (BOTTOM_BAR_HORIZONTAL_PADDING_DP * density).roundToInt()
            val navBarBottomPx = (24 * density).roundToInt()
            val imeBottomPx = (280 * density).roundToInt()
            val statusTopPx = (32 * density).roundToInt()

            val geometryCountBefore = harness.bridge.recordedViewportGeometries.size

            // 1. Soft keyboard opens: IME bottom inset exceeds system bar bottom inset.
            val imeOpenInsets = WindowInsets.Builder()
                .setInsets(
                    WindowInsets.Type.systemBars(),
                    Insets.of(0, statusTopPx, 0, navBarBottomPx)
                )
                .setInsets(
                    WindowInsets.Type.ime(),
                    Insets.of(0, 0, 0, imeBottomPx)
                )
                .build()
            activity.rootLayout.dispatchApplyWindowInsets(imeOpenInsets)
            harness.settleAndLayout()

            assertEquals(
                "bottomBar.paddingBottom must clear the soft keyboard on API 36",
                imeBottomPx + basePadPx,
                activity.bottomBar.paddingBottom
            )
            assertEquals(
                "safeBottomPx must track max(systemBars.bottom, ime.bottom)",
                imeBottomPx,
                activity.safeBottomPxForTesting
            )
            assertEquals(
                "safeBottomDp must report IME clearance in logical dp",
                (imeBottomPx / density).roundToInt(),
                activity.safeBottomDpForTesting
            )
            assertTrue(
                "Opening soft keyboard must report updated viewport geometry to Rust bridge",
                harness.bridge.recordedViewportGeometries.size > geometryCountBefore
            )

            val geometryCountWithIme = harness.bridge.recordedViewportGeometries.size

            // 2. Soft keyboard hides: bottomBar restores system bar bottom padding.
            val imeClosedInsets = WindowInsets.Builder()
                .setInsets(
                    WindowInsets.Type.systemBars(),
                    Insets.of(0, statusTopPx, 0, navBarBottomPx)
                )
                .setInsets(
                    WindowInsets.Type.ime(),
                    Insets.of(0, 0, 0, 0)
                )
                .build()
            activity.rootLayout.dispatchApplyWindowInsets(imeClosedInsets)
            harness.settleAndLayout()

            assertEquals(
                "bottomBar.paddingBottom must restore system bar padding when IME hides",
                navBarBottomPx + basePadPx,
                activity.bottomBar.paddingBottom
            )
            assertEquals(
                "safeBottomPx must restore system bar bottom inset when IME hides",
                navBarBottomPx,
                activity.safeBottomPxForTesting
            )
            assertEquals(
                "safeBottomDp must restore system bar dp when IME hides",
                (navBarBottomPx / density).roundToInt(),
                activity.safeBottomDpForTesting
            )
            assertTrue(
                "Closing soft keyboard must report updated viewport geometry to Rust bridge",
                harness.bridge.recordedViewportGeometries.size > geometryCountWithIme
            )
        }
    }

    @Test
    @Config(sdk = [29])
    fun api29LegacySystemWindowInsetFallbackPreserved() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            val density = harness.profile.density
            val basePadPx = (BOTTOM_BAR_HORIZONTAL_PADDING_DP * density).roundToInt()
            val legacyBottomPx = (180 * density).roundToInt()

            @Suppress("DEPRECATION")
            val legacyInsets = WindowInsets.Builder()
                .setSystemWindowInsets(
                    Insets.of(0, (24 * density).roundToInt(), 0, legacyBottomPx)
                )
                .build()
            activity.rootLayout.dispatchApplyWindowInsets(legacyInsets)
            harness.settleAndLayout()

            assertEquals(
                "API 26-29 fallback must apply systemWindowInsetBottom to bottomBar",
                legacyBottomPx + basePadPx,
                activity.bottomBar.paddingBottom
            )
            assertEquals(legacyBottomPx, activity.safeBottomPxForTesting)
        }
    }

    @Test
    @Config(sdk = [36])
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun fontScale200ExpandsChromeControlsWithoutVerticalClipping() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            val density = harness.profile.density
            val minTouchPx = (BOTTOM_BAR_MIN_TOUCH_DP * density).roundToInt()

            // Enable AI Agent mode so agentModePanel participates in layout measurement.
            harness.tapModeBadge()

            // Apply 200% system font scale to resources and notify MainActivity.
            val scaledConfig = Configuration(activity.resources.configuration).apply {
                fontScale = 2.0f
            }
            @Suppress("DEPRECATION")
            run {
                activity.resources.displayMetrics.scaledDensity = density * 2.0f
                activity.resources.updateConfiguration(scaledConfig, activity.resources.displayMetrics)
            }
            activity.onConfigurationChanged(scaledConfig)
            val chromeTextControls: List<Pair<String, TextView>> = listOf(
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
            )
            // Re-apply 200% scaled pixel sizes so Robolectric TextViews measure at 2.0x fontScale.
            for ((_, control) in chromeTextControls) {
                control.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, control.textSize * 2.0f)
            }
            harness.settleAndLayout()

            for ((name, control) in chromeTextControls) {
                assertEquals(
                    "$name must use WRAP_CONTENT height at 200% fontScale",
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    control.layoutParams.height
                )
                assertTrue(
                    "$name minHeight (${control.minHeight}) must stay >= ${minTouchPx}px (48dp)",
                    control.minHeight >= minTouchPx
                )
                assertTrue(
                    "$name must have non-zero vertical padding (top=${control.paddingTop}, bottom=${control.paddingBottom})",
                    control.paddingTop > 0 && control.paddingBottom > 0
                )
                val requiredVerticalPx = control.lineHeight + control.paddingTop + control.paddingBottom
                assertTrue(
                    "$name measured height (${control.measuredHeight}) must fit lineHeight+padding (${requiredVerticalPx}) without vertical clipping",
                    control.measuredHeight >= requiredVerticalPx
                )
                assertTrue(
                    "$name measured height (${control.measuredHeight}) must remain >= ${minTouchPx}px (48dp)",
                    control.measuredHeight >= minTouchPx
                )
            }

            // Verify WRAP_CONTENT allows chrome bars to expand strictly taller than 48dp when
            // scaled text + vertical padding exceeds 48dp (would have been clipped under fixed 48dp).
            activity.urlInput.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, 40f * density)
            activity.agentRefreshButton.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, 40f * density)
            activity.emergencyStopButton.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, 40f * density)
            harness.settleAndLayout()

            assertTrue(
                "urlInput must grow taller than 48dp (${minTouchPx}px) when scaled text exceeds 48dp (was ${activity.urlInput.measuredHeight}px)",
                activity.urlInput.measuredHeight > minTouchPx
            )
            assertTrue(
                "agentRefreshButton must grow taller than 48dp (${minTouchPx}px) when scaled text exceeds 48dp (was ${activity.agentRefreshButton.measuredHeight}px)",
                activity.agentRefreshButton.measuredHeight > minTouchPx
            )
            assertTrue(
                "emergencyStopButton must grow taller than 48dp (${minTouchPx}px) when scaled text exceeds 48dp (was ${activity.emergencyStopButton.measuredHeight}px)",
                activity.emergencyStopButton.measuredHeight > minTouchPx
            )
        }
    }

    @Test
    @Config(sdk = [36])
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun accessibleViewportViewScalesOverlayTypographyAndExpandsCardAt200PercentFontScale() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            val viewport = activity.viewportSurface
            val density = harness.profile.density

            // Baseline 1.0f fontScale text sizes.
            val header1x = viewport.headerTextSizePxForTesting
            val errorHeader1x = viewport.errorHeaderTextSizePxForTesting
            val body1x = viewport.bodyTextSizePxForTesting
            assertEquals(AccessibleViewportView.OVERLAY_HEADER_TEXT_SP * density, header1x, 0.5f)
            assertEquals(AccessibleViewportView.OVERLAY_HEADER_TEXT_SP * density, errorHeader1x, 0.5f)
            assertEquals(AccessibleViewportView.OVERLAY_BODY_TEXT_SP * density, body1x, 0.5f)

            val longErrorMessage =
                "Unable to connect to https://example.org/very/long/path/that/wraps/across/multiple/lines"

            // Draw error overlay with a long wrapped message at 1.0f font scale.
            viewport.updateBitmapFrame(null)
            viewport.setOverlayState(loading = false, errorMessage = longErrorMessage)
            harness.settleAndLayout()

            val bmp1x = Bitmap.createBitmap(
                viewport.width.coerceAtLeast(360),
                viewport.height.coerceAtLeast(600),
                Bitmap.Config.ARGB_8888
            )
            try {
                viewport.draw(Canvas(bmp1x))
                val card1x = viewport.lastOverlayCardRectForTesting
                assertTrue("Baseline overlay card must have positive height", card1x.height() > 0f)

                // Switch to 200% font scale via MainActivity.onConfigurationChanged.
                val config2x = Configuration(activity.resources.configuration).apply {
                    fontScale = 2.0f
                }
                activity.onConfigurationChanged(config2x)
                // Re-apply error overlay state after configuration refresh so onDraw renders the
                // overlay card rather than a refreshed webpage bitmap.
                viewport.updateBitmapFrame(null)
                viewport.setOverlayState(loading = false, errorMessage = longErrorMessage)
                harness.settleAndLayout()

                assertEquals(
                    "headerPaint must scale 2x at fontScale=2.0f",
                    header1x * 2.0f,
                    viewport.headerTextSizePxForTesting,
                    0.5f
                )
                assertEquals(
                    "errorHeaderPaint must scale 2x at fontScale=2.0f",
                    errorHeader1x * 2.0f,
                    viewport.errorHeaderTextSizePxForTesting,
                    0.5f
                )
                assertEquals(
                    "bodyPaint must scale 2x at fontScale=2.0f",
                    body1x * 2.0f,
                    viewport.bodyTextSizePxForTesting,
                    0.5f
                )

                val bmp2x = Bitmap.createBitmap(
                    viewport.width.coerceAtLeast(360),
                    viewport.height.coerceAtLeast(600),
                    Bitmap.Config.ARGB_8888
                )
                try {
                    viewport.draw(Canvas(bmp2x))
                    val card2x = viewport.lastOverlayCardRectForTesting
                    assertTrue(
                        "Overlay card height at 200% fontScale (${card2x.height()}) must expand beyond 100% height (${card1x.height()})",
                        card2x.height() > card1x.height()
                    )
                    assertTrue(
                        "Expanded overlay card must stay within viewport vertical bounds (top=${card2x.top}, bottom=${card2x.bottom}, h=${viewport.height})",
                        card2x.top >= 0f && card2x.bottom <= viewport.height.toFloat()
                    )
                } finally {
                    bmp2x.recycle()
                }
            } finally {
                bmp1x.recycle()
            }
        }
    }

    @Test
    @Config(sdk = [36])
    fun manifestDeclaresDensityAndLocaleAndConfigChangesPreserveTabsWithoutDestroy() {
        val app = RuntimeEnvironment.getApplication()
        val pm = app.packageManager
        val component = ComponentName(app, MainActivity::class.java)
        val activityInfo = pm.getActivityInfo(component, 0)

        assertTrue(
            "MainActivity android:configChanges must include density",
            (activityInfo.configChanges and ActivityInfo.CONFIG_DENSITY) != 0
        )
        assertTrue(
            "MainActivity android:configChanges must include locale",
            (activityInfo.configChanges and ActivityInfo.CONFIG_LOCALE) != 0
        )
        assertEquals(
            "MainActivity must preserve singleTask launchMode from PR #590",
            ActivityInfo.LAUNCH_SINGLE_TASK,
            activityInfo.launchMode
        )
        val httpsViewIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com/check")).apply {
            addCategory(Intent.CATEGORY_DEFAULT)
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        assertTrue(
            "MainActivity must preserve browsable ACTION_VIEW https filter from PR #590",
            pm.queryIntentActivities(httpsViewIntent, 0)
                .any { it.activityInfo.name == MainActivity::class.java.name }
        )

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.PHONE_PORTRAIT
        ).use { harness ->
            val activity = harness.activity
            harness.enterUrlAndSubmit("https://rust-lang.org/")
            harness.openNewTab()
            harness.enterUrlAndSubmit("https://docs.rs/")

            val tabsBefore = harness.bridge.tabCount()
            val activeUrlBefore = activity.activeTabUrlForTesting
            assertEquals("Expected 2 open tabs before config changes", 2L, tabsBefore)
            assertEquals(0, harness.bridge.destroyCallCount)

            // 1. Simulate Display Size (density) change: 480dpi (3.0x) -> 640dpi (4.0x).
            val densityConfig = Configuration(activity.resources.configuration).apply {
                densityDpi = 640
            }
            activity.onConfigurationChanged(densityConfig)
            harness.settleAndLayout()

            val expected4xTouchPx = (BOTTOM_BAR_MIN_TOUCH_DP * 4.0f).roundToInt()
            assertEquals(
                "Density change must preserve all open tabs",
                tabsBefore,
                harness.bridge.tabCount()
            )
            assertEquals(
                "Density change must preserve active tab URL",
                activeUrlBefore,
                activity.activeTabUrlForTesting
            )
            assertEquals(
                "Density change must NOT destroy the Rust bridge session",
                0,
                harness.bridge.destroyCallCount
            )
            assertEquals(
                "topBar minimumHeight must refresh for 4.0x density",
                expected4xTouchPx,
                activity.topBar.minimumHeight
            )
            assertEquals(
                "bottomBar minimumHeight must refresh for 4.0x density",
                expected4xTouchPx,
                activity.bottomBar.minimumHeight
            )
            assertEquals(
                "AccessibleViewportView header text must refresh for 4.0x density",
                AccessibleViewportView.OVERLAY_HEADER_TEXT_SP * 4.0f,
                activity.viewportSurface.headerTextSizePxForTesting,
                0.5f
            )

            // 2. Simulate System Language (locale) change to an RTL locale (Arabic) and back to English.
            val rtlConfig = Configuration(activity.resources.configuration).apply {
                setLocale(Locale.forLanguageTag("ar"))
            }
            activity.onConfigurationChanged(rtlConfig)
            harness.settleAndLayout()

            assertEquals(
                "Locale change must preserve all open tabs",
                tabsBefore,
                harness.bridge.tabCount()
            )
            assertEquals(
                "Locale change must NOT destroy the Rust bridge session",
                0,
                harness.bridge.destroyCallCount
            )
            assertEquals(
                "Switching to an RTL locale must update rootLayout layoutDirection in place",
                View.LAYOUT_DIRECTION_RTL,
                activity.rootLayout.layoutDirection
            )

            val ltrConfig = Configuration(activity.resources.configuration).apply {
                setLocale(Locale.US)
            }
            activity.onConfigurationChanged(ltrConfig)
            harness.settleAndLayout()

            assertEquals(
                "Switching back to LTR locale must restore rootLayout layoutDirection",
                View.LAYOUT_DIRECTION_LTR,
                activity.rootLayout.layoutDirection
            )
            assertEquals(0, harness.bridge.destroyCallCount)
        }
    }
}
