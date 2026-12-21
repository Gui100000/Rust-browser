package dev.rustbrowser

import android.content.ComponentName
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.os.Looper
import android.os.SystemClock
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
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
class AndroidHardwareInputAndMultiWindowTest {

    @Test
    @Config(sdk = [35])
    fun manifestDeclaresKeyboardAndNavigationConfigChangesAndPreservesTabs() {
        val app = RuntimeEnvironment.getApplication()
        val info = app.packageManager.getActivityInfo(
            ComponentName(app, MainActivity::class.java),
            0
        )
        val requiredFlags = listOf(
            ActivityInfo.CONFIG_ORIENTATION to "orientation",
            ActivityInfo.CONFIG_SCREEN_SIZE to "screenSize",
            ActivityInfo.CONFIG_SCREEN_LAYOUT to "screenLayout",
            ActivityInfo.CONFIG_SMALLEST_SCREEN_SIZE to "smallestScreenSize",
            ActivityInfo.CONFIG_KEYBOARD to "keyboard",
            ActivityInfo.CONFIG_KEYBOARD_HIDDEN to "keyboardHidden",
            ActivityInfo.CONFIG_NAVIGATION to "navigation",
            ActivityInfo.CONFIG_UI_MODE to "uiMode",
            ActivityInfo.CONFIG_FONT_SCALE to "fontScale"
        )
        for ((flag, name) in requiredFlags) {
            assertTrue(
                "MainActivity android:configChanges must include `$name`",
                (info.configChanges and flag) == flag
            )
        }

        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            harness.openNewTab()
            assertEquals(2L, harness.bridge.tabCount())
            val geometryCallsBefore = harness.bridge.recordedViewportGeometries.size

            // Simulate attaching a physical keyboard + Bluetooth mouse via configuration change.
            val peripheralConfig = Configuration(harness.activity.resources.configuration).apply {
                keyboard = Configuration.KEYBOARD_QWERTY
                hardKeyboardHidden = Configuration.HARDKEYBOARDHIDDEN_NO
                navigation = Configuration.NAVIGATION_TRACKBALL
                navigationHidden = Configuration.NAVIGATIONHIDDEN_NO
            }
            harness.activity.onConfigurationChanged(peripheralConfig)
            harness.settleAndLayout()

            assertEquals(
                "Peripheral attach/detach must not destroy BrowserBridge",
                0,
                harness.bridge.destroyCallCount
            )
            assertTrue(harness.bridge.isInitialized)
            assertEquals(
                "All open tabs must be preserved across peripheral configuration changes",
                2L,
                harness.bridge.tabCount()
            )
            assertTrue(
                "onConfigurationChanged should refresh viewport geometry",
                harness.bridge.recordedViewportGeometries.size > geometryCallsBefore
            )
        }
    }

    @Test
    @Config(sdk = [35])
    fun hardwareKeyboardShortcutsDispatchExpectedBrowserActions() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            val activity = harness.activity
            val bridge = harness.bridge

            // Seed navigation history: page1 -> page2
            harness.enterUrlAndSubmit("https://first.example/")
            harness.enterUrlAndSubmit("https://second.example/")
            assertEquals("https://second.example/", activity.activeTabUrlForTesting)

            // Move focus away from urlInput to viewportSurface first.
            activity.viewportSurface.requestFocus()
            assertFalse(activity.urlInput.hasFocus())

            // Ctrl+L focuses urlInput and selects all text.
            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_L, KeyEvent.META_CTRL_ON)))
            assertTrue("Ctrl+L must focus urlInput", activity.urlInput.hasFocus())
            assertEquals(0, activity.urlInput.selectionStart)
            assertEquals(activity.urlInput.text.length, activity.urlInput.selectionEnd)

            // Alt+Left goes back; Alt+Right goes forward.
            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_DPAD_LEFT, KeyEvent.META_ALT_ON)))
            harness.settleAndLayout()
            assertEquals("https://first.example/", activity.activeTabUrlForTesting)

            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_DPAD_RIGHT, KeyEvent.META_ALT_ON)))
            harness.settleAndLayout()
            assertEquals("https://second.example/", activity.activeTabUrlForTesting)

            // Ctrl+R and F5 reload active tab.
            val reloadsBefore = bridge.reloadedTabIds.size
            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_R, KeyEvent.META_CTRL_ON)))
            harness.settleAndLayout()
            assertEquals(reloadsBefore + 1, bridge.reloadedTabIds.size)

            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_F5, 0)))
            harness.settleAndLayout()
            assertEquals(reloadsBefore + 2, bridge.reloadedTabIds.size)

            // Ctrl+T opens a new tab; repeated keydown does not open a second tab.
            val tabsBefore = bridge.tabCount()
            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_T, KeyEvent.META_CTRL_ON)))
            harness.settleAndLayout()
            assertEquals(tabsBefore + 1L, bridge.tabCount())

            assertTrue(
                activity.dispatchKeyEvent(
                    keyDown(KeyEvent.KEYCODE_T, KeyEvent.META_CTRL_ON, repeatCount = 1)
                )
            )
            harness.settleAndLayout()
            assertEquals(
                "Key repeat must not open duplicate tabs",
                tabsBefore + 1L,
                bridge.tabCount()
            )

            // Ctrl+W closes the active tab.
            val closingId = activity.activeTabIdForTesting
            assertTrue(activity.dispatchKeyEvent(keyDown(KeyEvent.KEYCODE_W, KeyEvent.META_CTRL_ON)))
            harness.settleAndLayout()
            assertTrue("Ctrl+W must call bridge.closeTab", bridge.closedTabIds.contains(closingId))
            assertEquals(tabsBefore, bridge.tabCount())

            // Ctrl+Shift+Escape triggers Emergency Stop.
            val stopsBefore = bridge.emergencyStopCallCount
            assertTrue(
                activity.dispatchKeyEvent(
                    keyDown(
                        KeyEvent.KEYCODE_ESCAPE,
                        KeyEvent.META_CTRL_ON or KeyEvent.META_SHIFT_ON
                    )
                )
            )
            harness.settleAndLayout()
            assertEquals(stopsBefore + 1, bridge.emergencyStopCallCount)
        }
    }

    @Test
    @Config(sdk = [35])
    fun onKeyShortcutDirectPathHandlesCtrlShortcuts() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            val activity = harness.activity
            val bridge = harness.bridge

            val tabsBefore = bridge.tabCount()
            assertTrue(
                activity.onKeyShortcut(
                    KeyEvent.KEYCODE_T,
                    keyDown(KeyEvent.KEYCODE_T, KeyEvent.META_CTRL_ON)
                )
            )
            harness.settleAndLayout()
            assertEquals(tabsBefore + 1L, bridge.tabCount())

            val reloadsBefore = bridge.reloadedTabIds.size
            assertTrue(
                activity.onKeyShortcut(
                    KeyEvent.KEYCODE_R,
                    keyDown(KeyEvent.KEYCODE_R, KeyEvent.META_CTRL_ON)
                )
            )
            harness.settleAndLayout()
            assertEquals(reloadsBefore + 1, bridge.reloadedTabIds.size)
        }
    }

    @Test
    @Config(sdk = [35])
    fun editTextFocusPreservesTypingCursorMovementAndClipboardShortcuts() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            val activity = harness.activity
            val bridge = harness.bridge

            activity.urlInput.requestFocus()
            activity.urlInput.setText("https://example.org/docs")
            activity.urlInput.setSelection(activity.urlInput.text.length)
            assertTrue(activity.urlInput.hasFocus())

            val tabsBefore = bridge.tabCount()
            val reloadsBefore = bridge.reloadedTabIds.size
            val stopsBefore = bridge.emergencyStopCallCount
            val closedBefore = bridge.closedTabIds.size

            // Normal typing, backspace, cursor movement, and clipboard shortcuts must NOT resolve
            // to global browser shortcuts.
            val editorEvents = listOf(
                keyDown(KeyEvent.KEYCODE_A, 0),
                keyDown(KeyEvent.KEYCODE_L, 0),
                keyDown(KeyEvent.KEYCODE_T, 0),
                keyDown(KeyEvent.KEYCODE_W, 0),
                keyDown(KeyEvent.KEYCODE_R, 0),
                keyDown(KeyEvent.KEYCODE_DEL, 0),
                keyDown(KeyEvent.KEYCODE_DPAD_LEFT, 0),
                keyDown(KeyEvent.KEYCODE_DPAD_RIGHT, 0),
                keyDown(KeyEvent.KEYCODE_A, KeyEvent.META_CTRL_ON),
                keyDown(KeyEvent.KEYCODE_C, KeyEvent.META_CTRL_ON),
                keyDown(KeyEvent.KEYCODE_V, KeyEvent.META_CTRL_ON),
                keyDown(KeyEvent.KEYCODE_X, KeyEvent.META_CTRL_ON)
            )
            for (ev in editorEvents) {
                assertNull(
                    "Editor key ${KeyEvent.keyCodeToString(ev.keyCode)} (meta=${ev.metaState}) must not match a browser shortcut",
                    resolveHardwareBrowserShortcut(ev.keyCode, ev)
                )
                activity.dispatchKeyEvent(ev)
            }
            harness.settleAndLayout()

            assertEquals(tabsBefore, bridge.tabCount())
            assertEquals(reloadsBefore, bridge.reloadedTabIds.size)
            assertEquals(stopsBefore, bridge.emergencyStopCallCount)
            assertEquals(closedBefore, bridge.closedTabIds.size)
            assertTrue("urlInput should remain focused during text editing", activity.urlInput.hasFocus())
        }
    }

    @Test
    @Config(sdk = [35])
    fun computeGenericScrollDeltasDpAppliesSignAndDensityScaling() {
        // Wheel down (vScroll = -1) -> positive deltaYDp (scroll down page).
        val down = AccessibleViewportView.computeGenericScrollDeltasDp(
            hScroll = 0f,
            vScroll = -1.0f,
            horizontalScrollFactorPx = 128f,
            verticalScrollFactorPx = 128f,
            density = 2.0f
        )
        assertNotNull(down)
        assertEquals(0f, down!!.first, 0.001f)
        assertEquals(64f, down.second, 0.001f)

        // Wheel up (vScroll = +1) -> negative deltaYDp (scroll up page).
        val up = AccessibleViewportView.computeGenericScrollDeltasDp(
            hScroll = 0f,
            vScroll = 1.0f,
            horizontalScrollFactorPx = 128f,
            verticalScrollFactorPx = 128f,
            density = 2.0f
        )
        assertNotNull(up)
        assertEquals(0f, up!!.first, 0.001f)
        assertEquals(-64f, up.second, 0.001f)

        // Two-finger trackpad diagonal scroll (right + down).
        val diagonal = AccessibleViewportView.computeGenericScrollDeltasDp(
            hScroll = 0.5f,
            vScroll = -0.25f,
            horizontalScrollFactorPx = 120f,
            verticalScrollFactorPx = 160f,
            density = 2.0f
        )
        assertNotNull(diagonal)
        assertEquals(30f, diagonal!!.first, 0.001f)
        assertEquals(20f, diagonal.second, 0.001f)

        // Zero or non-finite values return null.
        assertNull(AccessibleViewportView.computeGenericScrollDeltasDp(0f, 0f, 64f, 64f, 2f))
        assertNull(AccessibleViewportView.computeGenericScrollDeltasDp(Float.NaN, -1f, 64f, 64f, 2f))
        assertNull(AccessibleViewportView.computeGenericScrollDeltasDp(0f, -1f, 0f, 64f, 2f))
    }

    @Test
    @Config(sdk = [35])
    fun viewportOnGenericMotionEventForwardsMouseAndTrackpadWheelScrollToBridge() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            val viewport = harness.activity.viewportSurface
            val bridge = harness.bridge
            val density = harness.activity.resources.displayMetrics.density.coerceAtLeast(1f)
            val viewConfig = ViewConfiguration.get(harness.activity)
            val expectedVFactor = viewConfig.scaledVerticalScrollFactor
                .takeIf { it.isFinite() && it > 0f }
                ?: (AccessibleViewportView.DEFAULT_WHEEL_SCROLL_FACTOR_DP * density)
            val expectedHFactor = viewConfig.scaledHorizontalScrollFactor
                .takeIf { it.isFinite() && it > 0f }
                ?: (AccessibleViewportView.DEFAULT_WHEEL_SCROLL_FACTOR_DP * density)

            val scrollsBefore = bridge.recordedScrolls.size

            // Scroll wheel down + right.
            val scrollDownEvent = obtainScrollMotionEvent(
                source = InputDevice.SOURCE_MOUSE,
                hScroll = 0.5f,
                vScroll = -1.5f
            )
            try {
                assertTrue(
                    "ACTION_SCROLL should be consumed by AccessibleViewportView",
                    viewport.onGenericMotionEvent(scrollDownEvent)
                )
            } finally {
                scrollDownEvent.recycle()
            }
            harness.settleAndLayout()

            assertEquals(scrollsBefore + 1, bridge.recordedScrolls.size)
            val recordedDown = bridge.recordedScrolls.last()
            assertEquals((0.5f * expectedHFactor) / density, recordedDown.deltaX, 0.01f)
            assertEquals((1.5f * expectedVFactor) / density, recordedDown.deltaY, 0.01f)

            // Trackpad scroll up.
            val scrollUpEvent = obtainScrollMotionEvent(
                source = InputDevice.SOURCE_TOUCHPAD,
                hScroll = 0f,
                vScroll = 1.0f
            )
            try {
                assertTrue(viewport.onGenericMotionEvent(scrollUpEvent))
            } finally {
                scrollUpEvent.recycle()
            }
            harness.settleAndLayout()

            assertEquals(scrollsBefore + 2, bridge.recordedScrolls.size)
            val recordedUp = bridge.recordedScrolls.last()
            assertEquals(0f, recordedUp.deltaX, 0.01f)
            assertEquals((-1.0f * expectedVFactor) / density, recordedUp.deltaY, 0.01f)

            // Non-scroll generic motion event (hover) is not consumed as a scroll.
            val hoverEvent = MotionEvent.obtain(
                SystemClock.uptimeMillis(),
                SystemClock.uptimeMillis(),
                MotionEvent.ACTION_HOVER_MOVE,
                100f,
                100f,
                0
            )
            try {
                assertFalse(viewport.onGenericMotionEvent(hoverEvent))
            } finally {
                hoverEvent.recycle()
            }
            assertEquals(scrollsBefore + 2, bridge.recordedScrolls.size)
        }
    }

    @Test
    @Config(sdk = [35])
    fun windowMetricsMultiWindowBoundsAndResizeOnApi35() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            val activity = harness.activity
            val bridge = harness.bridge

            assertTrue(
                "Expected startup viewport geometry to be reported",
                bridge.recordedViewportGeometries.isNotEmpty()
            )
            val initial = bridge.recordedViewportGeometries.last()
            assertEquals(1280, initial.width)
            assertEquals(800, initial.height)

            // Re-laying out rootLayout with identical bounds must not emit duplicate geometry calls.
            val countAfterStartup = bridge.recordedViewportGeometries.size
            val root = activity.rootLayout
            val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
            val sameWidthPx = (1280 * density).roundToInt()
            val sameHeightPx = (800 * density).roundToInt()
            root.measure(
                View.MeasureSpec.makeMeasureSpec(sameWidthPx, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(sameHeightPx, View.MeasureSpec.EXACTLY)
            )
            root.layout(0, 0, sameWidthPx, sameHeightPx)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(
                "Unchanged rootLayout size must not emit redundant geometry updates",
                countAfterStartup,
                bridge.recordedViewportGeometries.size
            )

            // Simulate split-screen multi-window resize to 640x800dp on API 35.
            RuntimeEnvironment.setQualifiers("w640dp-h800dp-port-xhdpi")
            val splitWidthPx = (640 * density).roundToInt()
            val splitHeightPx = (800 * density).roundToInt()
            root.measure(
                View.MeasureSpec.makeMeasureSpec(splitWidthPx, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(splitHeightPx, View.MeasureSpec.EXACTLY)
            )
            root.layout(0, 0, splitWidthPx, splitHeightPx)
            shadowOf(Looper.getMainLooper()).idle()

            assertTrue(
                "Split-screen resize must report updated viewport geometry",
                bridge.recordedViewportGeometries.size > countAfterStartup
            )
            val resized = bridge.recordedViewportGeometries.last()
            assertEquals(640, resized.width)
            assertEquals(800, resized.height)
        }
    }

    @Test
    @Config(sdk = [28])
    fun api28FallbackUsesRootLayoutAndDisplayMetricsOnResize() {
        AndroidBrowserE2EHarness.launch(
            profile = AndroidBrowserE2EHarness.DeviceProfile.TABLET_LANDSCAPE
        ).use { harness ->
            val activity = harness.activity
            val bridge = harness.bridge

            assertTrue(bridge.recordedViewportGeometries.isNotEmpty())
            val countBeforeResize = bridge.recordedViewportGeometries.size

            // On API 26-29, resolveWindowBoundsPx prefers rootLayout bounds over displayMetrics
            // when rootLayout is laid out at a smaller multi-window size.
            val root = activity.rootLayout
            val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
            val splitWidthPx = (720 * density).roundToInt()
            val splitHeightPx = (640 * density).roundToInt()
            root.measure(
                View.MeasureSpec.makeMeasureSpec(splitWidthPx, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(splitHeightPx, View.MeasureSpec.EXACTLY)
            )
            root.layout(0, 0, splitWidthPx, splitHeightPx)

            // Verify fallback prefers rootLayout bounds (720x640) even while displayMetrics is 1280x800.
            val fallbackBounds = resolveWindowBoundsPx(activity, root)
            assertEquals(splitWidthPx, fallbackBounds.widthPx)
            assertEquals(splitHeightPx, fallbackBounds.heightPx)

            assertTrue(
                "API 28 rootLayout resize must report updated viewport geometry",
                bridge.recordedViewportGeometries.size > countBeforeResize
            )
            val resized = bridge.recordedViewportGeometries.last()
            assertEquals(720, resized.width)
            assertEquals(640, resized.height)

            // Re-laying out at the same 720x640dp must not emit a duplicate geometry update.
            val countAfterResize = bridge.recordedViewportGeometries.size
            root.measure(
                View.MeasureSpec.makeMeasureSpec(splitWidthPx, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(splitHeightPx, View.MeasureSpec.EXACTLY)
            )
            root.layout(0, 0, splitWidthPx, splitHeightPx)
            assertEquals(countAfterResize, bridge.recordedViewportGeometries.size)
        }
    }

    private fun keyDown(
        keyCode: Int,
        metaState: Int,
        repeatCount: Int = 0
    ): KeyEvent {
        val now = SystemClock.uptimeMillis()
        return KeyEvent(
            now,
            now,
            KeyEvent.ACTION_DOWN,
            keyCode,
            repeatCount,
            metaState
        )
    }

    private fun obtainScrollMotionEvent(
        source: Int,
        hScroll: Float,
        vScroll: Float
    ): MotionEvent {
        val now = SystemClock.uptimeMillis()
        val properties = arrayOf(
            MotionEvent.PointerProperties().apply {
                id = 0
                toolType = MotionEvent.TOOL_TYPE_MOUSE
            }
        )
        val coords = arrayOf(
            MotionEvent.PointerCoords().apply {
                x = 120f
                y = 240f
                setAxisValue(MotionEvent.AXIS_HSCROLL, hScroll)
                setAxisValue(MotionEvent.AXIS_VSCROLL, vScroll)
            }
        )
        return MotionEvent.obtain(
            now,
            now,
            MotionEvent.ACTION_SCROLL,
            1,
            properties,
            coords,
            0,
            0,
            1f,
            1f,
            0,
            0,
            source,
            0
        )
    }
}
