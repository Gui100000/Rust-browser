package dev.rustbrowser

import android.app.AlertDialog
import android.content.res.Configuration
import android.os.Looper
import android.os.SystemClock
import android.view.MotionEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import org.robolectric.Robolectric
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowAlertDialog
import java.io.File
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.TimeUnit
import kotlin.math.roundToInt

/**
 * Reusable Robolectric E2E test harness driving the real [MainActivity] Android View hierarchy
 * across Phone and Tablet form factors in both Portrait and Landscape orientations.
 *
 * Uses a synchronous [ExecutorService] and [FakeBrowserBridge] so all UI snapshots, RGBA frame
 * uploads, touch hit-tests, tab switcher dialogs, and pinch-zoom operations execute
 * deterministically with zero flakiness.
 */
internal class AndroidBrowserE2EHarness private constructor(
    val profile: DeviceProfile,
    val bridge: FakeBrowserBridge,
    private val controller: ActivityController<MainActivity>
) : AutoCloseable {

    enum class DeviceProfile(
        val label: String,
        val widthDp: Int,
        val heightDp: Int,
        val densityDpi: Int,
        val orientation: Int
    ) {
        NARROW_PHONE_PORTRAIT(
            label = "narrow-phone-portrait-320x640",
            widthDp = 320,
            heightDp = 640,
            densityDpi = 320,
            orientation = Configuration.ORIENTATION_PORTRAIT
        ),
        PHONE_PORTRAIT(
            label = "phone-portrait-360x800",
            widthDp = 360,
            heightDp = 800,
            densityDpi = 480,
            orientation = Configuration.ORIENTATION_PORTRAIT
        ),
        PHONE_LANDSCAPE(
            label = "phone-landscape-800x360",
            widthDp = 800,
            heightDp = 360,
            densityDpi = 480,
            orientation = Configuration.ORIENTATION_LANDSCAPE
        ),
        TABLET_PORTRAIT(
            label = "tablet-portrait-800x1280",
            widthDp = 800,
            heightDp = 1280,
            densityDpi = 320,
            orientation = Configuration.ORIENTATION_PORTRAIT
        ),
        TABLET_LANDSCAPE(
            label = "tablet-landscape-1280x800",
            widthDp = 1280,
            heightDp = 800,
            densityDpi = 320,
            orientation = Configuration.ORIENTATION_LANDSCAPE
        );

        val density: Float
            get() = densityDpi / 160f

        val widthPx: Int
            get() = (widthDp * density).roundToInt()

        val heightPx: Int
            get() = (heightDp * density).roundToInt()

        val qualifier: String
            get() {
                val orient = if (orientation == Configuration.ORIENTATION_LANDSCAPE) "land" else "port"
                val dpiTag = when (densityDpi) {
                    480 -> "xxhdpi"
                    320 -> "xhdpi"
                    else -> "${densityDpi}dpi"
                }
                return "w${widthDp}dp-h${heightDp}dp-$orient-$dpiTag"
            }
    }

    val activity: MainActivity
        get() = controller.get()

    /**
     * Forces a full Android measure + layout pass of [MainActivity.rootLayout] at the configured
     * [DeviceProfile] pixel dimensions and drains the main looper.
     */
    fun settleAndLayout() {
        shadowOf(Looper.getMainLooper()).idle()
        val root = activity.rootLayout
        val widthSpec = View.MeasureSpec.makeMeasureSpec(profile.widthPx, View.MeasureSpec.EXACTLY)
        val heightSpec = View.MeasureSpec.makeMeasureSpec(profile.heightPx, View.MeasureSpec.EXACTLY)
        root.measure(widthSpec, heightSpec)
        root.layout(0, 0, profile.widthPx, profile.heightPx)
        shadowOf(Looper.getMainLooper()).idle()
    }

    /**
     * Enters [rawInput] into the omnibox and submits via IME Go action (or Go button click).
     */
    fun enterUrlAndSubmit(rawInput: String, useImeGo: Boolean = false) {
        activity.urlInput.requestFocus()
        activity.urlInput.setText(rawInput)
        if (useImeGo) {
            activity.urlInput.onEditorAction(EditorInfo.IME_ACTION_GO)
        } else {
            activity.goReloadButton.performClick()
        }
        settleAndLayout()
    }

    /**
     * Taps the Go/Reload button without modifying the omnibox text (triggers reload when the
     * omnibox matches the active tab URL).
     */
    fun tapGoOrReload() {
        activity.goReloadButton.performClick()
        settleAndLayout()
    }

    /**
     * Taps the `+Tab` button in the bottom navigation bar.
     */
    fun openNewTab() {
        activity.newTabButton.performClick()
        settleAndLayout()
    }

    /**
     * Opens additional tabs until `bridge.tabCount() >= targetCount`.
     */
    fun openTabsUpTo(targetCount: Int) {
        while (bridge.tabCount() < targetCount) {
            openNewTab()
        }
    }

    /**
     * Taps the `Tabs (N)` button to open the [AlertDialog] tab switcher and returns the dialog.
     */
    fun openTabSwitcherDialog(): AlertDialog {
        activity.tabSwitcherButton.performClick()
        shadowOf(Looper.getMainLooper()).idle()
        val dialog = ShadowAlertDialog.getLatestAlertDialog()
        requireNotNull(dialog) { "Expected tab switcher AlertDialog to be shown" }
        return dialog
    }

    /**
     * Opens the tab switcher dialog and selects the item at [tabIndex] (0-based).
     */
    fun selectTabFromSwitcher(tabIndex: Int) {
        val dialog = openTabSwitcherDialog()
        val listView = dialog.listView
        requireNotNull(listView) { "Expected AlertDialog to contain tab ListView" }
        require(tabIndex in 0 until listView.count) {
            "tabIndex $tabIndex out of range 0 until ${listView.count}"
        }
        listView.performItemClick(
            listView.getChildAt(tabIndex),
            tabIndex,
            listView.adapter.getItemId(tabIndex)
        )
        settleAndLayout()
    }

    /**
     * Opens the tab switcher dialog and clicks the "Close Active Tab" neutral button.
     */
    fun closeActiveTabFromSwitcher() {
        val dialog = openTabSwitcherDialog()
        val neutralBtn = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
        requireNotNull(neutralBtn) { "Expected 'Close Active Tab' button in tab switcher dialog" }
        neutralBtn.performClick()
        settleAndLayout()
    }

    /**
     * Dispatches a real touch tap (`ACTION_DOWN` + `ACTION_UP`) through `rootLayout.dispatchTouchEvent`
     * at window coordinates corresponding to ([viewportXDp], [viewportYDp]) inside `viewportSurface`.
     *
     * Routing through `rootLayout` proves hit-testing lands on the rendered webpage viewport and is
     * NOT intercepted by phantom chrome overlays.
     */
    fun tapViewportDp(viewportXDp: Float, viewportYDp: Float): Boolean {
        settleAndLayout()
        val viewportRect = LayoutOverlapVerifier.boundsRelativeToRoot(
            activity.rootLayout,
            activity.viewportSurface
        )
        val density = profile.density
        val windowX = viewportRect.left + (viewportXDp * density)
        val windowY = viewportRect.top + (viewportYDp * density)
        val downTime = SystemClock.uptimeMillis()
        val down = MotionEvent.obtain(downTime, downTime, MotionEvent.ACTION_DOWN, windowX, windowY, 0)
        val up = MotionEvent.obtain(downTime, downTime + 40L, MotionEvent.ACTION_UP, windowX, windowY, 0)
        return try {
            val handledDown = activity.rootLayout.dispatchTouchEvent(down)
            val handledUp = activity.rootLayout.dispatchTouchEvent(up)
            settleAndLayout()
            handledDown && handledUp
        } finally {
            down.recycle()
            up.recycle()
        }
    }

    /**
     * Triggers a pinch-zoom step on [AccessibleViewportView] and settles the FFI + UI state.
     */
    fun pinchZoomViewport(scaleFactor: Float, focusXDp: Float = 120f, focusYDp: Float = 200f): Boolean {
        val applied = activity.viewportSurface.dispatchScaleForTesting(scaleFactor, focusXDp, focusYDp)
        settleAndLayout()
        return applied
    }

    /**
     * Switches the backend handoff mode and triggers a UI snapshot refresh on [MainActivity].
     */
    fun setBackendHandoffModeAndRefresh(modeCode: Int) {
        bridge.handoffModeCode = modeCode
        bridge.emergencyStopTriggered = false
        activity.triggerViewportRefreshForTesting()
        settleAndLayout()
    }

    /**
     * Taps the crimson `Stop AI` emergency stop button.
     */
    fun tapEmergencyStop() {
        activity.emergencyStopButton.performClick()
        settleAndLayout()
    }

    /**
     * Attempts to tap the `modeBadge` in the top bar (returns whether a click listener fired).
     */
    fun tapModeBadge(): Boolean {
        val clicked = activity.modeBadge.performClick()
        settleAndLayout()
        return clicked
    }

    /**
     * Runs [LayoutOverlapVerifier.audit] on the laid-out [MainActivity.rootLayout] and optionally
     * writes a PNG screenshot to [screenshotOutFile].
     */
    fun auditLayout(
        captureBitmap: Boolean = true,
        screenshotOutFile: File? = null,
        checkTextTruncation: Boolean = true
    ): LayoutOverlapVerifier.LayoutAuditReport {
        settleAndLayout()
        return LayoutOverlapVerifier.audit(
            rootView = activity.rootLayout,
            captureBitmap = captureBitmap,
            screenshotOutFile = screenshotOutFile,
            checkTextTruncation = checkTextTruncation
        )
    }

    override fun close() {
        try {
            controller.pause().stop().destroy()
            shadowOf(Looper.getMainLooper()).idle()
        } finally {
            MainActivity.testStartupUrlOverride = null
            MainActivity.testBridgeFactory = null
            MainActivity.testExecutorFactory = null
        }
    }

    /**
     * Direct synchronous [ExecutorService] so FFI tasks execute deterministically during Robolectric
     * tests without background-thread races or flaky timeouts.
     */
    private class DirectExecutorService : AbstractExecutorService() {
        @Volatile
        private var shutdown = false

        override fun shutdown() {
            shutdown = true
        }

        override fun shutdownNow(): MutableList<Runnable> {
            shutdown = true
            return mutableListOf()
        }

        override fun isShutdown(): Boolean = shutdown

        override fun isTerminated(): Boolean = shutdown

        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = shutdown

        override fun execute(command: Runnable) {
            if (!shutdown) {
                command.run()
            }
        }
    }

    companion object {
        fun launch(
            profile: DeviceProfile = DeviceProfile.PHONE_PORTRAIT,
            bridge: FakeBrowserBridge = FakeBrowserBridge(),
            startupUrlOverride: String? = null
        ): AndroidBrowserE2EHarness {
            RuntimeEnvironment.setQualifiers(profile.qualifier)
            val app = RuntimeEnvironment.getApplication()
            val dm = app.resources.displayMetrics
            dm.density = profile.density
            dm.scaledDensity = profile.density
            dm.densityDpi = profile.densityDpi
            dm.widthPixels = profile.widthPx
            dm.heightPixels = profile.heightPx
            app.resources.configuration.orientation = profile.orientation

            MainActivity.testStartupUrlOverride = startupUrlOverride
            MainActivity.testBridgeFactory = { bridge }
            MainActivity.testExecutorFactory = { DirectExecutorService() }

            val controller = Robolectric.buildActivity(MainActivity::class.java)
                .create()
                .start()
                .resume()
                .visible()

            val harness = AndroidBrowserE2EHarness(profile, bridge, controller)
            harness.settleAndLayout()
            return harness
        }
    }
}
