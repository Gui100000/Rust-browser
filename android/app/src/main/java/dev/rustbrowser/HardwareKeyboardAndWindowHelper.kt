package dev.rustbrowser

import android.app.Activity
import android.os.Build
import android.view.KeyEvent
import android.view.View
import android.widget.EditText
import kotlin.math.roundToInt

/**
 * Hardware keyboard browser shortcuts supported by [MainActivity] on tablets with keyboard covers,
 * foldables, Chromebooks, and Android desktop windowing sessions.
 */
internal enum class HardwareBrowserShortcut {
    FOCUS_ADDRESS_BAR,
    OPEN_NEW_TAB,
    CLOSE_ACTIVE_TAB,
    RELOAD_ACTIVE_TAB,
    NAVIGATE_BACK,
    NAVIGATE_FORWARD,
    FIND_IN_PAGE,
    EMERGENCY_STOP
}

/**
 * Resolves a hardware keyboard [KeyEvent] to a [HardwareBrowserShortcut], or `null` if the key
 * combination should remain unhandled by global browser shortcuts (for example normal typing,
 * cursor movement, backspace/delete, or clipboard shortcuts `Ctrl+A`/`C`/`V`/`X` inside an
 * [EditText]).
 */
internal fun resolveHardwareBrowserShortcut(
    keyCode: Int,
    event: KeyEvent
): HardwareBrowserShortcut? {
    val ctrl = event.isCtrlPressed
    val alt = event.isAltPressed
    val shift = event.isShiftPressed
    val meta = event.isMetaPressed

    if (meta) return null

    if (ctrl && shift && !alt && keyCode == KeyEvent.KEYCODE_ESCAPE) {
        return HardwareBrowserShortcut.EMERGENCY_STOP
    }

    if (ctrl && !alt && !shift) {
        return when (keyCode) {
            KeyEvent.KEYCODE_L -> HardwareBrowserShortcut.FOCUS_ADDRESS_BAR
            KeyEvent.KEYCODE_T -> HardwareBrowserShortcut.OPEN_NEW_TAB
            KeyEvent.KEYCODE_W -> HardwareBrowserShortcut.CLOSE_ACTIVE_TAB
            KeyEvent.KEYCODE_R -> HardwareBrowserShortcut.RELOAD_ACTIVE_TAB
            KeyEvent.KEYCODE_F -> HardwareBrowserShortcut.FIND_IN_PAGE
            else -> null
        }
    }

    if (!ctrl && !alt && keyCode == KeyEvent.KEYCODE_F5) {
        return HardwareBrowserShortcut.RELOAD_ACTIVE_TAB
    }

    if (alt && !ctrl && !shift) {
        return when (keyCode) {
            KeyEvent.KEYCODE_DPAD_LEFT -> HardwareBrowserShortcut.NAVIGATE_BACK
            KeyEvent.KEYCODE_DPAD_RIGHT -> HardwareBrowserShortcut.NAVIGATE_FORWARD
            else -> null
        }
    }

    return null
}

/**
 * Returns `true` when [focusedView] is a text-editing view (such as [MainActivity.urlInput])
 * where normal character input, backspace, cursor navigation, and clipboard shortcuts must remain
 * handled by the editor.
 */
internal fun isEditableFocusView(focusedView: View?): Boolean =
    focusedView is EditText || focusedView?.onCheckIsTextEditor() == true

/**
 * Active window dimensions in physical pixels.
 */
internal data class WindowPixelBounds(
    val widthPx: Int,
    val heightPx: Int
)

/**
 * Resolves the active window bounds in physical pixels for multi-window, split-screen, foldable,
 * and freeform desktop sessions:
 * - On API 30+ (Android 11+), reads `windowManager.currentWindowMetrics.bounds`.
 * - On API 26–29 (or if `WindowMetrics` bounds are unavailable/empty), falls back to [rootLayout]
 *   measured bounds when laid out, and finally to `resources.displayMetrics`.
 */
internal fun resolveWindowBoundsPx(
    activity: Activity,
    rootLayout: View?
): WindowPixelBounds {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val bounds = try {
            activity.windowManager?.currentWindowMetrics?.bounds
        } catch (_: Throwable) {
            null
        }
        if (bounds != null && bounds.width() > 0 && bounds.height() > 0) {
            return WindowPixelBounds(bounds.width(), bounds.height())
        }
    }
    if (rootLayout != null && rootLayout.width > 0 && rootLayout.height > 0) {
        return WindowPixelBounds(rootLayout.width, rootLayout.height)
    }
    val metrics = activity.resources.displayMetrics
    return WindowPixelBounds(
        widthPx = metrics.widthPixels.coerceAtLeast(1),
        heightPx = metrics.heightPixels.coerceAtLeast(1)
    )
}

/**
 * Converts physical pixel bounds into logical density-independent pixel (dp) dimensions.
 */
internal fun computeLogicalWindowSizeDp(
    widthPx: Int,
    heightPx: Int,
    density: Float,
    minWidthDp: Int = 1,
    minHeightDp: Int = 1
): Pair<Int, Int> {
    val safeDensity = if (density.isFinite() && density >= 1f) density else 1f
    val logicalW = (widthPx / safeDensity).roundToInt().coerceAtLeast(minWidthDp)
    val logicalH = (heightPx / safeDensity).roundToInt().coerceAtLeast(minHeightDp)
    return logicalW to logicalH
}
