package dev.rustbrowser

import java.io.Closeable

/**
 * Kotlin JNI bridge to `libbrowser_app_ffi.so` via `libbrowser_jni.so`.
 *
 * All constants mirror `crates/browser-app-ffi/include/browser_app_ffi.h`.
 */
class BrowserFfiBridge : Closeable {

    private var nativeHandle: Long = 0L

    val isInitialized: Boolean
        get() = nativeHandle != 0L

    fun create(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        executionMode: Int = MODE_GUI
    ): Boolean {
        if (nativeHandle != 0L) {
            return true
        }
        val safeW = viewportWidth.coerceAtLeast(1)
        val safeH = viewportHeight.coerceAtLeast(1)
        val safeScale = if (scaleFactor.isFinite() && scaleFactor > 0f) scaleFactor else 1.0f
        nativeHandle = nativeCreate(HOST_ANDROID, executionMode, safeW, safeH, safeScale)
        return nativeHandle != 0L
    }

    fun destroy(): Int {
        val handle = nativeHandle
        if (handle == 0L) {
            return FFI_OK
        }
        nativeHandle = 0L
        return nativeDestroy(handle)
    }

    override fun close() {
        destroy()
    }

    fun hotSwapMode(executionMode: Int): Int {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        return nativeHotSwapMode(handle, executionMode)
    }

    fun updateViewportGeometryJson(
        width: Int,
        height: Int,
        devicePixelRatio: Float,
        safeTop: Int,
        safeRight: Int,
        safeBottom: Int,
        safeLeft: Int,
        orientation: Int
    ): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeUpdateViewportGeometryJson(
            handle,
            width.coerceAtLeast(1),
            height.coerceAtLeast(1),
            if (devicePixelRatio.isFinite() && devicePixelRatio > 0f) devicePixelRatio else 1.0f,
            safeTop.coerceAtLeast(0),
            safeRight.coerceAtLeast(0),
            safeBottom.coerceAtLeast(0),
            safeLeft.coerceAtLeast(0),
            orientation
        )
    }

    /**
     * Opens a new tab for [url]. Returns a positive tab ID on success, or a negative FFI error code.
     */
    fun openTab(url: String): Long {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER.toLong()
        return nativeOpenTab(handle, url)
    }

    fun navigateTab(tabId: Long, url: String): Int {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        return nativeNavigateTab(handle, tabId, url)
    }

    fun switchTab(tabId: Long): Int {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        return nativeSwitchTab(handle, tabId)
    }

    fun closeTab(tabId: Long): Int {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        return nativeCloseTab(handle, tabId)
    }

    fun tabCount(): Long {
        val handle = nativeHandle
        if (handle == 0L) return 0L
        return nativeTabCount(handle)
    }

    fun activeTabJson(): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeActiveTabJson(handle)
    }

    fun dispatchTouchTap(x: Float, y: Float, fingerId: Int = 0): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeDispatchTouchTap(handle, x, y, fingerId)
    }

    fun dispatchTouchSwipe(direction: Int, distancePx: Float): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeDispatchTouchSwipe(handle, direction, distancePx)
    }

    fun dismissOverlay(): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeDismissOverlay(handle)
    }

    fun handoffMode(): Int {
        val handle = nativeHandle
        if (handle == 0L) return -1
        return nativeHandoffMode(handle)
    }

    fun handoffStateJson(): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeHandoffStateJson(handle)
    }

    fun emergencyStop(): Int {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        return nativeEmergencyStop(handle)
    }

    fun accessibilitySnapshotJson(): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeAccessibilitySnapshotJson(handle)
    }

    fun dispatchAccessibilityAction(
        targetNodeId: Long,
        action: Int,
        value: String? = null
    ): String? {
        val handle = nativeHandle
        if (handle == 0L || targetNodeId < 0L) return null
        return nativeDispatchAccessibilityAction(handle, targetNodeId, action, value)
    }

    fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        return nativeSetMediaPreferences(handle, colorScheme, contrast, reducedMotion)
    }

    fun statusSummaryJson(): String? {
        val handle = nativeHandle
        if (handle == 0L) return null
        return nativeStatusSummaryJson(handle)
    }

    private external fun nativeCreate(
        hostTarget: Int,
        executionMode: Int,
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float
    ): Long

    private external fun nativeDestroy(handle: Long): Int
    private external fun nativeHotSwapMode(handle: Long, executionMode: Int): Int
    private external fun nativeUpdateViewportGeometryJson(
        handle: Long,
        width: Int,
        height: Int,
        devicePixelRatio: Float,
        safeTop: Int,
        safeRight: Int,
        safeBottom: Int,
        safeLeft: Int,
        orientation: Int
    ): String?

    private external fun nativeOpenTab(handle: Long, url: String): Long
    private external fun nativeNavigateTab(handle: Long, tabId: Long, url: String): Int
    private external fun nativeSwitchTab(handle: Long, tabId: Long): Int
    private external fun nativeCloseTab(handle: Long, tabId: Long): Int
    private external fun nativeTabCount(handle: Long): Long
    private external fun nativeActiveTabJson(handle: Long): String?
    private external fun nativeDispatchTouchTap(handle: Long, x: Float, y: Float, fingerId: Int): String?
    private external fun nativeDispatchTouchSwipe(handle: Long, direction: Int, distancePx: Float): String?
    private external fun nativeDismissOverlay(handle: Long): String?
    private external fun nativeHandoffMode(handle: Long): Int
    private external fun nativeHandoffStateJson(handle: Long): String?
    private external fun nativeEmergencyStop(handle: Long): Int
    private external fun nativeAccessibilitySnapshotJson(handle: Long): String?
    private external fun nativeDispatchAccessibilityAction(
        handle: Long,
        targetNodeId: Long,
        action: Int,
        value: String?
    ): String?
    private external fun nativeSetMediaPreferences(
        handle: Long,
        colorScheme: Int,
        contrast: Int,
        reducedMotion: Int
    ): Int

    private external fun nativeStatusSummaryJson(handle: Long): String?

    companion object {
        init {
            // Load the Rust C-ABI shared library before the JNI shim so Android's dynamic
            // linker always resolves libbrowser_app_ffi.so from lib/arm64-v8a/.
            System.loadLibrary("browser_app_ffi")
            System.loadLibrary("browser_jni")
        }

        const val HOST_DESKTOP = 0
        const val HOST_ANDROID = 1
        const val HOST_IOS = 2

        const val MODE_HEADLESS = 0
        const val MODE_GUI = 1

        const val ORIENTATION_PORTRAIT = 0
        const val ORIENTATION_LANDSCAPE = 1

        const val SWIPE_LEFT = 0
        const val SWIPE_RIGHT = 1
        const val SWIPE_UP = 2
        const val SWIPE_DOWN = 3

        const val HANDOFF_HUMAN = 0
        const val HANDOFF_AI_AGENT = 1
        const val HANDOFF_COLLABORATIVE = 2
        const val HANDOFF_WAITING_FOR_HUMAN = 3

        const val COLOR_SCHEME_NO_PREFERENCE = 0
        const val COLOR_SCHEME_LIGHT = 1
        const val COLOR_SCHEME_DARK = 2

        const val CONTRAST_NO_PREFERENCE = 0
        const val CONTRAST_MORE = 1
        const val CONTRAST_LESS = 2

        const val REDUCED_MOTION_NO_PREFERENCE = 0
        const val REDUCED_MOTION_REDUCE = 1

        const val A11Y_ACTION_FOCUS = 0
        const val A11Y_ACTION_CLICK = 1
        const val A11Y_ACTION_SCROLL_INTO_VIEW = 2
        const val A11Y_ACTION_SET_VALUE = 3
        const val A11Y_ACTION_EXPAND = 4
        const val A11Y_ACTION_COLLAPSE = 5

        const val FFI_OK = 0
        const val FFI_ERR_NULL_POINTER = 1
        const val FFI_ERR_INVALID_ARGUMENT = 2
        const val FFI_ERR_INVALID_UTF8 = 3
        const val FFI_ERR_NAVIGATION_BLOCKED = 4
        const val FFI_ERR_TAB_NOT_FOUND = 5
        const val FFI_ERR_SERIALIZATION = 6
        const val FFI_ERR_INTERNAL = 7
        const val FFI_ERR_PANIC = 255

        fun statusName(code: Int): String = when (code) {
            FFI_OK -> "OK"
            FFI_ERR_NULL_POINTER -> "ERR_NULL_POINTER"
            FFI_ERR_INVALID_ARGUMENT -> "ERR_INVALID_ARGUMENT"
            FFI_ERR_INVALID_UTF8 -> "ERR_INVALID_UTF8"
            FFI_ERR_NAVIGATION_BLOCKED -> "ERR_NAVIGATION_BLOCKED"
            FFI_ERR_TAB_NOT_FOUND -> "ERR_TAB_NOT_FOUND"
            FFI_ERR_SERIALIZATION -> "ERR_SERIALIZATION"
            FFI_ERR_INTERNAL -> "ERR_INTERNAL"
            FFI_ERR_PANIC -> "ERR_PANIC"
            else -> "ERR_UNKNOWN($code)"
        }
    }
}
