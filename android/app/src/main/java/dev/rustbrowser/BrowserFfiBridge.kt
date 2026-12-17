package dev.rustbrowser

import java.io.Closeable

/**
 * Kotlin JNI bridge to `libbrowser_app_ffi.so` via `libbrowser_jni.so`.
 *
 * All constants mirror `crates/browser-app-ffi/include/browser_app_ffi.h`.
 */
class BrowserFfiBridge : Closeable {

    data class ViewportRgbaFrame(
        val width: Int,
        val height: Int,
        val rgbaBytes: ByteArray
    )

    private val ffiLock = Any()

    @Volatile
    private var nativeHandle: Long = 0L

    val isInitialized: Boolean
        get() = nativeHandle != 0L

    fun create(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        executionMode: Int = MODE_GUI
    ): Boolean = synchronized(ffiLock) {
        if (nativeHandle != 0L) {
            return true
        }
        val safeW = viewportWidth.coerceAtLeast(1)
        val safeH = viewportHeight.coerceAtLeast(1)
        val safeScale = if (scaleFactor.isFinite() && scaleFactor > 0f) scaleFactor else 1.0f
        nativeHandle = nativeCreate(HOST_ANDROID, executionMode, safeW, safeH, safeScale)
        nativeHandle != 0L
    }

    fun destroy(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) {
            return FFI_OK
        }
        nativeHandle = 0L
        nativeDestroy(handle)
    }

    override fun close() {
        destroy()
    }

    fun hotSwapMode(executionMode: Int): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeHotSwapMode(handle, executionMode)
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
    ): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(
            nativeUpdateViewportGeometryJson(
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
        )
    }

    /**
     * Opens a new tab for [url]. Returns a positive tab ID on success, or a negative FFI error code.
     */
    fun openTab(url: String): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER.toLong()
        nativeOpenTab(handle, url.toByteArray(Charsets.UTF_8))
    }

    fun navigateTab(tabId: Long, url: String): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeNavigateTab(handle, tabId, url.toByteArray(Charsets.UTF_8))
    }

    fun switchTab(tabId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeSwitchTab(handle, tabId)
    }

    fun closeTab(tabId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeCloseTab(handle, tabId)
    }

    fun tabCount(): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return 0L
        nativeTabCount(handle)
    }

    fun activeTabJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeActiveTabJson(handle))
    }

    fun submitOmniboxUrl(rawUrl: String): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeSubmitOmniboxUrl(handle, rawUrl.toByteArray(Charsets.UTF_8))
    }

    fun goBack(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeGoBack(handle)
    }

    fun goForward(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeGoForward(handle)
    }

    fun reloadActiveTab(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeReloadActiveTab(handle)
    }

    fun dispatchTouchTap(x: Float, y: Float, fingerId: Int = 0): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeDispatchTouchTap(handle, x, y, fingerId))
    }

    fun dispatchTouchSwipe(direction: Int, distancePx: Float): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeDispatchTouchSwipe(handle, direction, distancePx))
    }

    fun dismissOverlay(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeDismissOverlay(handle))
    }

    fun handoffMode(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -1
        nativeHandoffMode(handle)
    }

    fun handoffStateJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeHandoffStateJson(handle))
    }

    fun emergencyStop(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeEmergencyStop(handle)
    }

    fun accessibilitySnapshotJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeAccessibilitySnapshotJson(handle))
    }

    fun dispatchAccessibilityAction(
        targetNodeId: Long,
        action: Int,
        value: String? = null
    ): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || targetNodeId < 0L) return null
        decodeUtf8(
            nativeDispatchAccessibilityAction(
                handle,
                targetNodeId,
                action,
                value?.toByteArray(Charsets.UTF_8)
            )
        )
    }

    fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int =
        synchronized(ffiLock) {
            val handle = nativeHandle
            if (handle == 0L) return FFI_ERR_NULL_POINTER
            nativeSetMediaPreferences(handle, colorScheme, contrast, reducedMotion)
        }

    fun statusSummaryJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeStatusSummaryJson(handle))
    }

    fun uiSnapshotJson(
        includeTabs: Boolean = false,
        includeA11y: Boolean = false,
        lastA11yRevision: Long = 0L
    ): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || lastA11yRevision < 0L) return null
        decodeUtf8(nativeUiSnapshotJson(handle, includeTabs, includeA11y, lastA11yRevision))
    }

    fun renderViewportRgba(width: Int, height: Int): ViewportRgbaFrame? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || width <= 0 || height <= 0) return null
        val dims = IntArray(2)
        val bytes = nativeRenderViewportRgba(handle, width, height, dims) ?: return null
        val outW = dims[0]
        val outH = dims[1]
        if (outW <= 0 || outH <= 0) return null
        val expectedBytes = outW.toLong() * outH.toLong() * 4L
        if (expectedBytes <= 0L || bytes.size.toLong() < expectedBytes) return null
        ViewportRgbaFrame(outW, outH, bytes)
    }

    fun scrollViewport(deltaY: Float, deltaX: Float = 0f): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        if (!deltaX.isFinite() || !deltaY.isFinite()) return FFI_ERR_INVALID_ARGUMENT
        nativeScrollViewport(handle, deltaX, deltaY)
    }

    /**
     * Updates the active tab's viewport zoom factor (clamped to `[0.5, 4.0]` in Rust).
     * Returns the applied clamped zoom factor on success, or `null` if uninitialized/invalid.
     */
    fun setViewportZoom(zoomFactor: Float): Float? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        if (!zoomFactor.isFinite() || zoomFactor <= 0f) return null
        val applied = nativeSetViewportZoom(handle, zoomFactor)
        if (applied.isFinite() && applied > 0f) applied else null
    }

    private fun decodeUtf8(bytes: ByteArray?): String? =
        bytes?.let { String(it, Charsets.UTF_8) }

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
    ): ByteArray?

    private external fun nativeOpenTab(handle: Long, url: ByteArray): Long
    private external fun nativeNavigateTab(handle: Long, tabId: Long, url: ByteArray): Int
    private external fun nativeSwitchTab(handle: Long, tabId: Long): Int
    private external fun nativeCloseTab(handle: Long, tabId: Long): Int
    private external fun nativeTabCount(handle: Long): Long
    private external fun nativeActiveTabJson(handle: Long): ByteArray?
    private external fun nativeSubmitOmniboxUrl(handle: Long, rawUrl: ByteArray): Int
    private external fun nativeGoBack(handle: Long): Int
    private external fun nativeGoForward(handle: Long): Int
    private external fun nativeReloadActiveTab(handle: Long): Int
    private external fun nativeDispatchTouchTap(handle: Long, x: Float, y: Float, fingerId: Int): ByteArray?
    private external fun nativeDispatchTouchSwipe(handle: Long, direction: Int, distancePx: Float): ByteArray?
    private external fun nativeDismissOverlay(handle: Long): ByteArray?
    private external fun nativeHandoffMode(handle: Long): Int
    private external fun nativeHandoffStateJson(handle: Long): ByteArray?
    private external fun nativeEmergencyStop(handle: Long): Int
    private external fun nativeAccessibilitySnapshotJson(handle: Long): ByteArray?
    private external fun nativeDispatchAccessibilityAction(
        handle: Long,
        targetNodeId: Long,
        action: Int,
        value: ByteArray?
    ): ByteArray?
    private external fun nativeSetMediaPreferences(
        handle: Long,
        colorScheme: Int,
        contrast: Int,
        reducedMotion: Int
    ): Int

    private external fun nativeStatusSummaryJson(handle: Long): ByteArray?
    private external fun nativeUiSnapshotJson(
        handle: Long,
        includeTabs: Boolean,
        includeA11y: Boolean,
        lastA11yRevision: Long
    ): ByteArray?
    private external fun nativeRenderViewportRgba(
        handle: Long,
        width: Int,
        height: Int,
        outDimensions: IntArray
    ): ByteArray?

    private external fun nativeScrollViewport(
        handle: Long,
        deltaX: Float,
        deltaY: Float
    ): Int

    private external fun nativeSetViewportZoom(
        handle: Long,
        zoomFactor: Float
    ): Float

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
        const val FFI_ERR_NAVIGATION_FAILED = 8
        const val FFI_ERR_PANIC = 255

        /**
         * Returns the raw developer enum identifier for debug logging only.
         * Never display this value directly in user-facing UI; use [userFacingMessage] instead.
         */
        fun statusName(code: Int): String = when (code) {
            FFI_OK -> "OK"
            FFI_ERR_NULL_POINTER -> "ERR_NULL_POINTER"
            FFI_ERR_INVALID_ARGUMENT -> "ERR_INVALID_ARGUMENT"
            FFI_ERR_INVALID_UTF8 -> "ERR_INVALID_UTF8"
            FFI_ERR_NAVIGATION_BLOCKED -> "ERR_NAVIGATION_BLOCKED"
            FFI_ERR_TAB_NOT_FOUND -> "ERR_TAB_NOT_FOUND"
            FFI_ERR_SERIALIZATION -> "ERR_SERIALIZATION"
            FFI_ERR_INTERNAL -> "ERR_INTERNAL"
            FFI_ERR_NAVIGATION_FAILED -> "ERR_NAVIGATION_FAILED"
            FFI_ERR_PANIC -> "ERR_PANIC"
            else -> "ERR_UNKNOWN($code)"
        }

        /**
         * Returns a plain-language, user-facing message for an FFI status code.
         */
        fun userFacingMessage(code: Int): String = formatFfiStatusMessage(code)
    }
}
