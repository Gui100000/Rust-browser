package dev.rustbrowser

import java.io.Closeable

/**
 * Internal abstraction over [BrowserFfiBridge] allowing JVM Robolectric and instrumented UI
 * harnesses to inject a deterministic [BrowserBridge] without loading ARM64 `.so` binaries.
 *
 * Production builds always construct [BrowserFfiBridge] directly with zero behavior change.
 */
internal interface BrowserBridge : Closeable {
    val isInitialized: Boolean

    fun create(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        executionMode: Int = BrowserFfiBridge.MODE_GUI
    ): Boolean

    fun createWithProfile(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        profileDirPath: String?,
        executionMode: Int = BrowserFfiBridge.MODE_GUI
    ): Boolean

    fun destroy(): Int

    fun enableExperimentalTls(explicitNonProductionOptIn: Boolean = true): Int

    fun hotSwapMode(executionMode: Int): Int

    fun setAdblockEnabled(enabled: Boolean): Int

    fun updateViewportGeometryJson(
        width: Int,
        height: Int,
        devicePixelRatio: Float,
        safeTop: Int,
        safeRight: Int,
        safeBottom: Int,
        safeLeft: Int,
        orientation: Int
    ): String?

    fun openTab(url: String): Long

    fun navigateTab(tabId: Long, url: String): Int

    fun switchTab(tabId: Long): Int

    fun closeTab(tabId: Long): Int

    fun tabCount(): Long

    fun activeTabJson(): String?

    fun submitOmniboxUrl(rawUrl: String): Int

    fun goBack(): Int

    fun goForward(): Int

    fun reloadActiveTab(): Int

    fun dispatchTouchTap(x: Float, y: Float, fingerId: Int = 0): String?

    fun dispatchTouchSwipe(direction: Int, distancePx: Float): String?

    fun dismissOverlay(): String?

    fun handoffMode(): Int

    fun handoffStateJson(): String?

    fun emergencyStop(): Int

    fun accessibilitySnapshotJson(): String?

    fun dispatchAccessibilityAction(
        targetNodeId: Long,
        action: Int,
        value: String? = null
    ): String?

    fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int

    fun statusSummaryJson(): String?

    fun uiSnapshotJson(
        includeTabs: Boolean = false,
        includeA11y: Boolean = false,
        lastA11yRevision: Long = 0L
    ): String?

    fun renderViewportRgba(width: Int, height: Int): BrowserFfiBridge.ViewportRgbaFrame?

    fun scrollViewport(deltaY: Float, deltaX: Float = 0f): Int

    fun setViewportZoom(zoomFactor: Float): Float?
}
