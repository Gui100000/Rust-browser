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

    fun dispatchViewportTextInput(text: String, backspaceCount: Int = 0): String? = null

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

    fun setFontScale(fontScale: Float): Int

    fun statusSummaryJson(): String?

    fun uiSnapshotJson(
        includeTabs: Boolean = false,
        includeA11y: Boolean = false,
        lastA11yRevision: Long = 0L
    ): String?

    fun renderViewportRgba(width: Int, height: Int): BrowserFfiBridge.ViewportRgbaFrame?

    fun scrollViewport(deltaY: Float, deltaX: Float = 0f): BrowserFfiBridge.ViewportScrollResult

    fun setViewportZoom(zoomFactor: Float): Float?

    // Pre-Authorization
    fun pendingPreAuthJson(): String?

    fun submitPreAuthDecisionWithMessage(
        origin: String,
        actionKind: String,
        decision: Int,
        allowTimesCount: Int = 1,
        maxRiskLevel: Int = BrowserFfiBridge.RISK_HIGH,
        rationale: String = "Human pre-authorization decision",
        humanMessage: String? = null
    ): String?

    fun listPreAuthGrantsJson(): String?

    fun revokePreAuthGrant(grantId: String): Int

    // Live AI Inspector & Rollback
    fun aiInspectorSnapshotJson(): String?

    fun aiInspectorPause(reason: String): String?

    fun aiInspectorResume(): String?

    fun aiInspectorInjectDirective(directive: String): String?

    fun rollbackAgentSteps(steps: Int, reason: String): String?

    fun restoreCheckpoint(checkpointId: Long, reason: String): String?

    // Segmented Action Log
    fun actionLogQueryJson(segmentFilter: Int = BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL, search: String? = null): String?

    fun actionLogDeleteIds(ids: LongArray): Long

    fun actionLogClearAll(): Long

    fun actionLogExport(
        format: Int = BrowserFfiBridge.ACTION_LOG_FORMAT_JSON,
        segmentFilter: Int = BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL
    ): String?

    fun actionLogImport(
        format: Int,
        importMode: Int,
        payload: String
    ): String?

    // Browsing Drawers (Bookmarks, History, Downloads)
    fun browsingDrawersJson(search: String? = null): String?

    fun toggleBookmark(folder: String? = null): String?

    fun removeBookmark(bookmarkId: Long): Int

    fun removeHistoryEntry(historyId: Long): Int

    fun clearHistory(): Long

    fun cancelDownload(downloadId: Long): String?

    fun removeDownload(downloadId: Long): Int

    // In-App Signed Updater
    fun checkUpdateJson(
        channel: Int = BrowserFfiBridge.UPDATE_CHANNEL_STABLE,
        currentVersion: String
    ): BrowserFfiBridge.UpdaterFfiResult =
        BrowserFfiBridge.UpdaterFfiResult(BrowserFfiBridge.FFI_ERR_UNSUPPORTED, null)

    fun downloadVerifiedUpdateApk(
        artifactUrl: String,
        expectedSha256: String,
        expectedSizeBytes: Long,
        destPath: String
    ): BrowserFfiBridge.UpdaterFfiResult =
        BrowserFfiBridge.UpdaterFfiResult(BrowserFfiBridge.FFI_ERR_UNSUPPORTED, null)

    // Find-in-Page
    fun findInPageJson(query: String, caseSensitive: Boolean = false): String? = null

    fun findInPageStepJson(forward: Boolean): String? = null

    fun findInPageClose(): Int = BrowserFfiBridge.FFI_OK
}
