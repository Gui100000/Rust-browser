package dev.rustbrowser

import java.io.Closeable

/**
 * Kotlin JNI bridge to `libbrowser_app_ffi.so` via `libbrowser_jni.so`.
 *
 * All constants mirror `crates/browser-app-ffi/include/browser_app_ffi.h`.
 */
class BrowserFfiBridge : BrowserBridge {

    data class ViewportRgbaFrame(
        val width: Int,
        val height: Int,
        val rgbaBytes: ByteArray
    )

    data class ViewportScrollResult(
        val status: Int,
        val scrollX: Float,
        val scrollY: Float
    )

    data class UpdaterFfiResult(
        val status: Int,
        val json: String?
    )

    private val ffiLock = Any()

    @Volatile
    private var nativeHandle: Long = 0L

    override val isInitialized: Boolean
        get() = nativeHandle != 0L

    override fun create(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        executionMode: Int
    ): Boolean = synchronized(ffiLock) {
        NativeLibraries.ensureLoaded()
        if (nativeHandle != 0L) {
            return true
        }
        val safeW = viewportWidth.coerceAtLeast(1)
        val safeH = viewportHeight.coerceAtLeast(1)
        val safeScale = if (scaleFactor.isFinite() && scaleFactor > 0f) scaleFactor else 1.0f
        nativeHandle = nativeCreate(HOST_ANDROID, executionMode, safeW, safeH, safeScale)
        nativeHandle != 0L
    }

    override fun createWithProfile(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        profileDirPath: String?,
        executionMode: Int
    ): Boolean = synchronized(ffiLock) {
        NativeLibraries.ensureLoaded()
        if (nativeHandle != 0L) {
            return true
        }
        val safeW = viewportWidth.coerceAtLeast(1)
        val safeH = viewportHeight.coerceAtLeast(1)
        val safeScale = if (scaleFactor.isFinite() && scaleFactor > 0f) scaleFactor else 1.0f
        val profileBytes = profileDirPath?.toByteArray(Charsets.UTF_8)
        nativeHandle = nativeCreateWithProfile(
            HOST_ANDROID,
            executionMode,
            safeW,
            safeH,
            safeScale,
            profileBytes
        )
        nativeHandle != 0L
    }

    override fun destroy(): Int = synchronized(ffiLock) {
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

    override fun enableExperimentalTls(explicitNonProductionOptIn: Boolean): Int =
        synchronized(ffiLock) {
            val handle = nativeHandle
            if (handle == 0L) return FFI_ERR_NULL_POINTER
            nativeEnableExperimentalTls(handle, explicitNonProductionOptIn)
        }

    override fun hotSwapMode(executionMode: Int): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeHotSwapMode(handle, executionMode)
    }

    override fun setAdblockEnabled(enabled: Boolean): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeSetAdblockEnabled(handle, enabled)
    }

    override fun updateViewportGeometryJson(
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
    override fun openTab(url: String): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER.toLong()
        nativeOpenTab(handle, url.toByteArray(Charsets.UTF_8))
    }

    override fun navigateTab(tabId: Long, url: String): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeNavigateTab(handle, tabId, url.toByteArray(Charsets.UTF_8))
    }

    override fun switchTab(tabId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeSwitchTab(handle, tabId)
    }

    override fun closeTab(tabId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeCloseTab(handle, tabId)
    }

    override fun tabCount(): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return 0L
        nativeTabCount(handle)
    }

    override fun activeTabJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeActiveTabJson(handle))
    }

    override fun submitOmniboxUrl(rawUrl: String): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeSubmitOmniboxUrl(handle, rawUrl.toByteArray(Charsets.UTF_8))
    }

    override fun goBack(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeGoBack(handle)
    }

    override fun goForward(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeGoForward(handle)
    }

    override fun reloadActiveTab(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeReloadActiveTab(handle)
    }

    override fun dispatchTouchTap(x: Float, y: Float, fingerId: Int): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeDispatchTouchTap(handle, x, y, fingerId))
    }

    override fun dispatchViewportTextInput(text: String, backspaceCount: Int): String? =
        synchronized(ffiLock) {
            val handle = nativeHandle
            if (handle == 0L || backspaceCount < 0) return null
            val bytes = if (text.isEmpty()) null else text.toByteArray(Charsets.UTF_8)
            decodeUtf8(nativeDispatchViewportTextInput(handle, bytes, backspaceCount))
        }

    override fun dispatchTouchSwipe(direction: Int, distancePx: Float): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeDispatchTouchSwipe(handle, direction, distancePx))
    }

    override fun dismissOverlay(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeDismissOverlay(handle))
    }

    override fun handoffMode(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -1
        nativeHandoffMode(handle)
    }

    override fun handoffStateJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeHandoffStateJson(handle))
    }

    override fun emergencyStop(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeEmergencyStop(handle)
    }

    override fun accessibilitySnapshotJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeAccessibilitySnapshotJson(handle))
    }

    override fun dispatchAccessibilityAction(
        targetNodeId: Long,
        action: Int,
        value: String?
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

    override fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int =
        synchronized(ffiLock) {
            val handle = nativeHandle
            if (handle == 0L) return FFI_ERR_NULL_POINTER
            nativeSetMediaPreferences(handle, colorScheme, contrast, reducedMotion)
        }

    override fun setFontScale(fontScale: Float): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        if (!fontScale.isFinite() || fontScale <= 0f) return FFI_ERR_INVALID_ARGUMENT
        nativeSetFontScale(handle, fontScale)
    }

    override fun statusSummaryJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeStatusSummaryJson(handle))
    }

    override fun uiSnapshotJson(
        includeTabs: Boolean,
        includeA11y: Boolean,
        lastA11yRevision: Long
    ): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || lastA11yRevision < 0L) return null
        decodeUtf8(nativeUiSnapshotJson(handle, includeTabs, includeA11y, lastA11yRevision))
    }

    override fun renderViewportRgba(width: Int, height: Int): ViewportRgbaFrame? = synchronized(ffiLock) {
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

    override fun scrollViewport(deltaY: Float, deltaX: Float): ViewportScrollResult = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return ViewportScrollResult(FFI_ERR_NULL_POINTER, 0f, 0f)
        if (!deltaX.isFinite() || !deltaY.isFinite()) {
            return ViewportScrollResult(FFI_ERR_INVALID_ARGUMENT, 0f, 0f)
        }
        val offsets = FloatArray(2)
        val status = nativeScrollViewport(handle, deltaX, deltaY, offsets)
        val clampedX = if (offsets[0].isFinite() && offsets[0] >= 0f) offsets[0] else 0f
        val clampedY = if (offsets[1].isFinite() && offsets[1] >= 0f) offsets[1] else 0f
        ViewportScrollResult(status, clampedX, clampedY)
    }

    /**
     * Updates the active tab's viewport zoom factor (clamped to `[0.5, 4.0]` in Rust).
     * Returns the applied clamped zoom factor on success, or `null` if uninitialized/invalid.
     */
    override fun setViewportZoom(zoomFactor: Float): Float? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        if (!zoomFactor.isFinite() || zoomFactor <= 0f) return null
        val applied = nativeSetViewportZoom(handle, zoomFactor)
        if (applied.isFinite() && applied > 0f) applied else null
    }

    override fun pendingPreAuthJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativePendingPreAuthJson(handle))
    }

    override fun submitPreAuthDecisionWithMessage(
        origin: String,
        actionKind: String,
        decision: Int,
        allowTimesCount: Int,
        maxRiskLevel: Int,
        rationale: String,
        humanMessage: String?
    ): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || rationale.isBlank()) return null
        decodeUtf8(
            nativeSubmitPreAuthDecisionWithMessage(
                handle,
                origin.toByteArray(Charsets.UTF_8),
                actionKind.toByteArray(Charsets.UTF_8),
                decision,
                allowTimesCount,
                maxRiskLevel,
                rationale.toByteArray(Charsets.UTF_8),
                humanMessage?.toByteArray(Charsets.UTF_8)
            )
        )
    }

    override fun listPreAuthGrantsJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeListPreAuthGrantsJson(handle))
    }

    override fun revokePreAuthGrant(grantId: String): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER
        nativeRevokePreAuthGrant(handle, grantId.toByteArray(Charsets.UTF_8))
    }

    override fun aiInspectorSnapshotJson(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeAiInspectorSnapshotJson(handle))
    }

    override fun aiInspectorPause(reason: String): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || reason.isBlank()) return null
        decodeUtf8(nativeAiInspectorPause(handle, reason.toByteArray(Charsets.UTF_8)))
    }

    override fun aiInspectorResume(): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeAiInspectorResume(handle))
    }

    override fun aiInspectorInjectDirective(directive: String): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || directive.isBlank()) return null
        decodeUtf8(nativeAiInspectorInjectDirective(handle, directive.toByteArray(Charsets.UTF_8)))
    }

    override fun rollbackAgentSteps(steps: Int, reason: String): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || steps <= 0 || reason.isBlank()) return null
        decodeUtf8(nativeRollbackAgentSteps(handle, steps, reason.toByteArray(Charsets.UTF_8)))
    }

    override fun restoreCheckpoint(checkpointId: Long, reason: String): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || checkpointId < 0L || reason.isBlank()) return null
        decodeUtf8(nativeRestoreCheckpoint(handle, checkpointId, reason.toByteArray(Charsets.UTF_8)))
    }

    override fun actionLogQueryJson(segmentFilter: Int, search: String?): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeActionLogQueryJson(handle, segmentFilter, search?.toByteArray(Charsets.UTF_8)))
    }

    override fun actionLogDeleteIds(ids: LongArray): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER.toLong()
        nativeActionLogDeleteIds(handle, ids)
    }

    override fun actionLogClearAll(): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER.toLong()
        nativeActionLogClearAll(handle)
    }

    override fun actionLogExport(format: Int, segmentFilter: Int): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeActionLogExport(handle, format, segmentFilter))
    }

    override fun actionLogImport(format: Int, importMode: Int, payload: String): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L || payload.isBlank()) return null
        decodeUtf8(nativeActionLogImport(handle, format, importMode, payload.toByteArray(Charsets.UTF_8)))
    }

    override fun browsingDrawersJson(search: String?): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeBrowsingDrawersJson(handle, search?.toByteArray(Charsets.UTF_8)))
    }

    override fun toggleBookmark(folder: String?): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeToggleBookmark(handle, folder?.toByteArray(Charsets.UTF_8)))
    }

    override fun removeBookmark(bookmarkId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER
        nativeRemoveBookmark(handle, bookmarkId)
    }

    override fun removeHistoryEntry(historyId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER
        nativeRemoveHistoryEntry(handle, historyId)
    }

    override fun clearHistory(): Long = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER.toLong()
        nativeClearHistory(handle)
    }

    override fun cancelDownload(downloadId: Long): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeCancelDownload(handle, downloadId))
    }

    override fun removeDownload(downloadId: Long): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return -FFI_ERR_NULL_POINTER
        nativeRemoveDownload(handle, downloadId)
    }

    override fun checkUpdateJson(channel: Int, currentVersion: String): UpdaterFfiResult =
        synchronized(ffiLock) {
            val handle = nativeHandle
            if (handle == 0L) return UpdaterFfiResult(FFI_ERR_NULL_POINTER, null)
            if (currentVersion.isBlank()) return UpdaterFfiResult(FFI_ERR_INVALID_ARGUMENT, null)
            val statusOut = IntArray(1) { FFI_ERR_INTERNAL }
            val jsonBytes = nativeCheckUpdateJson(
                handle,
                channel,
                currentVersion.toByteArray(Charsets.UTF_8),
                statusOut
            )
            UpdaterFfiResult(statusOut[0], decodeUtf8(jsonBytes))
        }

    override fun downloadVerifiedUpdateApk(
        artifactUrl: String,
        expectedSha256: String,
        expectedSizeBytes: Long,
        destPath: String
    ): UpdaterFfiResult = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return UpdaterFfiResult(FFI_ERR_NULL_POINTER, null)
        if (artifactUrl.isBlank() || expectedSha256.isBlank() || expectedSizeBytes <= 0L || destPath.isBlank()) {
            return UpdaterFfiResult(FFI_ERR_INVALID_ARGUMENT, null)
        }
        val statusOut = IntArray(1) { FFI_ERR_INTERNAL }
        val jsonBytes = nativeDownloadVerifiedUpdateApk(
            handle,
            artifactUrl.toByteArray(Charsets.UTF_8),
            expectedSha256.toByteArray(Charsets.UTF_8),
            expectedSizeBytes,
            destPath.toByteArray(Charsets.UTF_8),
            statusOut
        )
        UpdaterFfiResult(statusOut[0], decodeUtf8(jsonBytes))
    }

    override fun findInPageJson(query: String, caseSensitive: Boolean): String? =
        synchronized(ffiLock) {
            val handle = nativeHandle
            if (handle == 0L) return null
            decodeUtf8(
                nativeFindInPageJson(
                    handle,
                    query.toByteArray(Charsets.UTF_8),
                    caseSensitive
                )
            )
        }

    override fun findInPageStepJson(forward: Boolean): String? = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return null
        decodeUtf8(nativeFindInPageStepJson(handle, forward))
    }

    override fun findInPageClose(): Int = synchronized(ffiLock) {
        val handle = nativeHandle
        if (handle == 0L) return FFI_ERR_NULL_POINTER
        nativeFindInPageClose(handle)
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

    private external fun nativeCreateWithProfile(
        hostTarget: Int,
        executionMode: Int,
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        profileDirUtf8: ByteArray?
    ): Long

    private external fun nativeDestroy(handle: Long): Int
    private external fun nativeEnableExperimentalTls(
        handle: Long,
        explicitNonProductionOptIn: Boolean
    ): Int
    private external fun nativeHotSwapMode(handle: Long, executionMode: Int): Int
    private external fun nativeSetAdblockEnabled(handle: Long, enabled: Boolean): Int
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

    private external fun nativeSetFontScale(
        handle: Long,
        fontScale: Float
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
        deltaY: Float,
        outScrollOffsets: FloatArray?
    ): Int

    private external fun nativeSetViewportZoom(
        handle: Long,
        zoomFactor: Float
    ): Float

    private external fun nativePendingPreAuthJson(handle: Long): ByteArray?
    private external fun nativeSubmitPreAuthDecisionWithMessage(
        handle: Long,
        originUtf8: ByteArray,
        actionKindUtf8: ByteArray,
        decision: Int,
        allowTimesCount: Int,
        maxRiskLevel: Int,
        rationaleUtf8: ByteArray,
        humanMessageUtf8: ByteArray?
    ): ByteArray?
    private external fun nativeListPreAuthGrantsJson(handle: Long): ByteArray?
    private external fun nativeRevokePreAuthGrant(handle: Long, grantIdUtf8: ByteArray): Int
    private external fun nativeAiInspectorSnapshotJson(handle: Long): ByteArray?
    private external fun nativeAiInspectorPause(handle: Long, reasonUtf8: ByteArray): ByteArray?
    private external fun nativeAiInspectorResume(handle: Long): ByteArray?
    private external fun nativeAiInspectorInjectDirective(handle: Long, directiveUtf8: ByteArray): ByteArray?
    private external fun nativeRollbackAgentSteps(handle: Long, steps: Int, reasonUtf8: ByteArray): ByteArray?
    private external fun nativeRestoreCheckpoint(handle: Long, checkpointId: Long, reasonUtf8: ByteArray): ByteArray?
    private external fun nativeActionLogQueryJson(handle: Long, segmentFilter: Int, searchUtf8: ByteArray?): ByteArray?
    private external fun nativeActionLogDeleteIds(handle: Long, ids: LongArray): Long
    private external fun nativeActionLogClearAll(handle: Long): Long
    private external fun nativeActionLogExport(handle: Long, format: Int, segmentFilter: Int): ByteArray?
    private external fun nativeActionLogImport(handle: Long, format: Int, importMode: Int, payloadUtf8: ByteArray): ByteArray?
    private external fun nativeBrowsingDrawersJson(handle: Long, searchUtf8: ByteArray?): ByteArray?
    private external fun nativeToggleBookmark(handle: Long, folderUtf8: ByteArray?): ByteArray?
    private external fun nativeRemoveBookmark(handle: Long, bookmarkId: Long): Int
    private external fun nativeRemoveHistoryEntry(handle: Long, historyId: Long): Int
    private external fun nativeClearHistory(handle: Long): Long
    private external fun nativeCancelDownload(handle: Long, downloadId: Long): ByteArray?
    private external fun nativeRemoveDownload(handle: Long, downloadId: Long): Int
    private external fun nativeCheckUpdateJson(
        handle: Long,
        channel: Int,
        currentVersionUtf8: ByteArray,
        outStatus: IntArray
    ): ByteArray?
    private external fun nativeDownloadVerifiedUpdateApk(
        handle: Long,
        artifactUrlUtf8: ByteArray,
        expectedSha256Utf8: ByteArray,
        expectedSizeBytes: Long,
        destPathUtf8: ByteArray,
        outStatus: IntArray
    ): ByteArray?
    private external fun nativeDispatchViewportTextInput(
        handle: Long,
        textUtf8: ByteArray?,
        backspaceCount: Int
    ): ByteArray?
    private external fun nativeFindInPageJson(
        handle: Long,
        queryUtf8: ByteArray,
        caseSensitive: Boolean
    ): ByteArray?
    private external fun nativeFindInPageStepJson(
        handle: Long,
        forward: Boolean
    ): ByteArray?
    private external fun nativeFindInPageClose(handle: Long): Int

    private object NativeLibraries {
        init {
            // Load the Rust C-ABI shared library before the JNI shim so Android's dynamic
            // linker always resolves libbrowser_app_ffi.so from lib/arm64-v8a/.
            System.loadLibrary("browser_app_ffi")
            System.loadLibrary("browser_jni")
        }

        fun ensureLoaded() = Unit
    }

    companion object {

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

        const val PREAUTH_DENY = 0
        const val PREAUTH_ALLOW_ONCE = 1
        const val PREAUTH_ALLOW_TIMES = 2
        const val PREAUTH_ALLOW_FOR_SESSION = 3
        const val PREAUTH_ALLOW_PERMANENTLY = 4

        const val RISK_LOW = 0
        const val RISK_MEDIUM = 1
        const val RISK_HIGH = 2
        const val RISK_CRITICAL = 3

        const val ACTION_LOG_SEGMENT_ALL = 0
        const val ACTION_LOG_SEGMENT_HUMAN = 1
        const val ACTION_LOG_SEGMENT_AI_AGENT = 2
        const val ACTION_LOG_SEGMENT_NON_AGENTIC_LLM = 3

        const val ACTION_LOG_FORMAT_JSON = 0
        const val ACTION_LOG_FORMAT_NDJSON = 1

        const val ACTION_LOG_IMPORT_APPEND = 0
        const val ACTION_LOG_IMPORT_REPLACE = 1

        const val UPDATE_CHANNEL_STABLE = 0
        const val UPDATE_CHANNEL_PRERELEASE = 1

        const val FFI_OK = 0
        const val FFI_ERR_NULL_POINTER = 1
        const val FFI_ERR_INVALID_ARGUMENT = 2
        const val FFI_ERR_INVALID_UTF8 = 3
        const val FFI_ERR_NAVIGATION_BLOCKED = 4
        const val FFI_ERR_TAB_NOT_FOUND = 5
        const val FFI_ERR_SERIALIZATION = 6
        const val FFI_ERR_INTERNAL = 7
        const val FFI_ERR_NAVIGATION_FAILED = 8
        const val FFI_ERR_POLICY_DENIED = 9
        const val FFI_ERR_FEATURE_DISABLED = 10
        const val FFI_ERR_UNSUPPORTED = 11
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
            FFI_ERR_POLICY_DENIED -> "ERR_POLICY_DENIED"
            FFI_ERR_FEATURE_DISABLED -> "ERR_FEATURE_DISABLED"
            FFI_ERR_UNSUPPORTED -> "ERR_UNSUPPORTED"
            FFI_ERR_PANIC -> "ERR_PANIC"
            else -> "ERR_UNKNOWN($code)"
        }

        /**
         * Returns a plain-language, user-facing message for an FFI status code.
         */
        fun userFacingMessage(code: Int): String = formatFfiStatusMessage(code)
    }
}
