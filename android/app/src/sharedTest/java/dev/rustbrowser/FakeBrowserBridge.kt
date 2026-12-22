package dev.rustbrowser

import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Deterministic in-memory [BrowserBridge] for Robolectric and headless UI E2E tests.
 *
 * Mirrors the FFI JSON contract from `crates/browser-app-ffi` (tabs, history stack, omnibox
 * URL/search normalization, viewport RGBA bitmap generation, touch tap link hit-testing,
 * pinch-zoom clamping `[0.5, 4.0]`, Human/AI handoff modes, and Emergency Stop).
 */
internal class FakeBrowserBridge : BrowserBridge {

    data class TapEvent(val xDp: Float, val yDp: Float, val fingerId: Int)

    data class WebpageLinkRegion(
        val xMinDp: Float,
        val yMinDp: Float,
        val xMaxDp: Float,
        val yMaxDp: Float,
        val targetUrl: String,
        val label: String,
        val simulateNetworkError: Boolean = false
    ) {
        fun contains(xDp: Float, yDp: Float): Boolean =
            xDp >= xMinDp && xDp <= xMaxDp && yDp >= yMinDp && yDp <= yMaxDp
    }

    private data class TabRecord(
        val id: Long,
        val history: MutableList<String>,
        var historyIndex: Int,
        var title: String,
        var zoomFactor: Float = 1.0f,
        var scrollX: Float = 0f,
        var scrollY: Float = 0f
    ) {
        val currentUrl: String
            get() = history[historyIndex]
    }

    private val lock = Any()
    private var initialized: Boolean = false
    private var nextTabId: Long = 1L
    private val tabs = mutableListOf<TabRecord>()
    private var activeTabId: Long = -1L

    var handoffModeCode: Int = BrowserFfiBridge.HANDOFF_HUMAN
    var emergencyStopTriggered: Boolean = false
    var statusBadge: String = ""
    var enableExperimentalTlsResult: Int = BrowserFfiBridge.FFI_OK
    var createWithProfileResult: Boolean = true
    var liveTlsActive: Boolean = false
    var tlsProviderProfile: String = "PureRustOfflineDefault"
    var tlsBuildChannel: String = "non_production"
    val enableExperimentalTlsCalls = CopyOnWriteArrayList<Boolean>()
    var adblockAvailable: Boolean = true
    var adblockEnabled: Boolean = false
    var setAdblockEnabledResult: Int? = null
    val setAdblockEnabledCalls = CopyOnWriteArrayList<Boolean>()
    var switchTabStatusOverride: Int? = null
    var switchTabLoadsErrorPage: Boolean = false
    var omitActiveTabZoomInSnapshot: Boolean = false
    var renderViewportRgbaNullCount: Int = 0
    var onDispatchTouchTap: (() -> Unit)? = null
    private var renderedViewportUrl: String = "about:blank"
    private var a11yRevision: Long = 1L

    /** Interactive link hit-regions registered for webpage touch hit-testing. */
    val webpageLinks = CopyOnWriteArrayList<WebpageLinkRegion>()

    /** Editable webpage form input regions registered for IME testing. */
    data class EditableInputRegion(
        val nodeId: Long,
        val leftDp: Float,
        val topDp: Float,
        val rightDp: Float,
        val bottomDp: Float,
        var value: String = ""
    ) {
        fun contains(x: Float, y: Float): Boolean =
            x in leftDp..rightDp && y in topDp..bottomDp
    }

    data class ViewportTextInputCall(
        val text: String,
        val backspaceCount: Int
    )

    val editableInputs = CopyOnWriteArrayList<EditableInputRegion>()
    val recordedViewportTextInputs = CopyOnWriteArrayList<ViewportTextInputCall>()
    private var focusedEditableNodeId: Long? = null

    /** Recorded telemetry for E2E assertions. */
    val createdProfileDirs = CopyOnWriteArrayList<String?>()
    val submittedOmniboxInputs = CopyOnWriteArrayList<String>()
    private val preseededRestoredTabs = CopyOnWriteArrayList<String>()

    fun seedRestoredTab(url: String) {
        preseededRestoredTabs.add(url)
    }
    data class MediaPreferencesCall(
        val colorScheme: Int,
        val contrast: Int,
        val reducedMotion: Int
    )

    data class AccessibilityActionCall(
        val targetNodeId: Long,
        val action: Int,
        val value: String?
    )

    data class ViewportGeometryCall(
        val width: Int,
        val height: Int,
        val devicePixelRatio: Float,
        val orientation: Int
    )

    data class ScrollCall(
        val deltaX: Float,
        val deltaY: Float
    )

    val recordedTaps = CopyOnWriteArrayList<TapEvent>()
    val recordedZoomRequests = CopyOnWriteArrayList<Float>()
    val recordedViewportGeometries = CopyOnWriteArrayList<ViewportGeometryCall>()
    val recordedScrolls = CopyOnWriteArrayList<ScrollCall>()
    val setMediaPreferencesCalls = CopyOnWriteArrayList<MediaPreferencesCall>()
    val setFontScaleCalls = CopyOnWriteArrayList<Float>()
    val dispatchedAccessibilityActions = CopyOnWriteArrayList<AccessibilityActionCall>()
    val reloadedTabIds = CopyOnWriteArrayList<Long>()
    val switchedTabIds = CopyOnWriteArrayList<Long>()
    val closedTabIds = CopyOnWriteArrayList<Long>()
    val hotSwapModeCalls = CopyOnWriteArrayList<Int>()
    var currentExecutionMode: Int = BrowserFfiBridge.MODE_GUI
        private set
    var emergencyStopCallCount: Int = 0
        private set
    var destroyCallCount: Int = 0
        private set

    override val isInitialized: Boolean
        get() = synchronized(lock) { initialized }

    override fun create(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        executionMode: Int
    ): Boolean = synchronized(lock) {
        initialized = true
        if (tabs.isEmpty()) {
            val id = nextTabId++
            tabs.add(
                TabRecord(
                    id = id,
                    history = mutableListOf("about:blank"),
                    historyIndex = 0,
                    title = "about:blank"
                )
            )
            activeTabId = id
        }
        true
    }

    override fun createWithProfile(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        profileDirPath: String?,
        executionMode: Int
    ): Boolean = synchronized(lock) {
        createdProfileDirs.add(profileDirPath)
        if (!createWithProfileResult) {
            return false
        }
        initialized = true
        if (tabs.isEmpty() && preseededRestoredTabs.isNotEmpty()) {
            for (url in preseededRestoredTabs) {
                val id = nextTabId++
                tabs.add(
                    TabRecord(
                        id = id,
                        history = mutableListOf(url),
                        historyIndex = 0,
                        title = titleForUrl(url)
                    )
                )
                activeTabId = id
            }
        }
        true
    }

    override fun destroy(): Int = synchronized(lock) {
        destroyCallCount++
        initialized = false
        tabs.clear()
        activeTabId = -1L
        BrowserFfiBridge.FFI_OK
    }

    override fun close() {
        destroy()
    }

    override fun enableExperimentalTls(explicitNonProductionOptIn: Boolean): Int = synchronized(lock) {
        if (!initialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        enableExperimentalTlsCalls.add(explicitNonProductionOptIn)
        if (!explicitNonProductionOptIn) {
            return BrowserFfiBridge.FFI_ERR_POLICY_DENIED
        }
        val status = enableExperimentalTlsResult
        if (status == BrowserFfiBridge.FFI_OK) {
            liveTlsActive = true
            tlsProviderProfile = "PureRustRustCryptoExperimental"
        } else {
            liveTlsActive = false
            tlsProviderProfile = "PureRustOfflineDefault"
        }
        status
    }

    override fun hotSwapMode(executionMode: Int): Int = synchronized(lock) {
        if (!initialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        if (executionMode != BrowserFfiBridge.MODE_HEADLESS &&
            executionMode != BrowserFfiBridge.MODE_GUI
        ) {
            return BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        }
        currentExecutionMode = executionMode
        hotSwapModeCalls.add(executionMode)
        if (executionMode == BrowserFfiBridge.MODE_HEADLESS) {
            handoffModeCode = BrowserFfiBridge.HANDOFF_AI_AGENT
            emergencyStopTriggered = false
        } else {
            handoffModeCode = BrowserFfiBridge.HANDOFF_HUMAN
        }
        BrowserFfiBridge.FFI_OK
    }

    override fun setAdblockEnabled(enabled: Boolean): Int = synchronized(lock) {
        if (!initialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        setAdblockEnabledCalls.add(enabled)
        setAdblockEnabledResult?.let { forced ->
            return forced
        }
        if (enabled && !adblockAvailable) {
            adblockEnabled = false
            return BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        }
        adblockEnabled = enabled
        BrowserFfiBridge.FFI_OK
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
    ): String {
        recordedViewportGeometries.add(
            ViewportGeometryCall(
                width = width,
                height = height,
                devicePixelRatio = devicePixelRatio,
                orientation = orientation
            )
        )
        val layoutMode = when {
            width >= 1024 -> "desktop_multi_pane"
            width >= 600 -> "tablet_split_view"
            else -> "phone_compact_single_pane"
        }
        val layout = JSONObject()
            .put("mode", layoutMode)
            .put("viewport_width_px", width)
            .put("viewport_height_px", height)
        val breakpoints = JSONObject()
            .put("tablet_min_width_px", 600)
            .put("desktop_min_width_px", 1024)
        return JSONObject()
            .put("width", width)
            .put("height", height)
            .put("device_pixel_ratio", devicePixelRatio.toDouble())
            .put("orientation", orientation)
            .put("layout", layout)
            .put("breakpoints", breakpoints)
            .toString()
    }

    override fun openTab(url: String): Long = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER.toLong()
        val normalized = normalizeOmniboxInput(url)
        if (normalized.isEmpty() || normalized.any { it.isISOControl() }) {
            return -BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT.toLong()
        }
        if (isBlockedOmniboxScheme(normalized)) {
            return -BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED.toLong()
        }
        val id = nextTabId++
        tabs.add(
            TabRecord(
                id = id,
                history = mutableListOf(normalized),
                historyIndex = 0,
                title = titleForUrl(normalized)
            )
        )
        activeTabId = id
        renderedViewportUrl = normalized
        a11yRevision++
        id
    }

    override fun navigateTab(tabId: Long, url: String): Int = synchronized(lock) {
        val tab = tabs.firstOrNull { it.id == tabId } ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        val normalized = normalizeOmniboxInput(url)
        if (normalized.isEmpty() || normalized.any { it.isISOControl() }) {
            return BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        }
        if (isBlockedOmniboxScheme(normalized)) {
            return BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED
        }
        while (tab.history.size > tab.historyIndex + 1) {
            tab.history.removeAt(tab.history.lastIndex)
        }
        tab.history.add(normalized)
        tab.historyIndex = tab.history.lastIndex
        tab.title = titleForUrl(normalized)
        if (tabId == activeTabId) {
            renderedViewportUrl = normalized
            a11yRevision++
        }
        BrowserFfiBridge.FFI_OK
    }

    override fun switchTab(tabId: Long): Int = synchronized(lock) {
        val target = tabs.firstOrNull { it.id == tabId } ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        switchedTabIds.add(tabId)
        val forced = switchTabStatusOverride
        if (forced != null) {
            if (forced == BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED) {
                activeTabId = tabId
                renderedViewportUrl = "about:error"
                a11yRevision++
            }
            return forced
        }
        activeTabId = tabId
        renderedViewportUrl = if (switchTabLoadsErrorPage) "about:error" else target.currentUrl
        a11yRevision++
        BrowserFfiBridge.FFI_OK
    }

    override fun closeTab(tabId: Long): Int = synchronized(lock) {
        val idx = tabs.indexOfFirst { it.id == tabId }
        if (idx < 0) return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        val wasActive = (tabId == activeTabId)
        tabs.removeAt(idx)
        closedTabIds.add(tabId)
        if (tabs.isEmpty()) {
            activeTabId = -1L
            renderedViewportUrl = ""
        } else if (wasActive) {
            val nextActive = if (idx < tabs.size) tabs[idx] else tabs.last()
            activeTabId = nextActive.id
            renderedViewportUrl = nextActive.currentUrl
        }
        a11yRevision++
        BrowserFfiBridge.FFI_OK
    }

    override fun tabCount(): Long = synchronized(lock) { tabs.size.toLong() }

    override fun activeTabJson(): String? = synchronized(lock) {
        if (!initialized) return null
        val active = activeTabLocked()
        val tabsArray = JSONArray()
        for (tab in tabs) {
            tabsArray.put(
                JSONObject()
                    .put("id", tab.id)
                    .put("url", tab.currentUrl)
                    .put("title", tab.title)
                    .put("active", tab.id == activeTabId)
            )
        }
        val activeObj: Any = active?.let {
            JSONObject()
                .put("id", it.id)
                .put("url", it.currentUrl)
                .put("title", it.title)
                .put("active", true)
        } ?: JSONObject.NULL
        JSONObject()
            .put("tab_count", tabs.size)
            .put("active_tab", activeObj)
            .put("can_go_back", active != null && active.historyIndex > 0)
            .put("can_go_forward", active != null && active.historyIndex + 1 < active.history.size)
            .put("is_loading", false)
            .put("tabs", tabsArray)
            .toString()
    }

    override fun submitOmniboxUrl(rawUrl: String): Int = synchronized(lock) {
        if (!initialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        submittedOmniboxInputs.add(rawUrl)
        val normalized = normalizeOmniboxInput(rawUrl)
        if (normalized.isEmpty() || normalized.any { it.isISOControl() }) {
            return BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        }
        if (isBlockedOmniboxScheme(normalized)) {
            return BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED
        }
        val active = activeTabLocked()
        if (active == null) {
            val id = nextTabId++
            tabs.add(
                TabRecord(
                    id = id,
                    history = mutableListOf(normalized),
                    historyIndex = 0,
                    title = titleForUrl(normalized)
                )
            )
            activeTabId = id
        } else {
            while (active.history.size > active.historyIndex + 1) {
                active.history.removeAt(active.history.lastIndex)
            }
            active.history.add(normalized)
            active.historyIndex = active.history.lastIndex
            active.title = titleForUrl(normalized)
            active.zoomFactor = 1.0f
        }
        renderedViewportUrl = normalized
        a11yRevision++
        BrowserFfiBridge.FFI_OK
    }

    override fun goBack(): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        if (active.historyIndex > 0) {
            active.historyIndex--
            active.title = titleForUrl(active.currentUrl)
            renderedViewportUrl = active.currentUrl
            a11yRevision++
        }
        BrowserFfiBridge.FFI_OK
    }

    override fun goForward(): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        if (active.historyIndex + 1 < active.history.size) {
            active.historyIndex++
            active.title = titleForUrl(active.currentUrl)
            renderedViewportUrl = active.currentUrl
            a11yRevision++
        }
        BrowserFfiBridge.FFI_OK
    }

    override fun reloadActiveTab(): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        reloadedTabIds.add(active.id)
        renderedViewportUrl = active.currentUrl
        a11yRevision++
        BrowserFfiBridge.FFI_OK
    }

    override fun dispatchTouchTap(x: Float, y: Float, fingerId: Int): String {
        onDispatchTouchTap?.invoke()
        return synchronized(lock) {
            recordedTaps.add(TapEvent(x, y, fingerId))
            val matchedLink = webpageLinks.firstOrNull { it.contains(x, y) }
            val outcome = JSONObject()
            if (matchedLink != null) {
                if (matchedLink.simulateNetworkError) {
                    // Mirror real Rust FFI (viewport_hit_test.rs): active_tab.url stays on the
                    // previous URL while web_engine loads about:error into viewport_subtree.url.
                    renderedViewportUrl = "about:error"
                } else {
                    val active = activeTabLocked()
                    if (active != null) {
                        while (active.history.size > active.historyIndex + 1) {
                            active.history.removeAt(active.history.lastIndex)
                        }
                        active.history.add(matchedLink.targetUrl)
                        active.historyIndex = active.history.lastIndex
                        active.title = titleForUrl(matchedLink.targetUrl)
                    }
                    renderedViewportUrl = matchedLink.targetUrl
                }
                a11yRevision++
                outcome.put("consumed", true)
                outcome.put("hit", true)
                outcome.put("target_url", matchedLink.targetUrl)
                outcome.put("label", matchedLink.label)
                focusedEditableNodeId = null
                outcome.put("focused_viewport_node_id", JSONObject.NULL)
                outcome.put("focused_node_editable", false)
            } else {
                val matchedInput = editableInputs.firstOrNull { it.contains(x, y) }
                if (matchedInput != null) {
                    focusedEditableNodeId = matchedInput.nodeId
                    a11yRevision++
                    outcome.put("consumed", true)
                    outcome.put("hit", true)
                    outcome.put("focused_viewport_node_id", matchedInput.nodeId)
                    outcome.put("focused_node_editable", true)
                } else {
                    focusedEditableNodeId = null
                    outcome.put("consumed", false)
                    outcome.put("hit", false)
                    outcome.put("focused_viewport_node_id", JSONObject.NULL)
                    outcome.put("focused_node_editable", false)
                }
            }
            outcome.toString()
        }
    }

    override fun dispatchViewportTextInput(text: String, backspaceCount: Int): String =
        synchronized(lock) {
            recordedViewportTextInputs.add(ViewportTextInputCall(text, backspaceCount))
            val nodeId = focusedEditableNodeId
            val target = editableInputs.firstOrNull { it.nodeId == nodeId }
            if (target == null || backspaceCount < 0) {
                return JSONObject()
                    .put("consumed", false)
                    .put("node_id", JSONObject.NULL)
                    .put("value", JSONObject.NULL)
                    .toString()
            }
            var updated = target.value
            repeat(backspaceCount.coerceAtMost(updated.length)) {
                updated = updated.dropLast(1)
            }
            updated += text
            target.value = updated
            a11yRevision++
            JSONObject()
                .put("consumed", true)
                .put("node_id", target.nodeId)
                .put("value", updated)
                .toString()
        }

    override fun dispatchTouchSwipe(direction: Int, distancePx: Float): String = "{}"

    override fun dismissOverlay(): String = "{}"

    override fun handoffMode(): Int = synchronized(lock) { handoffModeCode }

    override fun handoffStateJson(): String = synchronized(lock) {
        handoffJsonLocked().toString()
    }

    override fun emergencyStop(): Int = synchronized(lock) {
        emergencyStopCallCount++
        emergencyStopTriggered = true
        currentExecutionMode = BrowserFfiBridge.MODE_GUI
        handoffModeCode = BrowserFfiBridge.HANDOFF_HUMAN
        BrowserFfiBridge.FFI_OK
    }

    override fun accessibilitySnapshotJson(): String = synchronized(lock) {
        val active = activeTabLocked()
        JSONObject()
            .put(
                "viewport_subtree",
                JSONObject()
                    .put("url", renderedViewportUrl)
                    .put("title", active?.title ?: "Rust Browser")
            )
            .toString()
    }

    override fun dispatchAccessibilityAction(
        targetNodeId: Long,
        action: Int,
        value: String?
    ): String {
        dispatchedAccessibilityActions.add(AccessibilityActionCall(targetNodeId, action, value))
        return "{}"
    }

    override fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int {
        if (!isInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        setMediaPreferencesCalls.add(MediaPreferencesCall(colorScheme, contrast, reducedMotion))
        return BrowserFfiBridge.FFI_OK
    }

    override fun setFontScale(fontScale: Float): Int {
        if (!isInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        if (!fontScale.isFinite() || fontScale <= 0f) return BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        setFontScaleCalls.add(fontScale)
        return BrowserFfiBridge.FFI_OK
    }

    override fun statusSummaryJson(): String = synchronized(lock) {
        JSONObject()
            .put("host_target", "android")
            .put(
                "execution_mode",
                if (currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS) "headless" else "gui"
            )
            .put("active_tab_count", tabs.size)
            .put("adblock_available", adblockAvailable)
            .put("adblock_enabled", adblockAvailable && adblockEnabled)
            .toString()
    }

    override fun uiSnapshotJson(
        includeTabs: Boolean,
        includeA11y: Boolean,
        lastA11yRevision: Long
    ): String = synchronized(lock) {
        val active = activeTabLocked()
        val executionModeName = if (currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS) {
            "headless"
        } else {
            "gui"
        }
        val a11yUnchanged = includeA11y && lastA11yRevision == a11yRevision && lastA11yRevision > 0L
        val root = JSONObject()
            .put("tab_count", tabs.size.toLong())
            .put("can_go_back", active != null && active.historyIndex > 0)
            .put("can_go_forward", active != null && active.historyIndex + 1 < active.history.size)
            .put("is_loading", false)
            .put("execution_mode", executionModeName)
            .put(
                "network",
                JSONObject()
                    .put("has_http_fetcher", liveTlsActive)
                    .put("live_tls_active", liveTlsActive)
                    .put("tls_provider_profile", tlsProviderProfile)
                    .put("tls_build_channel", tlsBuildChannel)
            )
            .put("handoff", handoffJsonLocked())
            .put("a11y_revision", a11yRevision)
            .put("a11y_unchanged", a11yUnchanged)

        if (includeA11y && !a11yUnchanged) {
            val nodesObj = JSONObject()
                .put(
                    "1",
                    JSONObject()
                        .put("role", "heading")
                        .put("name", active?.title ?: "Rust Browser")
                        .put("focusable", false)
                        .put("viewport_bounds", JSONObject().put("x", 16).put("y", 16).put("width", 280).put("height", 32))
                )
                .put(
                    "2",
                    JSONObject()
                        .put("role", "link")
                        .put("name", "Learn Rust")
                        .put("focusable", true)
                        .put("viewport_bounds", JSONObject().put("x", 16).put("y", 64).put("width", 180).put("height", 48))
                )
                .put(
                    "3",
                    JSONObject()
                        .put("role", "button")
                        .put("name", "Search")
                        .put("focusable", true)
                        .put("viewport_bounds", JSONObject().put("x", 16).put("y", 124).put("width", 140).put("height", 48))
                )
            root.put(
                "accessibility",
                JSONObject().put(
                    "viewport_subtree",
                    JSONObject()
                        .put("url", renderedViewportUrl)
                        .put("title", active?.title ?: "Rust Browser")
                        .put("root_ids", JSONArray().put(1L).put(2L).put(3L))
                        .put("nodes", nodesObj)
                )
            )
        }

        if (active != null) {
            val activeJson = JSONObject()
                .put("id", active.id)
                .put("url", active.currentUrl)
                .put("title", active.title)
            if (!omitActiveTabZoomInSnapshot) {
                activeJson.put("zoom", active.zoomFactor.toDouble())
            }
            root.put("active_tab", activeJson)
        }

        if (includeTabs) {
            val arr = JSONArray()
            for (tab in tabs) {
                arr.put(
                    JSONObject()
                        .put("id", tab.id)
                        .put("url", tab.currentUrl)
                        .put("title", tab.title)
                        .put("active", tab.id == activeTabId)
                )
            }
            root.put("tabs", arr)
        }

        root.toString()
    }

    override fun renderViewportRgba(width: Int, height: Int): BrowserFfiBridge.ViewportRgbaFrame? =
        synchronized(lock) {
            if (!initialized || width <= 0 || height <= 0) return null
            if (renderViewportRgbaNullCount > 0) {
                renderViewportRgbaNullCount--
                return null
            }
            val outW = width.coerceIn(32, 320)
            val outH = height.coerceIn(32, 320)
            val active = activeTabLocked()
            val urlHash = (active?.currentUrl ?: "empty").hashCode()
            val isAi = handoffModeCode == BrowserFfiBridge.HANDOFF_AI_AGENT

            // Render a distinct webpage-like RGBA frame (light page canvas + colored header band +
            // accent link block) so screenshot captures visibly differentiate pages and modes.
            val bgR = if (isAi) 238 else 250
            val bgG = if (isAi) 240 else 252
            val bgB = 255

            val headerR = if (isAi) 49 else (45 + (urlHash and 0x3F))
            val headerG = if (isAi) 46 else (70 + ((urlHash ushr 6) and 0x3F))
            val headerB = if (isAi) 129 else (180 + ((urlHash ushr 12) and 0x3F))

            val bytes = ByteArray(outW * outH * 4)
            val headerHeight = (outH / 6).coerceAtLeast(8)
            val cardTop = headerHeight + 12
            val cardBottom = (cardTop + outH / 4).coerceAtMost(outH - 8)
            val cardLeft = (outW / 10).coerceAtLeast(4)
            val cardRight = (outW - cardLeft).coerceAtLeast(cardLeft + 4)

            for (y in 0 until outH) {
                for (x in 0 until outW) {
                    val offset = (y * outW + x) * 4
                    val inHeader = y < headerHeight
                    val inCard = y in cardTop until cardBottom && x in cardLeft until cardRight
                    when {
                        inHeader -> {
                            bytes[offset] = headerR.toByte()
                            bytes[offset + 1] = headerG.toByte()
                            bytes[offset + 2] = headerB.toByte()
                            bytes[offset + 3] = 0xFF.toByte()
                        }
                        inCard -> {
                            bytes[offset] = 53.toByte()
                            bytes[offset + 1] = 37.toByte()
                            bytes[offset + 2] = 205.toByte()
                            bytes[offset + 3] = 0xFF.toByte()
                        }
                        else -> {
                            bytes[offset] = bgR.toByte()
                            bytes[offset + 1] = bgG.toByte()
                            bytes[offset + 2] = bgB.toByte()
                            bytes[offset + 3] = 0xFF.toByte()
                        }
                    }
                }
            }
            BrowserFfiBridge.ViewportRgbaFrame(outW, outH, bytes)
        }

    override fun scrollViewport(deltaY: Float, deltaX: Float): BrowserFfiBridge.ViewportScrollResult =
        synchronized(lock) {
            val active = activeTabLocked()
                ?: return BrowserFfiBridge.ViewportScrollResult(BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND, 0f, 0f)
            recordedScrolls.add(ScrollCall(deltaX = deltaX, deltaY = deltaY))
            active.scrollX = (active.scrollX + deltaX).coerceAtLeast(0f)
            active.scrollY = (active.scrollY + deltaY).coerceAtLeast(0f)
            BrowserFfiBridge.ViewportScrollResult(
                status = BrowserFfiBridge.FFI_OK,
                scrollX = active.scrollX,
                scrollY = active.scrollY
            )
        }

    override fun setViewportZoom(zoomFactor: Float): Float? = synchronized(lock) {
        if (!initialized || !zoomFactor.isFinite() || zoomFactor <= 0f) return null
        val clamped = zoomFactor.coerceIn(0.5f, 4.0f)
        recordedZoomRequests.add(clamped)
        activeTabLocked()?.zoomFactor = clamped
        clamped
    }

    fun activeTabZoom(): Float = synchronized(lock) {
        activeTabLocked()?.zoomFactor ?: 1.0f
    }

    fun activeTabUrl(): String = synchronized(lock) {
        activeTabLocked()?.currentUrl ?: ""
    }

    private fun activeTabLocked(): TabRecord? =
        tabs.firstOrNull { it.id == activeTabId } ?: tabs.lastOrNull()

    private fun handoffJsonLocked(): JSONObject {
        val modeName = when (handoffModeCode) {
            BrowserFfiBridge.HANDOFF_AI_AGENT -> "ai_agent"
            BrowserFfiBridge.HANDOFF_COLLABORATIVE -> "collaborative"
            BrowserFfiBridge.HANDOFF_WAITING_FOR_HUMAN -> "waiting_for_human"
            else -> "human"
        }
        return JSONObject()
            .put("mode_code", handoffModeCode)
            .put("mode", modeName)
            .put("status_badge", statusBadge)
            .put("emergency_stop_triggered", emergencyStopTriggered)
    }

    // ---- Pre-Auth, AI Inspector, Action Log, and Browsing Drawers fake state ----
    data class FakePreAuthPending(
        val origin: String,
        val actionKind: String,
        val riskLevel: String = "High",
        val agentMessage: String? = null
    )
    data class FakePreAuthDecision(
        val origin: String,
        val actionKind: String,
        val decision: Int,
        val allowTimesCount: Int,
        val maxRiskLevel: Int,
        val humanMessage: String?
    )
    data class FakeGrant(val id: String, val origin: String, val actionKind: String, val duration: String)
    data class FakeCheckpoint(val checkpointId: Long, val label: String, val url: String)
    data class FakeActionLogEntry(
        val id: Long,
        val segment: Int,
        val actor: String,
        val action: String,
        val detail: String,
        val outcome: String = "Success"
    )
    data class FakeBookmark(val id: Long, val title: String, val url: String, val folder: String = "")
    data class FakeHistoryEntry(val id: Long, val title: String, val url: String)
    data class FakeDownload(val id: Long, val filename: String, val url: String, var status: String = "in_progress")

    var pendingPreAuth: FakePreAuthPending? = null
    val submittedPreAuthDecisions = CopyOnWriteArrayList<FakePreAuthDecision>()
    val preAuthGrants = CopyOnWriteArrayList<FakeGrant>()
    var aiInspectorPaused: Boolean = false
    val aiActivityStream = CopyOnWriteArrayList<String>()
    val aiCheckpoints = CopyOnWriteArrayList<FakeCheckpoint>()
    val aiDirectives = CopyOnWriteArrayList<String>()
    val rollbackHistory = CopyOnWriteArrayList<Pair<Int, String>>()
    val restoredCheckpoints = CopyOnWriteArrayList<Pair<Long, String>>()
    val actionLogEntries = CopyOnWriteArrayList<FakeActionLogEntry>()
    val bookmarks = CopyOnWriteArrayList<FakeBookmark>()
    val browsingHistory = CopyOnWriteArrayList<FakeHistoryEntry>()
    val downloads = CopyOnWriteArrayList<FakeDownload>()
    private var nextBookmarkId = 100L
    private var nextLogId = 1000L

    override fun pendingPreAuthJson(): String? = synchronized(lock) {
        if (!initialized) return null
        val p = pendingPreAuth
        val root = JSONObject()
            .put("has_pending", p != null)
            .put("handoff_waiting", handoffModeCode == BrowserFfiBridge.HANDOFF_WAITING_FOR_HUMAN)
        if (p != null) {
            root.put(
                "pending",
                JSONObject()
                    .put("origin", p.origin)
                    .put("action_kind", p.actionKind)
                    .put("risk_level", p.riskLevel)
            )
            root.put("agent_message", p.agentMessage ?: JSONObject.NULL)
        }
        root.toString()
    }

    override fun submitPreAuthDecisionWithMessage(
        origin: String,
        actionKind: String,
        decision: Int,
        allowTimesCount: Int,
        maxRiskLevel: Int,
        rationale: String,
        humanMessage: String?
    ): String? = synchronized(lock) {
        if (!initialized || rationale.isBlank()) return null
        submittedPreAuthDecisions.add(
            FakePreAuthDecision(origin, actionKind, decision, allowTimesCount, maxRiskLevel, humanMessage)
        )
        pendingPreAuth = null
        if (decision != BrowserFfiBridge.PREAUTH_DENY) {
            val dur = when (decision) {
                BrowserFfiBridge.PREAUTH_ALLOW_ONCE -> "AllowOnce"
                BrowserFfiBridge.PREAUTH_ALLOW_TIMES -> "AllowTimes($allowTimesCount)"
                BrowserFfiBridge.PREAUTH_ALLOW_FOR_SESSION -> "AllowForSession"
                BrowserFfiBridge.PREAUTH_ALLOW_PERMANENTLY -> "AllowPermanently"
                else -> "Deny"
            }
            preAuthGrants.add(FakeGrant("grant-${preAuthGrants.size + 1}", origin, actionKind, dur))
        }
        JSONObject().put("decision", decision).put("origin", origin).put("action_kind", actionKind).toString()
    }

    override fun listPreAuthGrantsJson(): String? = synchronized(lock) {
        if (!initialized) return null
        val arr = JSONArray()
        for (g in preAuthGrants) {
            val scope = JSONObject().put("origin", g.origin).put("action_kind", g.actionKind)
            arr.put(JSONObject().put("grant_id", g.id).put("scope", scope).put("duration", g.duration))
        }
        JSONObject().put("count", preAuthGrants.size).put("grants", arr).toString()
    }

    override fun revokePreAuthGrant(grantId: String): Int = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER
        if (grantId.isBlank()) return -BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        val existed = preAuthGrants.removeIf { it.id == grantId }
        if (existed) 1 else 0
    }

    override fun aiInspectorSnapshotJson(): String? = synchronized(lock) {
        if (!initialized) return null
        val actArr = JSONArray()
        for (item in aiActivityStream) {
            actArr.put(JSONObject().put("summary", item))
        }
        val cpArr = JSONArray()
        for (cp in aiCheckpoints) {
            cpArr.put(JSONObject().put("checkpoint_id", cp.checkpointId).put("label", cp.label).put("url", cp.url))
        }
        JSONObject()
            .put("active_tab_id", activeTabId)
            .put("execution_mode", if (currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS) "headless" else "gui")
            .put("handoff_mode_code", handoffModeCode)
            .put("emergency_stop_triggered", emergencyStopTriggered)
            .put("is_paused", aiInspectorPaused)
            .put("activity_stream", actArr)
            .put("checkpoints", cpArr)
            .toString()
    }

    override fun aiInspectorPause(reason: String): String? = synchronized(lock) {
        if (!initialized || reason.isBlank()) return null
        aiInspectorPaused = true
        aiActivityStream.add("Paused: $reason")
        JSONObject().put("status", "paused").put("reason", reason).toString()
    }

    override fun aiInspectorResume(): String? = synchronized(lock) {
        if (!initialized) return null
        aiInspectorPaused = false
        aiActivityStream.add("Resumed agent execution")
        JSONObject().put("status", "resumed").toString()
    }

    override fun aiInspectorInjectDirective(directive: String): String? = synchronized(lock) {
        if (!initialized || directive.isBlank()) return null
        aiDirectives.add(directive)
        aiActivityStream.add("Directive: $directive")
        JSONObject().put("status", "directive_injected").put("directive", directive).toString()
    }

    override fun rollbackAgentSteps(steps: Int, reason: String): String? = synchronized(lock) {
        if (!initialized || steps <= 0 || reason.isBlank()) return null
        rollbackHistory.add(steps to reason)
        aiActivityStream.add("Rolled back $steps step(s): $reason")
        JSONObject().put("rolled_back_steps", steps).put("reason", reason).toString()
    }

    override fun restoreCheckpoint(checkpointId: Long, reason: String): String? = synchronized(lock) {
        if (!initialized || checkpointId < 0L || reason.isBlank()) return null
        restoredCheckpoints.add(checkpointId to reason)
        aiActivityStream.add("Restored checkpoint #$checkpointId: $reason")
        JSONObject().put("checkpoint_id", checkpointId).put("reason", reason).toString()
    }

    override fun actionLogQueryJson(segmentFilter: Int, search: String?): String? = synchronized(lock) {
        if (!initialized) return null
        val q = search?.trim()?.lowercase().orEmpty()
        val filtered = actionLogEntries.filter { e ->
            (segmentFilter == BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL || e.segment == segmentFilter) &&
                (q.isEmpty() || e.action.lowercase().contains(q) || e.detail.lowercase().contains(q))
        }
        val arr = JSONArray()
        val findings = JSONArray()
        for (e in filtered) {
            val segName = segmentName(e.segment)
            if (e.outcome.equals("Error", ignoreCase = true) || e.outcome.equals("Failed", ignoreCase = true)) {
                findings.put(JSONObject().put("category", "recurring_error").put("entry_id", e.id).put("detail", e.detail))
            }
            arr.put(
                JSONObject().put("entry_id", e.id).put("segment", segName)
                    .put("action_kind", e.action).put("summary", e.detail).put("outcome", e.outcome)
            )
        }
        val analysis = JSONObject().put("total_entries_analyzed", filtered.size).put("findings", findings)
            .put("policy_denial_count", 0).put("rollback_count", rollbackHistory.size)
            .put("segment_stats", JSONArray()).put("top_error_codes", JSONArray())
        JSONObject().put("total_count", filtered.size).put("entries", arr).put("analysis_report", analysis).toString()
    }

    override fun actionLogDeleteIds(ids: LongArray): Long = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER.toLong()
        val idSet = ids.toSet()
        val toRemove = actionLogEntries.filter { it.id in idSet }
        actionLogEntries.removeAll(toRemove)
        toRemove.size.toLong()
    }

    override fun actionLogClearAll(): Long = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER.toLong()
        val count = actionLogEntries.size.toLong()
        actionLogEntries.clear()
        count
    }

    override fun actionLogExport(format: Int, segmentFilter: Int): String? = synchronized(lock) {
        if (!initialized) return null
        val filtered = actionLogEntries.filter {
            segmentFilter == BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL || it.segment == segmentFilter
        }
        fun toObj(e: FakeActionLogEntry) = JSONObject().put("entry_id", e.id)
            .put("segment", segmentName(e.segment)).put("action_kind", e.action).put("summary", e.detail)
        if (format == BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON) {
            filtered.joinToString("\n") { toObj(it).toString() }
        } else {
            JSONArray().apply { for (e in filtered) put(toObj(e)) }.toString()
        }
    }

    override fun actionLogImport(format: Int, importMode: Int, payload: String): String? = synchronized(lock) {
        if (!initialized || payload.isBlank()) return null
        if (importMode == BrowserFfiBridge.ACTION_LOG_IMPORT_REPLACE) actionLogEntries.clear()
        val items = try {
            if (format == BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON) {
                payload.lines().filter { it.isNotBlank() }.map { JSONObject(it) }
            } else {
                val arr = JSONArray(payload)
                (0 until arr.length()).map { arr.getJSONObject(it) }
            }
        } catch (_: Exception) {
            return null
        }
        for (obj in items) {
            val segCode = parseSegmentCode(obj.optString("segment", ""))
            actionLogEntries.add(
                FakeActionLogEntry(
                    id = if (obj.has("entry_id")) obj.optLong("entry_id", nextLogId++) else obj.optLong("id", nextLogId++),
                    segment = segCode,
                    actor = "Imported",
                    action = obj.optString("action_kind", "").ifBlank { obj.optString("action", "imported_event") },
                    detail = obj.optString("summary", "").ifBlank { obj.optString("detail", "") }
                )
            )
        }
        JSONObject().put("imported", items.size).toString()
    }

    private fun segmentName(segment: Int): String = when (segment) {
        BrowserFfiBridge.ACTION_LOG_SEGMENT_HUMAN -> "human"
        BrowserFfiBridge.ACTION_LOG_SEGMENT_NON_AGENTIC_LLM -> "non_agentic_llm"
        else -> "ai_agent"
    }

    private fun parseSegmentCode(segment: String): Int = when (segment.trim().lowercase()) {
        "human" -> BrowserFfiBridge.ACTION_LOG_SEGMENT_HUMAN
        "non_agentic_llm" -> BrowserFfiBridge.ACTION_LOG_SEGMENT_NON_AGENTIC_LLM
        else -> BrowserFfiBridge.ACTION_LOG_SEGMENT_AI_AGENT
    }

    override fun browsingDrawersJson(search: String?): String? = synchronized(lock) {
        if (!initialized) return null
        val q = search?.trim()?.lowercase().orEmpty()
        val activeUrl = tabs.firstOrNull { it.id == activeTabId }?.currentUrl.orEmpty()
        val bmArr = JSONArray()
        for (b in bookmarks.filter { q.isEmpty() || it.title.lowercase().contains(q) || it.url.lowercase().contains(q) }) {
            bmArr.put(JSONObject().put("id", b.id).put("title", b.title).put("url", b.url).put("folder", b.folder))
        }
        val histArr = JSONArray()
        for (h in browsingHistory.filter { q.isEmpty() || it.title.lowercase().contains(q) || it.url.lowercase().contains(q) }) {
            histArr.put(JSONObject().put("id", h.id).put("title", h.title).put("url", h.url))
        }
        val dlArr = JSONArray()
        for (d in downloads.filter { q.isEmpty() || it.filename.lowercase().contains(q) || it.url.lowercase().contains(q) }) {
            dlArr.put(JSONObject().put("id", d.id).put("filename", d.filename).put("url", d.url).put("state", JSONObject().put("status", d.status)))
        }
        JSONObject()
            .put("active_tab_url", activeUrl)
            .put("active_tab_bookmarked", activeUrl.isNotEmpty() && bookmarks.any { it.url == activeUrl })
            .put("adblock_available", adblockAvailable)
            .put("adblock_enabled", adblockEnabled)
            .put("bookmarks", bmArr)
            .put("history", histArr)
            .put("downloads", dlArr)
            .toString()
    }

    override fun toggleBookmark(folder: String?): String? = synchronized(lock) {
        if (!initialized) return null
        val tab = tabs.firstOrNull { it.id == activeTabId } ?: return null
        val existing = bookmarks.firstOrNull { it.url == tab.currentUrl }
        if (existing != null) {
            bookmarks.remove(existing)
            JSONObject().put("bookmarked", false).toString()
        } else {
            val created = FakeBookmark(nextBookmarkId++, tab.title, tab.currentUrl, folder.orEmpty())
            bookmarks.add(created)
            JSONObject()
                .put("bookmarked", true)
                .put("bookmark", JSONObject().put("id", created.id).put("title", created.title).put("url", created.url))
                .toString()
        }
    }

    override fun removeBookmark(bookmarkId: Long): Int = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER
        if (bookmarks.removeIf { it.id == bookmarkId }) 1 else 0
    }

    override fun removeHistoryEntry(historyId: Long): Int = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER
        if (browsingHistory.removeIf { it.id == historyId }) 1 else 0
    }

    override fun clearHistory(): Long = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER.toLong()
        val count = browsingHistory.size.toLong()
        browsingHistory.clear()
        count
    }

    override fun cancelDownload(downloadId: Long): String? = synchronized(lock) {
        if (!initialized) return null
        val item = downloads.firstOrNull { it.id == downloadId } ?: return null
        item.status = "canceled"
        JSONObject().put("id", item.id).put("filename", item.filename).put("state", JSONObject().put("status", item.status)).toString()
    }

    override fun removeDownload(downloadId: Long): Int = synchronized(lock) {
        if (!initialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER
        if (downloads.removeIf { it.id == downloadId }) 1 else 0
    }

    companion object {
        /**
         * Normalizes exact URLs (`https://...`, `domain.tld`, `localhost:8080`) vs bare/multi-word
         * search queries (`google`, `wikipedia`) into canonical URLs while preserving blocked
         * schemes verbatim, matching Rust `BrowserApp::normalize_omnibox_url`.
         */
        fun normalizeOmniboxInput(raw: String): String = normalizeOmniboxUrl(raw)

        private fun titleForUrl(url: String): String = when {
            url.contains("example.com") -> "Example Domain"
            url.contains("google.com/search") -> "Google Search"
            url.contains("google.com") -> "Google"
            url.contains("wikipedia") -> "Wikipedia"
            url.contains("rust-lang.org") -> "Rust Programming Language"
            else -> url.removePrefix("https://").removePrefix("http://").substringBefore('/')
        }
    }
}
