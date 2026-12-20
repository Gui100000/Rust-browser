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
        val label: String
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
    private var a11yRevision: Long = 1L

    /** Interactive link hit-regions registered for webpage touch hit-testing. */
    val webpageLinks = CopyOnWriteArrayList<WebpageLinkRegion>()

    /** Recorded telemetry for E2E assertions. */
    val createdProfileDirs = CopyOnWriteArrayList<String?>()
    val submittedOmniboxInputs = CopyOnWriteArrayList<String>()
    private val preseededRestoredTabs = CopyOnWriteArrayList<String>()

    fun seedRestoredTab(url: String) {
        preseededRestoredTabs.add(url)
    }
    val recordedTaps = CopyOnWriteArrayList<TapEvent>()
    val recordedZoomRequests = CopyOnWriteArrayList<Float>()
    val reloadedTabIds = CopyOnWriteArrayList<Long>()
    val switchedTabIds = CopyOnWriteArrayList<Long>()
    val closedTabIds = CopyOnWriteArrayList<Long>()
    val hotSwapModeCalls = CopyOnWriteArrayList<Int>()
    var currentExecutionMode: Int = BrowserFfiBridge.MODE_GUI
        private set
    var emergencyStopCallCount: Int = 0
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
    ): String = JSONObject()
        .put("width", width)
        .put("height", height)
        .put("orientation", orientation)
        .toString()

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
        BrowserFfiBridge.FFI_OK
    }

    override fun switchTab(tabId: Long): Int = synchronized(lock) {
        if (tabs.none { it.id == tabId }) return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        activeTabId = tabId
        switchedTabIds.add(tabId)
        BrowserFfiBridge.FFI_OK
    }

    override fun closeTab(tabId: Long): Int = synchronized(lock) {
        val idx = tabs.indexOfFirst { it.id == tabId }
        if (idx < 0) return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        tabs.removeAt(idx)
        closedTabIds.add(tabId)
        activeTabId = when {
            tabs.isEmpty() -> -1L
            idx < tabs.size -> tabs[idx].id
            else -> tabs.last().id
        }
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
        BrowserFfiBridge.FFI_OK
    }

    override fun goBack(): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        if (active.historyIndex > 0) {
            active.historyIndex--
            active.title = titleForUrl(active.currentUrl)
        }
        BrowserFfiBridge.FFI_OK
    }

    override fun goForward(): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        if (active.historyIndex + 1 < active.history.size) {
            active.historyIndex++
            active.title = titleForUrl(active.currentUrl)
        }
        BrowserFfiBridge.FFI_OK
    }

    override fun reloadActiveTab(): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        reloadedTabIds.add(active.id)
        BrowserFfiBridge.FFI_OK
    }

    override fun dispatchTouchTap(x: Float, y: Float, fingerId: Int): String = synchronized(lock) {
        recordedTaps.add(TapEvent(x, y, fingerId))
        val matchedLink = webpageLinks.firstOrNull { it.contains(x, y) }
        val outcome = JSONObject()
        if (matchedLink != null) {
            val active = activeTabLocked()
            if (active != null) {
                while (active.history.size > active.historyIndex + 1) {
                    active.history.removeAt(active.history.lastIndex)
                }
                active.history.add(matchedLink.targetUrl)
                active.historyIndex = active.history.lastIndex
                active.title = titleForUrl(matchedLink.targetUrl)
            }
            outcome.put("hit", true)
            outcome.put("target_url", matchedLink.targetUrl)
            outcome.put("label", matchedLink.label)
        } else {
            outcome.put("hit", false)
        }
        outcome.toString()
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

    override fun accessibilitySnapshotJson(): String = "{}"

    override fun dispatchAccessibilityAction(
        targetNodeId: Long,
        action: Int,
        value: String?
    ): String = "{}"

    override fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int =
        BrowserFfiBridge.FFI_OK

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
                        .put("title", active?.title ?: "Rust Browser")
                        .put("root_ids", JSONArray().put(1L).put(2L).put(3L))
                        .put("nodes", nodesObj)
                )
            )
        }

        if (active != null) {
            root.put(
                "active_tab",
                JSONObject()
                    .put("id", active.id)
                    .put("url", active.currentUrl)
                    .put("title", active.title)
                    .put("zoom", active.zoomFactor.toDouble())
            )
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

    override fun scrollViewport(deltaY: Float, deltaX: Float): Int = synchronized(lock) {
        val active = activeTabLocked() ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        active.scrollX = (active.scrollX + deltaX).coerceAtLeast(0f)
        active.scrollY = (active.scrollY + deltaY).coerceAtLeast(0f)
        BrowserFfiBridge.FFI_OK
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
