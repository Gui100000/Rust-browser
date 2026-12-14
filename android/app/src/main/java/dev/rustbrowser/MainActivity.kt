package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowInsets
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.roundToInt

/**
 * Minimal, pure-Android-SDK browser host shell backed by `crates/browser-app-ffi`.
 *
 * Provides omnibox navigation, Back/Forward/Reload, New Tab & Tab Switcher, responsive
 * Portrait/Landscape + safe-area viewport geometry reporting, Emergency Stop & AI Handoff/mode
 * toggle, and a TalkBack-friendly Accessibility Snapshot hook.
 */
class MainActivity : Activity() {

    private data class TabHistory(
        val entries: MutableList<String> = mutableListOf(),
        var index: Int = -1
    ) {
        fun push(url: String) {
            if (index >= 0 && index < entries.lastIndex) {
                entries.subList(index + 1, entries.size).clear()
            }
            if (entries.isEmpty() || entries.last() != url) {
                entries.add(url)
                index = entries.lastIndex
            }
        }

        fun canGoBack(): Boolean = index > 0
        fun canGoForward(): Boolean = index in 0 until entries.lastIndex
        fun current(): String? = entries.getOrNull(index)
        fun back(): String? = if (canGoBack()) entries[--index] else null
        fun forward(): String? = if (canGoForward()) entries[++index] else null
    }

    private val bridge = BrowserFfiBridge()
    private val tabHistories = mutableMapOf<Long, TabHistory>()

    private var activeTabId: Long = -1L
    private var currentExecutionMode: Int = BrowserFfiBridge.MODE_GUI
    private var safeTopDp: Int = 0
    private var safeRightDp: Int = 0
    private var safeBottomDp: Int = 0
    private var safeLeftDp: Int = 0

    private lateinit var rootLayout: LinearLayout
    private lateinit var urlInput: EditText
    private lateinit var backButton: Button
    private lateinit var forwardButton: Button
    private lateinit var reloadButton: Button
    private lateinit var newTabButton: Button
    private lateinit var tabSwitcherButton: Button
    private lateinit var emergencyStopButton: Button
    private lateinit var modeToggleButton: Button
    private lateinit var a11ySnapshotButton: Button
    private lateinit var statusBanner: TextView
    private lateinit var viewportSurface: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val metrics = resources.displayMetrics
        val logicalW = (metrics.widthPixels / metrics.density).roundToInt().coerceAtLeast(320)
        val logicalH = (metrics.heightPixels / metrics.density).roundToInt().coerceAtLeast(480)

        val initialized = bridge.create(
            viewportWidth = logicalW,
            viewportHeight = logicalH,
            scaleFactor = metrics.density,
            executionMode = currentExecutionMode
        )

        buildUi()
        setContentView(rootLayout)
        attachWindowInsetListener()

        if (!initialized) {
            statusBanner.text = "FFI Error: failed to initialize BrowserAppHandle"
            return
        }

        syncSystemMediaPreferences()
        reportViewportGeometry()

        val initialTabId = bridge.openTab(DEFAULT_HOME_URL)
        if (initialTabId > 0L) {
            activeTabId = initialTabId
            tabHistories.getOrPut(initialTabId) { TabHistory() }.push(DEFAULT_HOME_URL)
            urlInput.setText(DEFAULT_HOME_URL)
        }
        refreshUiState("Ready")
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        syncSystemMediaPreferences()
        reportViewportGeometry()
        refreshUiState(
            if (newConfig.orientation == Configuration.ORIENTATION_LANDSCAPE) {
                "Orientation: Landscape"
            } else {
                "Orientation: Portrait"
            }
        )
    }

    override fun onDestroy() {
        bridge.destroy()
        super.onDestroy()
    }

    private fun buildUi() {
        val touchMinPx = dpToPx(48)
        val padPx = dpToPx(8)

        rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padPx, padPx, padPx, padPx)
        }

        // Row 1: Omnibox URL bar + Go button
        val omniboxRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        urlInput = EditText(this).apply {
            hint = "https://example.com"
            contentDescription = "Address bar URL input"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            imeOptions = EditorInfo.IME_ACTION_GO
            minHeight = touchMinPx
            setSingleLine(true)
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_GO || actionId == EditorInfo.IME_ACTION_DONE) {
                    navigateToOmniboxUrl()
                    true
                } else {
                    false
                }
            }
        }

        val goButton = makeControlButton("Go", "Navigate to entered URL", touchMinPx) {
            navigateToOmniboxUrl()
        }

        omniboxRow.addView(
            urlInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        omniboxRow.addView(goButton)
        rootLayout.addView(omniboxRow)

        // Row 2: Back / Forward / Reload / New Tab / Tab Switcher
        val navRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        backButton = makeControlButton("<", "Navigate back", touchMinPx) {
            val history = tabHistories[activeTabId]
            val target = history?.back()
            if (target != null) {
                performNavigate(target, recordHistory = false)
            }
        }
        forwardButton = makeControlButton(">", "Navigate forward", touchMinPx) {
            val history = tabHistories[activeTabId]
            val target = history?.forward()
            if (target != null) {
                performNavigate(target, recordHistory = false)
            }
        }
        reloadButton = makeControlButton("Reload", "Reload active tab", touchMinPx) {
            val currentUrl = tabHistories[activeTabId]?.current()
                ?: urlInput.text.toString().trim().ifEmpty { DEFAULT_HOME_URL }
            performNavigate(currentUrl, recordHistory = false)
        }
        newTabButton = makeControlButton("+Tab", "Open a new browser tab", touchMinPx) {
            openNewTab(DEFAULT_HOME_URL)
        }
        tabSwitcherButton = makeControlButton("Tabs (1)", "Open tab switcher", touchMinPx) {
            showTabSwitcherDialog()
        }

        listOf(backButton, forwardButton, reloadButton, newTabButton, tabSwitcherButton).forEach {
            navRow.addView(
                it,
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        rootLayout.addView(navRow)

        // Row 3: Emergency Stop / AI Handoff Mode Toggle / Accessibility Snapshot
        val governanceRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        emergencyStopButton = makeControlButton(
            "STOP AI",
            "Emergency Stop: halt autonomous AI agent and take human control",
            touchMinPx
        ) {
            val status = bridge.emergencyStop()
            val message = "Emergency Stop (${BrowserFfiBridge.statusName(status)})"
            refreshUiState(message)
            statusBanner.announceForAccessibility(message)
        }.apply {
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#B00020"))
        }

        modeToggleButton = makeControlButton(
            "Mode: GUI",
            "Toggle execution mode between GUI and Headless",
            touchMinPx
        ) {
            val nextMode = if (currentExecutionMode == BrowserFfiBridge.MODE_GUI) {
                BrowserFfiBridge.MODE_HEADLESS
            } else {
                BrowserFfiBridge.MODE_GUI
            }
            val status = bridge.hotSwapMode(nextMode)
            if (status == BrowserFfiBridge.FFI_OK) {
                currentExecutionMode = nextMode
            }
            refreshUiState("Hot-swap mode (${BrowserFfiBridge.statusName(status)})")
        }

        a11ySnapshotButton = makeControlButton(
            "A11y Tree",
            "Inspect and announce accessibility snapshot from Rust engine",
            touchMinPx
        ) {
            val snapshot = bridge.accessibilitySnapshotJson()
            if (snapshot != null) {
                val summary = formatAccessibilitySummary(snapshot)
                viewportSurface.text = summary
                viewportSurface.announceForAccessibility("Accessibility snapshot updated")
                statusBanner.text = "A11y snapshot loaded (${snapshot.length} bytes)"
            } else {
                statusBanner.text = "A11y snapshot unavailable"
            }
        }

        listOf(emergencyStopButton, modeToggleButton, a11ySnapshotButton).forEach {
            governanceRow.addView(
                it,
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        rootLayout.addView(governanceRow)

        // Status banner (live accessibility region)
        statusBanner = TextView(this).apply {
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setPadding(padPx, padPx, padPx, padPx)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            contentDescription = "Browser status and AI handoff state"
        }
        rootLayout.addView(statusBanner)

        // Viewport surface displaying live FFI state & forwarding touch taps to Rust FFI
        viewportSurface = TextView(this).apply {
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setPadding(padPx, padPx, padPx, padPx)
            contentDescription = "Browser viewport surface"
            setOnTouchListener { view, event ->
                if (event.action == MotionEvent.ACTION_UP) {
                    val density = resources.displayMetrics.density.coerceAtLeast(1f)
                    val tapX = event.x / density
                    val tapY = event.y / density
                    bridge.dispatchTouchTap(tapX, tapY, 0)
                    view.performClick()
                }
                true
            }
        }

        val scrollContainer = ScrollView(this).apply {
            addView(viewportSurface)
        }
        rootLayout.addView(
            scrollContainer,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        )
    }

    private fun makeControlButton(
        label: String,
        description: String,
        minTouchPx: Int,
        onClick: () -> Unit
    ): Button = Button(this).apply {
        text = label
        contentDescription = description
        minHeight = minTouchPx
        minWidth = minTouchPx
        isAllCaps = false
        setOnClickListener { onClick() }
    }

    private fun attachWindowInsetListener() {
        rootLayout.setOnApplyWindowInsetsListener { view, insets ->
            val density = resources.displayMetrics.density.coerceAtLeast(1f)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val sysInsets = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
                )
                safeTopDp = (sysInsets.top / density).roundToInt()
                safeRightDp = (sysInsets.right / density).roundToInt()
                safeBottomDp = (sysInsets.bottom / density).roundToInt()
                safeLeftDp = (sysInsets.left / density).roundToInt()
                view.setPadding(
                    sysInsets.left + dpToPx(8),
                    sysInsets.top + dpToPx(8),
                    sysInsets.right + dpToPx(8),
                    sysInsets.bottom + dpToPx(8)
                )
            } else {
                @Suppress("DEPRECATION")
                run {
                    safeTopDp = (insets.systemWindowInsetTop / density).roundToInt()
                    safeRightDp = (insets.systemWindowInsetRight / density).roundToInt()
                    safeBottomDp = (insets.systemWindowInsetBottom / density).roundToInt()
                    safeLeftDp = (insets.systemWindowInsetLeft / density).roundToInt()
                    view.setPadding(
                        insets.systemWindowInsetLeft + dpToPx(8),
                        insets.systemWindowInsetTop + dpToPx(8),
                        insets.systemWindowInsetRight + dpToPx(8),
                        insets.systemWindowInsetBottom + dpToPx(8)
                    )
                }
            }
            reportViewportGeometry()
            insets
        }
    }

    private fun reportViewportGeometry(): String? {
        if (!bridge.isInitialized) return null
        val metrics = resources.displayMetrics
        val density = metrics.density.coerceAtLeast(1f)
        val logicalW = (metrics.widthPixels / density).roundToInt().coerceAtLeast(1)
        val logicalH = (metrics.heightPixels / density).roundToInt().coerceAtLeast(1)
        val orientation = if (resources.configuration.orientation == Configuration.ORIENTATION_LANDSCAPE) {
            BrowserFfiBridge.ORIENTATION_LANDSCAPE
        } else {
            BrowserFfiBridge.ORIENTATION_PORTRAIT
        }
        return bridge.updateViewportGeometryJson(
            width = logicalW,
            height = logicalH,
            devicePixelRatio = density,
            safeTop = safeTopDp,
            safeRight = safeRightDp,
            safeBottom = safeBottomDp,
            safeLeft = safeLeftDp,
            orientation = orientation
        )
    }

    private fun syncSystemMediaPreferences() {
        if (!bridge.isInitialized) return
        val nightMask = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        val colorScheme = when (nightMask) {
            Configuration.UI_MODE_NIGHT_YES -> BrowserFfiBridge.COLOR_SCHEME_DARK
            Configuration.UI_MODE_NIGHT_NO -> BrowserFfiBridge.COLOR_SCHEME_LIGHT
            else -> BrowserFfiBridge.COLOR_SCHEME_NO_PREFERENCE
        }
        val animScale = try {
            Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        } catch (_: Throwable) {
            1f
        }
        val reducedMotion = if (animScale == 0f) {
            BrowserFfiBridge.REDUCED_MOTION_REDUCE
        } else {
            BrowserFfiBridge.REDUCED_MOTION_NO_PREFERENCE
        }
        bridge.setMediaPreferences(
            colorScheme = colorScheme,
            contrast = BrowserFfiBridge.CONTRAST_NO_PREFERENCE,
            reducedMotion = reducedMotion
        )
    }

    private fun navigateToOmniboxUrl() {
        val raw = urlInput.text.toString().trim()
        if (raw.isEmpty()) return
        val normalized = if (raw.contains("://")) raw else "https://$raw"
        performNavigate(normalized, recordHistory = true)
    }

    private fun performNavigate(url: String, recordHistory: Boolean) {
        if (activeTabId <= 0L) {
            openNewTab(url)
            return
        }
        val status = bridge.navigateTab(activeTabId, url)
        if (status == BrowserFfiBridge.FFI_OK) {
            if (recordHistory) {
                tabHistories.getOrPut(activeTabId) { TabHistory() }.push(url)
            }
            urlInput.setText(url)
            refreshUiState("Navigated: $url")
        } else {
            refreshUiState("Navigation blocked/failed: ${BrowserFfiBridge.statusName(status)}")
        }
    }

    private fun openNewTab(url: String) {
        val tabId = bridge.openTab(url)
        if (tabId > 0L) {
            activeTabId = tabId
            tabHistories.getOrPut(tabId) { TabHistory() }.push(url)
            urlInput.setText(url)
            refreshUiState("Opened tab #$tabId")
        } else {
            val errCode = (-tabId).toInt()
            refreshUiState("Open tab failed: ${BrowserFfiBridge.statusName(errCode)}")
        }
    }

    private fun showTabSwitcherDialog() {
        val tabsJson = bridge.activeTabJson() ?: return
        val parsed = try {
            JSONObject(tabsJson)
        } catch (_: Throwable) {
            return
        }
        val tabsArray = parsed.optJSONArray("tabs") ?: JSONArray()
        if (tabsArray.length() == 0) {
            openNewTab(DEFAULT_HOME_URL)
            return
        }

        val labels = Array(tabsArray.length()) { idx ->
            val tab = tabsArray.getJSONObject(idx)
            val id = tab.optLong("id", -1L)
            val url = tab.optString("url", "")
            val marker = if (tab.optBoolean("active", false)) "* " else ""
            "$marker#$id: $url"
        }
        val tabIds = LongArray(tabsArray.length()) { idx ->
            tabsArray.getJSONObject(idx).optLong("id", -1L)
        }

        AlertDialog.Builder(this)
            .setTitle("Open Tabs (${tabsArray.length()})")
            .setItems(labels) { _, which ->
                val chosenId = tabIds[which]
                if (chosenId > 0L && bridge.switchTab(chosenId) == BrowserFfiBridge.FFI_OK) {
                    activeTabId = chosenId
                    tabHistories[chosenId]?.current()?.let { urlInput.setText(it) }
                    refreshUiState("Switched to tab #$chosenId")
                }
            }
            .setNeutralButton("Close Active Tab") { _, _ ->
                if (activeTabId > 0L && bridge.closeTab(activeTabId) == BrowserFfiBridge.FFI_OK) {
                    tabHistories.remove(activeTabId)
                    syncActiveTabFromFfi()
                    refreshUiState("Closed active tab")
                }
            }
            .setNegativeButton("Dismiss", null)
            .show()
    }

    private fun syncActiveTabFromFfi() {
        val raw = bridge.activeTabJson() ?: return
        val root = try {
            JSONObject(raw)
        } catch (_: Throwable) {
            return
        }
        val active = root.optJSONObject("active_tab")
        if (active != null) {
            activeTabId = active.optLong("id", -1L)
            val url = active.optString("url", "")
            if (url.isNotEmpty()) {
                urlInput.setText(url)
            }
        } else {
            activeTabId = -1L
        }
    }

    private fun refreshUiState(eventMessage: String) {
        val count = bridge.tabCount().coerceAtLeast(0L)
        tabSwitcherButton.text = "Tabs ($count)"
        modeToggleButton.text = if (currentExecutionMode == BrowserFfiBridge.MODE_GUI) {
            "Mode: GUI"
        } else {
            "Mode: Headless"
        }

        val history = tabHistories[activeTabId]
        backButton.isEnabled = history?.canGoBack() == true
        forwardButton.isEnabled = history?.canGoForward() == true

        val handoffJson = bridge.handoffStateJson()
        val handoffSummary = if (handoffJson != null) {
            try {
                val obj = JSONObject(handoffJson)
                val mode = obj.optString("mode", "unknown")
                val badge = obj.optString("status_badge", "")
                val estop = obj.optBoolean("emergency_stop_triggered", false)
                "Handoff=$mode${if (badge.isNotEmpty()) " ($badge)" else ""}${if (estop) " [STOPPED]" else ""}"
            } catch (_: Throwable) {
                "Handoff=available"
            }
        } else {
            "Handoff=unavailable"
        }

        statusBanner.text = "$eventMessage | $handoffSummary"

        val layoutJson = reportViewportGeometry()
        val activeTabJson = bridge.activeTabJson()
        val summaryJson = bridge.statusSummaryJson()

        viewportSurface.text = buildString {
            appendLine("=== Rust-browser Android Shell ===")
            appendLine("Active Tab ID: $activeTabId (Total Tabs: $count)")
            appendLine("Handoff: $handoffSummary")
            appendLine()
            if (activeTabJson != null) {
                appendLine("--- Active Tab State ---")
                appendLine(prettyJson(activeTabJson))
                appendLine()
            }
            if (layoutJson != null) {
                appendLine("--- Responsive Viewport Geometry ---")
                appendLine(prettyJson(layoutJson))
                appendLine()
            }
            if (summaryJson != null) {
                appendLine("--- App Status Summary ---")
                appendLine(prettyJson(summaryJson))
            }
        }
    }

    private fun formatAccessibilitySummary(snapshotJson: String): String = buildString {
        appendLine("=== Accessibility Snapshot (TalkBack / WCAG 2.2) ===")
        appendLine(prettyJson(snapshotJson))
    }

    private fun prettyJson(raw: String): String = try {
        JSONObject(raw).toString(2)
    } catch (_: Throwable) {
        raw
    }

    private fun dpToPx(dp: Int): Int = (dp * resources.displayMetrics.density).roundToInt()

    companion object {
        private const val DEFAULT_HOME_URL = "https://example.com"
    }
}
