package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import kotlin.math.roundToInt

/**
 * Pure-Android-SDK mobile browser host shell backed by `crates/browser-app-ffi`.
 *
 * Renders live RGBA webpage bitmaps in [AccessibleViewportView] with touch scrolling, TalkBack
 * virtual accessibility projection, a Stitch indigo/light top omnibox + Human/AI Agent mode
 * indicator, and an ergonomic >=48dp bottom navigation bar with crimson Emergency Stop.
 */
class MainActivity : Activity() {

    private val bridge = BrowserFfiBridge()
    private val ffiExecutor: ExecutorService = Executors.newSingleThreadExecutor()

    @Volatile
    private var activeTabId: Long = -1L

    @Volatile
    private var activeTabUrl: String = ""

    @Volatile
    private var currentExecutionMode: Int = BrowserFfiBridge.MODE_GUI

    private var safeTopPx: Int = 0
    private var safeRightPx: Int = 0
    private var safeBottomPx: Int = 0
    private var safeLeftPx: Int = 0
    private var safeTopDp: Int = 0
    private var safeRightDp: Int = 0
    private var safeBottomDp: Int = 0
    private var safeLeftDp: Int = 0

    @Volatile
    private var viewportWidthDp: Int = 360

    @Volatile
    private var viewportHeightDp: Int = 640

    private val viewportMotionLock = Any()
    private var pendingScrollDeltaXDp: Float = 0f
    private var pendingScrollDeltaYDp: Float = 0f
    private var pendingZoomFactor: Float? = null
    private var pendingZoomFocusXDp: Float = 0f
    private var pendingZoomFocusYDp: Float = 0f
    private var viewportMotionTaskQueued: Boolean = false

    @Volatile
    private var currentViewportZoom: Float = 1.0f

    private var predictiveBackCallback: OnBackInvokedCallback? = null
    private lateinit var backNavigationController: BackNavigationController
    private val uiSnapshotRevisionTracker = UiSnapshotRevisionTracker()
    private var accessibilityManager: AccessibilityManager? = null
    private var accessibilityStateChangeListener: AccessibilityManager.AccessibilityStateChangeListener? = null

    private lateinit var rootLayout: LinearLayout
    private lateinit var topBar: LinearLayout
    private lateinit var topDivider: View
    private lateinit var modeBadge: TextView
    private lateinit var urlInput: EditText
    private lateinit var goReloadButton: Button
    private lateinit var statusBanner: TextView
    private lateinit var viewportSurface: AccessibleViewportView
    private lateinit var bottomDivider: View
    private lateinit var bottomBar: LinearLayout
    private lateinit var backButton: Button
    private lateinit var forwardButton: Button
    private lateinit var tabSwitcherButton: Button
    private lateinit var newTabButton: Button
    private lateinit var modeToggleButton: Button
    private lateinit var emergencyStopButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val metrics = resources.displayMetrics
        val density = metrics.density.coerceAtLeast(1f)
        val logicalW = (metrics.widthPixels / density).roundToInt().coerceAtLeast(320)
        val logicalH = (metrics.heightPixels / density).roundToInt().coerceAtLeast(480)
        viewportWidthDp = logicalW
        viewportHeightDp = (logicalH - 132).coerceAtLeast(240)

        val initialized = bridge.create(
            viewportWidth = logicalW,
            viewportHeight = logicalH,
            scaleFactor = density,
            executionMode = currentExecutionMode
        )

        buildUi()
        setContentView(rootLayout)
        attachWindowInsetListener()
        setupBackNavigation()
        setupAccessibilityStateListener()
        applyModeChromeStyling(isAiMode = false)

        if (!initialized) {
            showStatusBanner("FFI Error: failed to initialize Rust browser engine", isError = true)
            viewportSurface.setOverlayState(
                loading = false,
                errorMessage = "Failed to initialize native browser engine"
            )
            return
        }

        syncSystemMediaPreferences()
        reportViewportGeometry()
        loadInitialStartupTab(DEFAULT_HOME_URL)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        syncSystemMediaPreferences()
        reportViewportGeometry()
        val label = if (newConfig.orientation == Configuration.ORIENTATION_LANDSCAPE) {
            "Landscape"
        } else {
            "Portrait"
        }
        scheduleViewportRefresh("Orientation: $label", showBanner = false)
    }

    override fun onDestroy() {
        accessibilityStateChangeListener?.let { listener ->
            accessibilityManager?.removeAccessibilityStateChangeListener(listener)
        }
        accessibilityStateChangeListener = null
        accessibilityManager = null
        if (::backNavigationController.isInitialized) {
            backNavigationController.onDestroy()
        }
        if (!ffiExecutor.isShutdown) {
            try {
                ffiExecutor.execute {
                    bridge.destroy()
                }
            } catch (_: RejectedExecutionException) {
                // Executor already shutting down during teardown.
            } finally {
                ffiExecutor.shutdown()
            }
        }
        super.onDestroy()
    }

    @Deprecated("Deprecated in Android 13; kept for API 26-32 compatibility")
    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (::backNavigationController.isInitialized &&
            backNavigationController.handleLegacyBackPressed()
        ) {
            return
        }
        super.onBackPressed()
    }

    private fun setupBackNavigation() {
        val isApi33OrHigher = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
        if (isApi33OrHigher) {
            predictiveBackCallback = OnBackInvokedCallback {
                backNavigationController.onPredictiveBackInvoked()
            }
        }
        backNavigationController = BackNavigationController(
            isApi33OrHigher = isApi33OrHigher,
            registerCallback = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    predictiveBackCallback?.let { callback ->
                        onBackInvokedDispatcher.registerOnBackInvokedCallback(
                            OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                            callback
                        )
                    }
                }
            },
            unregisterCallback = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    predictiveBackCallback?.let { callback ->
                        onBackInvokedDispatcher.unregisterOnBackInvokedCallback(callback)
                    }
                }
            },
            onNavigateBack = {
                performHistoryNavigation(forward = false)
            }
        )
    }

    private fun setupAccessibilityStateListener() {
        val manager = getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            ?: return
        val listener = AccessibilityManager.AccessibilityStateChangeListener { enabled ->
            handleAccessibilityStateChange(
                tracker = uiSnapshotRevisionTracker,
                enabled = enabled,
                onEnabledRefresh = {
                    runOnFfiThread {
                        val uiSnapshot = captureUiSnapshot(forceA11yRefresh = true)
                        postToUi {
                            applyUiSnapshot(
                                uiSnapshot,
                                eventMessage = null,
                                showBanner = false,
                                isError = false,
                                syncUrlBar = false
                            )
                        }
                    }
                },
                onDisabledClear = {
                    postToUi {
                        viewportSurface.clearAccessibilityTree()
                    }
                }
            )
        }
        manager.addAccessibilityStateChangeListener(listener)
        accessibilityManager = manager
        accessibilityStateChangeListener = listener
    }

    private fun buildUi() {
        val touchMinPx = dpToPx(48)

        rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(COLOR_SURFACE_WHITE)
        }

        // Top Bar: Mode Badge + Rounded Pill Omnibox + Go/Reload Button
        topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            elevation = dpToPx(4).toFloat()
            setBackgroundColor(COLOR_HUMAN_TOP_BG)
            setPadding(dpToPx(10), dpToPx(8), dpToPx(10), dpToPx(8))
        }

        modeBadge = TextView(this).apply {
            text = "HUMAN"
            contentDescription = "Current control mode: Human. Tap to toggle Human or AI Agent mode"
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            gravity = Gravity.CENTER
            minHeight = touchMinPx
            setPadding(dpToPx(10), dpToPx(6), dpToPx(10), dpToPx(6))
            isClickable = true
            isFocusable = true
            setOnClickListener { toggleHumanAgentMode() }
        }

        urlInput = EditText(this).apply {
            hint = "Search or enter URL"
            contentDescription = "Address bar URL input"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            imeOptions = EditorInfo.IME_ACTION_GO
            textSize = 14f
            minHeight = touchMinPx
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setPadding(dpToPx(14), dpToPx(8), dpToPx(14), dpToPx(8))
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_GO || actionId == EditorInfo.IME_ACTION_DONE) {
                    navigateToOmniboxUrl()
                    true
                } else {
                    false
                }
            }
        }

        goReloadButton = Button(this).apply {
            text = "Go"
            contentDescription = "Navigate to URL or reload active tab"
            textSize = 13f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            isAllCaps = false
            minHeight = touchMinPx
            minWidth = touchMinPx
            setPadding(dpToPx(12), 0, dpToPx(12), 0)
            stateListAnimator = null
            setOnClickListener {
                val entered = urlInput.text.toString().trim()
                if (entered.isNotEmpty() && entered != activeTabUrl) {
                    navigateToOmniboxUrl()
                } else {
                    performReloadActiveTab()
                }
            }
        }

        topBar.addView(
            modeBadge,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                touchMinPx
            ).apply {
                marginEnd = dpToPx(8)
            }
        )
        topBar.addView(
            urlInput,
            LinearLayout.LayoutParams(0, touchMinPx, 1f).apply {
                marginEnd = dpToPx(8)
            }
        )
        topBar.addView(
            goReloadButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                touchMinPx
            )
        )
        rootLayout.addView(
            topBar,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        topDivider = View(this).apply {
            setBackgroundColor(COLOR_HUMAN_BORDER)
        }
        rootLayout.addView(
            topDivider,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dpToPx(1))
        )

        // Compact alert/status strip (hidden during normal browsing, visible on alerts/errors)
        statusBanner = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setPadding(dpToPx(12), dpToPx(6), dpToPx(12), dpToPx(6))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            contentDescription = "Browser status and AI handoff state"
            visibility = View.GONE
        }
        rootLayout.addView(
            statusBanner,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        // Full-bleed central RGBA bitmap + TalkBack accessibility viewport
        viewportSurface = AccessibleViewportView(
            context = this,
            bridge = bridge,
            ffiExecutor = ffiExecutor,
            onActionDispatched = { _ ->
                scheduleViewportRefresh("Assistive action dispatched", showBanner = false)
            },
            onViewportScrolled = { deltaXDp, deltaYDp ->
                handleViewportScroll(deltaXDp, deltaYDp)
            },
            onViewportZoomed = { zoomFactor, focusXDp, focusYDp ->
                handleViewportZoom(zoomFactor, focusXDp, focusYDp)
            },
            onViewportTapped = { xDp, yDp ->
                handleViewportTap(xDp, yDp)
            },
            onViewportResized = { widthPx, heightPx ->
                val density = resources.displayMetrics.density.coerceAtLeast(1f)
                viewportWidthDp = (widthPx / density).roundToInt().coerceAtLeast(160)
                viewportHeightDp = (heightPx / density).roundToInt().coerceAtLeast(160)
                scheduleViewportRefresh(null, showBanner = false)
            }
        )
        rootLayout.addView(
            viewportSurface,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        )

        bottomDivider = View(this).apply {
            setBackgroundColor(COLOR_BOTTOM_DIVIDER)
        }
        rootLayout.addView(
            bottomDivider,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dpToPx(1))
        )

        // Bottom Navigation Bar: Back, Forward, Tabs (N), +Tab, Human/Agent, Stop AI
        bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            elevation = dpToPx(8).toFloat()
            setBackgroundColor(COLOR_SURFACE_WHITE)
            setPadding(dpToPx(6), dpToPx(6), dpToPx(6), dpToPx(6))
        }

        backButton = makeNavButton("<", "Navigate back", touchMinPx) {
            performHistoryNavigation(forward = false)
        }
        forwardButton = makeNavButton(">", "Navigate forward", touchMinPx) {
            performHistoryNavigation(forward = true)
        }
        tabSwitcherButton = makeNavButton("Tabs (1)", "Open tab switcher", touchMinPx) {
            showTabSwitcherDialog()
        }
        newTabButton = makeNavButton("+Tab", "Open a new browser tab", touchMinPx) {
            openNewTab(DEFAULT_HOME_URL)
        }
        modeToggleButton = makeNavButton(
            "Human",
            "Toggle between Human and AI Agent control mode",
            touchMinPx
        ) {
            toggleHumanAgentMode()
        }
        emergencyStopButton = makeNavButton(
            "Stop AI",
            "Emergency Stop: halt autonomous AI agent and take human control",
            touchMinPx
        ) {
            triggerEmergencyStop()
        }.apply {
            setTextColor(Color.WHITE)
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            background = makePillDrawable(COLOR_CRIMSON_STOP, Color.TRANSPARENT, dpToPx(14))
        }

        val navItems = listOf(
            backButton to 0.75f,
            forwardButton to 0.75f,
            tabSwitcherButton to 1.15f,
            newTabButton to 0.9f,
            modeToggleButton to 1.15f,
            emergencyStopButton to 1.1f
        )
        navItems.forEachIndexed { idx, (btn, weight) ->
            bottomBar.addView(
                btn,
                LinearLayout.LayoutParams(0, touchMinPx, weight).apply {
                    marginStart = if (idx == 0) 0 else dpToPx(4)
                }
            )
        }
        rootLayout.addView(
            bottomBar,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
    }

    private fun makeNavButton(
        label: String,
        description: String,
        minTouchPx: Int,
        onClick: () -> Unit
    ): Button = Button(this).apply {
        text = label
        contentDescription = description
        textSize = 12f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setTextColor(COLOR_INK_PRIMARY)
        background = makePillDrawable(COLOR_NAV_PILL_BG, COLOR_NAV_PILL_BORDER, dpToPx(14))
        minHeight = minTouchPx
        minWidth = minTouchPx
        isAllCaps = false
        setSingleLine(true)
        ellipsize = TextUtils.TruncateAt.END
        setPadding(dpToPx(4), 0, dpToPx(4), 0)
        stateListAnimator = null
        setOnClickListener { onClick() }
    }

    private fun makePillDrawable(fillColor: Int, strokeColor: Int, radiusPx: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx.toFloat()
            setColor(fillColor)
            if (strokeColor != Color.TRANSPARENT) {
                setStroke(dpToPx(1), strokeColor)
            }
        }

    private fun applyModeChromeStyling(isAiMode: Boolean) {
        if (isAiMode) {
            topBar.setBackgroundColor(COLOR_AI_TOP_BG)
            topDivider.setBackgroundColor(COLOR_AI_ACCENT)
            modeBadge.text = "AI AGENT"
            modeBadge.contentDescription = "Current control mode: AI Agent. Tap to switch to Human mode"
            modeBadge.setTextColor(Color.WHITE)
            modeBadge.background = makePillDrawable(COLOR_AI_ACCENT, Color.TRANSPARENT, dpToPx(16))

            urlInput.setTextColor(Color.WHITE)
            urlInput.setHintTextColor(Color.parseColor("#A5B4FC"))
            urlInput.background = makePillDrawable(COLOR_AI_OMNIBOX_BG, COLOR_AI_OMNIBOX_BORDER, dpToPx(24))

            goReloadButton.setTextColor(Color.WHITE)
            goReloadButton.background = makePillDrawable(COLOR_AI_ACCENT, Color.TRANSPARENT, dpToPx(20))

            modeToggleButton.text = "AI Agent"
            modeToggleButton.setTextColor(Color.WHITE)
            modeToggleButton.background = makePillDrawable(COLOR_AI_ACCENT, Color.TRANSPARENT, dpToPx(14))

            window.statusBarColor = COLOR_AI_TOP_BG
        } else {
            topBar.setBackgroundColor(COLOR_HUMAN_TOP_BG)
            topDivider.setBackgroundColor(COLOR_HUMAN_BORDER)
            modeBadge.text = "HUMAN"
            modeBadge.contentDescription = "Current control mode: Human. Tap to switch to AI Agent mode"
            modeBadge.setTextColor(Color.WHITE)
            modeBadge.background = makePillDrawable(COLOR_INDIGO_PRIMARY, Color.TRANSPARENT, dpToPx(16))

            urlInput.setTextColor(COLOR_INK_PRIMARY)
            urlInput.setHintTextColor(COLOR_INK_MUTED)
            urlInput.background = makePillDrawable(COLOR_SURFACE_WHITE, COLOR_HUMAN_BORDER, dpToPx(24))

            goReloadButton.setTextColor(Color.WHITE)
            goReloadButton.background = makePillDrawable(COLOR_INDIGO_PRIMARY, Color.TRANSPARENT, dpToPx(20))

            modeToggleButton.text = "Human"
            modeToggleButton.setTextColor(COLOR_INDIGO_PRIMARY)
            modeToggleButton.background = makePillDrawable(COLOR_HUMAN_TOP_BG, COLOR_HUMAN_BORDER, dpToPx(14))

            window.statusBarColor = COLOR_HUMAN_TOP_BG
        }
    }

    private fun showStatusBanner(message: String, isError: Boolean) {
        statusBanner.text = message
        statusBanner.visibility = View.VISIBLE
        if (isError) {
            statusBanner.setBackgroundColor(Color.parseColor("#FEF2F2"))
            statusBanner.setTextColor(COLOR_CRIMSON_STOP)
        } else {
            statusBanner.setBackgroundColor(COLOR_HUMAN_TOP_BG)
            statusBanner.setTextColor(COLOR_INDIGO_PRIMARY)
        }
    }

    private fun hideStatusBanner() {
        statusBanner.visibility = View.GONE
    }

    private fun attachWindowInsetListener() {
        rootLayout.setOnApplyWindowInsetsListener { _, insets ->
            val density = resources.displayMetrics.density.coerceAtLeast(1f)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val sysInsets = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
                )
                safeTopPx = sysInsets.top
                safeRightPx = sysInsets.right
                safeBottomPx = sysInsets.bottom
                safeLeftPx = sysInsets.left
            } else {
                @Suppress("DEPRECATION")
                run {
                    safeTopPx = insets.systemWindowInsetTop
                    safeRightPx = insets.systemWindowInsetRight
                    safeBottomPx = insets.systemWindowInsetBottom
                    safeLeftPx = insets.systemWindowInsetLeft
                }
            }
            safeTopDp = (safeTopPx / density).roundToInt()
            safeRightDp = (safeRightPx / density).roundToInt()
            safeBottomDp = (safeBottomPx / density).roundToInt()
            safeLeftDp = (safeLeftPx / density).roundToInt()

            topBar.setPadding(
                safeLeftPx + dpToPx(10),
                safeTopPx + dpToPx(8),
                safeRightPx + dpToPx(10),
                dpToPx(8)
            )
            bottomBar.setPadding(
                safeLeftPx + dpToPx(6),
                dpToPx(6),
                safeRightPx + dpToPx(6),
                safeBottomPx + dpToPx(6)
            )
            reportViewportGeometry()
            insets
        }
    }

    private data class ViewportGeometry(
        val width: Int,
        val height: Int,
        val density: Float,
        val safeTop: Int,
        val safeRight: Int,
        val safeBottom: Int,
        val safeLeft: Int,
        val orientation: Int
    )

    private fun captureViewportGeometry(): ViewportGeometry {
        val metrics = resources.displayMetrics
        val density = metrics.density.coerceAtLeast(1f)
        val logicalW = (metrics.widthPixels / density).roundToInt().coerceAtLeast(1)
        val logicalH = (metrics.heightPixels / density).roundToInt().coerceAtLeast(1)
        val orientation = if (resources.configuration.orientation == Configuration.ORIENTATION_LANDSCAPE) {
            BrowserFfiBridge.ORIENTATION_LANDSCAPE
        } else {
            BrowserFfiBridge.ORIENTATION_PORTRAIT
        }
        return ViewportGeometry(
            width = logicalW,
            height = logicalH,
            density = density,
            safeTop = safeTopDp,
            safeRight = safeRightDp,
            safeBottom = safeBottomDp,
            safeLeft = safeLeftDp,
            orientation = orientation
        )
    }

    private fun applyViewportGeometry(geometry: ViewportGeometry) {
        if (!bridge.isInitialized) return
        bridge.updateViewportGeometryJson(
            width = geometry.width,
            height = geometry.height,
            devicePixelRatio = geometry.density,
            safeTop = geometry.safeTop,
            safeRight = geometry.safeRight,
            safeBottom = geometry.safeBottom,
            safeLeft = geometry.safeLeft,
            orientation = geometry.orientation
        )
    }

    private fun reportViewportGeometry() {
        if (!bridge.isInitialized) return
        val geometry = captureViewportGeometry()
        runOnFfiThread {
            applyViewportGeometry(geometry)
        }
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
        runOnFfiThread {
            if (!bridge.isInitialized) return@runOnFfiThread
            bridge.setMediaPreferences(
                colorScheme = colorScheme,
                contrast = BrowserFfiBridge.CONTRAST_NO_PREFERENCE,
                reducedMotion = reducedMotion
            )
        }
    }

    private fun hideSoftKeyboard() {
        val imm = getSystemService(INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.hideSoftInputFromWindow(urlInput.windowToken, 0)
        urlInput.clearFocus()
    }

    private fun loadInitialStartupTab(url: String) {
        submitOmniboxInput(url)
    }

    private fun navigateToOmniboxUrl() {
        val raw = urlInput.text.toString().trim()
        if (raw.isEmpty()) return
        hideSoftKeyboard()
        submitOmniboxInput(raw)
    }

    private fun submitOmniboxInput(rawUrl: String) {
        resetViewportZoomState()
        viewportSurface.setOverlayState(loading = true, errorMessage = null)
        hideStatusBanner()

        runOnFfiThread {
            val status = bridge.submitOmniboxUrl(rawUrl)
            val shouldPaintFrame = status == BrowserFfiBridge.FFI_OK ||
                status == BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
            val frame = if (shouldPaintFrame) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot()

            postToUi {
                when (status) {
                    BrowserFfiBridge.FFI_OK -> {
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        viewportSurface.updateBitmapFrame(frame)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = null,
                            showBanner = false,
                            isError = false,
                            syncUrlBar = true
                        )
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED -> {
                        val errText = "Unable to load page. Check your connection or select Reload."
                        if (frame != null) {
                            viewportSurface.setOverlayState(loading = false, errorMessage = null)
                            viewportSurface.updateBitmapFrame(frame)
                        } else {
                            viewportSurface.setOverlayState(loading = false, errorMessage = errText)
                        }
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED -> {
                        val errText = "Navigation blocked: ${BrowserFfiBridge.statusName(status)}"
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                    else -> {
                        val errText = "Unable to load page (${BrowserFfiBridge.statusName(status)})"
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                }
            }
        }
    }

    private fun performHistoryNavigation(forward: Boolean) {
        resetViewportZoomState()
        viewportSurface.setOverlayState(loading = true, errorMessage = null)
        hideStatusBanner()

        runOnFfiThread {
            val status = if (forward) bridge.goForward() else bridge.goBack()
            val shouldPaintFrame = status == BrowserFfiBridge.FFI_OK ||
                status == BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
            val frame = if (shouldPaintFrame) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot()

            postToUi {
                when (status) {
                    BrowserFfiBridge.FFI_OK -> {
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        viewportSurface.updateBitmapFrame(frame)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = null,
                            showBanner = false,
                            isError = false,
                            syncUrlBar = true
                        )
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED -> {
                        val errText = "Unable to load page. Check your connection or select Reload."
                        if (frame != null) {
                            viewportSurface.setOverlayState(loading = false, errorMessage = null)
                            viewportSurface.updateBitmapFrame(frame)
                        } else {
                            viewportSurface.setOverlayState(loading = false, errorMessage = errText)
                        }
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED -> {
                        val errText = "Navigation blocked: ${BrowserFfiBridge.statusName(status)}"
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                    else -> {
                        val errText = "Navigation failed: ${BrowserFfiBridge.statusName(status)}"
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                }
            }
        }
    }

    private fun performReloadActiveTab() {
        viewportSurface.setOverlayState(loading = true, errorMessage = null)
        hideStatusBanner()

        runOnFfiThread {
            val status = bridge.reloadActiveTab()
            val shouldPaintFrame = status == BrowserFfiBridge.FFI_OK ||
                status == BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
            val frame = if (shouldPaintFrame) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot()

            postToUi {
                when (status) {
                    BrowserFfiBridge.FFI_OK -> {
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        viewportSurface.updateBitmapFrame(frame)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = null,
                            showBanner = false,
                            isError = false,
                            syncUrlBar = true
                        )
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED -> {
                        val errText = "Unable to load page. Check your connection or select Reload."
                        if (frame != null) {
                            viewportSurface.setOverlayState(loading = false, errorMessage = null)
                            viewportSurface.updateBitmapFrame(frame)
                        } else {
                            viewportSurface.setOverlayState(loading = false, errorMessage = errText)
                        }
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED -> {
                        val errText = "Navigation blocked: ${BrowserFfiBridge.statusName(status)}"
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                    else -> {
                        val errText = "Reload failed: ${BrowserFfiBridge.statusName(status)}"
                        viewportSurface.setOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = true
                        )
                    }
                }
            }
        }
    }

    private fun openNewTab(url: String) {
        resetViewportZoomState()
        viewportSurface.setOverlayState(loading = true, errorMessage = null)
        hideStatusBanner()
        urlInput.setText(url)

        runOnFfiThread {
            val tabId = bridge.openTab(url)
            val frame = if (tabId > 0L) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot()

            postToUi {
                if (tabId > 0L) {
                    activeTabId = tabId
                    viewportSurface.setOverlayState(loading = false, errorMessage = null)
                    viewportSurface.updateBitmapFrame(frame)
                    applyUiSnapshot(
                        uiSnapshot,
                        eventMessage = null,
                        showBanner = false,
                        isError = false,
                        syncUrlBar = true
                    )
                } else {
                    val errCode = (-tabId).toInt()
                    val errText = "Open tab failed: ${BrowserFfiBridge.statusName(errCode)}"
                    viewportSurface.setOverlayState(loading = false, errorMessage = errText)
                    applyUiSnapshot(
                        uiSnapshot,
                        eventMessage = errText,
                        showBanner = true,
                        isError = true,
                        syncUrlBar = true
                    )
                }
            }
        }
    }

    private fun toggleHumanAgentMode() {
        val nextMode = if (currentExecutionMode == BrowserFfiBridge.MODE_GUI) {
            BrowserFfiBridge.MODE_HEADLESS
        } else {
            BrowserFfiBridge.MODE_GUI
        }
        runOnFfiThread {
            val status = bridge.hotSwapMode(nextMode)
            if (status == BrowserFfiBridge.FFI_OK) {
                currentExecutionMode = nextMode
            }
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                val isAi = currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS
                applyModeChromeStyling(isAiMode = isAi)
                val msg = if (isAi) "AI Agent mode active" else "Human mode active"
                applyUiSnapshot(uiSnapshot, eventMessage = msg, showBanner = true, isError = false)
                statusBanner.announceForAccessibility(msg)
            }
        }
    }

    private fun triggerEmergencyStop() {
        runOnFfiThread {
            val status = bridge.emergencyStop()
            if (status == BrowserFfiBridge.FFI_OK) {
                currentExecutionMode = BrowserFfiBridge.MODE_GUI
            }
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                applyModeChromeStyling(isAiMode = false)
                val msg = "Emergency Stop: AI halted (${BrowserFfiBridge.statusName(status)})"
                applyUiSnapshot(uiSnapshot, eventMessage = msg, showBanner = true, isError = true)
                statusBanner.announceForAccessibility(msg)
            }
        }
    }

    private fun resetViewportZoomState() {
        currentViewportZoom = 1.0f
        if (::viewportSurface.isInitialized) {
            viewportSurface.setViewportZoom(1.0f)
        }
    }

    private fun handleViewportScroll(deltaXDp: Float, deltaYDp: Float) {
        if (!deltaXDp.isFinite() || !deltaYDp.isFinite() || (deltaXDp == 0f && deltaYDp == 0f)) {
            return
        }
        val shouldSchedule = synchronized(viewportMotionLock) {
            pendingScrollDeltaXDp += deltaXDp
            pendingScrollDeltaYDp += deltaYDp
            if (viewportMotionTaskQueued) {
                false
            } else {
                viewportMotionTaskQueued = true
                true
            }
        }
        if (shouldSchedule) {
            scheduleViewportMotionFlush()
        }
    }

    private fun handleViewportZoom(zoomFactor: Float, focusXDp: Float, focusYDp: Float) {
        if (!zoomFactor.isFinite() || zoomFactor <= 0f) return
        val clamped = AccessibleViewportView.clampViewportZoom(zoomFactor)
        val shouldSchedule = synchronized(viewportMotionLock) {
            pendingZoomFactor = clamped
            pendingZoomFocusXDp = if (focusXDp.isFinite()) focusXDp else 0f
            pendingZoomFocusYDp = if (focusYDp.isFinite()) focusYDp else 0f
            if (viewportMotionTaskQueued) {
                false
            } else {
                viewportMotionTaskQueued = true
                true
            }
        }
        if (shouldSchedule) {
            scheduleViewportMotionFlush()
        }
    }

    private fun scheduleViewportMotionFlush() {
        val scheduled = runOnFfiThread {
            var dx: Float
            var dy: Float
            var targetZoom: Float?
            var focusX: Float
            var focusY: Float
            synchronized(viewportMotionLock) {
                dx = pendingScrollDeltaXDp
                dy = pendingScrollDeltaYDp
                targetZoom = pendingZoomFactor
                focusX = pendingZoomFocusXDp
                focusY = pendingZoomFocusYDp
                pendingScrollDeltaXDp = 0f
                pendingScrollDeltaYDp = 0f
                pendingZoomFactor = null
                viewportMotionTaskQueued = false
            }

            var updated = false
            val zoomRequest = targetZoom
            if (zoomRequest != null) {
                val previousZoom = currentViewportZoom
                val appliedZoom = bridge.setViewportZoom(zoomRequest)
                if (appliedZoom != null) {
                    currentViewportZoom = appliedZoom
                    updated = true
                    if (previousZoom > 0f && focusX.isFinite() && focusY.isFinite()) {
                        val ratioDelta = (appliedZoom / previousZoom) - 1f
                        dx += focusX * ratioDelta
                        dy += focusY * ratioDelta
                    }
                }
            }

            if ((dx != 0f || dy != 0f) && dx.isFinite() && dy.isFinite()) {
                if (bridge.scrollViewport(deltaY = dy, deltaX = dx) == BrowserFfiBridge.FFI_OK) {
                    updated = true
                }
            }

            if (updated) {
                val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
                val isA11yActive = viewportSurface.isAccessibilityActive()
                var parsedA11y: AccessibleViewportView.ParsedA11ySnapshot? = null
                var a11yUnchanged = true
                if (isA11yActive) {
                    val request = uiSnapshotRevisionTracker.nextRequest(
                        isAccessibilityActive = true,
                        forceA11yRefresh = false
                    )
                    val snapshotJson = bridge.uiSnapshotJson(
                        includeTabs = false,
                        includeA11y = request.includeA11y,
                        lastA11yRevision = request.lastA11yRevision
                    )
                    if (!snapshotJson.isNullOrBlank()) {
                        try {
                            val root = JSONObject(snapshotJson)
                            val reportedRevision = root.optLong("a11y_revision", 0L)
                            a11yUnchanged = root.optBoolean("a11y_unchanged", false)
                            val a11yObj = if (!a11yUnchanged) root.optJSONObject("accessibility") else null
                            if (a11yObj != null) {
                                parsedA11y = AccessibleViewportView.parseAccessibilitySnapshot(a11yObj)
                            }
                            uiSnapshotRevisionTracker.recordSnapshotResult(
                                includeA11y = request.includeA11y,
                                reportedRevision = reportedRevision,
                                hasParsedA11y = parsedA11y != null,
                                a11yUnchanged = a11yUnchanged
                            )
                        } catch (_: Throwable) {
                            a11yUnchanged = true
                        }
                    }
                }
                val syncedZoom = currentViewportZoom
                postToUi {
                    viewportSurface.setViewportZoom(syncedZoom)
                    viewportSurface.updateBitmapFrame(frame)
                    if (isA11yActive) {
                        viewportSurface.refreshParsedAccessibilitySnapshot(
                            parsed = parsedA11y,
                            a11yUnchanged = a11yUnchanged
                        )
                    }
                }
            }
        }
        if (!scheduled) {
            synchronized(viewportMotionLock) {
                pendingScrollDeltaXDp = 0f
                pendingScrollDeltaYDp = 0f
                pendingZoomFactor = null
                viewportMotionTaskQueued = false
            }
        }
    }

    private fun handleViewportTap(xDp: Float, yDp: Float) {
        if (!xDp.isFinite() || !yDp.isFinite()) return
        runOnFfiThread {
            val outcomeJson = bridge.dispatchTouchTap(xDp, yDp, 0)
            val announcement = AccessibleViewportView.parseLiveAnnouncementFromOutcomeJson(outcomeJson)
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                viewportSurface.announceLiveRegion(announcement)
                if (frame != null) {
                    viewportSurface.updateBitmapFrame(frame)
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = null,
                    showBanner = false,
                    isError = false,
                    syncUrlBar = false
                )
            }
        }
    }

    private fun scheduleViewportRefresh(eventMessage: String?, showBanner: Boolean) {
        val geometry = captureViewportGeometry()
        runOnFfiThread {
            applyViewportGeometry(geometry)
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                if (frame != null) {
                    viewportSurface.updateBitmapFrame(frame)
                }
                applyUiSnapshot(uiSnapshot, eventMessage = eventMessage, showBanner = showBanner, isError = false)
            }
        }
    }

    private fun showTabSwitcherDialog() {
        runOnFfiThread {
            val tabsJson = bridge.uiSnapshotJson(
                includeTabs = true,
                includeA11y = false,
                lastA11yRevision = 0L
            ) ?: return@runOnFfiThread
            val parsed = try {
                JSONObject(tabsJson)
            } catch (_: Throwable) {
                return@runOnFfiThread
            }
            val tabsArray = parsed.optJSONArray("tabs") ?: JSONArray()
            if (tabsArray.length() == 0) {
                postToUi { openNewTab(DEFAULT_HOME_URL) }
                return@runOnFfiThread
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

            postToUi {
                AlertDialog.Builder(this)
                    .setTitle("Open Tabs (${labels.size})")
                    .setItems(labels) { _, which ->
                        val chosenId = tabIds[which]
                        if (chosenId > 0L) {
                            switchToTab(chosenId)
                        }
                    }
                    .setNeutralButton("Close Active Tab") { _, _ ->
                        val closingId = activeTabId
                        if (closingId > 0L) {
                            closeActiveTab(closingId)
                        }
                    }
                    .setNegativeButton("Dismiss", null)
                    .show()
            }
        }
    }

    private fun switchToTab(tabId: Long) {
        resetViewportZoomState()
        viewportSurface.setOverlayState(loading = true, errorMessage = null)
        runOnFfiThread {
            val status = bridge.switchTab(tabId)
            val frame = if (status == BrowserFfiBridge.FFI_OK) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                if (status == BrowserFfiBridge.FFI_OK) {
                    activeTabId = tabId
                    viewportSurface.setOverlayState(loading = false, errorMessage = null)
                    viewportSurface.updateBitmapFrame(frame)
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = null,
                    showBanner = false,
                    isError = false,
                    syncUrlBar = status == BrowserFfiBridge.FFI_OK
                )
            }
        }
    }

    private fun closeActiveTab(tabId: Long) {
        runOnFfiThread {
            val status = bridge.closeTab(tabId)
            val frame = if (status == BrowserFfiBridge.FFI_OK) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                if (status == BrowserFfiBridge.FFI_OK) {
                    viewportSurface.updateBitmapFrame(frame)
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = null,
                    showBanner = false,
                    isError = false,
                    syncUrlBar = status == BrowserFfiBridge.FFI_OK
                )
            }
        }
    }

    private data class UiSnapshot(
        val tabCount: Long,
        val activeTabId: Long,
        val activeTabUrl: String,
        val canGoBack: Boolean,
        val canGoForward: Boolean,
        val isLoading: Boolean,
        val handoffMode: Int,
        val handoffSummary: String,
        val a11yRevision: Long,
        val a11yUnchanged: Boolean,
        val parsedA11ySnapshot: AccessibleViewportView.ParsedA11ySnapshot?
    )

    private fun captureUiSnapshot(forceA11yRefresh: Boolean = false): UiSnapshot {
        var count = 0L
        var resolvedActiveTabId = -1L
        var resolvedActiveUrl = ""
        var canGoBack = false
        var canGoForward = false
        var isLoading = false
        var handoffMode = BrowserFfiBridge.HANDOFF_HUMAN
        var handoffSummary = "HUMAN"
        var reportedA11yRevision = 0L
        var a11yUnchanged = true
        var parsedA11ySnapshot: AccessibleViewportView.ParsedA11ySnapshot? = null

        val isA11yActive = viewportSurface.isAccessibilityActive()
        val request = uiSnapshotRevisionTracker.nextRequest(
            isAccessibilityActive = isA11yActive,
            forceA11yRefresh = forceA11yRefresh
        )

        val snapshotJson = bridge.uiSnapshotJson(
            includeTabs = false,
            includeA11y = request.includeA11y,
            lastA11yRevision = request.lastA11yRevision
        )
        if (!snapshotJson.isNullOrBlank()) {
            try {
                val root = JSONObject(snapshotJson)
                if (root.has("tab_count")) {
                    count = root.optLong("tab_count", 0L).coerceAtLeast(0L)
                }
                canGoBack = root.optBoolean("can_go_back", false)
                canGoForward = root.optBoolean("can_go_forward", false)
                isLoading = root.optBoolean("is_loading", false)
                val active = root.optJSONObject("active_tab")
                if (active != null) {
                    resolvedActiveTabId = active.optLong("id", -1L)
                    resolvedActiveUrl = active.optString("url", "")
                }

                val handoffObj = root.optJSONObject("handoff")
                if (handoffObj != null) {
                    handoffMode = handoffObj.optInt("mode_code", BrowserFfiBridge.HANDOFF_HUMAN)
                    handoffSummary = formatHandoffSummary(
                        mode = handoffObj.optString("mode", "human"),
                        statusBadge = handoffObj.optString("status_badge", ""),
                        emergencyStopTriggered = handoffObj.optBoolean("emergency_stop_triggered", false)
                    )
                }

                reportedA11yRevision = root.optLong("a11y_revision", 0L)
                a11yUnchanged = root.optBoolean("a11y_unchanged", false)
                if (request.includeA11y && !a11yUnchanged) {
                    val a11yObj = root.optJSONObject("accessibility")
                    if (a11yObj != null) {
                        parsedA11ySnapshot = AccessibleViewportView.parseAccessibilitySnapshot(a11yObj)
                    }
                }
                uiSnapshotRevisionTracker.recordSnapshotResult(
                    includeA11y = request.includeA11y,
                    reportedRevision = reportedA11yRevision,
                    hasParsedA11y = parsedA11ySnapshot != null,
                    a11yUnchanged = a11yUnchanged
                )
            } catch (_: Throwable) {
                // Keep fail-closed defaults when snapshot JSON is malformed.
            }
        }

        return UiSnapshot(
            tabCount = count,
            activeTabId = resolvedActiveTabId,
            activeTabUrl = resolvedActiveUrl,
            canGoBack = canGoBack,
            canGoForward = canGoForward,
            isLoading = isLoading,
            handoffMode = handoffMode,
            handoffSummary = handoffSummary,
            a11yRevision = reportedA11yRevision,
            a11yUnchanged = a11yUnchanged,
            parsedA11ySnapshot = parsedA11ySnapshot
        )
    }

    private fun applyUiSnapshot(
        snapshot: UiSnapshot,
        eventMessage: String?,
        showBanner: Boolean,
        isError: Boolean,
        syncUrlBar: Boolean = false
    ) {
        activeTabId = snapshot.activeTabId
        activeTabUrl = snapshot.activeTabUrl
        if (snapshot.activeTabUrl.isNotEmpty() && (syncUrlBar || !urlInput.hasFocus())) {
            urlInput.setText(snapshot.activeTabUrl)
        }

        tabSwitcherButton.text = "Tabs (${snapshot.tabCount})"
        val isAiMode = snapshot.handoffMode == BrowserFfiBridge.HANDOFF_AI_AGENT ||
            currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS
        applyModeChromeStyling(isAiMode = isAiMode)

        backButton.isEnabled = snapshot.canGoBack
        forwardButton.isEnabled = snapshot.canGoForward
        backButton.alpha = if (backButton.isEnabled) 1f else 0.4f
        forwardButton.alpha = if (forwardButton.isEnabled) 1f else 0.4f
        if (::backNavigationController.isInitialized) {
            backNavigationController.updateCanGoBack(snapshot.canGoBack)
        }
        goReloadButton.contentDescription = if (snapshot.isLoading) {
            "Reloading active tab"
        } else {
            "Navigate to URL or reload active tab"
        }

        if (showBanner && !eventMessage.isNullOrBlank()) {
            showStatusBanner(eventMessage, isError = isError)
        } else if (!isError) {
            hideStatusBanner()
        }

        val activeUrl = snapshot.activeTabUrl.ifEmpty { urlInput.text.toString().trim() }
        viewportSurface.applyParsedSnapshot(
            parsed = snapshot.parsedA11ySnapshot,
            activeUrl = activeUrl,
            handoffSummary = snapshot.handoffSummary,
            a11yUnchanged = snapshot.a11yUnchanged
        )
    }

    private fun runOnFfiThread(block: () -> Unit): Boolean {
        if (ffiExecutor.isShutdown) return false
        return try {
            ffiExecutor.execute {
                if (!isDestroyed && !isFinishing) {
                    block()
                }
            }
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    private fun postToUi(block: () -> Unit) {
        if (isDestroyed || isFinishing) return
        runOnUiThread {
            if (!isDestroyed && !isFinishing) {
                block()
            }
        }
    }

    private fun dpToPx(dp: Int): Int = (dp * resources.displayMetrics.density).roundToInt()

    companion object {
        private const val DEFAULT_HOME_URL = "https://example.com"

        private val COLOR_SURFACE_WHITE = Color.parseColor("#FFFFFF")
        private val COLOR_INDIGO_PRIMARY = Color.parseColor("#3525CD")
        private val COLOR_HUMAN_TOP_BG = Color.parseColor("#F2F3FF")
        private val COLOR_HUMAN_BORDER = Color.parseColor("#C7CCF5")
        private val COLOR_AI_TOP_BG = Color.parseColor("#1E1B4B")
        private val COLOR_AI_ACCENT = Color.parseColor("#7C3AED")
        private val COLOR_AI_OMNIBOX_BG = Color.parseColor("#2E2A6A")
        private val COLOR_AI_OMNIBOX_BORDER = Color.parseColor("#818CF8")
        private val COLOR_CRIMSON_STOP = Color.parseColor("#DC2626")
        private val COLOR_INK_PRIMARY = Color.parseColor("#111827")
        private val COLOR_INK_MUTED = Color.parseColor("#6B7280")
        private val COLOR_BOTTOM_DIVIDER = Color.parseColor("#E5E7EB")
        private val COLOR_NAV_PILL_BG = Color.parseColor("#F9FAFB")
        private val COLOR_NAV_PILL_BORDER = Color.parseColor("#E5E7EB")
    }
}

/**
 * Pure-Kotlin controller routing Android system Back gestures/presses to browser tab history.
 *
 * On API 33+, registers an `OnBackInvokedCallback` only while [canGoBack] is `true` so Android's
 * predictive-back animation returns to the launcher cleanly when no back history remains.
 * On API 26–32, intercepts `Activity.onBackPressed()` only while [canGoBack] is `true`.
 */
internal class BackNavigationController(
    private val isApi33OrHigher: Boolean,
    private val registerCallback: () -> Unit,
    private val unregisterCallback: () -> Unit,
    private val onNavigateBack: () -> Unit
) {
    var canGoBack: Boolean = false
        private set

    var isCallbackRegistered: Boolean = false
        private set

    fun updateCanGoBack(enabled: Boolean) {
        canGoBack = enabled
        if (!isApi33OrHigher) return
        if (enabled && !isCallbackRegistered) {
            registerCallback()
            isCallbackRegistered = true
        } else if (!enabled && isCallbackRegistered) {
            unregisterCallback()
            isCallbackRegistered = false
        }
    }

    fun onPredictiveBackInvoked() {
        if (canGoBack) {
            onNavigateBack()
        }
    }

    fun handleLegacyBackPressed(): Boolean {
        if (canGoBack) {
            onNavigateBack()
            return true
        }
        return false
    }

    fun onDestroy() {
        if (isApi33OrHigher && isCallbackRegistered) {
            unregisterCallback()
            isCallbackRegistered = false
        }
    }
}

/**
 * Formats a concise human-readable handoff banner summary from coalesced UI snapshot fields.
 */
internal fun formatHandoffSummary(
    mode: String,
    statusBadge: String,
    emergencyStopTriggered: Boolean
): String {
    val normalizedMode = mode.ifBlank { "human" }.uppercase()
    val badgeSuffix = if (statusBadge.isNotEmpty()) " ($statusBadge)" else ""
    val stopSuffix = if (emergencyStopTriggered) " [STOPPED]" else ""
    return "$normalizedMode$badgeSuffix$stopSuffix"
}

/**
 * Pure-Kotlin revision tracker for coalesced `browser_app_ui_snapshot_json` requests.
 *
 * Tracks the last applied `a11y_revision` so unchanged accessibility snapshots skip JSON
 * serialization and virtual tree rebuilds, avoids advancing the revision when accessibility is
 * inactive (`includeA11y = false`), and resets to `0` when an accessibility service such as
 * TalkBack or Switch Access is enabled mid-session.
 */
internal class UiSnapshotRevisionTracker {
    data class SnapshotRequest(
        val includeA11y: Boolean,
        val lastA11yRevision: Long
    )

    @Volatile
    var lastA11yRevision: Long = 0L
        private set

    @Synchronized
    fun nextRequest(
        isAccessibilityActive: Boolean,
        forceA11yRefresh: Boolean = false
    ): SnapshotRequest {
        val includeA11y = isAccessibilityActive || forceA11yRefresh
        val requestedRevision = if (forceA11yRefresh || !includeA11y) {
            0L
        } else {
            lastA11yRevision
        }
        return SnapshotRequest(
            includeA11y = includeA11y,
            lastA11yRevision = requestedRevision
        )
    }

    @Synchronized
    fun recordSnapshotResult(
        includeA11y: Boolean,
        reportedRevision: Long,
        hasParsedA11y: Boolean,
        a11yUnchanged: Boolean
    ): Boolean {
        if (!includeA11y || reportedRevision <= 0L) {
            return false
        }
        if (hasParsedA11y || a11yUnchanged) {
            lastA11yRevision = reportedRevision
            return true
        }
        return false
    }

    @Synchronized
    fun onAccessibilityStateChanged(enabled: Boolean): Boolean {
        lastA11yRevision = 0L
        return enabled
    }
}

/**
 * Pure-Kotlin dispatcher for `AccessibilityManager.AccessibilityStateChangeListener`:
 * - When [enabled] is `true`, resets [tracker] and triggers [onEnabledRefresh].
 * - When [enabled] is `false`, resets [tracker] and invokes [onDisabledClear] so stale virtual
 *   accessibility nodes and focus highlight outlines are cleared immediately.
 */
internal fun handleAccessibilityStateChange(
    tracker: UiSnapshotRevisionTracker,
    enabled: Boolean,
    onEnabledRefresh: () -> Unit,
    onDisabledClear: () -> Unit
) {
    if (tracker.onAccessibilityStateChanged(enabled)) {
        onEnabledRefresh()
    } else {
        onDisabledClear()
    }
}
