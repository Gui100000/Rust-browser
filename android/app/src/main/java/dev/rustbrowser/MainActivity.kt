package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.app.UiModeManager
import android.content.Context
import android.content.Intent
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
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.roundToInt

/**
 * Pure-Android-SDK mobile browser host shell backed by `crates/browser-app-ffi`.
 *
 * Renders live RGBA webpage bitmaps in [AccessibleViewportView] with touch scrolling, TalkBack
 * virtual accessibility projection, a Stitch indigo/light top omnibox + Human/AI Agent mode
 * indicator, and an ergonomic >=48dp bottom navigation bar with crimson Emergency Stop.
 */
class MainActivity : Activity() {

    private val bridge: BrowserBridge = testBridgeFactory?.invoke() ?: BrowserFfiBridge()
    private val ffiExecutor: ExecutorService =
        testExecutorFactory?.invoke() ?: Executors.newSingleThreadExecutor()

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

    private var lastReportedWindowLogicalWidthDp: Int = -1
    private var lastReportedWindowLogicalHeightDp: Int = -1
    private var rootLayoutChangeListener: View.OnLayoutChangeListener? = null

    private val viewportMotionLock = Any()
    private var pendingScrollDeltaXDp: Float = 0f
    private var pendingScrollDeltaYDp: Float = 0f
    private var pendingZoomFactor: Float? = null
    private var pendingZoomFocusXDp: Float = 0f
    private var pendingZoomFocusYDp: Float = 0f
    private var viewportMotionTaskQueued: Boolean = false

    @Volatile
    private var currentViewportZoom: Float = 1.0f

    @Volatile
    private var viewportZoomGeneration: Long = 0L

    private var predictiveBackCallback: OnBackInvokedCallback? = null
    private lateinit var backNavigationController: BackNavigationController
    private val uiSnapshotRevisionTracker = UiSnapshotRevisionTracker()
    private var accessibilityManager: AccessibilityManager? = null
    private var accessibilityStateChangeListener: AccessibilityManager.AccessibilityStateChangeListener? = null

    internal lateinit var rootLayout: LinearLayout
        private set
    internal lateinit var topBar: LinearLayout
        private set
    private lateinit var topDivider: View
    internal lateinit var modeBadge: TextView
        private set
    internal lateinit var urlInput: EditText
        private set
    internal lateinit var goReloadButton: Button
        private set
    internal lateinit var statusBanner: TextView
        private set
    internal lateinit var agentModePanel: LinearLayout
        private set
    internal lateinit var agentModeStatusText: TextView
        private set
    internal lateinit var agentSemanticSummaryText: TextView
        private set
    internal lateinit var agentInspectButton: Button
        private set
    internal lateinit var agentRefreshButton: Button
        private set
    internal lateinit var agentTakeControlButton: Button
        private set
    internal lateinit var viewportSurface: AccessibleViewportView
        private set
    private lateinit var bottomDivider: View
    internal lateinit var bottomBar: LinearLayout
        private set
    internal lateinit var backButton: Button
        private set
    internal lateinit var forwardButton: Button
        private set
    internal lateinit var tabSwitcherButton: Button
        private set
    internal lateinit var newTabButton: Button
        private set
    internal lateinit var findButton: Button
        private set
    internal lateinit var emergencyStopButton: Button
        private set
    internal lateinit var findInPageController: FindInPageBarController
        private set
    internal lateinit var viewportSplitContainer: LinearLayout
        private set
    internal lateinit var preAuthModalController: PreAuthModalController
        private set
    internal lateinit var aiInspectorController: AiInspectorSheetController
        private set
    internal lateinit var actionLogController: ActionLogSheetController
        private set
    internal lateinit var browsingDrawerController: BrowsingDrawerController
        private set
    internal lateinit var responsiveLayoutCoordinator: ResponsiveLayoutCoordinator
        private set
    internal lateinit var apkUpdateController: ApkUpdateController
        private set

    internal var isAiModeActive: Boolean = false
        private set
    private var isNightModeActive: Boolean = false
    internal var isHighContrastActive: Boolean = false
        private set
    internal var bottomBarScrollContainer: HorizontalScrollView? = null
        private set
    private var lastStatusBannerIsError: Boolean = false

    @Volatile
    private var experimentalTlsStatus: Int = BrowserFfiBridge.FFI_ERR_POLICY_DENIED

    @Volatile
    private var isLiveTlsActive: Boolean = false

    @Volatile
    private var offlineStatusNotice: String? = null

    private var lastSemanticNodes: List<AccessibleViewportView.VirtualA11yNode> = emptyList()

    internal val activeTabUrlForTesting: String
        get() = activeTabUrl

    internal val activeTabIdForTesting: Long
        get() = activeTabId

    internal val currentViewportZoomForTesting: Float
        get() = currentViewportZoom

    internal val experimentalTlsStatusForTesting: Int
        get() = experimentalTlsStatus

    internal val offlineStatusNoticeForTesting: String?
        get() = offlineStatusNotice

    @Volatile
    private var viewportOverlayLoading: Boolean = false

    internal val isViewportLoadingForTesting: Boolean
        get() = viewportOverlayLoading

    internal val safeBottomPxForTesting: Int
        get() = safeBottomPx

    internal val safeBottomDpForTesting: Int
        get() = safeBottomDp

    private fun setViewportOverlayState(loading: Boolean, errorMessage: String? = null) {
        viewportOverlayLoading = loading
        viewportSurface.setOverlayState(loading = loading, errorMessage = errorMessage)
    }

    internal fun triggerViewportRefreshForTesting(eventMessage: String? = null, showBanner: Boolean = false) {
        scheduleViewportRefresh(eventMessage, showBanner)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        isNightModeActive = isNightModeUiMode(resources.configuration.uiMode)
        isHighContrastActive = resolveSystemContrastPreference() == BrowserFfiBridge.CONTRAST_MORE

        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        val initialWindowBoundsPx = resolveWindowBoundsPx(this, rootLayout = null)
        val (logicalW, logicalH) = computeLogicalWindowSizeDp(
            widthPx = initialWindowBoundsPx.widthPx,
            heightPx = initialWindowBoundsPx.heightPx,
            density = density,
            minWidthDp = 320,
            minHeightDp = 480
        )
        viewportWidthDp = logicalW
        viewportHeightDp = (logicalH - 132).coerceAtLeast(240)

        val profileDirPath = File(filesDir, "profile").absolutePath
        val initialized = bridge.createWithProfile(
            viewportWidth = logicalW,
            viewportHeight = logicalH,
            scaleFactor = density,
            profileDirPath = profileDirPath,
            executionMode = currentExecutionMode
        ) || bridge.create(
            viewportWidth = logicalW,
            viewportHeight = logicalH,
            scaleFactor = density,
            executionMode = currentExecutionMode
        )

        buildUi()
        setContentView(rootLayout)
        attachWindowInsetListener()
        attachWindowLayoutChangeListener()
        setupBackNavigation()
        setupAccessibilityStateListener()
        apkUpdateController = ApkUpdateController(this)
        ApkInstallStatusReceiver.setActiveListener { event ->
            postToUi { handleApkInstallStatusEvent(event) }
        }
        applyModeChromeStyling(isAiMode = false)

        if (!initialized) {
            showStatusBanner(STARTUP_ENGINE_ERROR_MESSAGE, isError = true)
            viewportSurface.setOverlayState(
                loading = false,
                errorMessage = STARTUP_ENGINE_ERROR_MESSAGE
            )
            return
        }

        // ADR 0005 fail-closed TLS opt-in: non-production/prerelease builds with `feature = "net"`
        // activate experimental Pure-Rust TLS; production release builds fail closed with
        // FFI_ERR_POLICY_DENIED and remain offline with an explicit plain-language notice.
        val tlsStatus = bridge.enableExperimentalTls(explicitNonProductionOptIn = true)
        experimentalTlsStatus = tlsStatus
        isLiveTlsActive = tlsStatus == BrowserFfiBridge.FFI_OK
        offlineStatusNotice = formatOfflineTlsNotice(tlsStatus, isLiveTlsActive)
        offlineStatusNotice?.let { notice ->
            showStatusBanner(notice, isError = false)
        }

        syncSystemMediaPreferences()
        reportViewportGeometry()
        val explicitOverrideUrl = resolveExplicitTestOrExtraStartupUrl()
        val explicitStartupUrl = explicitOverrideUrl ?: resolveExplicitStartupUrl()
        val initialTabCount = bridge.tabCount()
        val restoredActiveUrl = if (initialTabCount > 0L) activeTabUrlFromBridge() else null
        val isSingleDefaultBlankTab = isSingleDefaultBlankTab(initialTabCount, restoredActiveUrl)

        if (explicitStartupUrl != null) {
            if (explicitOverrideUrl == null && initialTabCount > 0L && !isSingleDefaultBlankTab) {
                openNewTab(explicitStartupUrl)
            } else {
                loadInitialStartupTab(explicitStartupUrl)
            }
        } else if (initialTabCount > 0L && !isSingleDefaultBlankTab) {
            if (isLiveTlsActive) {
                performReloadActiveTab()
            } else {
                scheduleViewportRefresh(eventMessage = null, showBanner = false)
            }
        } else {
            val defaultUrl = if (isOfflineStartEnabled(this)) "about:blank" else DEFAULT_HOME_URL
            loadInitialStartupTab(defaultUrl)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (!bridge.isInitialized) return
        val validatedUrl = ExternalIntentUrlValidator.extractValidExternalUrl(intent) ?: return
        openExternalIntentUrl(validatedUrl)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val effectiveDensity = resolveEffectiveDensity(newConfig)
        val nightNow = isNightModeUiMode(newConfig.uiMode)
        if (nightNow != isNightModeActive) {
            isNightModeActive = nightNow
        }
        refreshChromeMetricsAndLabels(newConfig, effectiveDensity)
        applyModeChromeStyling(isAiMode = isAiModeActive, density = effectiveDensity)
        if (::viewportSurface.isInitialized) {
            viewportSurface.refreshTypographyAndDensity(newConfig)
        }
        syncSystemMediaPreferences(newConfig)
        applyBottomBarFontScaleLayout(newConfig.fontScale, effectiveDensity)
        safeTopDp = (safeTopPx / effectiveDensity).roundToInt()
        safeRightDp = (safeRightPx / effectiveDensity).roundToInt()
        safeBottomDp = (safeBottomPx / effectiveDensity).roundToInt()
        safeLeftDp = (safeLeftPx / effectiveDensity).roundToInt()
        reportViewportGeometry(effectiveDensity)
        val label = if (newConfig.orientation == Configuration.ORIENTATION_LANDSCAPE) {
            "Landscape"
        } else {
            "Portrait"
        }
        scheduleViewportRefresh("Orientation: $label", showBanner = false)
    }

    private fun refreshChromeMetricsAndLabels(newConfig: Configuration, density: Float) {
        if (!::rootLayout.isInitialized) return
        val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP, density)
        val barPadPx = dpToPx(BOTTOM_BAR_HORIZONTAL_PADDING_DP, density)

        title = getString(R.string.app_name)
        rootLayout.layoutDirection = newConfig.layoutDirection

        topBar.minimumHeight = touchMinPx
        topBar.elevation = dpToPx(4, density).toFloat()
        topBar.setPadding(
            safeLeftPx + dpToPx(10, density),
            safeTopPx + dpToPx(8, density),
            safeRightPx + dpToPx(10, density),
            dpToPx(8, density)
        )

        modeBadge.minHeight = touchMinPx
        modeBadge.minWidth = touchMinPx
        modeBadge.minimumWidth = touchMinPx
        modeBadge.setPadding(
            dpToPx(10, density),
            dpToPx(6, density),
            dpToPx(10, density),
            dpToPx(6, density)
        )

        urlInput.minHeight = touchMinPx
        urlInput.setPadding(
            dpToPx(14, density),
            dpToPx(8, density),
            dpToPx(14, density),
            dpToPx(8, density)
        )

        goReloadButton.text = "Go"
        goReloadButton.contentDescription = "Navigate to URL or reload active tab"
        goReloadButton.minHeight = touchMinPx
        goReloadButton.minWidth = touchMinPx
        goReloadButton.setPadding(
            dpToPx(12, density),
            dpToPx(6, density),
            dpToPx(12, density),
            dpToPx(6, density)
        )

        findButton.text = "Find"
        findButton.contentDescription = "Find text in current page"
        findButton.minHeight = touchMinPx
        findButton.minWidth = touchMinPx
        findButton.setPadding(
            dpToPx(8, density),
            dpToPx(6, density),
            dpToPx(8, density),
            dpToPx(6, density)
        )

        statusBanner.setPadding(
            dpToPx(12, density),
            dpToPx(6, density),
            dpToPx(12, density),
            dpToPx(6, density)
        )

        agentModePanel.setPadding(
            dpToPx(10, density),
            dpToPx(6, density),
            dpToPx(10, density),
            dpToPx(6, density)
        )
        agentRefreshButton.text = "Refresh"
        agentRefreshButton.contentDescription = "Refresh AI Agent viewport snapshot"
        agentTakeControlButton.text = "Human"
        agentTakeControlButton.contentDescription = "Switch from AI Agent mode back to Human browsing mode"
        agentInspectButton.text = "Inspect"
        agentInspectButton.contentDescription = "Inspect live AI Agent semantic snapshot and page elements"
        listOf(agentRefreshButton, agentTakeControlButton, agentInspectButton).forEach { btn ->
            btn.minHeight = touchMinPx
            btn.minWidth = dpToPx(60, density)
            btn.setPadding(
                dpToPx(10, density),
                dpToPx(6, density),
                dpToPx(10, density),
                dpToPx(6, density)
            )
        }

        bottomBar.minimumHeight = touchMinPx
        bottomBar.elevation = dpToPx(8, density).toFloat()
        bottomBar.setPadding(
            safeLeftPx + barPadPx,
            barPadPx,
            safeRightPx + barPadPx,
            safeBottomPx + barPadPx
        )
        backButton.text = "<"
        backButton.contentDescription = "Navigate back"
        forwardButton.text = ">"
        forwardButton.contentDescription = "Navigate forward"
        newTabButton.text = "+Tab"
        newTabButton.contentDescription = "Open a new browser tab"
        emergencyStopButton.text = "Stop AI"
        emergencyStopButton.contentDescription =
            "Emergency Stop: halt autonomous AI agent and take human control"
        listOf(backButton, forwardButton, newTabButton, emergencyStopButton).forEach { btn ->
            btn.minHeight = touchMinPx
            btn.minWidth = touchMinPx
            btn.setPadding(
                dpToPx(4, density),
                dpToPx(6, density),
                dpToPx(4, density),
                dpToPx(6, density)
            )
        }
        tabSwitcherButton.minHeight = touchMinPx
        tabSwitcherButton.minWidth = touchMinPx
        tabSwitcherButton.setPadding(
            dpToPx(2, density),
            dpToPx(6, density),
            dpToPx(2, density),
            dpToPx(6, density)
        )
    }

    override fun onDestroy() {
        ApkInstallStatusReceiver.setActiveListener(null)
        if (::preAuthModalController.isInitialized) preAuthModalController.dismiss()
        if (::aiInspectorController.isInitialized) aiInspectorController.activeDialog?.dismiss()
        if (::actionLogController.isInitialized) actionLogController.activeDialog?.dismiss()
        if (::browsingDrawerController.isInitialized) browsingDrawerController.activeDialog?.dismiss()
        rootLayoutChangeListener?.let { listener ->
            if (::rootLayout.isInitialized) {
                rootLayout.removeOnLayoutChangeListener(listener)
            }
        }
        rootLayoutChangeListener = null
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
                bridge.destroy()
            } finally {
                ffiExecutor.shutdown()
            }
        } else if (bridge.isInitialized) {
            bridge.destroy()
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

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (event.action == KeyEvent.ACTION_DOWN) {
            val shortcut = resolveHardwareBrowserShortcut(event.keyCode, event)
            if (shortcut != null) {
                if (event.repeatCount == 0) {
                    executeHardwareShortcut(shortcut)
                }
                return true
            }
        }
        return super.dispatchKeyEvent(event)
    }

    override fun onKeyShortcut(keyCode: Int, event: KeyEvent): Boolean {
        val shortcut = resolveHardwareBrowserShortcut(keyCode, event)
        if (shortcut != null) {
            if (event.repeatCount == 0) {
                executeHardwareShortcut(shortcut)
            }
            return true
        }
        if (isEditableFocusView(currentFocus)) {
            return super.onKeyShortcut(keyCode, event)
        }
        return super.onKeyShortcut(keyCode, event)
    }

    private fun executeHardwareShortcut(shortcut: HardwareBrowserShortcut) {
        when (shortcut) {
            HardwareBrowserShortcut.FOCUS_ADDRESS_BAR -> {
                if (::urlInput.isInitialized) {
                    urlInput.requestFocus()
                    urlInput.selectAll()
                }
            }
            HardwareBrowserShortcut.OPEN_NEW_TAB -> {
                openNewTab(DEFAULT_HOME_URL)
            }
            HardwareBrowserShortcut.CLOSE_ACTIVE_TAB -> {
                val closingId = activeTabId
                if (closingId > 0L) {
                    closeTab(closingId)
                }
            }
            HardwareBrowserShortcut.RELOAD_ACTIVE_TAB -> {
                performReloadActiveTab()
            }
            HardwareBrowserShortcut.NAVIGATE_BACK -> {
                performHistoryNavigation(forward = false)
            }
            HardwareBrowserShortcut.NAVIGATE_FORWARD -> {
                performHistoryNavigation(forward = true)
            }
            HardwareBrowserShortcut.FIND_IN_PAGE -> {
                openFindInPage()
            }
            HardwareBrowserShortcut.EMERGENCY_STOP -> {
                triggerEmergencyStop()
            }
        }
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
        val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)

        rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.rootSurface)
        }

        // Top Bar: Mode Badge + Rounded Pill Omnibox + Go/Reload Button
        topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = touchMinPx
            elevation = dpToPx(4).toFloat()
            setBackgroundColor(palette.humanTopBg)
            setPadding(dpToPx(10), dpToPx(8), dpToPx(10), dpToPx(8))
        }

        modeBadge = TextView(this).apply {
            text = "HUMAN"
            contentDescription = "Current control mode: Human. Tap to switch to AI Agent mode"
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            gravity = Gravity.CENTER
            minHeight = touchMinPx
            minWidth = touchMinPx
            minimumWidth = touchMinPx
            setPadding(dpToPx(10), dpToPx(6), dpToPx(10), dpToPx(6))
            isClickable = true
            isFocusable = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            accessibilityDelegate = object : View.AccessibilityDelegate() {
                override fun onInitializeAccessibilityNodeInfo(
                    host: View,
                    info: AccessibilityNodeInfo
                ) {
                    super.onInitializeAccessibilityNodeInfo(host, info)
                    info.className = Button::class.java.name
                }
            }
            setOnClickListener {
                toggleControlMode()
            }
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
                if (actionId == EditorInfo.IME_ACTION_GO ||
                    actionId == EditorInfo.IME_ACTION_DONE ||
                    actionId == EditorInfo.IME_ACTION_SEARCH
                ) {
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
            setPadding(dpToPx(12), dpToPx(6), dpToPx(12), dpToPx(6))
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

        findButton = makeNavButton("Find", "Find text in current page", touchMinPx) {
            if (::findInPageController.isInitialized && findInPageController.isVisible) {
                closeFindInPage()
            } else {
                openFindInPage()
            }
        }.apply {
            setPadding(dpToPx(8), dpToPx(6), dpToPx(8), dpToPx(6))
        }

        topBar.addView(
            modeBadge,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                marginEnd = dpToPx(8)
            }
        )
        topBar.addView(
            urlInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dpToPx(8)
            }
        )
        topBar.addView(
            goReloadButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                marginEnd = dpToPx(6)
            }
        )
        topBar.addView(
            findButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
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
            setBackgroundColor(palette.humanBorder)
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
            visibility = View.GONE
        }
        rootLayout.addView(
            statusBanner,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        findInPageController = FindInPageBarController(
            context = this,
            onQueryChanged = { query, caseSensitive ->
                submitFindInPageQuery(query, caseSensitive)
            },
            onStepMatch = { forward ->
                stepFindInPage(forward)
            },
            onCloseRequested = {
                closeFindInPage()
            }
        )
        rootLayout.addView(
            findInPageController.containerView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        // Dedicated AI Agent mode control & live semantic state strip (visible only in AI Agent mode)
        agentModePanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dpToPx(10), dpToPx(6), dpToPx(10), dpToPx(6))
            visibility = View.GONE
        }
        val agentTopRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        agentModeStatusText = TextView(this).apply {
            text = formatAgentModeStatus("headless", isLiveTlsActive)
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setTextColor(Color.WHITE)
        }
        agentRefreshButton = Button(this).apply {
            text = "Refresh"
            contentDescription = "Refresh AI Agent viewport snapshot"
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            isAllCaps = false
            setSingleLine(true)
            minHeight = touchMinPx
            minWidth = dpToPx(60)
            setPadding(dpToPx(10), dpToPx(6), dpToPx(10), dpToPx(6))
            stateListAnimator = null
            setOnClickListener {
                scheduleViewportRefresh("AI Agent viewport refreshed", showBanner = false)
            }
        }
        agentTakeControlButton = Button(this).apply {
            text = "Human"
            contentDescription = "Switch from AI Agent mode back to Human browsing mode"
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            isAllCaps = false
            setSingleLine(true)
            minHeight = touchMinPx
            minWidth = dpToPx(60)
            setPadding(dpToPx(10), dpToPx(6), dpToPx(10), dpToPx(6))
            stateListAnimator = null
            setOnClickListener {
                setControlMode(enableAiMode = false)
            }
        }
        agentTopRow.addView(
            agentModeStatusText,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dpToPx(6)
            }
        )
        agentTopRow.addView(
            agentRefreshButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                marginEnd = dpToPx(6)
            }
        )
        agentTopRow.addView(
            agentTakeControlButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        agentModePanel.addView(
            agentTopRow,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        val agentSemanticRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        agentSemanticSummaryText = TextView(this).apply {
            text = formatAgentSemanticSummary(0, 0)
            textSize = 11f
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setTextColor(palette.aiHintText)
        }
        agentInspectButton = Button(this).apply {
            text = "Inspect"
            contentDescription = "Inspect live AI Agent semantic snapshot and page elements"
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            isAllCaps = false
            setSingleLine(true)
            minHeight = touchMinPx
            minWidth = dpToPx(60)
            setPadding(dpToPx(10), dpToPx(6), dpToPx(10), dpToPx(6))
            stateListAnimator = null
            setOnClickListener {
                showAgentSemanticSnapshotDialog()
            }
        }
        agentSemanticRow.addView(
            agentSemanticSummaryText,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dpToPx(6)
            }
        )
        agentSemanticRow.addView(
            agentInspectButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        agentModePanel.addView(
            agentSemanticRow,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(4)
            }
        )
        rootLayout.addView(
            agentModePanel,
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
                scheduleViewportRefresh(null, showBanner = false, preserveExistingBanner = true)
            },
            onViewportTextInput = { text, backspaceCount ->
                handleViewportTextInput(text, backspaceCount)
            }
        )
        preAuthModalController = PreAuthModalController(
            activity = this,
            bridge = bridge,
            ffiExecutor = ffiExecutor,
            initialPalette = palette
        ) { message ->
            showStatusBanner(message, isError = false)
        }
        aiInspectorController = AiInspectorSheetController(
            activity = this,
            bridge = bridge,
            ffiExecutor = ffiExecutor,
            onEmergencyStop = { triggerEmergencyStop() },
            onStatusFeedback = { message -> showStatusBanner(message, isError = false) },
            initialPalette = palette
        )
        actionLogController = ActionLogSheetController(
            activity = this,
            bridge = bridge,
            ffiExecutor = ffiExecutor,
            onStatusFeedback = { message -> showStatusBanner(message, isError = false) },
            initialPalette = palette
        )
        browsingDrawerController = BrowsingDrawerController(
            activity = this,
            bridge = bridge,
            ffiExecutor = ffiExecutor,
            onNavigateUrl = { targetUrl ->
                urlInput.setText(targetUrl)
                navigateToOmniboxUrl()
            },
            onStatusFeedback = { message -> showStatusBanner(message, isError = false) },
            initialPalette = palette
        )
        responsiveLayoutCoordinator = ResponsiveLayoutCoordinator(
            activity = this,
            aiInspectorController = aiInspectorController,
            actionLogController = actionLogController,
            browsingDrawerController = browsingDrawerController,
            initialPalette = palette
        )

        viewportSplitContainer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(
                viewportSurface,
                LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    1f
                )
            )
            addView(responsiveLayoutCoordinator.buildTabletSideRail())
        }
        rootLayout.addView(
            viewportSplitContainer,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        )
        rootLayout.addView(responsiveLayoutCoordinator.buildPhoneQuickToolsBar())

        bottomDivider = View(this).apply {
            setBackgroundColor(palette.bottomDivider)
        }
        rootLayout.addView(
            bottomDivider,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dpToPx(1))
        )

        // Bottom Navigation Bar: Back, Forward, Tabs (N), +Tab, Stop AI
        bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = touchMinPx
            elevation = dpToPx(8).toFloat()
            setBackgroundColor(palette.bottomBarBg)
            val barPadPx = dpToPx(BOTTOM_BAR_HORIZONTAL_PADDING_DP)
            setPadding(barPadPx, barPadPx, barPadPx, barPadPx)
        }

        backButton = makeNavButton("<", "Navigate back", touchMinPx) {
            performHistoryNavigation(forward = false)
        }
        forwardButton = makeNavButton(">", "Navigate forward", touchMinPx) {
            performHistoryNavigation(forward = true)
        }
        tabSwitcherButton = makeNavButton(
            formatTabCounterLabel(1L),
            formatTabCounterContentDescription(1L),
            touchMinPx
        ) {
            showTabSwitcherDialog()
        }.apply {
            textSize = 11f
            setPadding(dpToPx(2), dpToPx(6), dpToPx(2), dpToPx(6))
        }
        newTabButton = makeNavButton("+Tab", "Open a new browser tab", touchMinPx) {
            openNewTab(DEFAULT_HOME_URL)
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
            background = makePillDrawable(palette.crimsonStopBg, Color.TRANSPARENT, dpToPx(14))
        }

        listOf(
            backButton,
            forwardButton,
            tabSwitcherButton,
            newTabButton,
            emergencyStopButton
        ).forEach { btn ->
            bottomBar.addView(
                btn,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }
        applyBottomBarFontScaleLayout(resources.configuration.fontScale)
    }

    internal fun applyBottomBarFontScaleLayout(
        fontScale: Float,
        density: Float = resources.displayMetrics.density.coerceAtLeast(1f)
    ) {
        if (!::rootLayout.isInitialized || !::bottomBar.isInitialized) return
        val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP, density)
        val itemGapPx = dpToPx(BOTTOM_BAR_ITEM_GAP_DP, density)
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)
        val useHorizontalScroll = fontScale.isFinite() && fontScale >= LARGE_FONT_SCALE_THRESHOLD

        if (useHorizontalScroll) {
            if (::agentRefreshButton.isInitialized) {
                listOf(agentRefreshButton, agentTakeControlButton, agentInspectButton).forEach { btn ->
                    btn.minHeight = touchMinPx
                    (btn.layoutParams as? LinearLayout.LayoutParams)?.let { lp ->
                        if (lp.height != LinearLayout.LayoutParams.WRAP_CONTENT) {
                            lp.height = LinearLayout.LayoutParams.WRAP_CONTENT
                            btn.requestLayout()
                        }
                    }
                }
            }
            val scrollView = bottomBarScrollContainer ?: HorizontalScrollView(this).apply {
                isFillViewport = true
                isHorizontalScrollBarEnabled = false
                setBackgroundColor(palette.bottomBarBg)
            }.also { bottomBarScrollContainer = it }

            if (bottomBar.parent !== scrollView) {
                (bottomBar.parent as? ViewGroup)?.removeView(bottomBar)
                scrollView.removeAllViews()
                scrollView.addView(
                    bottomBar,
                    FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT
                    )
                )
            }
            if (scrollView.parent !== rootLayout) {
                (scrollView.parent as? ViewGroup)?.removeView(scrollView)
                rootLayout.addView(
                    scrollView,
                    LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                )
            }
            scrollView.setBackgroundColor(palette.bottomBarBg)

            listOf(
                backButton,
                forwardButton,
                tabSwitcherButton,
                newTabButton,
                emergencyStopButton
            ).forEachIndexed { idx, btn ->
                btn.minWidth = touchMinPx
                btn.minHeight = touchMinPx
                btn.layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    marginStart = if (idx == 0) 0 else itemGapPx
                }
            }
        } else {
            if (::agentRefreshButton.isInitialized) {
                listOf(agentRefreshButton, agentTakeControlButton, agentInspectButton).forEach { btn ->
                    (btn.layoutParams as? LinearLayout.LayoutParams)?.let { lp ->
                        if (lp.height != touchMinPx) {
                            lp.height = touchMinPx
                            btn.requestLayout()
                        }
                    }
                }
            }
            bottomBarScrollContainer?.let { scrollView ->
                scrollView.removeView(bottomBar)
                (scrollView.parent as? ViewGroup)?.removeView(scrollView)
            }
            bottomBarScrollContainer = null

            if (bottomBar.parent !== rootLayout) {
                (bottomBar.parent as? ViewGroup)?.removeView(bottomBar)
                rootLayout.addView(
                    bottomBar,
                    LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                )
            }

            val navItems = listOf(
                backButton to LinearLayout.LayoutParams(
                    touchMinPx,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ),
                forwardButton to LinearLayout.LayoutParams(
                    touchMinPx,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ),
                tabSwitcherButton to LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    1.25f
                ),
                newTabButton to LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    0.85f
                ),
                emergencyStopButton to LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    0.90f
                )
            )
            navItems.forEachIndexed { idx, (btn, params) ->
                btn.minWidth = touchMinPx
                btn.minHeight = touchMinPx
                params.marginStart = if (idx == 0) 0 else itemGapPx
                btn.layoutParams = params
            }
        }
    }

    private fun makeNavButton(
        label: String,
        description: String,
        minTouchPx: Int,
        onClick: () -> Unit
    ): Button {
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)
        return Button(this).apply {
            text = label
            contentDescription = description
            textSize = 12f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(palette.inkPrimary)
            background = makePillDrawable(palette.navPillBg, palette.navPillBorder, dpToPx(14))
            minHeight = minTouchPx
            minWidth = minTouchPx
            isAllCaps = false
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            setPadding(dpToPx(4), dpToPx(6), dpToPx(4), dpToPx(6))
            stateListAnimator = null
            setOnClickListener { onClick() }
        }
    }

    private fun makePillDrawable(
        fillColor: Int,
        strokeColor: Int,
        radiusPx: Int,
        density: Float = resources.displayMetrics.density.coerceAtLeast(1f)
    ): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx.toFloat()
            setColor(fillColor)
            if (strokeColor != Color.TRANSPARENT) {
                setStroke(dpToPx(1, density), strokeColor)
            }
        }

    private fun applyModeChromeStyling(
        isAiMode: Boolean,
        density: Float = resources.displayMetrics.density.coerceAtLeast(1f)
    ) {
        isAiModeActive = isAiMode
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)

        rootLayout.setBackgroundColor(palette.rootSurface)
        bottomDivider.setBackgroundColor(palette.bottomDivider)
        bottomBar.setBackgroundColor(palette.bottomBarBg)
        bottomBarScrollContainer?.setBackgroundColor(palette.bottomBarBg)
        listOf(backButton, forwardButton, tabSwitcherButton, newTabButton).forEach { btn ->
            btn.setTextColor(palette.inkPrimary)
            btn.background =
                makePillDrawable(palette.navPillBg, palette.navPillBorder, dpToPx(14, density), density)
        }
        emergencyStopButton.setTextColor(Color.WHITE)
        emergencyStopButton.background =
            makePillDrawable(palette.crimsonStopBg, Color.TRANSPARENT, dpToPx(14, density), density)

        if (isAiMode) {
            topBar.setBackgroundColor(palette.aiTopBg)
            topDivider.setBackgroundColor(palette.aiAccent)
            bottomDivider.setBackgroundColor(palette.aiAccent)
            modeBadge.text = "AI AGENT"
            modeBadge.contentDescription = "Current control mode: AI Agent. Tap to switch to Human mode"
            modeBadge.setTextColor(palette.aiOnAccent)
            modeBadge.background =
                makePillDrawable(palette.aiAccent, Color.TRANSPARENT, dpToPx(16, density), density)

            urlInput.hint = "Agent target URL or task"
            urlInput.setTextColor(Color.WHITE)
            urlInput.setHintTextColor(palette.aiHintText)
            urlInput.background =
                makePillDrawable(palette.aiOmniboxBg, palette.aiOmniboxBorder, dpToPx(24, density), density)

            goReloadButton.setTextColor(palette.aiOnAccent)
            goReloadButton.background =
                makePillDrawable(palette.aiAccent, Color.TRANSPARENT, dpToPx(20, density), density)
            findButton.setTextColor(Color.WHITE)
            findButton.background =
                makePillDrawable(palette.aiOmniboxBg, palette.aiOmniboxBorder, dpToPx(14, density), density)

            agentModePanel.visibility = View.VISIBLE
            agentModePanel.setBackgroundColor(palette.aiTopBg)
            agentModeStatusText.setTextColor(Color.WHITE)
            agentSemanticSummaryText.setTextColor(palette.aiHintText)
            agentInspectButton.setTextColor(Color.WHITE)
            agentInspectButton.background =
                makePillDrawable(palette.aiOmniboxBg, palette.aiOmniboxBorder, dpToPx(14, density), density)
            agentRefreshButton.setTextColor(Color.WHITE)
            agentRefreshButton.background =
                makePillDrawable(palette.aiOmniboxBg, palette.aiOmniboxBorder, dpToPx(14, density), density)
            agentTakeControlButton.setTextColor(palette.aiOnAccent)
            agentTakeControlButton.background =
                makePillDrawable(palette.aiAccent, Color.TRANSPARENT, dpToPx(14, density), density)
        } else {
            topBar.setBackgroundColor(palette.humanTopBg)
            topDivider.setBackgroundColor(palette.humanBorder)
            bottomDivider.setBackgroundColor(palette.bottomDivider)
            modeBadge.text = "HUMAN"
            modeBadge.contentDescription = "Current control mode: Human. Tap to switch to AI Agent mode"
            modeBadge.setTextColor(palette.humanOnAccent)
            modeBadge.background =
                makePillDrawable(palette.humanAccent, Color.TRANSPARENT, dpToPx(16, density), density)

            urlInput.hint = "Search or enter URL"
            urlInput.setTextColor(palette.inkPrimary)
            urlInput.setHintTextColor(palette.inkMuted)
            urlInput.background =
                makePillDrawable(palette.humanOmniboxBg, palette.humanBorder, dpToPx(24, density), density)

            goReloadButton.setTextColor(palette.humanOnAccent)
            goReloadButton.background =
                makePillDrawable(palette.humanAccent, Color.TRANSPARENT, dpToPx(20, density), density)
            findButton.setTextColor(palette.inkPrimary)
            findButton.background =
                makePillDrawable(palette.navPillBg, palette.navPillBorder, dpToPx(14, density), density)

            agentModePanel.visibility = View.GONE
        }

        if (statusBanner.visibility == View.VISIBLE) {
            applyStatusBannerColors(palette, lastStatusBannerIsError)
        }
        viewportSurface.applyTheme(isNightModeActive, isHighContrastActive)
        viewportSurface.setAiAgentMode(isAiMode)
        if (::responsiveLayoutCoordinator.isInitialized) {
            responsiveLayoutCoordinator.applyPalette(palette)
        }
        if (::preAuthModalController.isInitialized) {
            preAuthModalController.applyPalette(palette)
        }
        if (::findInPageController.isInitialized) {
            findInPageController.applyPalette(palette)
        }
        if (::aiInspectorController.isInitialized) {
            aiInspectorController.applyPalette(palette)
        }
        if (::actionLogController.isInitialized) {
            actionLogController.applyPalette(palette)
        }
        if (::browsingDrawerController.isInitialized) {
            browsingDrawerController.applyPalette(palette)
        }
        applySystemBarAppearance(palette, isAiMode)
    }

    private fun applySystemBarAppearance(palette: AndroidChromePalette, isAiMode: Boolean) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            @Suppress("DEPRECATION")
            run {
                window.statusBarColor = if (isAiMode) palette.aiTopBg else palette.humanTopBg
                window.navigationBarColor = palette.bottomBarBg
            }
        }
        val lightStatusBar = !isAiMode && palette.useLightStatusBarIcons
        val lightNavBar = palette.useLightNavBarIcons
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            var appearance = 0
            if (lightStatusBar) {
                appearance = appearance or WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
            }
            if (lightNavBar) {
                appearance = appearance or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            }
            window.insetsController?.setSystemBarsAppearance(appearance, mask)
        } else {
            @Suppress("DEPRECATION")
            run {
                var flags = window.decorView.systemUiVisibility
                flags = if (lightStatusBar) {
                    flags or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                } else {
                    flags and View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR.inv()
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    flags = if (lightNavBar) {
                        flags or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
                    } else {
                        flags and View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR.inv()
                    }
                }
                window.decorView.systemUiVisibility = flags
            }
        }
    }

    private fun applyStatusBannerColors(palette: AndroidChromePalette, isError: Boolean) {
        if (isError) {
            statusBanner.setBackgroundColor(palette.statusErrorBg)
            statusBanner.setTextColor(palette.statusErrorText)
        } else {
            statusBanner.setBackgroundColor(palette.statusInfoBg)
            statusBanner.setTextColor(palette.statusInfoText)
        }
    }

    private fun showStatusBanner(message: String, isError: Boolean) {
        lastStatusBannerIsError = isError
        statusBanner.accessibilityLiveRegion = if (isError) {
            View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE
        } else {
            View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        if (statusBanner.text?.toString() == message) {
            statusBanner.text = ""
        }
        statusBanner.text = message
        statusBanner.visibility = View.VISIBLE
        applyStatusBannerColors(
            AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive),
            isError
        )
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
                val imeInsets = insets.getInsets(WindowInsets.Type.ime())
                safeTopPx = sysInsets.top
                safeRightPx = maxOf(sysInsets.right, imeInsets.right)
                safeBottomPx = maxOf(sysInsets.bottom, imeInsets.bottom)
                safeLeftPx = maxOf(sysInsets.left, imeInsets.left)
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

            val barPadPx = dpToPx(BOTTOM_BAR_HORIZONTAL_PADDING_DP, density)
            topBar.setPadding(
                safeLeftPx + dpToPx(10, density),
                safeTopPx + dpToPx(8, density),
                safeRightPx + dpToPx(10, density),
                dpToPx(8, density)
            )
            bottomBar.setPadding(
                safeLeftPx + barPadPx,
                barPadPx,
                safeRightPx + barPadPx,
                safeBottomPx + barPadPx
            )
            reportViewportGeometry(density)
            insets
        }
    }

    private fun attachWindowLayoutChangeListener() {
        val listener = View.OnLayoutChangeListener { _, left, top, right, bottom, _, _, _, _ ->
            val widthPx = right - left
            val heightPx = bottom - top
            if (widthPx <= 0 || heightPx <= 0) return@OnLayoutChangeListener
            val density = resources.displayMetrics.density.coerceAtLeast(1f)
            val (logicalW, logicalH) = computeLogicalWindowSizeDp(
                widthPx = widthPx,
                heightPx = heightPx,
                density = density
            )
            if (logicalW != lastReportedWindowLogicalWidthDp ||
                logicalH != lastReportedWindowLogicalHeightDp
            ) {
                lastReportedWindowLogicalWidthDp = logicalW
                lastReportedWindowLogicalHeightDp = logicalH
                reportViewportGeometry()
            }
        }
        rootLayoutChangeListener = listener
        rootLayout.addOnLayoutChangeListener(listener)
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

    private fun captureViewportGeometry(
        densityOverride: Float? = null
    ): ViewportGeometry {
        val density = (densityOverride ?: resources.displayMetrics.density).coerceAtLeast(1f)
        val boundsPx = resolveWindowBoundsPx(
            activity = this,
            rootLayout = if (::rootLayout.isInitialized) rootLayout else null
        )
        val (logicalW, logicalH) = computeLogicalWindowSizeDp(
            widthPx = boundsPx.widthPx,
            heightPx = boundsPx.heightPx,
            density = density
        )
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
        val geometryJson = bridge.updateViewportGeometryJson(
            width = geometry.width,
            height = geometry.height,
            devicePixelRatio = geometry.density,
            safeTop = geometry.safeTop,
            safeRight = geometry.safeRight,
            safeBottom = geometry.safeBottom,
            safeLeft = geometry.safeLeft,
            orientation = geometry.orientation
        )
        postToUi {
            if (::responsiveLayoutCoordinator.isInitialized) {
                responsiveLayoutCoordinator.applyGeometryJson(geometryJson, geometry.width, geometry.height)
            }
        }
    }

    private fun reportViewportGeometry(densityOverride: Float? = null) {
        if (!bridge.isInitialized) return
        val geometry = captureViewportGeometry(densityOverride)
        lastReportedWindowLogicalWidthDp = geometry.width
        lastReportedWindowLogicalHeightDp = geometry.height
        runOnFfiThread {
            applyViewportGeometry(geometry)
        }
    }

    private fun resolveSystemContrastPreference(): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val uiModeManager = getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
            val contrast = try {
                uiModeManager?.contrast
            } catch (_: Throwable) {
                null
            }
            if (contrast != null && contrast.isFinite()) {
                if (contrast > 0f) return BrowserFfiBridge.CONTRAST_MORE
                if (contrast < 0f) return BrowserFfiBridge.CONTRAST_LESS
            }
        }
        val highTextContrast = try {
            Settings.Secure.getInt(contentResolver, "high_text_contrast_enabled", 0)
        } catch (_: Throwable) {
            0
        }
        return if (highTextContrast == 1) {
            BrowserFfiBridge.CONTRAST_MORE
        } else {
            BrowserFfiBridge.CONTRAST_NO_PREFERENCE
        }
    }

    internal fun syncSystemMediaPreferences(config: Configuration = resources.configuration) {
        if (!bridge.isInitialized) return
        val nightMask = config.uiMode and Configuration.UI_MODE_NIGHT_MASK
        val colorScheme = when (nightMask) {
            Configuration.UI_MODE_NIGHT_YES -> BrowserFfiBridge.COLOR_SCHEME_DARK
            Configuration.UI_MODE_NIGHT_NO -> BrowserFfiBridge.COLOR_SCHEME_LIGHT
            else -> BrowserFfiBridge.COLOR_SCHEME_NO_PREFERENCE
        }
        val contrast = resolveSystemContrastPreference()
        val highContrastNow = contrast == BrowserFfiBridge.CONTRAST_MORE
        if (highContrastNow != isHighContrastActive) {
            isHighContrastActive = highContrastNow
            if (::rootLayout.isInitialized) {
                applyModeChromeStyling(isAiMode = isAiModeActive)
            }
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
        val fontScale = if (config.fontScale.isFinite() && config.fontScale > 0f) {
            config.fontScale
        } else {
            1.0f
        }
        runOnFfiThread {
            if (!bridge.isInitialized) return@runOnFfiThread
            bridge.setMediaPreferences(
                colorScheme = colorScheme,
                contrast = contrast,
                reducedMotion = reducedMotion
            )
            bridge.setFontScale(fontScale)
        }
    }

    private fun hideSoftKeyboard() {
        val imm = getSystemService(INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.hideSoftInputFromWindow(urlInput.windowToken, 0)
        urlInput.clearFocus()
    }

    private fun resolveExplicitTestOrExtraStartupUrl(): String? {
        val testOverride = testStartupUrlOverride?.trim()
        if (!testOverride.isNullOrEmpty()) {
            return testOverride
        }
        val intentExtra = intent?.getStringExtra(EXTRA_STARTUP_URL)?.trim()
        if (!intentExtra.isNullOrEmpty()) {
            return intentExtra
        }
        return null
    }

    private fun resolveExplicitStartupUrl(): String? {
        return resolveExplicitTestOrExtraStartupUrl()
            ?: ExternalIntentUrlValidator.extractValidExternalUrl(intent)
    }

    private fun isSingleDefaultBlankTab(tabCount: Long, activeUrl: String?): Boolean {
        return tabCount == 1L &&
            (activeUrl == null || activeUrl.equals("about:blank", ignoreCase = true))
    }

    private fun openExternalIntentUrl(url: String) {
        val currentTabCount = bridge.tabCount()
        val currentActiveUrl = if (currentTabCount > 0L) activeTabUrlFromBridge() else null
        if (currentTabCount == 0L || isSingleDefaultBlankTab(currentTabCount, currentActiveUrl)) {
            submitOmniboxInput(url)
        } else {
            openNewTab(url)
        }
    }

    private fun activeTabUrlFromBridge(): String? {
        val raw = bridge.activeTabJson()?.trim()
        if (raw.isNullOrEmpty()) {
            return null
        }
        return try {
            val root = JSONObject(raw)
            val nestedUrl = root.optJSONObject("active_tab")
                ?.optString("url", "")
                ?.trim()
                ?.ifEmpty { null }
            nestedUrl ?: root.optString("url", "").trim().ifEmpty { null }
        } catch (_: Exception) {
            null
        }
    }

    private fun loadInitialStartupTab(url: String) {
        submitOmniboxInput(url)
    }

    internal fun openFindInPage() {
        if (!::findInPageController.isInitialized) return
        findInPageController.open()
        val existingQuery = findInPageController.queryInput.text?.toString().orEmpty()
        if (existingQuery.isNotEmpty()) {
            submitFindInPageQuery(existingQuery, findInPageController.caseSensitive)
        }
    }

    internal fun closeFindInPage() {
        if (!::findInPageController.isInitialized) return
        findInPageController.close()
        runOnFfiThread {
            bridge.findInPageClose()
        }
    }

    private fun submitFindInPageQuery(query: String, caseSensitive: Boolean) {
        runOnFfiThread {
            val json = bridge.findInPageJson(query, caseSensitive)
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            postToUi {
                if (::findInPageController.isInitialized) {
                    findInPageController.applyStateFromJson(json)
                }
                if (frame != null) {
                    viewportSurface.updateBitmapFrame(frame)
                }
            }
        }
    }

    private fun stepFindInPage(forward: Boolean) {
        runOnFfiThread {
            val json = bridge.findInPageStepJson(forward)
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            postToUi {
                if (::findInPageController.isInitialized) {
                    findInPageController.applyStateFromJson(json)
                }
                if (frame != null) {
                    viewportSurface.updateBitmapFrame(frame)
                }
            }
        }
    }

    private fun toggleControlMode() {
        setControlMode(enableAiMode = !isAiModeActive)
    }

    private fun setControlMode(enableAiMode: Boolean) {
        val targetMode = if (enableAiMode) {
            BrowserFfiBridge.MODE_HEADLESS
        } else {
            BrowserFfiBridge.MODE_GUI
        }
        runOnFfiThread {
            val status = bridge.hotSwapMode(targetMode)
            val frame = if (status == BrowserFfiBridge.FFI_OK) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            val uiSnapshot = captureUiSnapshot(forceA11yRefresh = enableAiMode)
            postToUi {
                if (status == BrowserFfiBridge.FFI_OK) {
                    currentExecutionMode = targetMode
                    if (frame != null) {
                        viewportSurface.updateBitmapFrame(frame)
                    }
                    applyModeChromeStyling(isAiMode = enableAiMode)
                    val modeAnnouncement = if (enableAiMode) {
                        "AI Agent mode enabled."
                    } else {
                        "Human browsing mode enabled."
                    }
                    applyUiSnapshot(
                        uiSnapshot,
                        eventMessage = null,
                        showBanner = false,
                        isError = false
                    )
                    announceModeChange(modeAnnouncement)
                } else {
                    val errText = BrowserFfiBridge.userFacingMessage(status)
                    applyUiSnapshot(
                        uiSnapshot,
                        eventMessage = errText,
                        showBanner = true,
                        isError = true
                    )
                }
            }
        }
    }

    private fun announceModeChange(modeAnnouncement: String) {
        modeBadge.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        val manager = accessibilityManager
        if (manager != null && manager.isEnabled) {
            val event = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                AccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED).apply {
                    contentChangeTypes = AccessibilityEvent.CONTENT_CHANGE_TYPE_STATE_DESCRIPTION
                }
            } else {
                @Suppress("DEPRECATION")
                AccessibilityEvent.obtain(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED).apply {
                    contentChangeTypes = AccessibilityEvent.CONTENT_CHANGE_TYPE_CONTENT_DESCRIPTION
                }
            }.apply {
                packageName = this@MainActivity.packageName
                className = Button::class.java.name
                setSource(modeBadge)
                text.add(modeAnnouncement)
            }
            manager.sendAccessibilityEvent(event)
        }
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
                        val errText = BrowserFfiBridge.userFacingMessage(status)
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
                    else -> {
                        val errText = BrowserFfiBridge.userFacingMessage(status)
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
                        val errText = BrowserFfiBridge.userFacingMessage(status)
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
                    else -> {
                        val errText = BrowserFfiBridge.userFacingMessage(status)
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
        resetViewportZoomState()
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
                        val errText = BrowserFfiBridge.userFacingMessage(status)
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
                    else -> {
                        val errText = BrowserFfiBridge.userFacingMessage(status)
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
                    val errText = formatOpenTabErrorMessage(errCode)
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

    private fun triggerEmergencyStop() {
        runOnFfiThread {
            val status = bridge.emergencyStop()
            if (status == BrowserFfiBridge.FFI_OK) {
                currentExecutionMode = BrowserFfiBridge.MODE_GUI
                bridge.hotSwapMode(BrowserFfiBridge.MODE_GUI)
            }
            val banner = formatEmergencyStopBanner(status)
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                if (status == BrowserFfiBridge.FFI_OK) {
                    applyModeChromeStyling(isAiMode = false)
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = banner.message,
                    showBanner = true,
                    isError = banner.isError
                )
            }
        }
    }

    private fun resetViewportZoomState() {
        syncViewportZoomState(1.0f)
        if (::viewportSurface.isInitialized) {
            viewportSurface.updateScrollOffsets(0f, 0f)
        }
        if (bridge.isInitialized) {
            runOnFfiThread {
                if (bridge.isInitialized) {
                    bridge.setViewportZoom(1.0f)
                }
            }
        }
    }

    private fun syncViewportZoomState(zoomFactor: Float) {
        val clamped = AccessibleViewportView.clampViewportZoom(zoomFactor)
        synchronized(viewportMotionLock) {
            pendingZoomFactor = null
            pendingZoomFocusXDp = 0f
            pendingZoomFocusYDp = 0f
            viewportZoomGeneration++
        }
        currentViewportZoom = clamped
        if (::viewportSurface.isInitialized) {
            viewportSurface.setViewportZoom(clamped)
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
            var motionGeneration: Long
            synchronized(viewportMotionLock) {
                dx = pendingScrollDeltaXDp
                dy = pendingScrollDeltaYDp
                targetZoom = pendingZoomFactor
                focusX = pendingZoomFocusXDp
                focusY = pendingZoomFocusYDp
                motionGeneration = viewportZoomGeneration
                pendingScrollDeltaXDp = 0f
                pendingScrollDeltaYDp = 0f
                pendingZoomFactor = null
                pendingZoomFocusXDp = 0f
                pendingZoomFocusYDp = 0f
                viewportMotionTaskQueued = false
            }

            var updated = false
            val zoomRequest = targetZoom
            if (zoomRequest != null) {
                val previousZoom = currentViewportZoom
                val appliedZoom = bridge.setViewportZoom(zoomRequest)
                if (appliedZoom != null) {
                    if (viewportZoomGeneration == motionGeneration) {
                        currentViewportZoom = appliedZoom
                    }
                    updated = true
                    if (previousZoom > 0f && focusX.isFinite() && focusY.isFinite()) {
                        val ratioDelta = (appliedZoom / previousZoom) - 1f
                        dx += focusX * ratioDelta
                        dy += focusY * ratioDelta
                    }
                }
            }

            var syncedScrollX: Float? = null
            var syncedScrollY: Float? = null
            if ((dx != 0f || dy != 0f) && dx.isFinite() && dy.isFinite()) {
                val scrollResult = bridge.scrollViewport(deltaY = dy, deltaX = dx)
                if (scrollResult.status == BrowserFfiBridge.FFI_OK) {
                    updated = true
                    syncedScrollX = scrollResult.scrollX
                    syncedScrollY = scrollResult.scrollY
                }
            }

            if (updated && viewportZoomGeneration == motionGeneration) {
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
                    if (viewportZoomGeneration != motionGeneration) {
                        return@postToUi
                    }
                    viewportSurface.setViewportZoom(syncedZoom)
                    viewportSurface.updateBitmapFrame(frame)
                    if (isA11yActive) {
                        viewportSurface.refreshParsedAccessibilitySnapshot(
                            parsed = parsedA11y,
                            a11yUnchanged = a11yUnchanged
                        )
                    }
                    if (syncedScrollX != null && syncedScrollY != null) {
                        viewportSurface.updateScrollOffsets(syncedScrollX, syncedScrollY)
                    }
                }
            }
        }
        if (!scheduled) {
            synchronized(viewportMotionLock) {
                pendingScrollDeltaXDp = 0f
                pendingScrollDeltaYDp = 0f
                pendingZoomFactor = null
                pendingZoomFocusXDp = 0f
                pendingZoomFocusYDp = 0f
                viewportMotionTaskQueued = false
            }
        }
    }

    private fun handleViewportTap(xDp: Float, yDp: Float) {
        if (!xDp.isFinite() || !yDp.isFinite()) return
        val previousUrl = activeTabUrl
        setViewportOverlayState(loading = true, errorMessage = null)
        val scheduled = runOnFfiThread {
            val outcomeJson = bridge.dispatchTouchTap(xDp, yDp, 0)
            val tapConsumed = parseTapConsumedFromOutcomeJson(outcomeJson)
            val focusedEditableNodeId = parseFocusedEditableNodeIdFromOutcomeJson(outcomeJson)
            val announcement = AccessibleViewportView.parseLiveAnnouncementFromOutcomeJson(outcomeJson)
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            val uiSnapshot = captureUiSnapshot(includeRenderedViewportUrl = true)
            val urlChanged = uiSnapshot.activeTabUrl.isNotEmpty() &&
                uiSnapshot.activeTabUrl != previousUrl
            val isErrorNavigation = uiSnapshot.isErrorPage && (tapConsumed || urlChanged)
            val didNavigate = urlChanged || isErrorNavigation
            postToUi {
                if (focusedEditableNodeId != null && !didNavigate) {
                    urlInput.clearFocus()
                    viewportSurface.requestImeFocusForEditableNode(focusedEditableNodeId)
                } else {
                    viewportSurface.clearImeEditableTarget()
                    if (didNavigate || urlInput.hasFocus()) {
                        hideSoftKeyboard()
                    }
                }
                if (didNavigate) {
                    resetViewportZoomState()
                }
                viewportSurface.announceLiveRegion(announcement)
                if (isErrorNavigation) {
                    val errText = BrowserFfiBridge.userFacingMessage(
                        BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
                    )
                    if (frame != null) {
                        setViewportOverlayState(loading = false, errorMessage = null)
                        viewportSurface.updateBitmapFrame(frame)
                    } else {
                        setViewportOverlayState(loading = false, errorMessage = errText)
                    }
                    applyUiSnapshot(
                        uiSnapshot,
                        eventMessage = errText,
                        showBanner = true,
                        isError = true,
                        syncUrlBar = didNavigate
                    )
                } else {
                    setViewportOverlayState(loading = false, errorMessage = null)
                    if (frame != null) {
                        viewportSurface.updateBitmapFrame(frame)
                    }
                    applyUiSnapshot(
                        uiSnapshot,
                        eventMessage = null,
                        showBanner = false,
                        isError = false,
                        syncUrlBar = urlChanged,
                        preserveExistingBanner = !urlChanged
                    )
                }
            }
        }
        if (!scheduled) {
            setViewportOverlayState(loading = false, errorMessage = null)
        }
    }

    private fun handleViewportTextInput(text: String, backspaceCount: Int) {
        if (text.isEmpty() && backspaceCount <= 0) {
            return
        }
        val geometry = captureViewportGeometry()
        runOnFfiThread {
            applyViewportGeometry(geometry)
            val outcomeJson = bridge.dispatchViewportTextInput(text, backspaceCount)
                ?: return@runOnFfiThread
            val consumed = outcomeJson.contains("\"consumed\":true")
            if (!consumed) {
                return@runOnFfiThread
            }
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                if (frame != null) {
                    viewportSurface.updateBitmapFrame(frame)
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = null,
                    showBanner = false,
                    isError = false,
                    syncUrlBar = false,
                    preserveExistingBanner = true
                )
            }
        }
    }

    private fun scheduleViewportRefresh(
        eventMessage: String?,
        showBanner: Boolean,
        preserveExistingBanner: Boolean = false
    ) {
        val geometry = captureViewportGeometry()
        runOnFfiThread {
            applyViewportGeometry(geometry)
            val frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            val uiSnapshot = captureUiSnapshot()
            postToUi {
                if (frame != null) {
                    viewportSurface.updateBitmapFrame(frame)
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = eventMessage,
                    showBanner = showBanner,
                    isError = false,
                    preserveExistingBanner = preserveExistingBanner
                )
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

            val tabItems = parseTabSwitcherItems(tabsArray)
            if (tabItems.isEmpty()) {
                postToUi { openNewTab(DEFAULT_HOME_URL) }
                return@runOnFfiThread
            }

            postToUi {
                val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)
                val tabDialog = createAndShowTabSwitcherDialog(
                    context = this,
                    items = tabItems,
                    palette = palette,
                    onSelectTab = { chosenId -> switchToTab(chosenId) },
                    onCloseTab = { closingId -> closeTab(closingId) },
                    onCloseActiveTab = {
                        val closingId = activeTabId
                        if (closingId > 0L) {
                            closeTab(closingId)
                        }
                    },
                    onOpenPrivacySettings = { showPrivacySettingsDialog() },
                    onOpenLicenses = { showOpenSourceLicensesDialog() }
                )
                attachTabSwitcherCheckUpdatesButton(tabDialog, palette)
            }
        }
    }

    @Volatile
    private var cachedAdblockStatus: AdblockStatus = AdblockStatus(available = false, enabled = false)

    private val updateCheckInFlight = AtomicBoolean(false)

    private fun makeDialogActionPillBackground(palette: AndroidChromePalette): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dpToPx(12).toFloat()
            setColor(palette.navPillBg)
            setStroke(dpToPx(1).coerceAtLeast(1), palette.navPillBorder)
        }

    private fun attachTabSwitcherCheckUpdatesButton(
        tabDialog: AlertDialog,
        palette: AndroidChromePalette
    ) {
        val privacyButton = tabDialog.window?.decorView
            ?.findViewWithTag<Button>(TAB_SWITCHER_PRIVACY_BUTTON_TAG)
        val actionsFooter = privacyButton?.parent as? LinearLayout ?: return
        val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)
        val checkUpdatesButton = Button(this).apply {
            tag = TAB_SWITCHER_CHECK_UPDATES_BUTTON_TAG
            text = "Check for Updates"
            contentDescription = "Check for signed Rust-browser app updates"
            textSize = 14f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            isAllCaps = false
            minHeight = touchMinPx
            minWidth = touchMinPx
            setTextColor(palette.inkPrimary)
            background = makeDialogActionPillBackground(palette)
            stateListAnimator = null
            setOnClickListener {
                tabDialog.dismiss()
                checkForAppUpdate()
            }
        }
        actionsFooter.addView(
            checkUpdatesButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(8)
            }
        )
    }

    private fun attachPrivacySettingsUpdateCard(
        dialog: AlertDialog,
        palette: AndroidChromePalette
    ) {
        val container = dialog.window?.decorView
            ?.findViewWithTag<LinearLayout>(PRIVACY_SETTINGS_CONTAINER_TAG)
            ?: return
        val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)
        val updateCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = makeDialogActionPillBackground(palette)
            setPadding(dpToPx(14), dpToPx(10), dpToPx(14), dpToPx(12))
        }
        val titleView = TextView(this).apply {
            text = "App Updates"
            textSize = 15f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(palette.inkPrimary)
            isFocusable = true
        }
        val descriptionView = TextView(this).apply {
            tag = PRIVACY_UPDATE_STATUS_TAG
            text = "Check for a signed Rust-browser update over HTTPS."
            textSize = 13f
            setTextColor(palette.inkMuted)
            setPadding(0, dpToPx(4), 0, dpToPx(10))
            isFocusable = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        val checkUpdatesButton = Button(this).apply {
            tag = PRIVACY_CHECK_UPDATES_BUTTON_TAG
            text = "Check for Updates"
            contentDescription = "Check for signed Rust-browser app updates"
            textSize = 14f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            isAllCaps = false
            minHeight = touchMinPx
            minWidth = touchMinPx
            setTextColor(palette.inkPrimary)
            background = makeDialogActionPillBackground(palette)
            stateListAnimator = null
            setOnClickListener {
                dialog.dismiss()
                checkForAppUpdate()
            }
        }
        updateCard.addView(
            titleView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        updateCard.addView(
            descriptionView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        updateCard.addView(
            checkUpdatesButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        container.addView(
            updateCard,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(10)
            }
        )
    }

    internal fun showPrivacySettingsDialog(): AlertDialog {
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)
        val controller = createAndShowPrivacySettingsDialog(
            context = this,
            palette = palette,
            initialStatus = cachedAdblockStatus,
            initialOfflineStartEnabled = isOfflineStartEnabled(this),
            onToggleOfflineStart = { enabled ->
                setOfflineStartEnabled(this, enabled)
                showStatusBanner(
                    if (enabled) {
                        "Offline Start enabled: launches on about:blank"
                    } else {
                        "Offline Start disabled: launches on default home page"
                    },
                    isError = false
                )
            },
            onOpenLicenses = { showOpenSourceLicensesDialog() }
        ) { requestedEnabled, dialogController ->
            runOnFfiThread {
                val statusCode = bridge.setAdblockEnabled(requestedEnabled)
                val updated = parseAdblockStatusFromSummaryJson(bridge.statusSummaryJson())
                cachedAdblockStatus = updated
                val bannerText = formatAdblockToggleBanner(requestedEnabled, statusCode)
                val isError = statusCode != BrowserFfiBridge.FFI_OK
                postToUi {
                    dialogController.applyStatus(
                        status = updated,
                        overrideNotice = if (isError) bannerText else null
                    )
                    showStatusBanner(bannerText, isError = isError)
                }
            }
        }
        attachPrivacySettingsUpdateCard(controller.dialog, palette)

        runOnFfiThread {
            val latest = parseAdblockStatusFromSummaryJson(bridge.statusSummaryJson())
            cachedAdblockStatus = latest
            postToUi {
                controller.applyStatus(latest)
            }
        }

        return controller.dialog
    }

    internal fun checkForAppUpdate(
        channel: Int = BrowserFfiBridge.UPDATE_CHANNEL_STABLE
    ) {
        if (!updateCheckInFlight.compareAndSet(false, true)) {
            showStatusBanner("Already checking for updates...", isError = false)
            return
        }
        val currentVersion = try {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"
        } catch (_: Throwable) {
            "0.1.0"
        }
        showStatusBanner("Checking for updates...", isError = false)
        val scheduled = runOnFfiThread {
            try {
                val result = bridge.checkUpdateJson(channel = channel, currentVersion = currentVersion)
                when (val parsed = parseUpdateCheckResult(result.status, result.json)) {
                    is ParsedUpdateCheck.UpToDate -> {
                        val versionLabel = parsed.currentVersion.ifBlank { currentVersion }
                        postToUi {
                            showStatusBanner("You're up to date ($versionLabel).", isError = false)
                        }
                    }
                    is ParsedUpdateCheck.UpdateAvailable -> postToUi {
                        showStatusBanner("Update ${parsed.version} is available.", isError = false)
                        showUpdateAvailableDialog(parsed)
                    }
                    is ParsedUpdateCheck.Error -> postToUi {
                        showStatusBanner(parsed.message, isError = true)
                    }
                }
            } finally {
                updateCheckInFlight.set(false)
            }
        }
        if (!scheduled) {
            updateCheckInFlight.set(false)
            showStatusBanner("Couldn't check for updates right now. Please try again.", isError = true)
        }
    }

    private fun showUpdateAvailableDialog(update: ParsedUpdateCheck.UpdateAvailable) {
        AlertDialog.Builder(this)
            .setTitle("Update available (${update.version})")
            .setMessage("A signed update for Rust-browser (${update.version}) is ready to download and verify.")
            .setPositiveButton("Update") { _, _ ->
                downloadAndInstallVerifiedUpdate(update)
            }
            .setNegativeButton("Later", null)
            .show()
    }

    internal fun downloadAndInstallVerifiedUpdate(update: ParsedUpdateCheck.UpdateAvailable) {
        if (!apkUpdateController.canRequestPackageInstalls()) {
            val settingsIntent = apkUpdateController.buildUnknownSourcesSettingsIntent()
            AlertDialog.Builder(this)
                .setTitle("Allow app updates")
                .setMessage("Allow Rust-browser to install app updates in Android Settings, then try again.")
                .setPositiveButton("Open Settings") { _, _ ->
                    try {
                        startActivity(settingsIntent)
                    } catch (_: Throwable) {
                        showStatusBanner("Unable to open Android install settings.", isError = true)
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
            return
        }

        showStatusBanner("Downloading and verifying update ${update.version}...", isError = false)
        val destFile = apkUpdateController.stagedApkFile()
        runOnFfiThread {
            val downloadResult = bridge.downloadVerifiedUpdateApk(
                artifactUrl = update.url,
                expectedSha256 = update.sha256,
                expectedSizeBytes = update.sizeBytes,
                destPath = destFile.absolutePath
            )
            if (downloadResult.status != BrowserFfiBridge.FFI_OK) {
                destFile.delete()
                val msg = if (downloadResult.status == BrowserFfiBridge.FFI_ERR_POLICY_DENIED) {
                    "Update verification failed. The downloaded file was discarded for your safety."
                } else {
                    "Couldn't download update. ${formatFfiStatusMessage(downloadResult.status)}"
                }
                postToUi { showStatusBanner(msg, isError = true) }
                return@runOnFfiThread
            }
            val handoff = apkUpdateController.installVerifiedApk(destFile)
            postToUi {
                when (handoff) {
                    is ApkInstallHandoffResult.PermissionRequired -> {
                        showStatusBanner(handoff.userMessage, isError = false)
                    }
                    is ApkInstallHandoffResult.SessionCommitted -> {
                        showStatusBanner("Preparing Android installer...", isError = false)
                    }
                    is ApkInstallHandoffResult.Failed -> {
                        showStatusBanner(handoff.userMessage, isError = true)
                    }
                }
            }
        }
    }

    internal fun handleApkInstallStatusEvent(event: ApkInstallStatusEvent) {
        when (event) {
            is ApkInstallStatusEvent.PendingUserAction -> {
                showStatusBanner(event.userMessage, isError = false)
                try {
                    startActivity(event.confirmIntent)
                } catch (_: Throwable) {
                    showStatusBanner("Couldn't open the Android install prompt. Please try again.", isError = true)
                }
            }
            is ApkInstallStatusEvent.Success -> {
                showStatusBanner(event.userMessage, isError = false)
            }
            is ApkInstallStatusEvent.Failure -> {
                showStatusBanner(event.userMessage, isError = true)
            }
        }
    }

    internal fun showOpenSourceLicensesDialog(
        initialDocument: LegalDocument = LegalDocument.PROJECT_LICENSE
    ): AlertDialog {
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)
        val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.rootSurface)
            setPadding(dpToPx(16), dpToPx(12), dpToPx(16), dpToPx(12))
        }

        val subtitle = TextView(this).apply {
            text = "Offline license texts and copyright notices bundled with this app."
            textSize = 13f
            setTextColor(palette.inkMuted)
            setPadding(0, 0, 0, dpToPx(10))
        }
        container.addView(
            subtitle,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        val selectorRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val documentHeading = TextView(this).apply {
            textSize = 14f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(palette.inkPrimary)
            setPadding(0, dpToPx(10), 0, dpToPx(6))
            isFocusable = true
        }

        val documentBody = TextView(this).apply {
            tag = LEGAL_DOCUMENT_BODY_TAG
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(palette.inkPrimary)
            setTextIsSelectable(true)
            isFocusable = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }

        val scrollView = ScrollView(this).apply {
            tag = LEGAL_DOCUMENT_SCROLL_TAG
            isFillViewport = true
            setBackgroundColor(palette.navPillBg)
            setPadding(dpToPx(10), dpToPx(10), dpToPx(10), dpToPx(10))
            addView(
                documentBody,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }

        val docs = LegalDocument.values()
        val buttons = mutableListOf<Pair<LegalDocument, Button>>()

        fun selectDocument(selected: LegalDocument) {
            val content = LegalAssets.loadDocument(assets, selected)
            documentHeading.text = selected.heading
            documentBody.text = content
            documentBody.contentDescription = "${selected.heading}. $content"
            scrollView.scrollTo(0, 0)
            for ((doc, btn) in buttons) {
                val active = doc == selected
                btn.isSelected = active
                if (active) {
                    btn.setTextColor(palette.humanOnAccent)
                    btn.background =
                        makePillDrawable(palette.humanAccent, Color.TRANSPARENT, dpToPx(12))
                } else {
                    btn.setTextColor(palette.inkPrimary)
                    btn.background =
                        makePillDrawable(palette.navPillBg, palette.navPillBorder, dpToPx(12))
                }
            }
        }

        val gapPx = dpToPx(6)
        docs.forEachIndexed { idx, doc ->
            val btn = Button(this).apply {
                text = doc.buttonLabel
                contentDescription = doc.contentDescription
                textSize = 12f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                isAllCaps = false
                setSingleLine(true)
                ellipsize = TextUtils.TruncateAt.END
                minHeight = touchMinPx
                minWidth = touchMinPx
                setPadding(dpToPx(8), 0, dpToPx(8), 0)
                stateListAnimator = null
                setOnClickListener { selectDocument(doc) }
            }
            buttons.add(doc to btn)
            val params = LinearLayout.LayoutParams(0, touchMinPx, 1f).apply {
                marginStart = if (idx == 0) 0 else gapPx
            }
            selectorRow.addView(btn, params)
        }

        container.addView(
            selectorRow,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        container.addView(
            documentHeading,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        container.addView(
            scrollView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dpToPx(320)
            )
        )

        selectDocument(initialDocument)

        return AlertDialog.Builder(this)
            .setTitle("Open Source Licenses")
            .setView(container)
            .setNegativeButton("Close", null)
            .show()
    }

    internal fun showAgentSemanticSnapshotDialog(): AlertDialog {
        val palette = AndroidChromePalette.forTheme(isNightModeActive, isHighContrastActive)
        val activeUrl = activeTabUrl.ifBlank { urlInput.text.toString().trim().ifBlank { "about:blank" } }
        val modeDesc = if (currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS || isAiModeActive) {
            "AI Agent (Headless + Set-of-Mark)"
        } else {
            "Human (GUI)"
        }
        val netDesc = if (isLiveTlsActive) {
            "Live Pure-Rust Experimental TLS"
        } else {
            offlineStatusNotice ?: "Offline Mode (ADR 0005)"
        }
        val nodes = lastSemanticNodes
        val interactiveCount = nodes.count { it.clickable || it.editable || it.focusable }
        val bodyText = buildString {
            appendLine("Mode: $modeDesc")
            appendLine("URL: $activeUrl")
            appendLine("Network: $netDesc")
            appendLine("Semantic nodes: ${nodes.size} ($interactiveCount interactive)")
            appendLine()
            if (nodes.isEmpty()) {
                appendLine("No semantic elements extracted yet. Select Refresh after loading a page.")
            } else {
                appendLine("Extracted elements:")
                nodes.take(30).forEachIndexed { idx, node ->
                    val label = node.label.ifBlank { node.value.orEmpty().ifBlank { "(unnamed)" } }
                    val marker = if (node.clickable || node.editable) "*" else "-"
                    appendLine("${idx + 1}. $marker [${node.role}] $label")
                }
                if (nodes.size > 30) {
                    appendLine("... and ${nodes.size - 30} more elements")
                }
            }
        }.trimEnd()

        val textView = TextView(this).apply {
            tag = AGENT_SNAPSHOT_BODY_TAG
            text = bodyText
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(palette.inkPrimary)
            setTextIsSelectable(true)
            setPadding(dpToPx(14), dpToPx(12), dpToPx(14), dpToPx(12))
        }
        val scroll = ScrollView(this).apply {
            setBackgroundColor(palette.rootSurface)
            addView(
                textView,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }
        return AlertDialog.Builder(this)
            .setTitle("AI Agent Semantic Snapshot")
            .setView(scroll)
            .setPositiveButton("Refresh") { _, _ ->
                scheduleViewportRefresh("AI Agent snapshot refreshed", showBanner = false)
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun switchToTab(tabId: Long) {
        resetViewportZoomState()
        setViewportOverlayState(loading = true, errorMessage = null)
        hideStatusBanner()
        val scheduled = runOnFfiThread {
            val switchStatus = bridge.switchTab(tabId)
            var effectiveStatus = switchStatus
            var frame: BrowserFfiBridge.ViewportRgbaFrame? = null
            var uiSnapshot: UiSnapshot

            if (switchStatus == BrowserFfiBridge.FFI_OK) {
                frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
                uiSnapshot = captureUiSnapshot(includeRenderedViewportUrl = true)
                val pageUnloaded = frame == null || uiSnapshot.activeTabUrl.isBlank()
                if (pageUnloaded) {
                    effectiveStatus = bridge.reloadActiveTab()
                    val shouldPaintReloadFrame = effectiveStatus == BrowserFfiBridge.FFI_OK ||
                        effectiveStatus == BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
                    if (shouldPaintReloadFrame) {
                        frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
                    }
                    uiSnapshot = captureUiSnapshot(includeRenderedViewportUrl = true)
                }
            } else {
                if (switchStatus == BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED) {
                    frame = bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
                }
                uiSnapshot = captureUiSnapshot(includeRenderedViewportUrl = true)
            }

            postToUi {
                when (effectiveStatus) {
                    BrowserFfiBridge.FFI_OK -> {
                        activeTabId = if (uiSnapshot.activeTabId > 0L) uiSnapshot.activeTabId else tabId
                        if (uiSnapshot.isErrorPage) {
                            val errText = BrowserFfiBridge.userFacingMessage(
                                BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED
                            )
                            if (frame != null) {
                                setViewportOverlayState(loading = false, errorMessage = null)
                                viewportSurface.updateBitmapFrame(frame)
                            } else {
                                setViewportOverlayState(loading = false, errorMessage = errText)
                            }
                            applyUiSnapshot(
                                uiSnapshot,
                                eventMessage = errText,
                                showBanner = true,
                                isError = true,
                                syncUrlBar = true
                            )
                        } else {
                            setViewportOverlayState(loading = false, errorMessage = null)
                            viewportSurface.updateBitmapFrame(frame)
                            applyUiSnapshot(
                                uiSnapshot,
                                eventMessage = null,
                                showBanner = false,
                                isError = false,
                                syncUrlBar = true
                            )
                        }
                    }
                    BrowserFfiBridge.FFI_ERR_NAVIGATION_FAILED -> {
                        activeTabId = if (uiSnapshot.activeTabId > 0L) uiSnapshot.activeTabId else tabId
                        val errText = BrowserFfiBridge.userFacingMessage(effectiveStatus)
                        if (frame != null) {
                            setViewportOverlayState(loading = false, errorMessage = null)
                            viewportSurface.updateBitmapFrame(frame)
                        } else {
                            setViewportOverlayState(loading = false, errorMessage = errText)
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
                        val errText = BrowserFfiBridge.userFacingMessage(effectiveStatus)
                        setViewportOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = uiSnapshot.activeTabId == tabId
                        )
                    }
                    else -> {
                        val errText = BrowserFfiBridge.userFacingMessage(effectiveStatus)
                        setViewportOverlayState(loading = false, errorMessage = null)
                        applyUiSnapshot(
                            uiSnapshot,
                            eventMessage = errText,
                            showBanner = true,
                            isError = true,
                            syncUrlBar = false
                        )
                    }
                }
            }
        }
        if (!scheduled) {
            setViewportOverlayState(loading = false, errorMessage = null)
        }
    }

    private fun closeTab(tabId: Long) {
        val previousActiveTabId = activeTabId
        runOnFfiThread {
            val status = bridge.closeTab(tabId)
            val uiSnapshot = captureUiSnapshot()
            val closedActiveTab = tabId == previousActiveTabId || uiSnapshot.activeTabId != previousActiveTabId
            val frame = if (status == BrowserFfiBridge.FFI_OK && closedActiveTab && uiSnapshot.tabCount > 0L) {
                bridge.renderViewportRgba(viewportWidthDp, viewportHeightDp)
            } else {
                null
            }
            postToUi {
                if (status == BrowserFfiBridge.FFI_OK) {
                    if (uiSnapshot.tabCount == 0L) {
                        syncViewportZoomState(1.0f)
                        viewportSurface.updateBitmapFrame(null)
                        urlInput.setText("")
                    } else if (closedActiveTab) {
                        syncViewportZoomState(uiSnapshot.activeTabZoom)
                        viewportSurface.updateBitmapFrame(frame)
                    }
                    // When closing an inactive tab (!closedActiveTab), leave the active tab's
                    // viewport zoom untouched because browser_core::TabSummary omits a `zoom`
                    // field so uiSnapshot.activeTabZoom falls back to 1.0f in production.
                }
                applyUiSnapshot(
                    uiSnapshot,
                    eventMessage = null,
                    showBanner = false,
                    isError = false,
                    syncUrlBar = status == BrowserFfiBridge.FFI_OK && closedActiveTab
                )
            }
        }
    }

    private data class UiSnapshot(
        val tabCount: Long,
        val activeTabId: Long,
        val activeTabUrl: String,
        val renderedViewportUrl: String,
        val activeTabZoom: Float,
        val canGoBack: Boolean,
        val canGoForward: Boolean,
        val isLoading: Boolean,
        val executionMode: String,
        val hasNetworkInfo: Boolean,
        val liveTlsActive: Boolean,
        val handoffMode: Int,
        val handoffSummary: String,
        val emergencyStopTriggered: Boolean,
        val a11yRevision: Long,
        val a11yUnchanged: Boolean,
        val parsedA11ySnapshot: AccessibleViewportView.ParsedA11ySnapshot?,
        val pendingPreAuthPrompt: PreAuthModalController.PendingPreAuthPrompt? = null
    ) {
        val isErrorPage: Boolean
            get() = activeTabUrl.equals("about:error", ignoreCase = true) ||
                renderedViewportUrl.equals("about:error", ignoreCase = true)
    }

    private fun captureUiSnapshot(
        forceA11yRefresh: Boolean = false,
        includeRenderedViewportUrl: Boolean = false
    ): UiSnapshot {
        var count = 0L
        var resolvedActiveTabId = -1L
        var resolvedActiveUrl = ""
        var resolvedRenderedViewportUrl = ""
        var resolvedActiveZoom = 1.0f
        var canGoBack = false
        var canGoForward = false
        var isLoading = false
        var executionMode = if (currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS) "headless" else "gui"
        var hasNetworkInfo = false
        var liveTlsActive = isLiveTlsActive
        var handoffMode = BrowserFfiBridge.HANDOFF_HUMAN
        var handoffSummary = "HUMAN"
        var emergencyStopTriggered = false
        var reportedA11yRevision = 0L
        var a11yUnchanged = true
        var parsedA11ySnapshot: AccessibleViewportView.ParsedA11ySnapshot? = null

        val isA11yActive = viewportSurface.isAccessibilityActive()
        val needsAgentSemanticTree = isAiModeActive || currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS
        val request = uiSnapshotRevisionTracker.nextRequest(
            isAccessibilityActive = isA11yActive || needsAgentSemanticTree,
            forceA11yRefresh = forceA11yRefresh
        )
        val requestIncludeA11y = request.includeA11y || includeRenderedViewportUrl
        val requestLastA11yRevision = if (includeRenderedViewportUrl) {
            0L
        } else {
            request.lastA11yRevision
        }

        val snapshotJson = bridge.uiSnapshotJson(
            includeTabs = false,
            includeA11y = requestIncludeA11y,
            lastA11yRevision = requestLastA11yRevision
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
                if (root.has("execution_mode")) {
                    executionMode = root.optString("execution_mode", executionMode)
                }
                val networkObj = root.optJSONObject("network")
                if (networkObj != null) {
                    hasNetworkInfo = true
                    liveTlsActive = networkObj.optBoolean("live_tls_active", false) ||
                        networkObj.optBoolean("has_http_fetcher", false)
                }
                val active = root.optJSONObject("active_tab")
                if (active != null) {
                    resolvedActiveTabId = active.optLong("id", -1L)
                    resolvedActiveUrl = active.optString("url", "")
                    if (active.has("zoom")) {
                        resolvedActiveZoom = AccessibleViewportView.clampViewportZoom(
                            active.optDouble("zoom", 1.0).toFloat()
                        )
                    }
                }

                val handoffObj = root.optJSONObject("handoff")
                if (handoffObj != null) {
                    handoffMode = handoffObj.optInt("mode_code", BrowserFfiBridge.HANDOFF_HUMAN)
                    emergencyStopTriggered = handoffObj.optBoolean("emergency_stop_triggered", false)
                    handoffSummary = formatHandoffSummary(
                        mode = handoffObj.optString("mode", "human"),
                        statusBadge = handoffObj.optString("status_badge", ""),
                        emergencyStopTriggered = emergencyStopTriggered
                    )
                }

                reportedA11yRevision = root.optLong("a11y_revision", 0L)
                val rawA11yUnchanged = root.optBoolean("a11y_unchanged", false)
                val a11yObj = if (requestIncludeA11y && !rawA11yUnchanged) {
                    root.optJSONObject("accessibility")
                } else {
                    null
                }
                if (a11yObj != null) {
                    resolvedRenderedViewportUrl = a11yObj
                        .optJSONObject("viewport_subtree")
                        ?.optString("url", "")
                        .orEmpty()
                }
                if (request.includeA11y) {
                    a11yUnchanged = rawA11yUnchanged
                    if (!rawA11yUnchanged && a11yObj != null) {
                        parsedA11ySnapshot = AccessibleViewportView.parseAccessibilitySnapshot(a11yObj)
                    }
                    uiSnapshotRevisionTracker.recordSnapshotResult(
                        includeA11y = request.includeA11y,
                        reportedRevision = reportedA11yRevision,
                        hasParsedA11y = parsedA11ySnapshot != null,
                        a11yUnchanged = a11yUnchanged
                    )
                } else {
                    a11yUnchanged = true
                }
            } catch (_: Throwable) {
                // Keep fail-closed defaults when snapshot JSON is malformed.
            }
        }

        if (includeRenderedViewportUrl && resolvedRenderedViewportUrl.isEmpty()) {
            val a11yJson = bridge.accessibilitySnapshotJson()
            if (!a11yJson.isNullOrBlank()) {
                try {
                    resolvedRenderedViewportUrl = JSONObject(a11yJson)
                        .optJSONObject("viewport_subtree")
                        ?.optString("url", "")
                        .orEmpty()
                } catch (_: Throwable) {
                    // Keep empty fallback when accessibility snapshot JSON is malformed.
                }
            }
        }

        val pendingPreAuthPrompt = bridge.pendingPreAuthJson()?.let {
            PreAuthModalController.parsePendingPrompt(it)
        }

        return UiSnapshot(
            tabCount = count,
            activeTabId = resolvedActiveTabId,
            activeTabUrl = resolvedActiveUrl,
            renderedViewportUrl = resolvedRenderedViewportUrl,
            activeTabZoom = resolvedActiveZoom,
            canGoBack = canGoBack,
            canGoForward = canGoForward,
            isLoading = isLoading,
            executionMode = executionMode,
            hasNetworkInfo = hasNetworkInfo,
            liveTlsActive = liveTlsActive,
            handoffMode = handoffMode,
            handoffSummary = handoffSummary,
            emergencyStopTriggered = emergencyStopTriggered,
            a11yRevision = reportedA11yRevision,
            a11yUnchanged = a11yUnchanged,
            parsedA11ySnapshot = parsedA11ySnapshot,
            pendingPreAuthPrompt = pendingPreAuthPrompt
        )
    }

    private fun applyUiSnapshot(
        snapshot: UiSnapshot,
        eventMessage: String?,
        showBanner: Boolean,
        isError: Boolean,
        syncUrlBar: Boolean = false,
        preserveExistingBanner: Boolean = false
    ) {
        activeTabId = snapshot.activeTabId
        activeTabUrl = snapshot.activeTabUrl
        if (snapshot.activeTabUrl.isNotEmpty() && (syncUrlBar || !urlInput.hasFocus())) {
            urlInput.setText(snapshot.activeTabUrl)
        }

        if (snapshot.hasNetworkInfo) {
            isLiveTlsActive = snapshot.liveTlsActive
            offlineStatusNotice = formatOfflineTlsNotice(experimentalTlsStatus, isLiveTlsActive)
        }
        if (snapshot.parsedA11ySnapshot != null) {
            lastSemanticNodes = snapshot.parsedA11ySnapshot.virtualNodes.values.toList()
        }

        tabSwitcherButton.text = formatTabCounterLabel(snapshot.tabCount)
        tabSwitcherButton.contentDescription = formatTabCounterContentDescription(snapshot.tabCount)
        if (snapshot.emergencyStopTriggered) {
            currentExecutionMode = BrowserFfiBridge.MODE_GUI
        }
        val isAiMode = snapshot.handoffMode == BrowserFfiBridge.HANDOFF_AI_AGENT ||
            currentExecutionMode == BrowserFfiBridge.MODE_HEADLESS
        applyModeChromeStyling(isAiMode = isAiMode)
        if (isAiMode) {
            agentModeStatusText.text = formatAgentModeStatus(snapshot.executionMode, isLiveTlsActive)
            val interactiveCount = lastSemanticNodes.count { it.clickable || it.editable || it.focusable }
            agentSemanticSummaryText.text = formatAgentSemanticSummary(
                totalNodes = lastSemanticNodes.size,
                interactiveNodes = interactiveCount
            )
        }

        backButton.isEnabled = snapshot.canGoBack
        forwardButton.isEnabled = snapshot.canGoForward
        backButton.alpha = if (backButton.isEnabled) 1f else 0.4f
        forwardButton.alpha = if (forwardButton.isEnabled) 1f else 0.4f
        if (::backNavigationController.isInitialized) {
            backNavigationController.updateCanGoBack(snapshot.canGoBack)
        }
        if (::preAuthModalController.isInitialized) {
            preAuthModalController.showIfPending(snapshot.pendingPreAuthPrompt)
        }
        goReloadButton.contentDescription = if (snapshot.isLoading) {
            "Reloading active tab"
        } else {
            "Navigate to URL or reload active tab"
        }

        val persistentOfflineNotice = offlineStatusNotice
        if (showBanner && !eventMessage.isNullOrBlank()) {
            showStatusBanner(eventMessage, isError = isError)
        } else if (!isError && !preserveExistingBanner) {
            if (!persistentOfflineNotice.isNullOrBlank()) {
                showStatusBanner(persistentOfflineNotice, isError = false)
            } else {
                hideStatusBanner()
            }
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

    private fun resolveEffectiveDensity(config: Configuration = resources.configuration): Float {
        val dpi = config.densityDpi
        return if (dpi != Configuration.DENSITY_DPI_UNDEFINED && dpi > 0) {
            (dpi / 160f).coerceAtLeast(1f)
        } else {
            resources.displayMetrics.density.coerceAtLeast(1f)
        }
    }

    private fun dpToPx(
        dp: Int,
        density: Float = resources.displayMetrics.density.coerceAtLeast(1f)
    ): Int = (dp * density).roundToInt()

    companion object {
        internal const val DEFAULT_HOME_URL = DEFAULT_ANDROID_HOME_URL
        internal const val LARGE_FONT_SCALE_THRESHOLD = 1.3f
        internal const val EXTRA_STARTUP_URL = "dev.rustbrowser.EXTRA_STARTUP_URL"
        internal const val LEGAL_DOCUMENT_SCROLL_TAG = "legal_document_scroll"
        internal const val LEGAL_DOCUMENT_BODY_TAG = "legal_document_body"
        internal const val AGENT_SNAPSHOT_BODY_TAG = "agent_snapshot_body"
        internal const val PRIVACY_CHECK_UPDATES_BUTTON_TAG = "privacy_check_updates_button"
        internal const val PRIVACY_UPDATE_STATUS_TAG = "privacy_update_status"
        internal const val TAB_SWITCHER_CHECK_UPDATES_BUTTON_TAG = "tab_switcher_check_updates_button"

        @Volatile
        internal var testStartupUrlOverride: String? = null

        @Volatile
        internal var testBridgeFactory: (() -> BrowserBridge)? = null

        @Volatile
        internal var testExecutorFactory: (() -> ExecutorService)? = null
    }
}

/**
 * Parses whether a `browser_app_dispatch_touch_tap` JSON outcome consumed the tap
 * (real Rust FFI emits `"consumed": true|false`; fake test harnesses may also emit `"hit"`).
 */
internal fun parseTapConsumedFromOutcomeJson(outcomeJson: String?): Boolean {
    if (outcomeJson.isNullOrBlank()) return false
    return try {
        val root = JSONObject(outcomeJson)
        when {
            root.has("consumed") -> root.optBoolean("consumed", false)
            root.has("hit") -> root.optBoolean("hit", false)
            else -> false
        }
    } catch (_: Throwable) {
        false
    }
}

/**
 * Parses the focused editable webpage node ID from a `browser_app_dispatch_touch_tap` JSON
 * outcome, returning `null` when no editable form input was focused by the tap.
 */
internal fun parseFocusedEditableNodeIdFromOutcomeJson(outcomeJson: String?): Long? {
    if (outcomeJson.isNullOrBlank()) return null
    return try {
        val root = JSONObject(outcomeJson)
        if (!root.optBoolean("focused_node_editable", false)) return null
        if (root.isNull("focused_viewport_node_id")) return null
        val nodeId = root.optLong("focused_viewport_node_id", -1L)
        if (nodeId >= 0L) nodeId else null
    } catch (_: Throwable) {
        null
    }
}

/**
 * Pure-Kotlin helper detecting whether an Android `Configuration.uiMode` bitmask has night mode
 * enabled (`Configuration.UI_MODE_NIGHT_YES`).
 */
internal fun isNightModeUiMode(uiMode: Int): Boolean =
    (uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

/**
 * Semantic light/dark color palette for Android browser chrome (`MainActivity`).
 *
 * Uses raw ARGB integers so JVM unit tests can verify WCAG 2.2 Level AA contrast ratios and
 * Human-vs-AI mode visual separation without Android framework mocks.
 */
internal data class AndroidChromePalette(
    val isDark: Boolean,
    val rootSurface: Int,
    val humanTopBg: Int,
    val humanBorder: Int,
    val humanOmniboxBg: Int,
    val humanAccent: Int,
    val humanOnAccent: Int,
    val aiTopBg: Int,
    val aiAccent: Int,
    val aiOnAccent: Int,
    val aiOmniboxBg: Int,
    val aiOmniboxBorder: Int,
    val aiHintText: Int,
    val inkPrimary: Int,
    val inkMuted: Int,
    val bottomBarBg: Int,
    val bottomDivider: Int,
    val navPillBg: Int,
    val navPillBorder: Int,
    val crimsonStopBg: Int,
    val statusInfoBg: Int,
    val statusInfoText: Int,
    val statusErrorBg: Int,
    val statusErrorText: Int,
    val statusSuccessText: Int,
    val sheetSurface: Int,
    val sheetSurfaceElevated: Int,
    val sheetHeaderSurface: Int,
    val sheetBorder: Int,
    val sheetButtonSecondaryBg: Int,
    val sheetButtonSecondaryText: Int,
    val sheetWarningBg: Int,
    val sheetWarningText: Int,
    val riskCriticalBg: Int,
    val riskMediumBg: Int,
    val riskBadgeText: Int,
    val useLightStatusBarIcons: Boolean,
    val useLightNavBarIcons: Boolean
) {
    companion object {
        fun forNightMode(isNightMode: Boolean): AndroidChromePalette =
            forTheme(isNightMode = isNightMode, isHighContrast = false)

        fun forTheme(isNightMode: Boolean, isHighContrast: Boolean): AndroidChromePalette =
            when {
                isNightMode && isHighContrast -> DARK_HIGH_CONTRAST
                isNightMode -> DARK
                isHighContrast -> LIGHT_HIGH_CONTRAST
                else -> LIGHT
            }

        val LIGHT = AndroidChromePalette(
            isDark = false,
            rootSurface = 0xFFFFFFFF.toInt(),
            humanTopBg = 0xFFF2F3FF.toInt(),
            humanBorder = 0xFF6B76AD.toInt(),
            humanOmniboxBg = 0xFFFFFFFF.toInt(),
            humanAccent = 0xFF3525CD.toInt(),
            humanOnAccent = 0xFFFFFFFF.toInt(),
            aiTopBg = 0xFF1E1B4B.toInt(),
            aiAccent = 0xFF7C3AED.toInt(),
            aiOnAccent = 0xFFFFFFFF.toInt(),
            aiOmniboxBg = 0xFF2E2A6A.toInt(),
            aiOmniboxBorder = 0xFF818CF8.toInt(),
            aiHintText = 0xFFC7D2FE.toInt(),
            inkPrimary = 0xFF111827.toInt(),
            inkMuted = 0xFF4B5563.toInt(),
            bottomBarBg = 0xFFFFFFFF.toInt(),
            bottomDivider = 0xFFD1D5DB.toInt(),
            navPillBg = 0xFFF9FAFB.toInt(),
            navPillBorder = 0xFF7A8291.toInt(),
            crimsonStopBg = 0xFFDC2626.toInt(),
            statusInfoBg = 0xFFF2F3FF.toInt(),
            statusInfoText = 0xFF3525CD.toInt(),
            statusErrorBg = 0xFFFEF2F2.toInt(),
            statusErrorText = 0xFFB91C1C.toInt(),
            statusSuccessText = 0xFF166534.toInt(),
            sheetSurface = 0xFFF8FAFC.toInt(),
            sheetSurfaceElevated = 0xFFFFFFFF.toInt(),
            sheetHeaderSurface = 0xFFE2E8F0.toInt(),
            sheetBorder = 0xFF64748B.toInt(),
            sheetButtonSecondaryBg = 0xFFE2E8F0.toInt(),
            sheetButtonSecondaryText = 0xFF0F172A.toInt(),
            sheetWarningBg = 0xFFFEF3C7.toInt(),
            sheetWarningText = 0xFF78350F.toInt(),
            riskCriticalBg = 0xFF991B1B.toInt(),
            riskMediumBg = 0xFFB45309.toInt(),
            riskBadgeText = 0xFFFFFFFF.toInt(),
            useLightStatusBarIcons = true,
            useLightNavBarIcons = true
        )

        val DARK = AndroidChromePalette(
            isDark = true,
            rootSurface = 0xFF0F131D.toInt(),
            humanTopBg = 0xFF141824.toInt(),
            humanBorder = 0xFF6B7490.toInt(),
            humanOmniboxBg = 0xFF1C2232.toInt(),
            humanAccent = 0xFF818CF8.toInt(),
            humanOnAccent = 0xFF0B0E18.toInt(),
            aiTopBg = 0xFF1E1B4B.toInt(),
            aiAccent = 0xFF7C3AED.toInt(),
            aiOnAccent = 0xFFFFFFFF.toInt(),
            aiOmniboxBg = 0xFF2E2A6A.toInt(),
            aiOmniboxBorder = 0xFF818CF8.toInt(),
            aiHintText = 0xFFC7D2FE.toInt(),
            inkPrimary = 0xFFF1F3F9.toInt(),
            inkMuted = 0xFFA3ACC2.toInt(),
            bottomBarBg = 0xFF141824.toInt(),
            bottomDivider = 0xFF333B52.toInt(),
            navPillBg = 0xFF1C2232.toInt(),
            navPillBorder = 0xFF6B7490.toInt(),
            crimsonStopBg = 0xFFDC2626.toInt(),
            statusInfoBg = 0xFF1B2236.toInt(),
            statusInfoText = 0xFFC7D2FE.toInt(),
            statusErrorBg = 0xFF3B1318.toInt(),
            statusErrorText = 0xFFFCA5A5.toInt(),
            statusSuccessText = 0xFF86EFAC.toInt(),
            sheetSurface = 0xFF141824.toInt(),
            sheetSurfaceElevated = 0xFF1C2232.toInt(),
            sheetHeaderSurface = 0xFF0F131D.toInt(),
            sheetBorder = 0xFF6B7490.toInt(),
            sheetButtonSecondaryBg = 0xFF273046.toInt(),
            sheetButtonSecondaryText = 0xFFF1F3F9.toInt(),
            sheetWarningBg = 0xFF451A03.toInt(),
            sheetWarningText = 0xFFFDE68A.toInt(),
            riskCriticalBg = 0xFF991B1B.toInt(),
            riskMediumBg = 0xFFB45309.toInt(),
            riskBadgeText = 0xFFFFFFFF.toInt(),
            useLightStatusBarIcons = false,
            useLightNavBarIcons = false
        )

        val LIGHT_HIGH_CONTRAST = AndroidChromePalette(
            isDark = false,
            rootSurface = 0xFFFFFFFF.toInt(),
            humanTopBg = 0xFFFFFFFF.toInt(),
            humanBorder = 0xFF1E1B4B.toInt(),
            humanOmniboxBg = 0xFFFFFFFF.toInt(),
            humanAccent = 0xFF1D148A.toInt(),
            humanOnAccent = 0xFFFFFFFF.toInt(),
            aiTopBg = 0xFF0A0826.toInt(),
            aiAccent = 0xFF5B21B6.toInt(),
            aiOnAccent = 0xFFFFFFFF.toInt(),
            aiOmniboxBg = 0xFF141142.toInt(),
            aiOmniboxBorder = 0xFFFFFFFF.toInt(),
            aiHintText = 0xFFFFFFFF.toInt(),
            inkPrimary = 0xFF000000.toInt(),
            inkMuted = 0xFF1F2937.toInt(),
            bottomBarBg = 0xFFFFFFFF.toInt(),
            bottomDivider = 0xFF111827.toInt(),
            navPillBg = 0xFFFFFFFF.toInt(),
            navPillBorder = 0xFF111827.toInt(),
            crimsonStopBg = 0xFF991B1B.toInt(),
            statusInfoBg = 0xFFEFF2FF.toInt(),
            statusInfoText = 0xFF1D148A.toInt(),
            statusErrorBg = 0xFFFFF1F2.toInt(),
            statusErrorText = 0xFF881337.toInt(),
            statusSuccessText = 0xFF14532D.toInt(),
            sheetSurface = 0xFFFFFFFF.toInt(),
            sheetSurfaceElevated = 0xFFFFFFFF.toInt(),
            sheetHeaderSurface = 0xFFF3F4F6.toInt(),
            sheetBorder = 0xFF111827.toInt(),
            sheetButtonSecondaryBg = 0xFFFFFFFF.toInt(),
            sheetButtonSecondaryText = 0xFF000000.toInt(),
            sheetWarningBg = 0xFFFFFBEB.toInt(),
            sheetWarningText = 0xFF78350F.toInt(),
            riskCriticalBg = 0xFF7F1D1D.toInt(),
            riskMediumBg = 0xFF78350F.toInt(),
            riskBadgeText = 0xFFFFFFFF.toInt(),
            useLightStatusBarIcons = true,
            useLightNavBarIcons = true
        )

        val DARK_HIGH_CONTRAST = AndroidChromePalette(
            isDark = true,
            rootSurface = 0xFF000000.toInt(),
            humanTopBg = 0xFF000000.toInt(),
            humanBorder = 0xFFFFFFFF.toInt(),
            humanOmniboxBg = 0xFF0A0D14.toInt(),
            humanAccent = 0xFFC7D2FE.toInt(),
            humanOnAccent = 0xFF000000.toInt(),
            aiTopBg = 0xFF000000.toInt(),
            aiAccent = 0xFF5B21B6.toInt(),
            aiOnAccent = 0xFFFFFFFF.toInt(),
            aiOmniboxBg = 0xFF120F38.toInt(),
            aiOmniboxBorder = 0xFFFFFFFF.toInt(),
            aiHintText = 0xFFFFFFFF.toInt(),
            inkPrimary = 0xFFFFFFFF.toInt(),
            inkMuted = 0xFFE5E7EB.toInt(),
            bottomBarBg = 0xFF000000.toInt(),
            bottomDivider = 0xFFD1D5DB.toInt(),
            navPillBg = 0xFF0A0D14.toInt(),
            navPillBorder = 0xFFFFFFFF.toInt(),
            crimsonStopBg = 0xFFB91C1C.toInt(),
            statusInfoBg = 0xFF0A1024.toInt(),
            statusInfoText = 0xFFFFFFFF.toInt(),
            statusErrorBg = 0xFF2B060B.toInt(),
            statusErrorText = 0xFFFFFFFF.toInt(),
            statusSuccessText = 0xFFBBF7D0.toInt(),
            sheetSurface = 0xFF000000.toInt(),
            sheetSurfaceElevated = 0xFF0A0D14.toInt(),
            sheetHeaderSurface = 0xFF000000.toInt(),
            sheetBorder = 0xFFFFFFFF.toInt(),
            sheetButtonSecondaryBg = 0xFF0A0D14.toInt(),
            sheetButtonSecondaryText = 0xFFFFFFFF.toInt(),
            sheetWarningBg = 0xFF291400.toInt(),
            sheetWarningText = 0xFFFFFFFF.toInt(),
            riskCriticalBg = 0xFF991B1B.toInt(),
            riskMediumBg = 0xFF78350F.toInt(),
            riskBadgeText = 0xFFFFFFFF.toInt(),
            useLightStatusBarIcons = false,
            useLightNavBarIcons = false
        )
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
