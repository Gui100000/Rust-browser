package dev.rustbrowser

import android.content.Context
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.util.DisplayMetrics
import android.util.TypedValue
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.VelocityTracker
import android.view.View
import android.view.ViewConfiguration
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import android.widget.OverScroller
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityNodeProvider
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Custom Android viewport [View] backed by an [AccessibilityNodeProvider] virtual tree.
 *
 * Parses `AccessibilitySnapshot` JSON emitted by `browser_app_accessibility_snapshot_json`,
 * projects virtual [AccessibilityNodeInfo] nodes (roles, labels, states, interactive actions, and
 * density-scaled physical screen bounds), forwards TalkBack assistive actions through
 * [BrowserFfiBridge.dispatchAccessibilityAction], and announces deduplicated `latest_announcement`
 * live-region status updates without shifting accessibility focus (WCAG 2.2 SC 4.1.2 & SC 4.1.3).
 */
internal class AccessibleViewportView(
    context: Context,
    private val bridge: BrowserBridge,
    private val ffiExecutor: ExecutorService,
    private val onActionDispatched: (outcomeJson: String?) -> Unit,
    private val onViewportScrolled: (deltaXDp: Float, deltaYDp: Float) -> Unit = { _, _ -> },
    private val onViewportZoomed: (zoomFactor: Float, focusXDp: Float, focusYDp: Float) -> Unit = { _, _, _ -> },
    private val onViewportTapped: (xDp: Float, yDp: Float) -> Unit = { _, _ -> },
    private val onViewportResized: (widthPx: Int, heightPx: Int) -> Unit = { _, _ -> },
    private val onViewportTextInput: (text: String, backspaceCount: Int) -> Unit = { _, _ -> }
) : View(context) {

    internal data class LogicalBounds(
        val x: Float,
        val y: Float,
        val width: Float,
        val height: Float
    )

    internal data class VirtualA11yNode(
        val virtualId: Int,
        val ffiNodeId: Long,
        val parentVirtualId: Int,
        val childVirtualIds: List<Int> = emptyList(),
        val role: String,
        val label: String,
        val description: String? = null,
        val value: String?,
        val logicalBounds: LogicalBounds?,
        val focusable: Boolean,
        val programmaticallyFocusable: Boolean = false,
        val clickable: Boolean,
        val editable: Boolean,
        val disabled: Boolean,
        val checked: Boolean?,
        val checkedMixed: Boolean = false,
        val pressed: Boolean? = null,
        val pressedMixed: Boolean = false,
        val required: Boolean = false,
        val invalid: String? = null,
        val current: String? = null,
        val level: Int? = null,
        val live: String? = null,
        val lang: String? = null,
        val expanded: Boolean?,
        val selected: Boolean?,
        val heading: Boolean
    )

    internal data class ParsedLiveAnnouncement(
        val sequence: Long,
        val message: String,
        val politeness: String
    )

    internal data class ParsedA11ySnapshot(
        val virtualNodes: Map<Int, VirtualA11yNode>,
        val rootVirtualIds: List<Int>,
        val viewportTitle: String,
        val viewportLang: String? = null,
        val viewportScrollX: Float,
        val viewportScrollY: Float,
        val viewportMaxScrollX: Float,
        val viewportMaxScrollY: Float,
        val latestAnnouncement: ParsedLiveAnnouncement?
    )

    private val a11yTreeState = VirtualA11yTreeState()

    private var lastAnnouncedSequence: Long = -1L
    private var lastAnnouncedMessage: String = ""

    private var viewportTitle: String = "Browser viewport"
    private var viewportLang: String? = null
    private var displayUrl: String = ""
    private var displayHandoff: String = ""
    private var viewportScrollX: Float = 0f
    private var viewportScrollY: Float = 0f
    private var snapshotScrollX: Float = 0f
    private var snapshotScrollY: Float = 0f
    private var viewportMaxScrollX: Float = 0f
    private var viewportMaxScrollY: Float = 0f

    private var renderedBitmap: Bitmap? = null
    private var isLoadingPage: Boolean = false
    private var overlayErrorMessage: String? = null
    private var isAiAgentMode: Boolean = false

    private val viewConfig: ViewConfiguration = ViewConfiguration.get(context)
    private val touchSlopPx: Int = viewConfig.scaledTouchSlop
    private val minFlingVelocityPx: Int = viewConfig.scaledMinimumFlingVelocity
    private val maxFlingVelocityPx: Int = viewConfig.scaledMaximumFlingVelocity
    private val flingScroller = OverScroller(context)
    private var velocityTracker: VelocityTracker? = null
    private var activePointerId: Int = MotionEvent.INVALID_POINTER_ID
    private var downX: Float = 0f
    private var downY: Float = 0f
    private var lastTouchX: Float = 0f
    private var lastTouchY: Float = 0f
    private var isDraggingScroll: Boolean = false
    private var isFlinging: Boolean = false
    private var lastFlingX: Int = 0
    private var lastFlingY: Int = 0
    private var suppressTapUntilUp: Boolean = false
    private var currentViewportZoom: Float = 1.0f
    private var pendingScrollDeltaXDp: Float = 0f
    private var pendingScrollDeltaYDp: Float = 0f
    private var scrollFlushScheduled: Boolean = false
    private val scrollFlushRunnable = Runnable {
        scrollFlushScheduled = false
        val dx = pendingScrollDeltaXDp
        val dy = pendingScrollDeltaYDp
        pendingScrollDeltaXDp = 0f
        pendingScrollDeltaYDp = 0f
        if ((dx != 0f || dy != 0f) && dx.isFinite() && dy.isFinite()) {
            onViewportScrolled(dx, dy)
        }
    }
    private val flingRunnable = object : Runnable {
        override fun run() {
            if (!isFlinging) return
            if (flingScroller.computeScrollOffset()) {
                val curX = flingScroller.currX
                val curY = flingScroller.currY
                val dxPx = curX - lastFlingX
                val dyPx = curY - lastFlingY
                lastFlingX = curX
                lastFlingY = curY
                if (dxPx != 0 || dyPx != 0) {
                    val density = resources.displayMetrics.density.coerceAtLeast(1f)
                    val deltas = computeScrollDeltasDp(dxPx.toFloat(), dyPx.toFloat(), density)
                    if (deltas != null) {
                        onViewportScrolled(deltas.first, deltas.second)
                    }
                }
                if (!flingScroller.isFinished) {
                    postOnAnimation(this)
                } else {
                    isFlinging = false
                }
            } else {
                isFlinging = false
            }
        }
    }
    private val scaleGestureDetector = ScaleGestureDetector(
        context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
                stopFling()
                suppressTapUntilUp = true
                isDraggingScroll = false
                return true
            }

            override fun onScale(detector: ScaleGestureDetector): Boolean {
                val nextZoom = computePinchZoomStep(currentViewportZoom, detector.scaleFactor)
                    ?: return false
                if (abs(nextZoom - currentViewportZoom) < 0.001f) {
                    return true
                }
                currentViewportZoom = nextZoom
                val density = resources.displayMetrics.density.coerceAtLeast(1f)
                onViewportZoomed(nextZoom, detector.focusX / density, detector.focusY / density)
                return true
            }
        }
    )

    private val destRect = Rect()
    private val cardRect = RectF()

    private val accessibilityManager: AccessibilityManager? =
        context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager

    private val nodeProvider: AccessibilityNodeProvider = ViewportAccessibilityNodeProvider()

    private val bitmapPaint = Paint(Paint.FILTER_BITMAP_FLAG)

    private val bgPaint = Paint().apply {
        color = Color.parseColor("#FFFFFF")
        style = Paint.Style.FILL
    }

    private val emptyBgPaint = Paint().apply {
        color = Color.parseColor("#F8F9FF")
        style = Paint.Style.FILL
    }

    private val cardPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#FFFFFF")
        style = Paint.Style.FILL
    }

    private var currentOverlayDensity: Float =
        resolveEffectiveDensity(context.resources.configuration)

    private val cardBorderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#E0E3FF")
        style = Paint.Style.STROKE
        strokeWidth = 1.5f * currentOverlayDensity
    }

    private val loadingBarPaint = Paint().apply {
        color = Color.parseColor("#3525CD")
        style = Paint.Style.FILL
    }

    private val headerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#1E1B4B")
        textSize = spToPx(OVERLAY_HEADER_TEXT_SP, context.resources.configuration)
        isFakeBoldText = true
    }

    private val errorHeaderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#DC2626")
        textSize = spToPx(OVERLAY_HEADER_TEXT_SP, context.resources.configuration)
        isFakeBoldText = true
    }

    private val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#4B5563")
        textSize = spToPx(OVERLAY_BODY_TEXT_SP, context.resources.configuration)
    }

    private val focusOutlinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#3525CD")
        style = Paint.Style.STROKE
        strokeWidth = 2f * currentOverlayDensity
    }

    private val aiFrameBorderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#7C3AED")
        style = Paint.Style.STROKE
        strokeWidth = 3f * currentOverlayDensity
    }

    internal val headerTextSizePxForTesting: Float
        get() = headerPaint.textSize

    internal val errorHeaderTextSizePxForTesting: Float
        get() = errorHeaderPaint.textSize

    internal val bodyTextSizePxForTesting: Float
        get() = bodyPaint.textSize

    internal val lastOverlayCardRectForTesting: RectF
        get() = RectF(cardRect)

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
        contentDescription = "Browser viewport surface"
        refreshTypographyAndDensity(context.resources.configuration)
        applyNightMode(isNightModeUiMode(context.resources.configuration.uiMode))
    }

    private fun resolveEffectiveDensity(config: Configuration = resources.configuration): Float {
        val dpi = config.densityDpi
        return if (dpi != Configuration.DENSITY_DPI_UNDEFINED && dpi > 0) {
            (dpi / 160f).coerceAtLeast(1f)
        } else {
            resources.displayMetrics.density.coerceAtLeast(1f)
        }
    }

    private fun resolveEffectiveFontScale(config: Configuration = resources.configuration): Float {
        val candidate = config.fontScale
        return if (candidate.isFinite() && candidate > 0f) candidate else 1.0f
    }

    private fun spToPx(sp: Float, config: Configuration): Float {
        val density = resolveEffectiveDensity(config)
        val fontScale = resolveEffectiveFontScale(config)
        val metrics = DisplayMetrics().apply {
            this.density = density
            @Suppress("DEPRECATION")
            this.scaledDensity = density * fontScale
        }
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, sp, metrics)
    }

    /**
     * Refreshes overlay typography (`headerPaint`, `errorHeaderPaint`, `bodyPaint`) using
     * `fontScale` (`TypedValue.COMPLEX_UNIT_SP`) and updates density-scaled stroke widths when
     * system font scale or display density changes.
     */
    fun refreshTypographyAndDensity(config: Configuration = resources.configuration) {
        val density = resolveEffectiveDensity(config)
        currentOverlayDensity = density
        cardBorderPaint.strokeWidth = 1.5f * density
        focusOutlinePaint.strokeWidth = 2f * density
        aiFrameBorderPaint.strokeWidth = 3f * density
        val headerPx = spToPx(OVERLAY_HEADER_TEXT_SP, config)
        headerPaint.textSize = headerPx
        errorHeaderPaint.textSize = headerPx
        bodyPaint.textSize = spToPx(OVERLAY_BODY_TEXT_SP, config)
        invalidate()
    }

    /**
     * Updates viewport surface, empty/loading/error card, and accessibility focus outline paints
     * to match the active Android light/dark and high-contrast system theme.
     */
    fun applyTheme(isNightMode: Boolean, isHighContrast: Boolean) {
        val palette = ViewportOverlayPalette.forTheme(isNightMode, isHighContrast)
        bgPaint.color = palette.canvasBg
        emptyBgPaint.color = palette.emptyBg
        cardPaint.color = palette.cardBg
        cardBorderPaint.color = palette.cardBorder
        loadingBarPaint.color = palette.loadingBar
        headerPaint.color = palette.headerText
        errorHeaderPaint.color = palette.errorHeaderText
        bodyPaint.color = palette.bodyText
        focusOutlinePaint.color = palette.focusOutline
        invalidate()
    }

    /**
     * Updates viewport surface, empty/loading/error card, and accessibility focus outline paints
     * to match the active Android light or dark system theme.
     */
    fun applyNightMode(isNightMode: Boolean) {
        applyTheme(isNightMode = isNightMode, isHighContrast = false)
    }

    override fun getAccessibilityNodeProvider(): AccessibilityNodeProvider = nodeProvider

    /**
     * Returns `true` when Android accessibility services (e.g. TalkBack or Switch Access) are
     * currently enabled. Safe to call from background threads such as `ffiExecutor`.
     */
    fun isAccessibilityActive(): Boolean = accessibilityManager?.isEnabled == true

    /**
     * Applies a pre-parsed [ParsedA11ySnapshot] on the UI thread in O(1) without performing any
     * `JSONObject` parsing on the main thread.
     *
     * When [a11yUnchanged] is `true` or [parsed] is `null`, skips rebuilding the virtual node
     * graph and skips redundant subtree change notifications while still updating display metadata.
     */
    internal fun applyParsedSnapshot(
        parsed: ParsedA11ySnapshot?,
        activeUrl: String,
        handoffSummary: String,
        a11yUnchanged: Boolean = false
    ): Int {
        displayUrl = activeUrl
        displayHandoff = handoffSummary

        if (a11yUnchanged || parsed == null) {
            invalidate()
            return a11yTreeState.virtualNodes.size
        }

        a11yTreeState.applyParsed(parsed)
        viewportTitle = parsed.viewportTitle
        viewportLang = parsed.viewportLang
        viewportScrollX = parsed.viewportScrollX
        viewportScrollY = parsed.viewportScrollY
        snapshotScrollX = parsed.viewportScrollX
        snapshotScrollY = parsed.viewportScrollY
        viewportMaxScrollX = parsed.viewportMaxScrollX
        viewportMaxScrollY = parsed.viewportMaxScrollY

        maybeAnnounceLiveRegion(parsed.latestAnnouncement)
        notifySubtreeChanged()
        invalidate()
        return a11yTreeState.virtualNodes.size
    }

    /**
     * Clears the virtual accessibility tree and any active accessibility/input/hover focus state
     * when Android assistive services are disabled so `onDraw()` stops painting stale focus
     * outlines and stale virtual nodes are not retained across subsequent navigations.
     */
    fun clearAccessibilityTree() {
        a11yTreeState.clear()
        viewportLang = null
        snapshotScrollX = 0f
        snapshotScrollY = 0f
        invalidate()
    }

    /**
     * Rebuilds the virtual accessibility tree from the latest `AccessibilitySnapshot` JSON and
     * dispatches any new deduplicated live-region status announcement without moving focus.
     */
    fun updateFromSnapshot(
        snapshotJson: String?,
        activeUrl: String,
        handoffSummary: String
    ): Int = applyParsedSnapshot(
        parsed = parseAccessibilitySnapshotJson(snapshotJson),
        activeUrl = activeUrl,
        handoffSummary = handoffSummary,
        a11yUnchanged = false
    )

    /**
     * Refreshes the virtual accessibility tree from a pre-parsed [ParsedA11ySnapshot] while
     * preserving the currently displayed URL and handoff summary (used after viewport scrolls).
     */
    internal fun refreshParsedAccessibilitySnapshot(
        parsed: ParsedA11ySnapshot?,
        a11yUnchanged: Boolean = false
    ): Int = applyParsedSnapshot(parsed, displayUrl, displayHandoff, a11yUnchanged)

    /**
     * Refreshes the virtual accessibility tree from a newly fetched `AccessibilitySnapshot` JSON
     * while preserving the currently displayed URL and handoff summary (used after viewport scrolls).
     */
    fun refreshAccessibilitySnapshot(snapshotJson: String?): Int =
        updateFromSnapshot(snapshotJson, displayUrl, displayHandoff)

    /**
     * Dispatches a deduplicated live-region announcement from a pre-parsed
     * [ParsedLiveAnnouncement] without moving accessibility focus (WCAG 2.2 SC 4.1.3).
     */
    internal fun announceLiveRegion(announcement: ParsedLiveAnnouncement?) {
        maybeAnnounceLiveRegion(announcement)
    }

    /**
     * Dispatches a deduplicated live-region announcement from a parsed `latest_announcement` JSON
     * object without moving accessibility focus (WCAG 2.2 SC 4.1.3).
     */
    fun announceFromOutcomeJson(outcomeJson: String?) {
        maybeAnnounceLiveRegion(parseLiveAnnouncementFromOutcomeJson(outcomeJson))
    }

    private fun maybeAnnounceLiveRegion(announcement: ParsedLiveAnnouncement?) {
        if (announcement == null) return
        val message = announcement.message.trim()
        if (message.isEmpty()) return
        val sequence = announcement.sequence
        if (sequence == lastAnnouncedSequence && message == lastAnnouncedMessage) {
            return
        }
        lastAnnouncedSequence = sequence
        lastAnnouncedMessage = message

        accessibilityLiveRegion = if (announcement.politeness == "assertive") {
            ACCESSIBILITY_LIVE_REGION_ASSERTIVE
        } else {
            ACCESSIBILITY_LIVE_REGION_POLITE
        }

        val manager = accessibilityManager
        if (manager != null && manager.isEnabled) {
            val event = obtainAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED).apply {
                contentChangeTypes = AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT
                packageName = context.packageName
                className = this@AccessibleViewportView.javaClass.name
                setSource(this@AccessibleViewportView)
                text.add(message)
            }
            manager.sendAccessibilityEvent(event)
        }
    }

    /**
     * Updates the cached viewport scroll offsets with the clamped values returned by
     * `browser_app_scroll_viewport` so TalkBack focus bounds and touch exploration stay aligned
     * with scrolled content.
     */
    fun updateScrollOffsets(scrollX: Float, scrollY: Float) {
        val clampedX = sanitizeNonNegativeFloat(scrollX)
        val clampedY = sanitizeNonNegativeFloat(scrollY)
        if (viewportScrollX == clampedX && viewportScrollY == clampedY) {
            return
        }
        viewportScrollX = clampedX
        viewportScrollY = clampedY
        notifySubtreeChanged()
        sendHostScrollEvent()
        invalidate()
    }

    internal val currentScrollXForTesting: Float
        get() = viewportScrollX

    internal val currentScrollYForTesting: Float
        get() = viewportScrollY

    private fun computeNodeBoundsInScreen(node: VirtualA11yNode): ClippedNodeBounds {
        val screenLoc = IntArray(2)
        getLocationOnScreen(screenLoc)
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        return computeClippedNodeBoundsPx(
            node = node,
            viewScreenX = screenLoc[0],
            viewScreenY = screenLoc[1],
            viewWidth = width,
            viewHeight = height,
            paddingLeft = paddingLeft,
            paddingTop = paddingTop,
            paddingRight = paddingRight,
            paddingBottom = paddingBottom,
            density = density,
            scrollX = viewportScrollX - snapshotScrollX,
            scrollY = viewportScrollY - snapshotScrollY
        )
    }

    private fun computeOverlayBoundsInScreen(): Rect {
        val screenLoc = IntArray(2)
        getLocationOnScreen(screenLoc)
        val left = screenLoc[0] + paddingLeft
        val top = screenLoc[1] + paddingTop
        val right = (screenLoc[0] + width - paddingRight).coerceAtLeast(left + 1)
        val bottom = (screenLoc[1] + height - paddingBottom).coerceAtLeast(top + 1)
        return Rect(left, top, right, bottom)
    }

    override fun dispatchHoverEvent(event: MotionEvent): Boolean {
        val manager = accessibilityManager
        if (manager == null || !manager.isTouchExplorationEnabled) {
            return super.dispatchHoverEvent(event)
        }
        val hitId = hitTestVirtualNode(event.x, event.y)
        when (event.action) {
            MotionEvent.ACTION_HOVER_ENTER,
            MotionEvent.ACTION_HOVER_MOVE -> {
                updateHoveredVirtualId(hitId)
                return hitId != AccessibilityNodeProvider.HOST_VIEW_ID
            }
            MotionEvent.ACTION_HOVER_EXIT -> {
                updateHoveredVirtualId(AccessibilityNodeProvider.HOST_VIEW_ID)
                return true
            }
        }
        return super.dispatchHoverEvent(event)
    }

    /**
     * Uploads a tightly packed RGBA8 pixel frame produced by `browser_app_render_viewport_rgba`
     * into an `ARGB_8888` [Bitmap] and triggers a redraw.
     */
    fun updateBitmapFrame(frame: BrowserFfiBridge.ViewportRgbaFrame?) {
        if (frame == null || frame.width <= 0 || frame.height <= 0) {
            renderedBitmap?.recycle()
            renderedBitmap = null
            invalidate()
            return
        }
        val expectedBytes = validatedRgbaByteCount(frame.width, frame.height, frame.rgbaBytes.size)
            ?: return
        val existing = renderedBitmap
        val buffer = ByteBuffer.wrap(frame.rgbaBytes, 0, expectedBytes)
        buffer.rewind()
        if (existing != null && !existing.isRecycled &&
            existing.width == frame.width && existing.height == frame.height
        ) {
            existing.copyPixelsFromBuffer(buffer)
        } else {
            val replacement = try {
                Bitmap.createBitmap(frame.width, frame.height, Bitmap.Config.ARGB_8888)
            } catch (_: OutOfMemoryError) {
                return
            }
            try {
                replacement.copyPixelsFromBuffer(buffer)
            } catch (_: Throwable) {
                replacement.recycle()
                return
            }
            renderedBitmap = replacement
            existing?.recycle()
        }
        val hadErrorOverlay = overlayErrorMessage != null
        overlayErrorMessage = null
        if (hadErrorOverlay) {
            clearDismissedOverlayFocus()
            notifySubtreeChanged()
        }
        invalidate()
    }

    /**
     * Updates loading/error overlay state displayed only while a page is loading or failed,
     * projecting the active state as a virtual `status` or `alert` accessibility node and
     * announcing transitions to TalkBack.
     */
    fun setOverlayState(loading: Boolean, errorMessage: String? = null) {
        val normalizedError = errorMessage?.trim()?.takeIf { it.isNotEmpty() }
        val changed = isLoadingPage != loading || overlayErrorMessage != normalizedError
        isLoadingPage = loading
        overlayErrorMessage = normalizedError
        clearDismissedOverlayFocus()
        if (changed) {
            notifySubtreeChanged()
            when {
                normalizedError != null -> announceOverlayTransition(
                    message = "Unable to load page. $normalizedError",
                    assertive = true
                )
                loading -> announceOverlayTransition(
                    message = "Loading page",
                    assertive = false
                )
            }
        }
        invalidate()
    }

    private fun clearDismissedOverlayFocus() {
        val focusedId = a11yTreeState.accessibilityFocusedVirtualId
        val errorDismissed = focusedId == OVERLAY_ERROR_VIRTUAL_ID && overlayErrorMessage == null
        val loadingDismissed =
            focusedId == OVERLAY_LOADING_VIRTUAL_ID && (!isLoadingPage || overlayErrorMessage != null)
        if (errorDismissed || loadingDismissed) {
            a11yTreeState.accessibilityFocusedVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
            sendVirtualEvent(focusedId, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED)
        }
        val hoveredId = a11yTreeState.hoveredVirtualId
        if ((hoveredId == OVERLAY_ERROR_VIRTUAL_ID && overlayErrorMessage == null) ||
            (hoveredId == OVERLAY_LOADING_VIRTUAL_ID && (!isLoadingPage || overlayErrorMessage != null))
        ) {
            a11yTreeState.hoveredVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
        }
    }

    private fun announceOverlayTransition(message: String, assertive: Boolean) {
        accessibilityLiveRegion = if (assertive) {
            ACCESSIBILITY_LIVE_REGION_ASSERTIVE
        } else {
            ACCESSIBILITY_LIVE_REGION_POLITE
        }
        val manager = accessibilityManager
        if (manager != null && manager.isEnabled) {
            val event = obtainAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED).apply {
                contentChangeTypes = AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT
                packageName = context.packageName
                className = this@AccessibleViewportView.javaClass.name
                setSource(this@AccessibleViewportView)
                text.add(message)
            }
            manager.sendAccessibilityEvent(event)
        }
    }

    /**
     * Updates whether the viewport is currently presenting AI Agent (Headless) mode so the
     * surface visually frames the active agentic viewport and updates TalkBack description.
     */
    fun setAiAgentMode(enabled: Boolean) {
        if (isAiAgentMode == enabled) return
        isAiAgentMode = enabled
        contentDescription = if (enabled) {
            "AI Agent headless viewport surface"
        } else {
            "Browser viewport surface"
        }
        invalidate()
    }

    internal val isAiAgentModeForTesting: Boolean
        get() = isAiAgentMode

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w > 0 && h > 0 && (w != oldw || h != oldh)) {
            onViewportResized(w, h)
        }
    }

    /**
     * Synchronizes the gesture detector's current zoom factor with the native engine's clamped zoom.
     */
    fun setViewportZoom(zoomFactor: Float) {
        currentViewportZoom = clampViewportZoom(zoomFactor)
    }

    internal val currentZoomForTesting: Float
        get() = currentViewportZoom

    internal fun hasRenderedBitmapForTesting(): Boolean =
        renderedBitmap?.let { !it.isRecycled } == true

    internal fun dispatchScaleForTesting(scaleFactor: Float, focusXDp: Float, focusYDp: Float): Boolean {
        val nextZoom = computePinchZoomStep(currentViewportZoom, scaleFactor) ?: return false
        currentViewportZoom = nextZoom
        onViewportZoomed(nextZoom, focusXDp, focusYDp)
        return true
    }

    private fun stopFling() {
        if (isFlinging || !flingScroller.isFinished) {
            flingScroller.forceFinished(true)
        }
        removeCallbacks(flingRunnable)
        isFlinging = false
    }

    private fun recycleVelocityTracker() {
        velocityTracker?.recycle()
        velocityTracker = null
    }

    override fun onDetachedFromWindow() {
        stopFling()
        recycleVelocityTracker()
        removeCallbacks(scrollFlushRunnable)
        scrollFlushScheduled = false
        pendingScrollDeltaXDp = 0f
        pendingScrollDeltaYDp = 0f
        renderedBitmap?.recycle()
        renderedBitmap = null
        super.onDetachedFromWindow()
    }

    override fun onGenericMotionEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_SCROLL) {
            val isPointerOrScrollSource =
                (event.source and InputDevice.SOURCE_CLASS_POINTER) != 0 ||
                    (event.source and InputDevice.SOURCE_CLASS_POSITION) != 0 ||
                    event.source == InputDevice.SOURCE_UNKNOWN
            if (isPointerOrScrollSource) {
                val hScroll = event.getAxisValue(MotionEvent.AXIS_HSCROLL)
                val vScroll = event.getAxisValue(MotionEvent.AXIS_VSCROLL)
                val density = resources.displayMetrics.density.coerceAtLeast(1f)
                val hFactorPx = viewConfig.scaledHorizontalScrollFactor
                    .takeIf { it.isFinite() && it > 0f }
                    ?: (DEFAULT_WHEEL_SCROLL_FACTOR_DP * density)
                val vFactorPx = viewConfig.scaledVerticalScrollFactor
                    .takeIf { it.isFinite() && it > 0f }
                    ?: (DEFAULT_WHEEL_SCROLL_FACTOR_DP * density)
                val deltas = computeGenericScrollDeltasDp(
                    hScroll = hScroll,
                    vScroll = vScroll,
                    horizontalScrollFactorPx = hFactorPx,
                    verticalScrollFactorPx = vFactorPx,
                    density = density
                )
                if (deltas != null) {
                    stopFling()
                    onViewportScrolled(deltas.first, deltas.second)
                    return true
                }
            }
        }
        return super.onGenericMotionEvent(event)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        scaleGestureDetector.onTouchEvent(event)
        if (event.pointerCount > 1) {
            suppressTapUntilUp = true
            stopFling()
        }

        if (velocityTracker == null && event.actionMasked != MotionEvent.ACTION_CANCEL) {
            velocityTracker = VelocityTracker.obtain()
        }
        velocityTracker?.addMovement(event)

        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                stopFling()
                activePointerId = event.getPointerId(0)
                downX = event.x
                downY = event.y
                lastTouchX = event.x
                lastTouchY = event.y
                isDraggingScroll = false
                suppressTapUntilUp = false
                parent?.requestDisallowInterceptTouchEvent(true)
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                stopFling()
                suppressTapUntilUp = true
                isDraggingScroll = false
            }
            MotionEvent.ACTION_MOVE -> {
                if (!scaleGestureDetector.isInProgress && event.pointerCount == 1) {
                    val pointerIndex = event.findPointerIndex(activePointerId)
                    if (pointerIndex >= 0) {
                        val x = event.getX(pointerIndex)
                        val y = event.getY(pointerIndex)
                        if (!isDraggingScroll &&
                            (abs(x - downX) > touchSlopPx || abs(y - downY) > touchSlopPx)
                        ) {
                            isDraggingScroll = true
                        }
                        if (isDraggingScroll) {
                            val deltaXPx = lastTouchX - x
                            val deltaYPx = lastTouchY - y
                            if (abs(deltaXPx) >= 1f || abs(deltaYPx) >= 1f) {
                                val deltas = computeScrollDeltasDp(deltaXPx, deltaYPx, density)
                                if (deltas != null) {
                                    pendingScrollDeltaXDp += deltas.first
                                    pendingScrollDeltaYDp += deltas.second
                                    lastTouchX = x
                                    lastTouchY = y
                                    if (!scrollFlushScheduled) {
                                        scrollFlushScheduled = true
                                        postOnAnimation(scrollFlushRunnable)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                suppressTapUntilUp = true
                val actionIndex = event.actionIndex
                val pointerId = event.getPointerId(actionIndex)
                if (pointerId == activePointerId && event.pointerCount > 1) {
                    val newIndex = if (actionIndex == 0) 1 else 0
                    activePointerId = event.getPointerId(newIndex)
                    lastTouchX = event.getX(newIndex)
                    lastTouchY = event.getY(newIndex)
                }
            }
            MotionEvent.ACTION_UP -> {
                parent?.requestDisallowInterceptTouchEvent(false)
                if (isDraggingScroll && !scaleGestureDetector.isInProgress && !suppressTapUntilUp) {
                    val tracker = velocityTracker
                    if (tracker != null && activePointerId != MotionEvent.INVALID_POINTER_ID) {
                        tracker.computeCurrentVelocity(1000, maxFlingVelocityPx.toFloat())
                        val vx = tracker.getXVelocity(activePointerId)
                        val vy = tracker.getYVelocity(activePointerId)
                        val flingVel = computeFlingVelocityPx(
                            vx,
                            vy,
                            minFlingVelocityPx,
                            maxFlingVelocityPx
                        )
                        if (flingVel != null) {
                            lastFlingX = 0
                            lastFlingY = 0
                            isFlinging = true
                            flingScroller.fling(
                                0,
                                0,
                                flingVel.first,
                                flingVel.second,
                                Int.MIN_VALUE / 2,
                                Int.MAX_VALUE / 2,
                                Int.MIN_VALUE / 2,
                                Int.MAX_VALUE / 2
                            )
                            postOnAnimation(flingRunnable)
                        }
                    }
                } else if (shouldDispatchTap(
                        isDraggingScroll = isDraggingScroll,
                        isScaling = scaleGestureDetector.isInProgress,
                        suppressTapUntilUp = suppressTapUntilUp
                    )
                ) {
                    val tapX = event.x / density
                    val tapY = event.y / density
                    onViewportTapped(tapX, tapY)
                    performClick()
                }
                isDraggingScroll = false
                suppressTapUntilUp = false
                activePointerId = MotionEvent.INVALID_POINTER_ID
                recycleVelocityTracker()
            }
            MotionEvent.ACTION_CANCEL -> {
                parent?.requestDisallowInterceptTouchEvent(false)
                stopFling()
                isDraggingScroll = false
                suppressTapUntilUp = false
                activePointerId = MotionEvent.INVALID_POINTER_ID
                recycleVelocityTracker()
            }
        }
        return true
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    @Volatile
    private var imeEditingActive: Boolean = false

    @Volatile
    private var imeFocusedNodeId: Long? = null

    /**
     * Marks an editable webpage node as active for Android soft-keyboard (IME) input,
     * requests view focus, and opens the soft keyboard.
     */
    fun requestImeFocusForEditableNode(nodeId: Long) {
        imeEditingActive = true
        imeFocusedNodeId = nodeId
        isFocusable = true
        isFocusableInTouchMode = true
        requestFocus()
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.restartInput(this)
        imm?.showSoftInput(this, InputMethodManager.SHOW_IMPLICIT)
    }

    /**
     * Clears the active webpage IME editing target when focus leaves an editable field.
     */
    fun clearImeEditableTarget() {
        imeEditingActive = false
        imeFocusedNodeId = null
    }

    internal fun currentImeFocusedNodeId(): Long? = imeFocusedNodeId

    override fun onCheckIsTextEditor(): Boolean = imeEditingActive

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection? {
        if (!imeEditingActive) {
            return null
        }
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_NORMAL
        outAttrs.imeOptions = EditorInfo.IME_ACTION_GO or EditorInfo.IME_FLAG_NO_EXTRACT_UI
        return object : BaseInputConnection(this, false) {
            override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
                val committed = text?.toString().orEmpty()
                if (committed.isNotEmpty()) {
                    onViewportTextInput(committed, 0)
                }
                return true
            }

            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                if (beforeLength > 0) {
                    onViewportTextInput("", beforeLength)
                }
                return true
            }

            override fun sendKeyEvent(event: KeyEvent): Boolean {
                if (event.action == KeyEvent.ACTION_DOWN) {
                    when (event.keyCode) {
                        KeyEvent.KEYCODE_DEL -> {
                            onViewportTextInput("", 1)
                            return true
                        }
                        KeyEvent.KEYCODE_ENTER -> {
                            onViewportTextInput("\n", 0)
                            return true
                        }
                    }
                }
                return super.sendKeyEvent(event)
            }
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        val bmp = renderedBitmap
        val err = overlayErrorMessage

        if (bmp != null && !bmp.isRecycled && err == null) {
            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), bgPaint)
            destRect.set(0, 0, width, height)
            canvas.drawBitmap(bmp, null, destRect, bitmapPaint)

            if (isLoadingPage) {
                canvas.drawRect(0f, 0f, width.toFloat(), 3f * density, loadingBarPaint)
            }

            if (isAiAgentMode) {
                val inset = aiFrameBorderPaint.strokeWidth * 0.5f
                canvas.drawRect(
                    inset,
                    inset,
                    (width.toFloat() - inset).coerceAtLeast(inset + 1f),
                    (height.toFloat() - inset).coerceAtLeast(inset + 1f),
                    aiFrameBorderPaint
                )
            }

            val focusedNode = a11yTreeState.focusedNodeForOutline()
            if (focusedNode != null) {
                val screenLoc = IntArray(2)
                getLocationOnScreen(screenLoc)
                val clipped = computeNodeBoundsInScreen(focusedNode)
                if (clipped.isVisibleToUser) {
                    canvas.drawRect(
                        (clipped.left - screenLoc[0]).toFloat(),
                        (clipped.top - screenLoc[1]).toFloat(),
                        (clipped.right - screenLoc[0]).toFloat(),
                        (clipped.bottom - screenLoc[1]).toFloat(),
                        focusOutlinePaint
                    )
                }
            }
            return
        }

        // Clean empty / loading / error overlay when no bitmap is rendered yet or navigation failed.
        val overlayDensity = currentOverlayDensity.coerceAtLeast(1f)
        canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), emptyBgPaint)
        val margin = 24f * overlayDensity
        val cardPad = 20f * overlayDensity
        val cardRight = (width - margin).coerceAtLeast(margin + 1f)
        val maxTextWidth = (cardRight - margin - cardPad * 2f).coerceAtLeast(40f * overlayDensity)
        val subtitleText = err ?: displayUrl.ifEmpty { "Enter a URL in the address bar above" }
        val wrappedLines = mutableListOf<String>()
        var start = 0
        while (start < subtitleText.length && wrappedLines.size < 6) {
            val count = bodyPaint.breakText(subtitleText, start, subtitleText.length, true, maxTextWidth, null)
            if (count <= 0) break
            wrappedLines.add(subtitleText.substring(start, start + count).trim())
            start += count
        }

        val activeHeaderPaint = if (err != null) errorHeaderPaint else headerPaint
        val headerSpacing = activeHeaderPaint.fontSpacing.coerceAtLeast(activeHeaderPaint.textSize * 1.25f)
        val headerAscent = (-activeHeaderPaint.fontMetrics.ascent).coerceAtLeast(activeHeaderPaint.textSize)
        val bodySpacing = bodyPaint.fontSpacing.coerceAtLeast(bodyPaint.textSize * 1.25f)
        val bodyAscent = (-bodyPaint.fontMetrics.ascent).coerceAtLeast(bodyPaint.textSize)
        val sectionGap = (8f * overlayDensity).coerceAtLeast(bodySpacing * 0.25f)
        val handoffGap = (6f * overlayDensity).coerceAtLeast(bodySpacing * 0.2f)

        val bodyLineCount = wrappedLines.size.coerceAtLeast(1)
        val handoffHeight = if (displayHandoff.isNotEmpty()) handoffGap + bodySpacing else 0f
        val requiredCardHeight = cardPad * 2f + headerSpacing + sectionGap +
            (bodyLineCount * bodySpacing) + handoffHeight
        val minCardHeight = 132f * overlayDensity
        val desiredCardHeight = requiredCardHeight.coerceAtLeast(minCardHeight)
        val maxAvailableHeight = (height - margin * 2f).coerceAtLeast(1f)
        val clampedCardHeight = desiredCardHeight.coerceAtMost(maxAvailableHeight)
        val preferredTop = (height * 0.24f).coerceAtLeast(margin)
        val cardTop = preferredTop.coerceAtMost((height - margin - clampedCardHeight).coerceAtLeast(margin))
        val cardBottom = (cardTop + clampedCardHeight).coerceAtMost(height - margin)
        val corner = 16f * overlayDensity
        cardRect.set(margin, cardTop, cardRight, cardBottom)
        canvas.drawRoundRect(cardRect, corner, corner, cardPaint)
        canvas.drawRoundRect(cardRect, corner, corner, cardBorderPaint)

        val textX = cardRect.left + cardPad
        val titleBaselineY = cardRect.top + cardPad + headerAscent
        val titleText = when {
            err != null -> "Unable to load page"
            isLoadingPage -> "Loading page..."
            else -> viewportTitle.ifBlank { "Ready to browse" }
        }
        canvas.drawText(titleText, textX, titleBaselineY, activeHeaderPaint)
        var textY = cardRect.top + cardPad + headerSpacing + sectionGap + bodyAscent

        for (line in wrappedLines) {
            canvas.drawText(line, textX, textY, bodyPaint)
            textY += bodySpacing
        }
        if (displayHandoff.isNotEmpty()) {
            textY += handoffGap
            canvas.drawText(displayHandoff, textX, textY, bodyPaint)
        }
    }

    internal fun hitTestVirtualNode(localX: Float, localY: Float): Int {
        if (overlayErrorMessage != null) {
            return OVERLAY_ERROR_VIRTUAL_ID
        }
        if (isLoadingPage && (renderedBitmap == null || renderedBitmap?.isRecycled == true)) {
            return OVERLAY_LOADING_VIRTUAL_ID
        }
        val screenLoc = IntArray(2)
        getLocationOnScreen(screenLoc)
        val screenX = screenLoc[0] + localX.roundToInt()
        val screenY = screenLoc[1] + localY.roundToInt()
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        return hitTestVirtualNodes(
            virtualNodes = a11yTreeState.virtualNodes,
            screenX = screenX,
            screenY = screenY,
            viewScreenX = screenLoc[0],
            viewScreenY = screenLoc[1],
            viewWidth = width,
            paddingLeft = paddingLeft,
            paddingTop = paddingTop,
            paddingRight = paddingRight,
            density = density,
            scrollX = viewportScrollX - snapshotScrollX,
            scrollY = viewportScrollY - snapshotScrollY,
            viewHeight = height,
            paddingBottom = paddingBottom
        )
    }

    private fun updateHoveredVirtualId(virtualViewId: Int) {
        if (a11yTreeState.hoveredVirtualId == virtualViewId) return
        val previous = a11yTreeState.hoveredVirtualId
        a11yTreeState.hoveredVirtualId = virtualViewId
        if (virtualViewId != AccessibilityNodeProvider.HOST_VIEW_ID) {
            sendVirtualEvent(virtualViewId, AccessibilityEvent.TYPE_VIEW_HOVER_ENTER)
        }
        if (previous != AccessibilityNodeProvider.HOST_VIEW_ID) {
            sendVirtualEvent(previous, AccessibilityEvent.TYPE_VIEW_HOVER_EXIT)
        }
    }

    private fun obtainAccessibilityEvent(eventType: Int): AccessibilityEvent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            AccessibilityEvent(eventType)
        } else {
            @Suppress("DEPRECATION")
            AccessibilityEvent.obtain(eventType)
        }

    private fun obtainAccessibilityNodeInfo(host: View): AccessibilityNodeInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            AccessibilityNodeInfo(host)
        } else {
            @Suppress("DEPRECATION")
            AccessibilityNodeInfo.obtain(host)
        }

    private fun obtainAccessibilityNodeInfo(
        host: View,
        virtualDescendantId: Int
    ): AccessibilityNodeInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            AccessibilityNodeInfo(host, virtualDescendantId)
        } else {
            @Suppress("DEPRECATION")
            AccessibilityNodeInfo.obtain(host, virtualDescendantId)
        }

    private fun notifySubtreeChanged() {
        val manager = accessibilityManager ?: return
        if (!manager.isEnabled) return
        val event = obtainAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED).apply {
            packageName = context.packageName
            className = this@AccessibleViewportView.javaClass.name
            contentChangeTypes = AccessibilityEvent.CONTENT_CHANGE_TYPE_SUBTREE
            setSource(this@AccessibleViewportView)
        }
        parent?.requestSendAccessibilityEvent(this, event)
    }

    private fun sendHostScrollEvent() {
        val manager = accessibilityManager ?: return
        if (!manager.isEnabled) return
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        val event = obtainAccessibilityEvent(AccessibilityEvent.TYPE_VIEW_SCROLLED).apply {
            packageName = context.packageName
            className = this@AccessibleViewportView.javaClass.name
            setSource(this@AccessibleViewportView)
            scrollX = (viewportScrollX * density).roundToInt()
            scrollY = (viewportScrollY * density).roundToInt()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                maxScrollX = (viewportMaxScrollX * density).roundToInt()
                maxScrollY = (viewportMaxScrollY * density).roundToInt()
            }
        }
        parent?.requestSendAccessibilityEvent(this, event)
    }

    private fun sendVirtualEvent(virtualViewId: Int, eventType: Int) {
        val manager = accessibilityManager ?: return
        if (!manager.isEnabled) return
        val event = obtainAccessibilityEvent(eventType).apply {
            packageName = context.packageName
            setSource(this@AccessibleViewportView, virtualViewId)
            when (virtualViewId) {
                OVERLAY_ERROR_VIRTUAL_ID -> {
                    className = mapRoleToAndroidClassName("alert")
                    overlayErrorMessage?.let { err ->
                        text.add("Unable to load page. $err")
                    }
                }
                OVERLAY_LOADING_VIRTUAL_ID -> {
                    className = mapRoleToAndroidClassName("status")
                    val loadingDetail = displayUrl.ifBlank { "Loading page..." }
                    text.add("Loading page: $loadingDetail")
                }
                else -> {
                    val node = a11yTreeState.virtualNodes[virtualViewId]
                    className = mapRoleToAndroidClassName(node?.role ?: "generic")
                    if (node != null) {
                        contentDescription = node.label
                    }
                }
            }
        }
        parent?.requestSendAccessibilityEvent(this, event)
    }

    private fun dispatchOnFfiThread(block: () -> Unit): Boolean {
        if (ffiExecutor.isShutdown) return false
        return try {
            ffiExecutor.execute(block)
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    private fun dispatchAccessibilityActionAsync(
        targetNodeId: Long,
        action: Int,
        value: String? = null
    ): Boolean {
        if (!bridge.isInitialized) return false
        return dispatchOnFfiThread {
            val outcome = bridge.dispatchAccessibilityAction(
                targetNodeId = targetNodeId,
                action = action,
                value = value
            )
            val announcement = parseLiveAnnouncementFromOutcomeJson(outcome)
            post {
                announceLiveRegion(announcement)
                onActionDispatched(outcome)
            }
        }
    }

    private inner class ViewportAccessibilityNodeProvider : AccessibilityNodeProvider() {

        override fun createAccessibilityNodeInfo(virtualViewId: Int): AccessibilityNodeInfo? {
            if (virtualViewId == HOST_VIEW_ID) {
                val info = obtainAccessibilityNodeInfo(this@AccessibleViewportView)
                onInitializeAccessibilityNodeInfo(info)
                info.packageName = context.packageName
                info.className = View::class.java.name
                info.contentDescription = viewportTitle
                info.isEnabled = true
                info.isFocusable = true
                val scrollCaps = computeScrollCapabilities(
                    viewportScrollX,
                    viewportScrollY,
                    viewportMaxScrollX,
                    viewportMaxScrollY
                )
                info.isScrollable = scrollCaps.isScrollable
                if (scrollCaps.canScrollForward) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SCROLL_FORWARD)
                }
                if (scrollCaps.canScrollBackward) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SCROLL_BACKWARD)
                }
                if (overlayErrorMessage != null) {
                    info.addChild(this@AccessibleViewportView, OVERLAY_ERROR_VIRTUAL_ID)
                } else if (isLoadingPage) {
                    info.addChild(this@AccessibleViewportView, OVERLAY_LOADING_VIRTUAL_ID)
                }
                for (childId in a11yTreeState.rootVirtualIds) {
                    info.addChild(this@AccessibleViewportView, childId)
                }
                return info
            }

            if (virtualViewId == OVERLAY_ERROR_VIRTUAL_ID) {
                val err = overlayErrorMessage ?: return null
                val info = obtainAccessibilityNodeInfo(this@AccessibleViewportView, virtualViewId)
                info.packageName = context.packageName
                info.className = mapRoleToAndroidClassName("alert")
                info.setSource(this@AccessibleViewportView, virtualViewId)
                info.setParent(this@AccessibleViewportView)
                info.text = "Unable to load page. $err"
                info.contentDescription = null
                info.isEnabled = true
                info.isFocusable = true
                info.isVisibleToUser = true
                info.liveRegion = ACCESSIBILITY_LIVE_REGION_ASSERTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    info.stateDescription = "alert"
                }
                val isFocused = a11yTreeState.accessibilityFocusedVirtualId == virtualViewId
                info.isAccessibilityFocused = isFocused
                info.setBoundsInScreen(computeOverlayBoundsInScreen())
                if (isFocused) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS)
                } else {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS)
                }
                return info
            }

            if (virtualViewId == OVERLAY_LOADING_VIRTUAL_ID) {
                if (!isLoadingPage || overlayErrorMessage != null) return null
                val info = obtainAccessibilityNodeInfo(this@AccessibleViewportView, virtualViewId)
                info.packageName = context.packageName
                info.className = mapRoleToAndroidClassName("status")
                info.setSource(this@AccessibleViewportView, virtualViewId)
                info.setParent(this@AccessibleViewportView)
                val loadingDetail = displayUrl.ifBlank { "Loading page..." }
                info.text = "Loading page: $loadingDetail"
                info.contentDescription = null
                info.isEnabled = true
                info.isFocusable = true
                info.isVisibleToUser = true
                info.liveRegion = ACCESSIBILITY_LIVE_REGION_POLITE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    info.stateDescription = "loading"
                }
                val isFocused = a11yTreeState.accessibilityFocusedVirtualId == virtualViewId
                info.isAccessibilityFocused = isFocused
                info.setBoundsInScreen(computeOverlayBoundsInScreen())
                if (isFocused) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS)
                } else {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS)
                }
                return info
            }

            val node = a11yTreeState.virtualNodes[virtualViewId] ?: return null
            val info = obtainAccessibilityNodeInfo(this@AccessibleViewportView, virtualViewId)
            info.packageName = context.packageName
            info.className = mapRoleToAndroidClassName(node.role)
            info.setSource(this@AccessibleViewportView, virtualViewId)
            if (node.parentVirtualId == HOST_VIEW_ID) {
                info.setParent(this@AccessibleViewportView)
            } else {
                info.setParent(this@AccessibleViewportView, node.parentVirtualId)
            }

            val stateSummary = buildStateSummary(node)
            val effectiveLocale = ViewportAriaMetadata.resolveEffectiveLocale(node.lang, viewportLang)
            val nonEditableValue = if (!node.editable) node.value?.takeIf { it.isNotEmpty() } else null
            if (nonEditableValue != null) {
                // Non-editable node with an explicit value: clear contentDescription so TalkBack
                // announces label via text and (on API 30+) value via stateDescription without
                // duplicating the value, while falling back to "label: value" in text on API 26-29.
                val rawText = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    node.label.ifEmpty { nonEditableValue }
                } else {
                    val labelWithValue = if (node.label.isNotEmpty() && node.label != nonEditableValue) {
                        "${node.label}: $nonEditableValue"
                    } else {
                        nonEditableValue
                    }
                    if (stateSummary.isNotEmpty()) {
                        "$labelWithValue, $stateSummary"
                    } else {
                        labelWithValue
                    }
                }
                info.text = ViewportAriaMetadata.wrapWithLocaleSpan(rawText, effectiveLocale)
                info.contentDescription = null
            } else {
                val rawText = if (node.editable) {
                    node.value ?: ""
                } else {
                    node.label
                }
                val rawContentDescription = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R && stateSummary.isNotEmpty()) {
                    if (node.label.isNotEmpty()) "${node.label}, $stateSummary" else stateSummary
                } else {
                    node.label
                }
                info.text = ViewportAriaMetadata.wrapWithLocaleSpan(rawText, effectiveLocale)
                info.contentDescription = ViewportAriaMetadata.wrapWithLocaleSpan(rawContentDescription, effectiveLocale)
            }

            node.description?.trim()?.takeIf { it.isNotEmpty() }?.let { desc ->
                info.hintText = desc
            }

            val clippedBounds = computeNodeBoundsInScreen(node)
            val canReceiveFocus = (node.focusable || node.programmaticallyFocusable) && !node.disabled
            info.isEnabled = !node.disabled
            info.isFocusable = canReceiveFocus
            info.isClickable = node.clickable && !node.disabled
            info.isEditable = node.editable && !node.disabled
            info.isVisibleToUser = clippedBounds.isVisibleToUser
            info.isAccessibilityFocused = (virtualViewId == a11yTreeState.accessibilityFocusedVirtualId)
            info.isFocused = (virtualViewId == a11yTreeState.inputFocusedVirtualId)

            val isCheckableControl =
                node.checkedMixed || node.pressedMixed || node.checked != null || node.pressed != null
            if (isCheckableControl) {
                info.isCheckable = true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA) {
                    info.checked = when {
                        node.checkedMixed || node.pressedMixed -> AccessibilityNodeInfo.CHECKED_STATE_PARTIAL
                        node.checked == true || (node.checked == null && node.pressed == true) ->
                            AccessibilityNodeInfo.CHECKED_STATE_TRUE
                        else -> AccessibilityNodeInfo.CHECKED_STATE_FALSE
                    }
                } else {
                    @Suppress("DEPRECATION")
                    info.isChecked = when {
                        node.checkedMixed || node.pressedMixed -> false
                        node.checked != null -> node.checked
                        else -> node.pressed == true
                    }
                }
            }
            val invalidError = ViewportAriaMetadata.mapInvalidErrorMessage(node.invalid)
            if (invalidError != null) {
                info.isContentInvalid = true
                info.error = invalidError
            }
            info.liveRegion = ViewportAriaMetadata.mapLiveRegionMode(node.live)
            if (node.selected != null) {
                info.isSelected = node.selected
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.isHeading = node.heading
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val combinedState = when {
                    nonEditableValue != null && stateSummary.isNotEmpty() -> "$nonEditableValue, $stateSummary"
                    nonEditableValue != null -> nonEditableValue
                    stateSummary.isNotEmpty() -> stateSummary
                    else -> null
                }
                if (combinedState != null) {
                    info.stateDescription = ViewportAriaMetadata.wrapWithLocaleSpan(combinedState, effectiveLocale)
                }
            }

            info.setBoundsInScreen(Rect(clippedBounds.left, clippedBounds.top, clippedBounds.right, clippedBounds.bottom))

            if (a11yTreeState.accessibilityFocusedVirtualId == virtualViewId) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS)
            } else {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS)
            }
            if (canReceiveFocus) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_FOCUS)
            }
            if (node.clickable && !node.disabled) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLICK)
            }
            if (node.editable && !node.disabled) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT)
            }
            if (node.expanded == false && !node.disabled) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_EXPAND)
            }
            if (node.expanded == true && !node.disabled) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_COLLAPSE)
            }
            if (!node.disabled && node.ffiNodeId >= VIEWPORT_NODE_ID_BASE) {
                info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SHOW_ON_SCREEN)
            }

            for (childId in node.childVirtualIds) {
                info.addChild(this@AccessibleViewportView, childId)
            }
            return info
        }

        override fun performAction(virtualViewId: Int, action: Int, arguments: Bundle?): Boolean {
            if (virtualViewId == HOST_VIEW_ID) {
                val scrollCaps = computeScrollCapabilities(
                    viewportScrollX,
                    viewportScrollY,
                    viewportMaxScrollX,
                    viewportMaxScrollY
                )
                val density = resources.displayMetrics.density.coerceAtLeast(1f)
                val pageStepDp = computePageStepDp(height, density)
                return when (action) {
                    AccessibilityNodeInfo.ACTION_SCROLL_FORWARD -> {
                        if (!scrollCaps.canScrollForward) {
                            false
                        } else {
                            onViewportScrolled(0f, pageStepDp)
                            sendHostScrollEvent()
                            true
                        }
                    }
                    AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD -> {
                        if (!scrollCaps.canScrollBackward) {
                            false
                        } else {
                            onViewportScrolled(0f, -pageStepDp)
                            sendHostScrollEvent()
                            true
                        }
                    }
                    else -> performAccessibilityAction(action, arguments)
                }
            }
            if (virtualViewId == OVERLAY_ERROR_VIRTUAL_ID || virtualViewId == OVERLAY_LOADING_VIRTUAL_ID) {
                val isActiveOverlay = when (virtualViewId) {
                    OVERLAY_ERROR_VIRTUAL_ID -> overlayErrorMessage != null
                    OVERLAY_LOADING_VIRTUAL_ID -> isLoadingPage && overlayErrorMessage == null
                    else -> false
                }
                if (!isActiveOverlay) return false
                return when (action) {
                    AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS -> {
                        a11yTreeState.accessibilityFocusedVirtualId = virtualViewId
                        sendVirtualEvent(virtualViewId, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUSED)
                        invalidate()
                        true
                    }
                    AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS -> {
                        if (a11yTreeState.accessibilityFocusedVirtualId == virtualViewId) {
                            a11yTreeState.accessibilityFocusedVirtualId = HOST_VIEW_ID
                            sendVirtualEvent(
                                virtualViewId,
                                AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED
                            )
                            invalidate()
                            true
                        } else {
                            false
                        }
                    }
                    else -> false
                }
            }
            val node = a11yTreeState.virtualNodes[virtualViewId] ?: return false
            if (node.disabled && action != AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS &&
                action != AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS
            ) {
                return false
            }

            return when (action) {
                AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS -> {
                    a11yTreeState.accessibilityFocusedVirtualId = virtualViewId
                    sendVirtualEvent(virtualViewId, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUSED)
                    invalidate()
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_FOCUS
                    )
                    true
                }
                AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS -> {
                    if (a11yTreeState.accessibilityFocusedVirtualId == virtualViewId) {
                        a11yTreeState.accessibilityFocusedVirtualId = HOST_VIEW_ID
                        sendVirtualEvent(
                            virtualViewId,
                            AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED
                        )
                        invalidate()
                        true
                    } else {
                        false
                    }
                }
                AccessibilityNodeInfo.ACTION_FOCUS -> {
                    a11yTreeState.inputFocusedVirtualId = virtualViewId
                    sendVirtualEvent(virtualViewId, AccessibilityEvent.TYPE_VIEW_FOCUSED)
                    invalidate()
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_FOCUS
                    )
                }
                AccessibilityNodeInfo.ACTION_CLICK -> {
                    sendVirtualEvent(virtualViewId, AccessibilityEvent.TYPE_VIEW_CLICKED)
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_CLICK
                    )
                }
                AccessibilityNodeInfo.ACTION_SET_TEXT -> {
                    val newText = arguments
                        ?.getCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE)
                        ?.toString()
                        ?: ""
                    sendVirtualEvent(virtualViewId, AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED)
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_SET_VALUE,
                        value = newText
                    )
                }
                AccessibilityNodeInfo.ACTION_EXPAND -> {
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_EXPAND
                    )
                }
                AccessibilityNodeInfo.ACTION_COLLAPSE -> {
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_COLLAPSE
                    )
                }
                AccessibilityNodeInfo.AccessibilityAction.ACTION_SHOW_ON_SCREEN.id -> {
                    sendHostScrollEvent()
                    dispatchAccessibilityActionAsync(
                        targetNodeId = node.ffiNodeId,
                        action = BrowserFfiBridge.A11Y_ACTION_SCROLL_INTO_VIEW
                    )
                }
                else -> false
            }
        }

        override fun findFocus(focus: Int): AccessibilityNodeInfo? = when (focus) {
            AccessibilityNodeInfo.FOCUS_ACCESSIBILITY -> {
                if (a11yTreeState.accessibilityFocusedVirtualId != HOST_VIEW_ID) {
                    createAccessibilityNodeInfo(a11yTreeState.accessibilityFocusedVirtualId)
                } else {
                    null
                }
            }
            AccessibilityNodeInfo.FOCUS_INPUT -> {
                if (a11yTreeState.inputFocusedVirtualId != HOST_VIEW_ID) {
                    createAccessibilityNodeInfo(a11yTreeState.inputFocusedVirtualId)
                } else {
                    null
                }
            }
            else -> null
        }
    }

    private fun buildStateSummary(node: VirtualA11yNode): String =
        ViewportAriaMetadata.buildStateSummary(node)

    companion object {
        private const val URL_BAR_NODE_ID = 2L
        private const val TAB_TREE_NODE_ID = 3L
        private const val HANDOFF_SWITCH_NODE_ID = 4L
        private const val SAFETY_PROMPT_NODE_ID = 9L
        internal const val SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID = 20L
        internal const val SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID = 21L
        private const val SAFETY_PROMPT_ACTION_BASE = 1_000L
        private const val TAB_NODE_BASE = 1_000_000L
        private const val VIEWPORT_NODE_ID_BASE = 1L shl 32

        internal const val OVERLAY_LOADING_VIRTUAL_ID = Int.MAX_VALUE - 1
        internal const val OVERLAY_ERROR_VIRTUAL_ID = Int.MAX_VALUE - 2

        internal const val MIN_VIEWPORT_ZOOM = 0.5f
        internal const val MAX_VIEWPORT_ZOOM = 4.0f
        internal const val OVERLAY_HEADER_TEXT_SP = 17f
        internal const val OVERLAY_BODY_TEXT_SP = 13.5f

        internal fun emptyParsedA11ySnapshot(): ParsedA11ySnapshot = ParsedA11ySnapshot(
            virtualNodes = emptyMap(),
            rootVirtualIds = emptyList(),
            viewportTitle = "Browser viewport",
            viewportLang = null,
            viewportScrollX = 0f,
            viewportScrollY = 0f,
            viewportMaxScrollX = 0f,
            viewportMaxScrollY = 0f,
            latestAnnouncement = null
        )

        /**
         * Parses an `AccessibilitySnapshot` JSON string into an immutable [ParsedA11ySnapshot]
         * suitable for execution on `ffiExecutor` (zero main-thread `JSONObject` work).
         */
        internal fun parseAccessibilitySnapshotJson(snapshotJson: String?): ParsedA11ySnapshot {
            if (snapshotJson.isNullOrBlank()) {
                return emptyParsedA11ySnapshot()
            }
            val root = try {
                JSONObject(snapshotJson)
            } catch (_: Throwable) {
                return emptyParsedA11ySnapshot()
            }
            return parseAccessibilitySnapshot(root)
        }

        /**
         * Parses an `AccessibilitySnapshot` [JSONObject] into an immutable [ParsedA11ySnapshot]
         * preserving WCAG 2.2 SC 4.1.2 virtual node semantics and SC 4.1.3 live-region metadata.
         */
        internal fun parseAccessibilitySnapshot(root: JSONObject?): ParsedA11ySnapshot {
            if (root == null) {
                return emptyParsedA11ySnapshot()
            }
            return SnapshotGraphBuilder().build(root)
        }

        internal fun parseLiveAnnouncementFromOutcomeJson(outcomeJson: String?): ParsedLiveAnnouncement? {
            if (outcomeJson.isNullOrBlank()) return null
            val obj = try {
                JSONObject(outcomeJson)
            } catch (_: Throwable) {
                return null
            }
            return parseLiveAnnouncement(obj.optJSONObject("latest_announcement"))
        }

        private fun parseLiveAnnouncement(announcement: JSONObject?): ParsedLiveAnnouncement? {
            if (announcement == null) return null
            val message = announcement.optString("message", "").trim()
            if (message.isEmpty()) return null
            return ParsedLiveAnnouncement(
                sequence = announcement.optLong("sequence", 0L),
                message = message,
                politeness = announcement.optString("politeness", "polite")
            )
        }

        internal data class RawViewportNode(
            val role: String,
            val name: String,
            val description: String? = null,
            val value: String? = null,
            val hidden: Boolean = false,
            val disabled: Boolean = false,
            val focusable: Boolean = isInteractiveRole(role),
            val programmaticallyFocusable: Boolean = false,
            val checked: Boolean? = null,
            val checkedMixed: Boolean = false,
            val pressed: Boolean? = null,
            val pressedMixed: Boolean = false,
            val required: Boolean = false,
            val invalid: String? = null,
            val current: String? = null,
            val level: Int? = null,
            val live: String? = null,
            val lang: String? = null,
            val expanded: Boolean? = null,
            val selected: Boolean? = null,
            val logicalBounds: LogicalBounds? = null,
            val children: List<Long> = emptyList()
        )

        internal data class RawSafetyPrompt(
            val title: String,
            val description: String = "",
            val actionLabels: List<String> = emptyList(),
            val agentMessage: String? = null,
            val humanMessageDraft: String = "",
            val hasPreAuthDetails: Boolean = false
        )

        internal data class RawTabItem(
            val tabId: Long,
            val visible: Boolean = true,
            val accessibleName: String,
            val url: String? = null,
            val hasChildren: Boolean = false,
            val expanded: Boolean = true,
            val active: Boolean = false
        )

        internal class SnapshotGraphBuilder {
            private val nodes = LinkedHashMap<Int, VirtualA11yNode>()
            private val rootIds = mutableListOf<Int>()
            private val ffiIdToVirtualId = HashMap<Long, Int>()
            private var nextVirtualId = 1

            private var viewportTitle: String = "Browser viewport"
            private var viewportLang: String? = null
            private var viewportScrollX: Float = 0f
            private var viewportScrollY: Float = 0f
            private var viewportMaxScrollX: Float = 0f
            private var viewportMaxScrollY: Float = 0f

            fun build(root: JSONObject): ParsedA11ySnapshot {
                val safetyPrompt = root.optJSONObject("safety_prompt")
                if (safetyPrompt != null) {
                    val actions = safetyPrompt.optJSONArray("actions") ?: JSONArray()
                    val actionLabels = mutableListOf<String>()
                    for (i in 0 until actions.length()) {
                        val actionObj = actions.optJSONObject(i) ?: continue
                        actionLabels.add(actionObj.optString("label", "Action ${i + 1}"))
                    }
                    val agentMessage = if (safetyPrompt.isNull("agent_message")) {
                        null
                    } else {
                        safetyPrompt.optString("agent_message", "").trim().takeIf { it.isNotEmpty() }
                    }
                    val humanMessageDraft = if (safetyPrompt.isNull("human_message_draft")) {
                        ""
                    } else {
                        safetyPrompt.optString("human_message_draft", "")
                    }
                    val hasPreAuthDetails =
                        !safetyPrompt.isNull("pre_auth_details") &&
                            safetyPrompt.optJSONObject("pre_auth_details") != null
                    projectSafetyPrompt(
                        RawSafetyPrompt(
                            title = safetyPrompt.optString("title", "Safety confirmation required"),
                            description = safetyPrompt.optString("description", ""),
                            actionLabels = actionLabels,
                            agentMessage = agentMessage,
                            humanMessageDraft = humanMessageDraft,
                            hasPreAuthDetails = hasPreAuthDetails
                        )
                    )
                } else {
                    val viewportSubtree = root.optJSONObject("viewport_subtree")
                    if (viewportSubtree != null) {
                        projectViewportSubtree(viewportSubtree)
                    } else {
                        val tabTree = root.optJSONObject("tab_tree")
                        if (tabTree != null) {
                            projectTabTreeJson(tabTree)
                        }
                    }
                    if (rootIds.isEmpty()) {
                        projectChromeFallbackLandmarks(root)
                    }
                }
                val latestAnnouncement = parseLiveAnnouncement(root.optJSONObject("latest_announcement"))
                return finish(latestAnnouncement)
            }

            internal fun finish(latestAnnouncement: ParsedLiveAnnouncement? = null): ParsedA11ySnapshot =
                ParsedA11ySnapshot(
                    virtualNodes = nodes,
                    rootVirtualIds = rootIds,
                    viewportTitle = viewportTitle,
                    viewportLang = viewportLang,
                    viewportScrollX = viewportScrollX,
                    viewportScrollY = viewportScrollY,
                    viewportMaxScrollX = viewportMaxScrollX,
                    viewportMaxScrollY = viewportMaxScrollY,
                    latestAnnouncement = latestAnnouncement
                )

            private fun allocateVirtualId(ffiNodeId: Long): Int {
                val existing = ffiIdToVirtualId[ffiNodeId]
                if (existing != null) return existing
                val vid = nextVirtualId++
                ffiIdToVirtualId[ffiNodeId] = vid
                return vid
            }

            internal fun projectSafetyPrompt(prompt: RawSafetyPrompt) {
                val title = prompt.title
                val description = prompt.description
                viewportTitle = title

                val dialogVirtualId = allocateVirtualId(SAFETY_PROMPT_NODE_ID)
                val dialogLabel = if (description.isNotEmpty()) "$title. $description" else title
                val dialogNode = VirtualA11yNode(
                    virtualId = dialogVirtualId,
                    ffiNodeId = SAFETY_PROMPT_NODE_ID,
                    parentVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID,
                    childVirtualIds = emptyList(),
                    role = "alert_dialog",
                    label = dialogLabel,
                    value = null,
                    logicalBounds = null,
                    focusable = true,
                    clickable = false,
                    editable = false,
                    disabled = false,
                    checked = null,
                    expanded = null,
                    selected = null,
                    heading = true
                )
                // Insert parent before children to preserve pre-order LinkedHashMap iteration.
                nodes[dialogVirtualId] = dialogNode

                val childIds = mutableListOf<Int>()
                val agentMessage = prompt.agentMessage?.trim()?.takeIf { it.isNotEmpty() }
                if (agentMessage != null) {
                    val agentMsgId = allocateVirtualId(SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID)
                    nodes[agentMsgId] = VirtualA11yNode(
                        virtualId = agentMsgId,
                        ffiNodeId = SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID,
                        parentVirtualId = dialogVirtualId,
                        role = "status",
                        label = "Message from AI Agent",
                        value = agentMessage,
                        logicalBounds = null,
                        focusable = true,
                        clickable = false,
                        editable = false,
                        disabled = false,
                        checked = null,
                        expanded = null,
                        selected = null,
                        heading = false
                    )
                    childIds.add(agentMsgId)
                }

                val showHumanMessageInput =
                    prompt.hasPreAuthDetails || agentMessage != null || prompt.humanMessageDraft.isNotEmpty()
                if (showHumanMessageInput) {
                    val humanMsgId = allocateVirtualId(SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID)
                    val charCount = prompt.humanMessageDraft.codePointCount(0, prompt.humanMessageDraft.length)
                    nodes[humanMsgId] = VirtualA11yNode(
                        virtualId = humanMsgId,
                        ffiNodeId = SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
                        parentVirtualId = dialogVirtualId,
                        role = "text_input",
                        label = "Optional message to AI Agent (max 1000 chars)",
                        description = "$charCount / 1000 characters",
                        value = prompt.humanMessageDraft,
                        logicalBounds = null,
                        focusable = true,
                        clickable = true,
                        editable = true,
                        disabled = false,
                        checked = null,
                        expanded = null,
                        selected = null,
                        heading = false
                    )
                    childIds.add(humanMsgId)
                }

                for ((i, label) in prompt.actionLabels.withIndex()) {
                    val ffiId = SAFETY_PROMPT_ACTION_BASE + i.toLong()
                    val childId = allocateVirtualId(ffiId)
                    nodes[childId] = VirtualA11yNode(
                        virtualId = childId,
                        ffiNodeId = ffiId,
                        parentVirtualId = dialogVirtualId,
                        role = "button",
                        label = label,
                        value = null,
                        logicalBounds = null,
                        focusable = true,
                        clickable = true,
                        editable = false,
                        disabled = false,
                        checked = null,
                        expanded = null,
                        selected = null,
                        heading = false
                    )
                    childIds.add(childId)
                }

                nodes[dialogVirtualId] = dialogNode.copy(childVirtualIds = childIds.toList())
                rootIds.add(dialogVirtualId)
            }

            private fun projectViewportSubtree(subtree: JSONObject) {
                val title = subtree.optString("title", "").trim()
                viewportTitle = if (title.isNotEmpty()) title else "Web viewport"
                viewportLang = ViewportAriaMetadata.normalizeBcp47Tag(
                    ViewportAriaMetadata.optTrimmedNonBlankString(subtree, "lang")
                )
                viewportScrollX = sanitizeNonNegativeFloat(subtree.optDouble("scroll_x", 0.0).toFloat())
                viewportScrollY = sanitizeNonNegativeFloat(subtree.optDouble("scroll_y", 0.0).toFloat())
                viewportMaxScrollX = sanitizeNonNegativeFloat(subtree.optDouble("max_scroll_x", 0.0).toFloat())
                viewportMaxScrollY = sanitizeNonNegativeFloat(subtree.optDouble("max_scroll_y", 0.0).toFloat())

                val nodesObj = subtree.optJSONObject("nodes") ?: return
                val subtreeRootIds = subtree.optJSONArray("root_ids") ?: JSONArray()
                val nodesById = HashMap<Long, RawViewportNode>()
                val keys = nodesObj.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    val id = key.toLongOrNull() ?: continue
                    val raw = nodesObj.optJSONObject(key) ?: continue
                    val role = raw.optString("role", "generic")
                    val boundsObj = raw.optJSONObject("viewport_bounds") ?: raw.optJSONObject("window_bounds")
                    val logicalBounds = boundsObj?.let {
                        LogicalBounds(
                            x = it.optDouble("x", 0.0).toFloat(),
                            y = it.optDouble("y", 0.0).toFloat(),
                            width = it.optDouble("width", 0.0).toFloat(),
                            height = it.optDouble("height", 0.0).toFloat()
                        )
                    }
                    val childrenArr = raw.optJSONArray("children")
                    val childLocalIds = mutableListOf<Long>()
                    if (childrenArr != null) {
                        for (j in 0 until childrenArr.length()) {
                            val cid = childrenArr.optLong(j, -1L)
                            if (cid >= 0L) childLocalIds.add(cid)
                        }
                    }
                    nodesById[id] = RawViewportNode(
                        role = role,
                        name = raw.optString("name", "").trim(),
                        description = ViewportAriaMetadata.optTrimmedNonBlankString(raw, "description"),
                        value = if (raw.has("value") && !raw.isNull("value")) raw.optString("value", "") else null,
                        hidden = ViewportAriaMetadata.optStrictBoolean(raw, "hidden"),
                        disabled = ViewportAriaMetadata.optStrictBoolean(raw, "disabled"),
                        focusable = ViewportAriaMetadata.optStrictNullableBoolean(raw, "focusable")
                            ?: isInteractiveRole(role),
                        programmaticallyFocusable =
                            ViewportAriaMetadata.optStrictBoolean(raw, "programmatically_focusable"),
                        checked = ViewportAriaMetadata.optStrictNullableBoolean(raw, "checked"),
                        checkedMixed = ViewportAriaMetadata.optStrictBoolean(raw, "checked_mixed"),
                        pressed = ViewportAriaMetadata.optStrictNullableBoolean(raw, "pressed"),
                        pressedMixed = ViewportAriaMetadata.optStrictBoolean(raw, "pressed_mixed"),
                        required = ViewportAriaMetadata.optStrictBoolean(raw, "required"),
                        invalid = ViewportAriaMetadata.normalizeInvalidToken(
                            ViewportAriaMetadata.optTrimmedNonBlankString(raw, "invalid")
                        ),
                        current = ViewportAriaMetadata.normalizeCurrentToken(
                            ViewportAriaMetadata.optTrimmedNonBlankString(raw, "current")
                        ),
                        level = ViewportAriaMetadata.optPositiveInt(raw, "level"),
                        live = ViewportAriaMetadata.normalizeLiveToken(
                            ViewportAriaMetadata.optTrimmedNonBlankString(raw, "live")
                        ),
                        lang = ViewportAriaMetadata.normalizeBcp47Tag(
                            ViewportAriaMetadata.optTrimmedNonBlankString(raw, "lang")
                        ),
                        expanded = ViewportAriaMetadata.optStrictNullableBoolean(raw, "expanded"),
                        selected = ViewportAriaMetadata.optStrictNullableBoolean(raw, "selected"),
                        logicalBounds = logicalBounds,
                        children = childLocalIds
                    )
                }

                val parsedRootIds = mutableListOf<Long>()
                for (i in 0 until subtreeRootIds.length()) {
                    val localId = subtreeRootIds.optLong(i, -1L)
                    if (localId >= 0L) parsedRootIds.add(localId)
                }
                projectViewportNodes(nodesById, parsedRootIds)
            }

            internal fun projectViewportNodes(
                nodesById: Map<Long, RawViewportNode>,
                subtreeRootIds: List<Long>
            ) {
                val visited = HashSet<Long>()
                for (localId in subtreeRootIds) {
                    if (localId >= 0L) {
                        val vid = projectViewportNodeRecursive(
                            nodesById = nodesById,
                            localId = localId,
                            parentVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID,
                            visited = visited
                        )
                        if (vid != null) {
                            rootIds.add(vid)
                        }
                    }
                }
            }

            internal fun projectViewportNodeRecursive(
                nodesById: Map<Long, RawViewportNode>,
                localId: Long,
                parentVirtualId: Int,
                visited: HashSet<Long>
            ): Int? {
                if (!visited.add(localId)) return null
                val raw = nodesById[localId] ?: return null
                if (raw.hidden) return null

                val role = raw.role
                val editable = role == "text_box" || role == "text_input"
                val clickable = isInteractiveRole(role)
                val heading = role == "heading"

                val ffiNodeId = VIEWPORT_NODE_ID_BASE + localId
                val virtualId = allocateVirtualId(ffiNodeId)
                val parentNode = VirtualA11yNode(
                    virtualId = virtualId,
                    ffiNodeId = ffiNodeId,
                    parentVirtualId = parentVirtualId,
                    childVirtualIds = emptyList(),
                    role = role,
                    label = raw.name.ifEmpty { role.replace('_', ' ') },
                    description = raw.description?.trim()?.takeIf { it.isNotEmpty() },
                    value = raw.value,
                    logicalBounds = raw.logicalBounds,
                    focusable = raw.focusable,
                    programmaticallyFocusable = raw.programmaticallyFocusable,
                    clickable = clickable,
                    editable = editable,
                    disabled = raw.disabled,
                    checked = raw.checked,
                    checkedMixed = raw.checkedMixed,
                    pressed = raw.pressed,
                    pressedMixed = raw.pressedMixed,
                    required = raw.required,
                    invalid = ViewportAriaMetadata.normalizeInvalidToken(raw.invalid),
                    current = ViewportAriaMetadata.normalizeCurrentToken(raw.current),
                    level = raw.level?.takeIf { it > 0 },
                    live = ViewportAriaMetadata.normalizeLiveToken(raw.live),
                    lang = ViewportAriaMetadata.normalizeBcp47Tag(raw.lang),
                    expanded = raw.expanded,
                    selected = raw.selected,
                    heading = heading
                )
                // Insert parent before recursing so LinkedHashMap preserves pre-order iteration
                // and hitTestVirtualNodes selects descendant controls over enclosing containers.
                nodes[virtualId] = parentNode

                val childVirtualIds = mutableListOf<Int>()
                for (childLocalId in raw.children) {
                    if (childLocalId >= 0L) {
                        val childVid = projectViewportNodeRecursive(
                            nodesById = nodesById,
                            localId = childLocalId,
                            parentVirtualId = virtualId,
                            visited = visited
                        )
                        if (childVid != null) {
                            childVirtualIds.add(childVid)
                        }
                    }
                }

                nodes[virtualId] = parentNode.copy(childVirtualIds = childVirtualIds.toList())
                return virtualId
            }

            private fun projectTabTreeJson(tabTree: JSONObject) {
                val tabNodes = tabTree.optJSONArray("nodes") ?: return
                if (tabNodes.length() == 0) return

                val items = mutableListOf<RawTabItem>()
                for (i in 0 until tabNodes.length()) {
                    val tabObj = tabNodes.optJSONObject(i) ?: continue
                    val tabId = tabObj.optLong("tab_id", -1L)
                    items.add(
                        RawTabItem(
                            tabId = tabId,
                            visible = tabObj.optBoolean("visible", true),
                            accessibleName = tabObj.optString("accessible_name", "Tab #$tabId"),
                            url = tabObj.optString("url", "").ifEmpty { null },
                            hasChildren = tabObj.optBoolean("has_children", false),
                            expanded = tabObj.optBoolean("expanded", true),
                            active = tabObj.optBoolean("active", false)
                        )
                    )
                }
                projectTabTree(
                    accessibleName = tabTree.optString("accessible_name", "Open tabs"),
                    tabItems = items
                )
            }

            internal fun projectTabTree(
                accessibleName: String,
                tabItems: List<RawTabItem>
            ) {
                if (tabItems.isEmpty()) return

                val treeVirtualId = allocateVirtualId(TAB_TREE_NODE_ID)
                val treeNode = VirtualA11yNode(
                    virtualId = treeVirtualId,
                    ffiNodeId = TAB_TREE_NODE_ID,
                    parentVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID,
                    childVirtualIds = emptyList(),
                    role = "tree",
                    label = accessibleName,
                    value = null,
                    logicalBounds = null,
                    focusable = false,
                    clickable = false,
                    editable = false,
                    disabled = false,
                    checked = null,
                    expanded = null,
                    selected = null,
                    heading = false
                )
                // Insert parent before children to preserve pre-order LinkedHashMap iteration.
                nodes[treeVirtualId] = treeNode

                val childIds = mutableListOf<Int>()
                for (tabObj in tabItems) {
                    if (!tabObj.visible) continue
                    if (tabObj.tabId < 0L) continue
                    val expanded = if (tabObj.hasChildren) tabObj.expanded else null
                    val ffiId = TAB_NODE_BASE + tabObj.tabId
                    val childId = allocateVirtualId(ffiId)
                    nodes[childId] = VirtualA11yNode(
                        virtualId = childId,
                        ffiNodeId = ffiId,
                        parentVirtualId = treeVirtualId,
                        role = "tree_item",
                        label = tabObj.accessibleName,
                        value = tabObj.url,
                        logicalBounds = null,
                        focusable = true,
                        clickable = true,
                        editable = false,
                        disabled = false,
                        checked = null,
                        expanded = expanded,
                        selected = tabObj.active,
                        heading = false
                    )
                    childIds.add(childId)
                }

                nodes[treeVirtualId] = treeNode.copy(childVirtualIds = childIds.toList())
                rootIds.add(treeVirtualId)
            }

            private fun projectChromeFallbackLandmarks(root: JSONObject) {
                val urlBar = root.optJSONObject("url_bar")
                if (urlBar != null) {
                    val vid = allocateVirtualId(URL_BAR_NODE_ID)
                    nodes[vid] = VirtualA11yNode(
                        virtualId = vid,
                        ffiNodeId = URL_BAR_NODE_ID,
                        parentVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID,
                        role = "text_input",
                        label = urlBar.optString("accessible_name", "Address and search bar"),
                        value = urlBar.optString("value", ""),
                        logicalBounds = null,
                        focusable = true,
                        clickable = true,
                        editable = true,
                        disabled = false,
                        checked = null,
                        expanded = null,
                        selected = null,
                        heading = false
                    )
                    rootIds.add(vid)
                }

                val handoff = root.optJSONObject("handoff_switch")
                if (handoff != null) {
                    val vid = allocateVirtualId(HANDOFF_SWITCH_NODE_ID)
                    val badge = handoff.optString("status_badge", "Human Mode")
                    nodes[vid] = VirtualA11yNode(
                        virtualId = vid,
                        ffiNodeId = HANDOFF_SWITCH_NODE_ID,
                        parentVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID,
                        role = "button",
                        label = "AI Handoff: $badge",
                        value = null,
                        logicalBounds = null,
                        focusable = true,
                        clickable = true,
                        editable = false,
                        disabled = false,
                        checked = null,
                        expanded = null,
                        selected = null,
                        heading = false
                    )
                    rootIds.add(vid)
                }
            }
        }

        internal fun clampViewportZoom(zoom: Float): Float =
            if (zoom.isFinite() && zoom > 0f) {
                zoom.coerceIn(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
            } else {
                1.0f
            }

        internal fun computePinchZoomStep(currentZoom: Float, scaleFactor: Float): Float? {
            if (!scaleFactor.isFinite() || scaleFactor <= 0f) return null
            val base = clampViewportZoom(currentZoom)
            return (base * scaleFactor).coerceIn(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
        }

        internal fun computeScrollDeltasDp(
            deltaXPx: Float,
            deltaYPx: Float,
            density: Float
        ): Pair<Float, Float>? {
            if (!deltaXPx.isFinite() || !deltaYPx.isFinite()) return null
            val safeDensity = if (density.isFinite() && density >= 1f) density else 1f
            val dxDp = deltaXPx / safeDensity
            val dyDp = deltaYPx / safeDensity
            if (dxDp == 0f && dyDp == 0f) return null
            return dxDp to dyDp
        }

        internal const val DEFAULT_WHEEL_SCROLL_FACTOR_DP: Float = 64f

        /**
         * Converts mouse wheel / trackpad `MotionEvent.ACTION_SCROLL` axis values into logical dp
         * viewport scroll deltas matching `onViewportScrolled` / `browser_app_scroll_viewport`:
         * - `AXIS_VSCROLL` positive scrolls UP (negative `deltaYDp`); negative scrolls DOWN
         *   (positive `deltaYDp`).
         * - `AXIS_HSCROLL` positive scrolls RIGHT (positive `deltaXDp`); negative scrolls LEFT
         *   (negative `deltaXDp`).
         */
        internal fun computeGenericScrollDeltasDp(
            hScroll: Float,
            vScroll: Float,
            horizontalScrollFactorPx: Float,
            verticalScrollFactorPx: Float,
            density: Float
        ): Pair<Float, Float>? {
            if (!hScroll.isFinite() || !vScroll.isFinite()) return null
            if (!horizontalScrollFactorPx.isFinite() || !verticalScrollFactorPx.isFinite()) return null
            if (horizontalScrollFactorPx <= 0f || verticalScrollFactorPx <= 0f) return null
            val deltaXPx = hScroll * horizontalScrollFactorPx
            val deltaYPx = -vScroll * verticalScrollFactorPx
            return computeScrollDeltasDp(deltaXPx, deltaYPx, density)
        }

        internal fun computeFlingVelocityPx(
            velocityXPx: Float,
            velocityYPx: Float,
            minVelocityPx: Int,
            maxVelocityPx: Int
        ): Pair<Int, Int>? {
            if (!velocityXPx.isFinite() || !velocityYPx.isFinite()) return null
            val minV = minVelocityPx.coerceAtLeast(1).toFloat()
            val maxV = maxVelocityPx.coerceAtLeast(minVelocityPx.coerceAtLeast(1)).toFloat()
            val vx = if (abs(velocityXPx) >= minV) {
                (-velocityXPx).coerceIn(-maxV, maxV).roundToInt()
            } else {
                0
            }
            val vy = if (abs(velocityYPx) >= minV) {
                (-velocityYPx).coerceIn(-maxV, maxV).roundToInt()
            } else {
                0
            }
            return if (vx == 0 && vy == 0) null else vx to vy
        }

        internal fun shouldDispatchTap(
            isDraggingScroll: Boolean,
            isScaling: Boolean,
            suppressTapUntilUp: Boolean
        ): Boolean = !isDraggingScroll && !isScaling && !suppressTapUntilUp

        internal data class ScrollCapabilities(
            val isScrollable: Boolean,
            val canScrollForward: Boolean,
            val canScrollBackward: Boolean
        )

        internal fun sanitizeNonNegativeFloat(value: Float): Float =
            if (value.isFinite() && value >= 0f) value else 0f

        internal fun selectPreferredBounds(
            viewportBounds: FloatArray?,
            windowBounds: FloatArray?
        ): FloatArray? = viewportBounds ?: windowBounds

        internal data class ClippedNodeBounds(
            val left: Int,
            val top: Int,
            val right: Int,
            val bottom: Int,
            val isVisibleToUser: Boolean
        )

        internal fun computeClippedNodeBoundsPx(
            node: VirtualA11yNode,
            viewScreenX: Int,
            viewScreenY: Int,
            viewWidth: Int,
            viewHeight: Int,
            paddingLeft: Int,
            paddingTop: Int,
            paddingRight: Int,
            paddingBottom: Int,
            density: Float,
            scrollX: Float = 0f,
            scrollY: Float = 0f
        ): ClippedNodeBounds {
            val raw = computeNodeScreenBoundsPx(
                node = node,
                viewScreenX = viewScreenX,
                viewScreenY = viewScreenY,
                viewWidth = viewWidth,
                paddingLeft = paddingLeft,
                paddingTop = paddingTop,
                paddingRight = paddingRight,
                density = density,
                scrollX = scrollX,
                scrollY = scrollY
            )
            if (viewWidth <= 0 || viewHeight <= 0) {
                return ClippedNodeBounds(raw[0], raw[1], raw[2], raw[3], isVisibleToUser = true)
            }
            val vpLeft = viewScreenX + paddingLeft
            val vpTop = viewScreenY + paddingTop
            val vpRight = (viewScreenX + viewWidth - paddingRight).coerceAtLeast(vpLeft)
            val vpBottom = (viewScreenY + viewHeight - paddingBottom).coerceAtLeast(vpTop)
            val clippedLeft = maxOf(raw[0], vpLeft)
            val clippedTop = maxOf(raw[1], vpTop)
            val clippedRight = minOf(raw[2], vpRight)
            val clippedBottom = minOf(raw[3], vpBottom)
            val visible = clippedLeft < clippedRight && clippedTop < clippedBottom
            return if (visible) {
                ClippedNodeBounds(clippedLeft, clippedTop, clippedRight, clippedBottom, isVisibleToUser = true)
            } else {
                ClippedNodeBounds(clippedLeft, clippedTop, clippedLeft, clippedTop, isVisibleToUser = false)
            }
        }

        internal fun computeNodeScreenBoundsPx(
            node: VirtualA11yNode,
            viewScreenX: Int,
            viewScreenY: Int,
            viewWidth: Int,
            paddingLeft: Int,
            paddingTop: Int,
            paddingRight: Int,
            density: Float,
            scrollX: Float = 0f,
            scrollY: Float = 0f
        ): IntArray {
            val safeDensity = if (density.isFinite() && density >= 1f) density else 1f
            val safeScrollX = if (scrollX.isFinite()) scrollX else 0f
            val safeScrollY = if (scrollY.isFinite()) scrollY else 0f
            val bounds = node.logicalBounds
            if (bounds != null && (bounds.width > 0f || bounds.height > 0f)) {
                return computeScreenBoundsPx(
                    viewScreenX,
                    viewScreenY,
                    safeDensity,
                    bounds.x - safeScrollX,
                    bounds.y - safeScrollY,
                    bounds.width,
                    bounds.height
                )
            }

            // Deterministic fallback bounds inside this viewport view so TalkBack explore-by-touch
            // always has non-empty physical screen coordinates even before layout metrics arrive.
            val rowHeightPx = (48f * safeDensity).roundToInt().coerceAtLeast(1)
            val index = (node.virtualId - 1).coerceAtLeast(0)
            val left = viewScreenX + paddingLeft
            val right = (viewScreenX + viewWidth - paddingRight).coerceAtLeast(left + 1)
            val top = viewScreenY + paddingTop + index * rowHeightPx
            val bottom = top + rowHeightPx
            return intArrayOf(left, top, right, bottom)
        }

        internal fun hitTestVirtualNodes(
            virtualNodes: Map<Int, VirtualA11yNode>,
            screenX: Int,
            screenY: Int,
            viewScreenX: Int,
            viewScreenY: Int,
            viewWidth: Int,
            paddingLeft: Int,
            paddingTop: Int,
            paddingRight: Int,
            density: Float,
            scrollX: Float = 0f,
            scrollY: Float = 0f,
            viewHeight: Int = 0,
            paddingBottom: Int = 0
        ): Int {
            var bestExplicitId = AccessibilityNodeProvider.HOST_VIEW_ID
            var bestFallbackId = AccessibilityNodeProvider.HOST_VIEW_ID
            for (node in virtualNodes.values) {
                val clipped = computeClippedNodeBoundsPx(
                    node = node,
                    viewScreenX = viewScreenX,
                    viewScreenY = viewScreenY,
                    viewWidth = viewWidth,
                    viewHeight = viewHeight,
                    paddingLeft = paddingLeft,
                    paddingTop = paddingTop,
                    paddingRight = paddingRight,
                    paddingBottom = paddingBottom,
                    density = density,
                    scrollX = scrollX,
                    scrollY = scrollY
                )
                if (clipped.isVisibleToUser &&
                    clipped.left < clipped.right && clipped.top < clipped.bottom &&
                    screenX >= clipped.left && screenX < clipped.right &&
                    screenY >= clipped.top && screenY < clipped.bottom
                ) {
                    val hasExplicitBounds = node.logicalBounds != null &&
                        (node.logicalBounds.width > 0f || node.logicalBounds.height > 0f)
                    if (hasExplicitBounds) {
                        bestExplicitId = node.virtualId
                    } else {
                        bestFallbackId = node.virtualId
                    }
                }
            }
            return if (bestExplicitId != AccessibilityNodeProvider.HOST_VIEW_ID) {
                bestExplicitId
            } else {
                bestFallbackId
            }
        }

        internal fun computeScreenBoundsPx(
            screenX: Int,
            screenY: Int,
            density: Float,
            x: Float,
            y: Float,
            width: Float,
            height: Float
        ): IntArray {
            val safeDensity = if (density.isFinite() && density >= 1f) density else 1f
            val left = screenX + (x * safeDensity).roundToInt()
            val top = screenY + (y * safeDensity).roundToInt()
            val right = left + (width * safeDensity).roundToInt().coerceAtLeast(1)
            val bottom = top + (height * safeDensity).roundToInt().coerceAtLeast(1)
            return intArrayOf(left, top, right, bottom)
        }

        internal fun computeScrollCapabilities(
            scrollX: Float,
            scrollY: Float,
            maxScrollX: Float,
            maxScrollY: Float
        ): ScrollCapabilities {
            val sx = sanitizeNonNegativeFloat(scrollX)
            val sy = sanitizeNonNegativeFloat(scrollY)
            val maxX = sanitizeNonNegativeFloat(maxScrollX)
            val maxY = sanitizeNonNegativeFloat(maxScrollY)
            val isScrollable = maxX > 0f || maxY > 0f
            val canScrollForward = sy < maxY || sx < maxX
            val canScrollBackward = sy > 0f || sx > 0f
            return ScrollCapabilities(
                isScrollable = isScrollable,
                canScrollForward = canScrollForward,
                canScrollBackward = canScrollBackward
            )
        }

        internal fun computePageStepDp(viewHeightPx: Int, density: Float): Float {
            val safeDensity = if (density.isFinite() && density >= 1f) density else 1f
            val heightDp = if (viewHeightPx > 0) viewHeightPx / safeDensity else 0f
            return (heightDp * 0.8f).coerceAtLeast(160f)
        }

        internal fun validatedRgbaByteCount(width: Int, height: Int, availableBytes: Int): Int? {
            if (width <= 0 || height <= 0 || availableBytes < 0) {
                return null
            }
            val expectedBytes = width.toLong() * height.toLong() * 4L
            if (expectedBytes <= 0L ||
                expectedBytes > Int.MAX_VALUE.toLong() ||
                availableBytes.toLong() < expectedBytes
            ) {
                return null
            }
            return expectedBytes.toInt()
        }

        private fun isInteractiveRole(role: String): Boolean = when (role) {
            "button", "link", "text_box", "text_input", "check_box", "radio", "combo_box", "tab", "tree_item" -> true
            else -> false
        }

        private fun mapRoleToAndroidClassName(role: String): String = when (role) {
            "button", "tab" -> "android.widget.Button"
            "text_box", "text_input" -> "android.widget.EditText"
            "check_box" -> "android.widget.CheckBox"
            "radio" -> "android.widget.RadioButton"
            "combo_box" -> "android.widget.Spinner"
            "image" -> "android.widget.ImageView"
            "list", "tree", "tab_list" -> "android.widget.ListView"
            "heading", "paragraph", "link", "status", "alert", "code_block" -> "android.widget.TextView"
            else -> "android.view.View"
        }
    }
}

/**
 * Pure-Kotlin state holder for [AccessibleViewportView]'s projected virtual accessibility tree and
 * focus/hover virtual IDs.
 *
 * Extracted so assistive-service enable/disable transitions and focus outline clearing can be
 * verified directly in JVM JUnit tests.
 */
internal class VirtualA11yTreeState {
    var virtualNodes: Map<Int, AccessibleViewportView.VirtualA11yNode> = emptyMap()
        private set
    var rootVirtualIds: List<Int> = emptyList()
        private set

    var accessibilityFocusedVirtualId: Int = AccessibilityNodeProvider.HOST_VIEW_ID
    var inputFocusedVirtualId: Int = AccessibilityNodeProvider.HOST_VIEW_ID
    var hoveredVirtualId: Int = AccessibilityNodeProvider.HOST_VIEW_ID

    fun applyParsed(parsed: AccessibleViewportView.ParsedA11ySnapshot) {
        virtualNodes = parsed.virtualNodes
        rootVirtualIds = parsed.rootVirtualIds
        if (accessibilityFocusedVirtualId != AccessibilityNodeProvider.HOST_VIEW_ID &&
            !virtualNodes.containsKey(accessibilityFocusedVirtualId)
        ) {
            accessibilityFocusedVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
        }
        if (inputFocusedVirtualId != AccessibilityNodeProvider.HOST_VIEW_ID &&
            !virtualNodes.containsKey(inputFocusedVirtualId)
        ) {
            inputFocusedVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
        }
        if (hoveredVirtualId != AccessibilityNodeProvider.HOST_VIEW_ID &&
            !virtualNodes.containsKey(hoveredVirtualId)
        ) {
            hoveredVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
        }
    }

    fun clear() {
        virtualNodes = emptyMap()
        rootVirtualIds = emptyList()
        accessibilityFocusedVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
        inputFocusedVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
        hoveredVirtualId = AccessibilityNodeProvider.HOST_VIEW_ID
    }

    fun focusedNodeForOutline(): AccessibleViewportView.VirtualA11yNode? =
        if (accessibilityFocusedVirtualId != AccessibilityNodeProvider.HOST_VIEW_ID) {
            virtualNodes[accessibilityFocusedVirtualId]
        } else {
            null
        }
}

/**
 * Semantic light/dark paint color palette for [AccessibleViewportView] canvas and empty/error
 * overlay states.
 */
internal data class ViewportOverlayPalette(
    val canvasBg: Int,
    val emptyBg: Int,
    val cardBg: Int,
    val cardBorder: Int,
    val loadingBar: Int,
    val headerText: Int,
    val errorHeaderText: Int,
    val bodyText: Int,
    val focusOutline: Int
) {
    companion object {
        fun forNightMode(isNightMode: Boolean): ViewportOverlayPalette =
            forTheme(isNightMode = isNightMode, isHighContrast = false)

        fun forTheme(isNightMode: Boolean, isHighContrast: Boolean): ViewportOverlayPalette =
            when {
                isNightMode && isHighContrast -> DARK_HIGH_CONTRAST
                !isNightMode && isHighContrast -> LIGHT_HIGH_CONTRAST
                isNightMode -> DARK
                else -> LIGHT
            }

        val LIGHT = ViewportOverlayPalette(
            canvasBg = 0xFFFFFFFF.toInt(),
            emptyBg = 0xFFF8F9FF.toInt(),
            cardBg = 0xFFFFFFFF.toInt(),
            cardBorder = 0xFF7178A8.toInt(),
            loadingBar = 0xFF3525CD.toInt(),
            headerText = 0xFF1E1B4B.toInt(),
            errorHeaderText = 0xFFB91C1C.toInt(),
            bodyText = 0xFF4B5563.toInt(),
            focusOutline = 0xFF3525CD.toInt()
        )

        val DARK = ViewportOverlayPalette(
            canvasBg = 0xFF0F131D.toInt(),
            emptyBg = 0xFF0F131D.toInt(),
            cardBg = 0xFF1C2232.toInt(),
            cardBorder = 0xFF6B7490.toInt(),
            loadingBar = 0xFF818CF8.toInt(),
            headerText = 0xFFF1F3F9.toInt(),
            errorHeaderText = 0xFFFCA5A5.toInt(),
            bodyText = 0xFFA3ACC2.toInt(),
            focusOutline = 0xFF818CF8.toInt()
        )

        val LIGHT_HIGH_CONTRAST = ViewportOverlayPalette(
            canvasBg = 0xFFFFFFFF.toInt(),
            emptyBg = 0xFFFFFFFF.toInt(),
            cardBg = 0xFFFFFFFF.toInt(),
            cardBorder = 0xFF000000.toInt(),
            loadingBar = 0xFF0000B3.toInt(),
            headerText = 0xFF000000.toInt(),
            errorHeaderText = 0xFF990000.toInt(),
            bodyText = 0xFF111111.toInt(),
            focusOutline = 0xFF0000B3.toInt()
        )

        val DARK_HIGH_CONTRAST = ViewportOverlayPalette(
            canvasBg = 0xFF000000.toInt(),
            emptyBg = 0xFF000000.toInt(),
            cardBg = 0xFF0A0A0A.toInt(),
            cardBorder = 0xFFFFFFFF.toInt(),
            loadingBar = 0xFF99CCFF.toInt(),
            headerText = 0xFFFFFFFF.toInt(),
            errorHeaderText = 0xFFFFB3B3.toInt(),
            bodyText = 0xFFF5F5F5.toInt(),
            focusOutline = 0xFFFFFF00.toInt()
        )
    }
}
