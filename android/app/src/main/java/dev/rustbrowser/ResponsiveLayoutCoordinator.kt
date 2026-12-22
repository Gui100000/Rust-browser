package dev.rustbrowser

import android.app.Activity
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import org.json.JSONObject

/**
 * Coordinates responsive Phone (`<600dp`, single-column + modal sheets) vs Tablet/Foldable
 * (`>=600dp`, docked side-by-side `TabletSplitView` rail) layouts driven by Rust's
 * `browser_app_update_viewport_geometry_json` (`layout.layout_mode` and
 * `breakpoints.tablet_min_width_px`).
 */
internal class ResponsiveLayoutCoordinator(
    private val activity: Activity,
    private val aiInspectorController: AiInspectorSheetController,
    private val actionLogController: ActionLogSheetController,
    private val browsingDrawerController: BrowsingDrawerController,
    initialPalette: AndroidChromePalette = AndroidChromePalette.LIGHT
) {
    enum class LayoutMode {
        MOBILE_SINGLE_COLUMN,
        TABLET_SPLIT_VIEW,
        DESKTOP_MULTI_PANE
    }

    enum class SidePaneTab {
        AI_INSPECTOR,
        ACTION_LOG,
        LIBRARY
    }

    internal var currentLayoutMode: LayoutMode = LayoutMode.MOBILE_SINGLE_COLUMN
        private set
    internal var activeSidePaneTab: SidePaneTab = SidePaneTab.AI_INSPECTOR
        private set
    internal var isTabletRailCollapsed: Boolean = false
        private set
    private var lastWidthDp: Int = DEFAULT_TABLET_MIN_WIDTH_DP
    private var currentPalette: AndroidChromePalette = initialPalette

    internal lateinit var phoneToolsBar: LinearLayout
        private set
    internal lateinit var phoneAiInspectorButton: Button
        private set
    internal lateinit var phoneActionLogButton: Button
        private set
    internal lateinit var phoneLibraryButton: Button
        private set
    internal lateinit var phoneExpandRailButton: Button
        private set

    internal lateinit var tabletSideRail: LinearLayout
        private set
    private lateinit var railTabRow: LinearLayout
    internal lateinit var railAiTabButton: Button
        private set
    internal lateinit var railLogTabButton: Button
        private set
    internal lateinit var railLibraryTabButton: Button
        private set
    internal lateinit var railCollapseButton: Button
        private set
    internal lateinit var railContentScroll: ScrollView
        private set
    private lateinit var railContentHost: LinearLayout

    fun buildPhoneQuickToolsBar(): LinearLayout {
        val bar = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(8), dp(4), dp(8), dp(4))
            setBackgroundColor(currentPalette.sheetSurfaceElevated)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        phoneAiInspectorButton = makeCompactButton("AI Inspector", "Open Live AI Inspector and Rollback sheet") {
            aiInspectorController.showModalSheet()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        phoneActionLogButton = makeCompactButton("Action Log", "Open Segmented Action Log sheet") {
            actionLogController.showModalSheet()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        phoneLibraryButton = makeCompactButton("Library", "Open Bookmarks, History, Downloads, and Privacy sheet") {
            browsingDrawerController.showModalSheet()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        phoneExpandRailButton = makeCompactButton("Expand Rail", "Expand tablet side rail") {
            setTabletRailCollapsed(false)
        }.apply {
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(4)
            }
        }
        bar.addView(phoneAiInspectorButton)
        bar.addView(phoneActionLogButton)
        bar.addView(phoneLibraryButton)
        bar.addView(phoneExpandRailButton)
        phoneToolsBar = bar
        return bar
    }

    fun buildTabletSideRail(): LinearLayout {
        val rail = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(currentPalette.sheetSurface)
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                dp(300),
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            contentDescription = "Tablet split-view oversight and library rail"
        }

        val tabRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(6), dp(6), dp(6), dp(4))
            setBackgroundColor(currentPalette.sheetHeaderSurface)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        railTabRow = tabRow
        railAiTabButton = makeCompactButton("AI", "Show Live AI Inspector in split pane") {
            selectSidePaneTab(SidePaneTab.AI_INSPECTOR)
        }.apply {
            setPadding(dp(4), dp(4), dp(4), dp(4))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        railLogTabButton = makeCompactButton("Log", "Show Segmented Action Log in split pane") {
            selectSidePaneTab(SidePaneTab.ACTION_LOG)
        }.apply {
            setPadding(dp(4), dp(4), dp(4), dp(4))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        railLibraryTabButton = makeCompactButton("Library", "Show Bookmarks, History, Downloads, and Privacy in split pane") {
            selectSidePaneTab(SidePaneTab.LIBRARY)
        }.apply {
            setPadding(dp(4), dp(4), dp(4), dp(4))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f).apply {
                marginEnd = dp(4)
            }
        }
        railCollapseButton = makeCompactButton("Hide", "Collapse tablet side rail to expand webpage width") {
            setTabletRailCollapsed(true)
        }.apply {
            setPadding(dp(4), dp(4), dp(4), dp(4))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        tabRow.addView(railAiTabButton)
        tabRow.addView(railLogTabButton)
        tabRow.addView(railLibraryTabButton)
        tabRow.addView(railCollapseButton)
        rail.addView(tabRow)

        railContentHost = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        railContentScroll = ScrollView(activity).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            addView(railContentHost)
        }
        rail.addView(railContentScroll)

        tabletSideRail = rail
        return rail
    }

    /**
     * Applies the responsive layout decision from Rust's `updateViewportGeometryJson` output.
     * Short landscape phones (`heightDp < 480`, e.g. 800x360) stay in single-column modal-sheet
     * mode so the web viewport retains full width and no vertical rail clipping occurs.
     */
    fun applyGeometryJson(geometryJson: String?, widthDp: Int, heightDp: Int = 800) {
        val wasSplitView = currentLayoutMode != LayoutMode.MOBILE_SINGLE_COLUMN
        lastWidthDp = widthDp
        val parsedMode = parseLayoutMode(geometryJson, widthDp)
        val resolvedMode = if (heightDp < MIN_SPLIT_VIEW_HEIGHT_DP) {
            LayoutMode.MOBILE_SINGLE_COLUMN
        } else {
            parsedMode
        }
        currentLayoutMode = resolvedMode
        applyCurrentSplitVisibility(wasSplitView = wasSplitView, widthDp = widthDp)
    }

    fun setTabletRailCollapsed(collapsed: Boolean) {
        isTabletRailCollapsed = collapsed
        val inSplitMode = currentLayoutMode != LayoutMode.MOBILE_SINGLE_COLUMN
        applyCurrentSplitVisibility(wasSplitView = inSplitMode, widthDp = lastWidthDp)
    }

    private fun applyCurrentSplitVisibility(wasSplitView: Boolean, widthDp: Int) {
        val useSplitView = currentLayoutMode != LayoutMode.MOBILE_SINGLE_COLUMN
        val showDockedRail = useSplitView && !isTabletRailCollapsed
        if (::phoneToolsBar.isInitialized) {
            phoneToolsBar.visibility = if (showDockedRail) View.GONE else View.VISIBLE
        }
        if (::phoneExpandRailButton.isInitialized) {
            phoneExpandRailButton.visibility = if (useSplitView && isTabletRailCollapsed) View.VISIBLE else View.GONE
        }
        if (::tabletSideRail.isInitialized) {
            tabletSideRail.visibility = if (showDockedRail) View.VISIBLE else View.GONE
            if (showDockedRail) {
                if (!wasSplitView) {
                    aiInspectorController.activeDialog?.dismiss()
                    actionLogController.activeDialog?.dismiss()
                    browsingDrawerController.activeDialog?.dismiss()
                }
                val railWidthDp = if (widthDp >= 900) 320 else 280
                val lp = tabletSideRail.layoutParams
                if (lp != null && lp.width != dp(railWidthDp)) {
                    lp.width = dp(railWidthDp)
                    tabletSideRail.layoutParams = lp
                }
                if (!wasSplitView || railContentHost.childCount == 0) {
                    selectSidePaneTab(activeSidePaneTab)
                }
            }
        }
    }

    fun selectSidePaneTab(tab: SidePaneTab) {
        if (activeSidePaneTab != tab) {
            when (activeSidePaneTab) {
                SidePaneTab.AI_INSPECTOR -> aiInspectorController.invalidatePendingRequests()
                SidePaneTab.ACTION_LOG -> actionLogController.invalidatePendingRequests()
                SidePaneTab.LIBRARY -> browsingDrawerController.invalidatePendingRequests()
            }
        }
        activeSidePaneTab = tab
        if (!::railContentHost.isInitialized) return
        railContentHost.removeAllViews()
        val panel = when (tab) {
            SidePaneTab.AI_INSPECTOR -> aiInspectorController.buildPanelView()
            SidePaneTab.ACTION_LOG -> actionLogController.buildPanelView()
            SidePaneTab.LIBRARY -> browsingDrawerController.buildPanelView()
        }
        railContentHost.addView(panel)
        updateRailTabHighlight()
    }

    fun applyPalette(palette: AndroidChromePalette) {
        currentPalette = palette
        if (::phoneToolsBar.isInitialized) {
            phoneToolsBar.setBackgroundColor(palette.sheetSurfaceElevated)
            styleCompactButton(phoneAiInspectorButton, palette)
            styleCompactButton(phoneActionLogButton, palette)
            styleCompactButton(phoneLibraryButton, palette)
            styleCompactButton(phoneExpandRailButton, palette)
        }
        if (::tabletSideRail.isInitialized) {
            tabletSideRail.setBackgroundColor(palette.sheetSurface)
        }
        if (::railTabRow.isInitialized) {
            railTabRow.setBackgroundColor(palette.sheetHeaderSurface)
        }
        if (::railCollapseButton.isInitialized) {
            styleCompactButton(railCollapseButton, palette)
        }
        if (::railAiTabButton.isInitialized && ::railLogTabButton.isInitialized && ::railLibraryTabButton.isInitialized) {
            updateRailTabHighlight()
        }
    }

    private fun updateRailTabHighlight() {
        val pairs = listOf(
            SidePaneTab.AI_INSPECTOR to railAiTabButton,
            SidePaneTab.ACTION_LOG to railLogTabButton,
            SidePaneTab.LIBRARY to railLibraryTabButton
        )
        for ((tab, btn) in pairs) {
            val active = tab == activeSidePaneTab
            btn.setTextColor(
                if (active) currentPalette.humanOnAccent else currentPalette.sheetButtonSecondaryText
            )
            btn.background = GradientDrawable().apply {
                setColor(
                    if (active) currentPalette.humanAccent else currentPalette.sheetButtonSecondaryBg
                )
                if (!active) {
                    setStroke(dp(1), currentPalette.sheetBorder)
                }
                cornerRadius = dp(8).toFloat()
            }
        }
    }

    private fun styleCompactButton(btn: Button, palette: AndroidChromePalette) {
        btn.setTextColor(palette.sheetButtonSecondaryText)
        btn.background = GradientDrawable().apply {
            setColor(palette.sheetButtonSecondaryBg)
            setStroke(dp(1), palette.sheetBorder)
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun makeCompactButton(label: String, desc: String, onClick: () -> Unit): Button =
        Button(activity).apply {
            text = label
            isAllCaps = false
            minHeight = dp(48)
            minimumHeight = dp(48)
            setPadding(dp(8), dp(4), dp(8), dp(4))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            styleCompactButton(this, currentPalette)
            contentDescription = desc
            setOnClickListener { onClick() }
        }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            activity.resources.displayMetrics
        ).toInt()

    companion object {
        const val DEFAULT_TABLET_MIN_WIDTH_DP = 600
        const val MIN_SPLIT_VIEW_HEIGHT_DP = 480

        fun parseLayoutMode(geometryJson: String?, fallbackWidthDp: Int): LayoutMode {
            if (!geometryJson.isNullOrBlank()) {
                try {
                    val root = JSONObject(geometryJson)
                    val layout = root.optJSONObject("layout")
                    val mode = layout?.optString("mode", "")?.trim()?.ifEmpty {
                        layout.optString("layout_mode", "").trim()
                    }
                    when (mode) {
                        "desktop_multi_pane", "DesktopMultiPane" -> return LayoutMode.DESKTOP_MULTI_PANE
                        "tablet_split_view", "TabletSplitView" -> return LayoutMode.TABLET_SPLIT_VIEW
                        "phone_compact_single_pane", "MobileSingleColumn" -> return LayoutMode.MOBILE_SINGLE_COLUMN
                    }
                    val breakpoints = root.optJSONObject("breakpoints")
                    val tabletMin = breakpoints?.optInt("tablet_min_width_px", DEFAULT_TABLET_MIN_WIDTH_DP)
                        ?: DEFAULT_TABLET_MIN_WIDTH_DP
                    val desktopMin = breakpoints?.optInt("desktop_min_width_px", 1024) ?: 1024
                    if (fallbackWidthDp >= desktopMin) return LayoutMode.DESKTOP_MULTI_PANE
                    if (fallbackWidthDp >= tabletMin) return LayoutMode.TABLET_SPLIT_VIEW
                    return LayoutMode.MOBILE_SINGLE_COLUMN
                } catch (_: Exception) {
                    // Fall through to widthDp breakpoint
                }
            }
            return when {
                fallbackWidthDp >= 1024 -> LayoutMode.DESKTOP_MULTI_PANE
                fallbackWidthDp >= DEFAULT_TABLET_MIN_WIDTH_DP -> LayoutMode.TABLET_SPLIT_VIEW
                else -> LayoutMode.MOBILE_SINGLE_COLUMN
            }
        }
    }
}
