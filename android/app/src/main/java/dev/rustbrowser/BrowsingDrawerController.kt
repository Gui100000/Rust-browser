package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong

/**
 * Native Android Browsing Drawer controller for Bookmarks, History, Downloads, and Privacy/Grants
 * settings. Renders inside a phone modal sheet or inside the docked tablet split-pane rail.
 */
internal class BrowsingDrawerController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val ffiExecutor: ExecutorService,
    private val onNavigateUrl: (String) -> Unit,
    private val onStatusFeedback: (String) -> Unit,
    initialPalette: AndroidChromePalette = AndroidChromePalette.LIGHT
) {
    enum class DrawerTab { BOOKMARKS, HISTORY, DOWNLOADS, SETTINGS }

    private val requestGeneration = AtomicLong(0L)
    private var currentPalette: AndroidChromePalette = initialPalette

    internal var activeDialog: AlertDialog? = null
        private set
    internal var activeConfirmationDialog: AlertDialog? = null
        private set

    internal lateinit var rootView: LinearLayout
        private set
    private lateinit var headingView: TextView
    internal lateinit var searchInput: EditText
        private set
    internal lateinit var searchButton: Button
        private set
    internal lateinit var statusView: TextView
        private set
    internal lateinit var contentContainer: LinearLayout
        private set
    internal val tabButtons = linkedMapOf<DrawerTab, Button>()

    internal var selectedTab: DrawerTab = DrawerTab.BOOKMARKS
        private set

    fun invalidatePendingRequests() {
        requestGeneration.incrementAndGet()
    }

    fun buildPanelView(initialTab: DrawerTab = selectedTab): View {
        selectedTab = initialTab
        val palette = currentPalette
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(palette.sheetSurface)
        }
        rootView = root

        headingView = TextView(activity).apply {
            text = "Library & Settings"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkPrimary)
        }
        root.addView(headingView)

        val tabRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        tabButtons.clear()
        val tabs = listOf(
            DrawerTab.BOOKMARKS to "Marks",
            DrawerTab.HISTORY to "History",
            DrawerTab.DOWNLOADS to "Files",
            DrawerTab.SETTINGS to "Privacy"
        )
        for ((tab, label) in tabs) {
            val btn = makeButton(
                label = label,
                bgColor = palette.sheetButtonSecondaryBg,
                fgColor = palette.sheetButtonSecondaryText,
                borderColor = palette.sheetBorder,
                desc = "Open $label section"
            ) {
                selectedTab = tab
                refresh()
            }.apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(4)
                }
            }
            tabButtons[tab] = btn
            tabRow.addView(btn)
        }
        root.addView(tabRow)

        val searchRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        searchInput = EditText(activity).apply {
            hint = "Search library..."
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            contentDescription = "Search bookmarks, history, and downloads"
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        styleInput(searchInput, palette)
        searchButton = makeButton(
            label = "Find",
            bgColor = palette.humanAccent,
            fgColor = palette.humanOnAccent,
            borderColor = null,
            desc = "Filter library items"
        ) {
            refresh()
        }
        searchRow.addView(searchInput)
        searchRow.addView(searchButton)
        root.addView(searchRow)

        statusView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(palette.statusSuccessText)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(statusView)

        contentContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        root.addView(contentContainer)

        refresh()
        return root
    }

    fun showModalSheet(initialTab: DrawerTab = DrawerTab.BOOKMARKS) {
        activeDialog?.dismiss()
        val scroll = ScrollView(activity).apply {
            setBackgroundColor(currentPalette.sheetSurface)
            addView(buildPanelView(initialTab))
        }
        val dialog = AlertDialog.Builder(activity)
            .setView(scroll)
            .setNegativeButton("Close", null)
            .create()
        dialog.setOnDismissListener {
            if (activeDialog === dialog) {
                activeDialog = null
                requestGeneration.incrementAndGet()
            }
        }
        activeDialog = dialog
        dialog.show()
    }

    fun applyPalette(palette: AndroidChromePalette) {
        currentPalette = palette
        if (!::rootView.isInitialized) return
        rootView.setBackgroundColor(palette.sheetSurface)
        (rootView.parent as? View)?.setBackgroundColor(palette.sheetSurface)
        headingView.setTextColor(palette.inkPrimary)
        updateTabHighlight()
        styleInput(searchInput, palette)
        styleButton(searchButton, palette.humanAccent, palette.humanOnAccent, borderColor = null)
        statusView.setTextColor(palette.statusSuccessText)
        restyleDynamicTree(contentContainer, palette)
    }

    fun selectTab(tab: DrawerTab) {
        selectedTab = tab
        refresh()
    }

    fun refresh() {
        if (!::contentContainer.isInitialized) return
        val gen = requestGeneration.incrementAndGet()
        val tab = selectedTab
        val query = searchInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        updateTabHighlight()
        contentContainer.removeAllViews()
        contentContainer.addView(makeEmpty("Loading..."))

        val scheduled = runOnFfiThread {
            val raw = bridge.browsingDrawersJson(query)
            val grantsRaw = if (tab == DrawerTab.SETTINGS) bridge.listPreAuthGrantsJson() else null
            postToUi {
                if (requestGeneration.get() != gen) return@postToUi
                contentContainer.removeAllViews()
                val obj = try {
                    raw?.let { JSONObject(it) }
                } catch (_: Exception) {
                    null
                }
                if (obj == null) {
                    contentContainer.addView(makeEmpty("Library data unavailable."))
                    return@postToUi
                }
                when (tab) {
                    DrawerTab.BOOKMARKS -> renderBookmarks(obj)
                    DrawerTab.HISTORY -> renderHistory(obj)
                    DrawerTab.DOWNLOADS -> renderDownloads(obj)
                    DrawerTab.SETTINGS -> renderSettings(obj, grantsRaw)
                }
            }
        }
        if (!scheduled) {
            contentContainer.removeAllViews()
            contentContainer.addView(makeEmpty("Library data unavailable."))
        }
    }

    private fun renderBookmarks(obj: JSONObject) {
        val palette = currentPalette
        val isBookmarked = obj.optBoolean("active_tab_bookmarked", false)
        val toggleLabel = if (isBookmarked) "Remove Current Page Bookmark" else "Bookmark Current Page"
        val toggleBtn = makeButton(
            label = toggleLabel,
            bgColor = palette.humanAccent,
            fgColor = palette.humanOnAccent,
            borderColor = null,
            desc = toggleLabel
        ) {
            val gen = requestGeneration.incrementAndGet()
            val scheduled = runOnFfiThread {
                val res = bridge.toggleBookmark(null)
                postToUi {
                    if (requestGeneration.get() != gen) return@postToUi
                    if (res != null) {
                        showStatus(if (isBookmarked) "Bookmark removed." else "Page bookmarked.")
                        refresh()
                    } else {
                        showStatus("Could not update bookmark.")
                    }
                }
            }
            if (!scheduled) {
                showStatus("Could not update bookmark.")
            }
        }.apply {
            tag = ROLE_PRIMARY_BUTTON
            layoutParams = matchWrap(topMarginDp = 2)
        }
        contentContainer.addView(toggleBtn)

        val arr = obj.optJSONArray("bookmarks")
        if (arr == null || arr.length() == 0) {
            contentContainer.addView(makeEmpty("No saved bookmarks yet."))
            return
        }
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val id = item.optLong("id", -1L)
            val title = item.optString("title", item.optString("url", "Bookmark"))
            val url = item.optString("url", "")
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = matchWrap(topMarginDp = 6)
            }
            val openBtn = makeButton(
                label = title,
                bgColor = palette.sheetSurfaceElevated,
                fgColor = palette.inkPrimary,
                borderColor = palette.sheetBorder,
                desc = "Open bookmark $title"
            ) {
                if (url.isNotBlank()) {
                    activeDialog?.dismiss()
                    onNavigateUrl(url)
                }
            }.apply {
                tag = ROLE_SURFACE_BUTTON
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            }
            row.addView(openBtn)
            if (id >= 0L) {
                val delBtn = makeButton(
                    label = "Remove",
                    bgColor = palette.statusErrorBg,
                    fgColor = palette.statusErrorText,
                    borderColor = palette.sheetBorder,
                    desc = "Remove bookmark $title"
                ) {
                    val gen = requestGeneration.incrementAndGet()
                    runOnFfiThread {
                        val removed = bridge.removeBookmark(id)
                        postToUi {
                            if (requestGeneration.get() != gen) return@postToUi
                            if (removed >= 0) {
                                showStatus("Removed bookmark.")
                                refresh()
                            }
                        }
                    }
                }.apply {
                    tag = ROLE_DANGER_BUTTON
                }
                row.addView(delBtn)
            }
            contentContainer.addView(row)
        }
    }

    private fun renderHistory(obj: JSONObject) {
        val palette = currentPalette
        val clearBtn = makeButton(
            label = "Clear Browsing History",
            bgColor = palette.statusErrorBg,
            fgColor = palette.statusErrorText,
            borderColor = palette.sheetBorder,
            desc = "Clear all browsing history"
        ) {
            confirmClearHistory()
        }.apply {
            tag = ROLE_DANGER_BUTTON
            layoutParams = matchWrap(topMarginDp = 2)
        }
        contentContainer.addView(clearBtn)

        val arr = obj.optJSONArray("history")
        if (arr == null || arr.length() == 0) {
            contentContainer.addView(makeEmpty("No browsing history yet."))
            return
        }
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val id = item.optLong("id", -1L)
            val title = item.optString("title", item.optString("url", "Visited Page"))
            val url = item.optString("url", "")
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = matchWrap(topMarginDp = 6)
            }
            val openBtn = makeButton(
                label = title,
                bgColor = palette.sheetSurfaceElevated,
                fgColor = palette.inkPrimary,
                borderColor = palette.sheetBorder,
                desc = "Open history item $title"
            ) {
                if (url.isNotBlank()) {
                    activeDialog?.dismiss()
                    onNavigateUrl(url)
                }
            }.apply {
                tag = ROLE_SURFACE_BUTTON
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            }
            row.addView(openBtn)
            if (id >= 0L) {
                val delBtn = makeButton(
                    label = "Remove",
                    bgColor = palette.statusErrorBg,
                    fgColor = palette.statusErrorText,
                    borderColor = palette.sheetBorder,
                    desc = "Delete history item $title"
                ) {
                    val gen = requestGeneration.incrementAndGet()
                    runOnFfiThread {
                        val removed = bridge.removeHistoryEntry(id)
                        postToUi {
                            if (requestGeneration.get() != gen) return@postToUi
                            if (removed >= 0) {
                                showStatus("Removed history entry.")
                                refresh()
                            }
                        }
                    }
                }.apply {
                    tag = ROLE_DANGER_BUTTON
                }
                row.addView(delBtn)
            }
            contentContainer.addView(row)
        }
    }

    private fun renderDownloads(obj: JSONObject) {
        val palette = currentPalette
        val arr = obj.optJSONArray("downloads")
        if (arr == null || arr.length() == 0) {
            contentContainer.addView(makeEmpty("No downloads recorded."))
            return
        }
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val id = item.optLong("id", -1L)
            val filename = item.optString("filename", "download")
            val rawStatus = item.optJSONObject("state")?.optString("status", "")?.takeIf { it.isNotBlank() }
                ?: item.optString("status", "unknown")
            val displayStatus = formatDownloadStatus(rawStatus)
            val canCancel = rawStatus.equals("pending", ignoreCase = true) ||
                rawStatus.equals("in_progress", ignoreCase = true) ||
                rawStatus.equals("InProgress", ignoreCase = true)
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = matchWrap(topMarginDp = 6)
            }
            val label = TextView(activity).apply {
                tag = ROLE_BODY
                text = "$filename ($displayStatus)"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setTextColor(palette.inkPrimary)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            row.addView(label)
            if (id >= 0L && canCancel) {
                val cancelBtn = makeButton(
                    label = "Cancel",
                    bgColor = palette.sheetWarningBg,
                    fgColor = palette.sheetWarningText,
                    borderColor = palette.sheetBorder,
                    desc = "Cancel download $filename"
                ) {
                    val gen = requestGeneration.incrementAndGet()
                    runOnFfiThread {
                        val res = bridge.cancelDownload(id)
                        postToUi {
                            if (requestGeneration.get() != gen) return@postToUi
                            if (res != null) {
                                showStatus("Cancelled $filename.")
                                refresh()
                            }
                        }
                    }
                }.apply {
                    tag = ROLE_WARNING_BUTTON
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(4) }
                }
                row.addView(cancelBtn)
            }
            if (id >= 0L) {
                val remBtn = makeButton(
                    label = "Remove",
                    bgColor = palette.statusErrorBg,
                    fgColor = palette.statusErrorText,
                    borderColor = palette.sheetBorder,
                    desc = "Remove download $filename"
                ) {
                    val gen = requestGeneration.incrementAndGet()
                    runOnFfiThread {
                        val removed = bridge.removeDownload(id)
                        postToUi {
                            if (requestGeneration.get() != gen) return@postToUi
                            if (removed >= 0) {
                                showStatus("Removed $filename.")
                                refresh()
                            }
                        }
                    }
                }.apply {
                    tag = ROLE_DANGER_BUTTON
                }
                row.addView(remBtn)
            }
            contentContainer.addView(row)
        }
    }

    private fun renderSettings(obj: JSONObject, grantsRaw: String?) {
        val palette = currentPalette
        val adblockAvailable = obj.optBoolean("adblock_available", false)
        val adblockEnabled = obj.optBoolean("adblock_enabled", false)
        val adblockSwitch = Switch(activity).apply {
            tag = ROLE_BODY
            text = if (adblockAvailable) "Ad & Tracker Blocker" else "Ad & Tracker Blocker (Unavailable)"
            setTextColor(palette.inkPrimary)
            isEnabled = adblockAvailable
            isChecked = adblockEnabled
            minHeight = dp(48)
            contentDescription = "Toggle ad and tracker blocker"
            setOnCheckedChangeListener { _, checked ->
                val gen = requestGeneration.incrementAndGet()
                val scheduled = runOnFfiThread {
                    val rc = bridge.setAdblockEnabled(checked)
                    postToUi {
                        if (requestGeneration.get() != gen) return@postToUi
                        if (rc == BrowserFfiBridge.FFI_OK) {
                            showStatus(if (checked) "Ad blocker enabled." else "Ad blocker disabled.")
                        } else {
                            showStatus("Could not update ad blocker setting.")
                        }
                    }
                }
                if (!scheduled) {
                    showStatus("Could not update ad blocker setting.")
                }
            }
        }
        contentContainer.addView(adblockSwitch)

        val grantsTitle = TextView(activity).apply {
            tag = ROLE_BODY
            text = "Saved AI Pre-Authorization Grants"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkPrimary)
            layoutParams = matchWrap(topMarginDp = 12)
        }
        contentContainer.addView(grantsTitle)

        val grantsArr = try {
            grantsRaw?.let { JSONObject(it).optJSONArray("grants") }
        } catch (_: Exception) {
            null
        }
        if (grantsArr == null || grantsArr.length() == 0) {
            contentContainer.addView(makeEmpty("No active AI permission grants."))
            return
        }

        val activeGrantIds = mutableListOf<String>()
        val grantRows = mutableListOf<View>()
        for (i in 0 until grantsArr.length()) {
            val g = grantsArr.optJSONObject(i) ?: continue
            val id = g.optString("grant_id", "").ifBlank { g.optString("id", "") }
            val scope = g.optJSONObject("scope")
            val origin = scope?.optString("origin", "")?.takeIf { it.isNotBlank() }
                ?: g.optString("origin", "site")
            val action = scope?.optString("action_kind", "")?.takeIf { it.isNotBlank() }
                ?: g.optString("action_kind", "action")
            val isRevoked = g.optBoolean("revoked", false)
            val metaLine = formatGrantMetadata(g, isRevoked)
            if (id.isNotBlank() && !isRevoked) {
                activeGrantIds.add(id)
            }
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = matchWrap(topMarginDp = 6)
            }
            val labelText = if (metaLine.isNotEmpty()) {
                "$origin — $action\n$metaLine"
            } else {
                "$origin — $action"
            }
            val label = TextView(activity).apply {
                tag = if (isRevoked) ROLE_MUTED else ROLE_BODY
                text = labelText
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTextColor(if (isRevoked) palette.inkMuted else palette.inkPrimary)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            row.addView(label)
            if (id.isNotBlank() && !isRevoked) {
                val revokeBtn = makeButton(
                    label = "Revoke",
                    bgColor = palette.statusErrorBg,
                    fgColor = palette.statusErrorText,
                    borderColor = palette.sheetBorder,
                    desc = "Revoke permission grant for $origin"
                ) {
                    val gen = requestGeneration.incrementAndGet()
                    runOnFfiThread {
                        val rc = bridge.revokePreAuthGrant(id)
                        postToUi {
                            if (requestGeneration.get() != gen) return@postToUi
                            if (rc >= 0) {
                                showStatus("Revoked permission for $origin.")
                                refresh()
                            }
                        }
                    }
                }.apply {
                    tag = ROLE_DANGER_BUTTON
                }
                row.addView(revokeBtn)
            }
            grantRows.add(row)
        }
        if (activeGrantIds.isNotEmpty()) {
            val revokeAllBtn = makeButton(
                label = "Revoke All",
                bgColor = palette.statusErrorBg,
                fgColor = palette.statusErrorText,
                borderColor = palette.sheetBorder,
                desc = "Revoke all active AI permission grants"
            ) {
                confirmRevokeAllGrants(activeGrantIds.toList())
            }.apply {
                tag = ROLE_DANGER_BUTTON
                layoutParams = matchWrap(topMarginDp = 6)
            }
            contentContainer.addView(revokeAllBtn)
        }
        for (row in grantRows) {
            contentContainer.addView(row)
        }
    }

    private fun confirmClearHistory() {
        activeConfirmationDialog?.dismiss()
        val dialog = AlertDialog.Builder(activity)
            .setTitle("Clear Browsing History?")
            .setMessage("This will permanently remove all saved browsing history entries.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Clear History") { _, _ ->
                val gen = requestGeneration.incrementAndGet()
                val scheduled = runOnFfiThread {
                    val removed = bridge.clearHistory()
                    postToUi {
                        if (requestGeneration.get() != gen) return@postToUi
                        if (removed >= 0L) {
                            showStatus("Cleared $removed history entries.")
                            refresh()
                        } else {
                            showStatus("Could not clear browsing history.")
                        }
                    }
                }
                if (!scheduled) {
                    showStatus("Could not clear browsing history.")
                }
            }
            .create()
        activeConfirmationDialog = dialog
        dialog.show()
    }

    private fun confirmRevokeAllGrants(grantIds: List<String>) {
        activeConfirmationDialog?.dismiss()
        val dialog = AlertDialog.Builder(activity)
            .setTitle("Revoke All AI Permissions?")
            .setMessage("This will revoke ${grantIds.size} active AI pre-authorization grant(s).")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Revoke All") { _, _ ->
                val gen = requestGeneration.incrementAndGet()
                val scheduled = runOnFfiThread {
                    var revokedCount = 0
                    for (id in grantIds) {
                        if (bridge.revokePreAuthGrant(id) > 0) {
                            revokedCount++
                        }
                    }
                    postToUi {
                        if (requestGeneration.get() != gen) return@postToUi
                        showStatus("Revoked $revokedCount AI permission grant(s).")
                        refresh()
                    }
                }
                if (!scheduled) {
                    showStatus("Could not revoke AI permission grants.")
                }
            }
            .create()
        activeConfirmationDialog = dialog
        dialog.show()
    }

    private fun runOnFfiThread(block: () -> Unit): Boolean {
        if (ffiExecutor.isShutdown) return false
        return try {
            ffiExecutor.execute {
                if (!activity.isFinishing && !activity.isDestroyed) {
                    block()
                }
            }
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    private fun postToUi(block: () -> Unit) {
        if (activity.isFinishing || activity.isDestroyed) return
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                block()
            }
        }
    }

    private fun restyleDynamicTree(view: View, palette: AndroidChromePalette) {
        when (view.tag) {
            ROLE_BODY -> (view as? TextView)?.setTextColor(palette.inkPrimary)
            ROLE_MUTED, ROLE_EMPTY -> (view as? TextView)?.setTextColor(palette.inkMuted)
            ROLE_PRIMARY_BUTTON -> (view as? Button)?.let {
                styleButton(it, palette.humanAccent, palette.humanOnAccent, borderColor = null)
            }
            ROLE_SURFACE_BUTTON -> (view as? Button)?.let {
                styleButton(it, palette.sheetSurfaceElevated, palette.inkPrimary, palette.sheetBorder)
            }
            ROLE_DANGER_BUTTON -> (view as? Button)?.let {
                styleButton(it, palette.statusErrorBg, palette.statusErrorText, palette.sheetBorder)
            }
            ROLE_WARNING_BUTTON -> (view as? Button)?.let {
                styleButton(it, palette.sheetWarningBg, palette.sheetWarningText, palette.sheetBorder)
            }
        }
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                restyleDynamicTree(view.getChildAt(i), palette)
            }
        }
    }

    private fun formatGrantMetadata(grant: JSONObject, isRevoked: Boolean): String {
        val parts = mutableListOf<String>()
        val durationText = formatGrantDuration(grant)
        if (durationText.isNotEmpty()) {
            parts.add(durationText)
        }
        if (grant.has("max_risk_level") && !grant.isNull("max_risk_level")) {
            val risk = grant.optString("max_risk_level", "").trim()
            if (risk.isNotEmpty()) {
                val formattedRisk = risk.lowercase().replaceFirstChar { it.uppercase() }
                parts.add("Max risk: $formattedRisk")
            }
        }
        if (grant.has("consumed_uses") && !grant.isNull("consumed_uses")) {
            val consumed = grant.optLong("consumed_uses", -1L)
            if (consumed >= 0L) {
                parts.add("Used: $consumed")
            }
        }
        if (isRevoked) {
            parts.add("Revoked")
        }
        return parts.joinToString(" • ")
    }

    private fun formatGrantDuration(grant: JSONObject): String {
        if (!grant.has("duration") || grant.isNull("duration")) return ""
        val obj = grant.optJSONObject("duration")
        if (obj != null) {
            return when (obj.optString("kind", "").trim().lowercase()) {
                "allow_once" -> "Allow Once"
                "allow_times" -> {
                    if (obj.has("remaining") && !obj.isNull("remaining")) {
                        "Allow ${obj.optInt("remaining", 0)} left"
                    } else {
                        "Allow N Times"
                    }
                }
                "allow_for_session" -> "Session"
                "allow_permanently" -> "Permanent"
                else -> obj.optString("kind", "").trim()
            }
        }
        val raw = grant.optString("duration", "").trim()
        if (raw.isEmpty()) return ""
        return when {
            raw.equals("AllowOnce", ignoreCase = true) || raw.equals("allow_once", ignoreCase = true) -> "Allow Once"
            raw.equals("AllowForSession", ignoreCase = true) || raw.equals("allow_for_session", ignoreCase = true) -> "Session"
            raw.equals("AllowPermanently", ignoreCase = true) || raw.equals("allow_permanently", ignoreCase = true) -> "Permanent"
            raw.startsWith("AllowTimes(", ignoreCase = true) && raw.endsWith(")") -> {
                val count = raw.substringAfter('(').substringBefore(')').trim()
                if (count.isNotEmpty()) "Allow $count left" else "Allow N Times"
            }
            else -> raw
        }
    }

    private fun formatDownloadStatus(rawStatus: String): String = when (rawStatus.trim().lowercase()) {
        "pending" -> "Pending"
        "in_progress", "inprogress" -> "In Progress"
        "completed" -> "Completed"
        "canceled", "cancelled" -> "Canceled"
        "failed" -> "Failed"
        else -> rawStatus.ifBlank { "Unknown" }
    }

    private fun updateTabHighlight() {
        for ((tab, btn) in tabButtons) {
            val active = tab == selectedTab
            styleButton(
                btn = btn,
                bgColor = if (active) currentPalette.humanAccent else currentPalette.sheetButtonSecondaryBg,
                fgColor = if (active) currentPalette.humanOnAccent else currentPalette.sheetButtonSecondaryText,
                borderColor = if (active) null else currentPalette.sheetBorder
            )
        }
    }

    private fun styleInput(input: EditText, palette: AndroidChromePalette) {
        input.setTextColor(palette.inkPrimary)
        input.setHintTextColor(palette.inkMuted)
        input.background = GradientDrawable().apply {
            setColor(palette.sheetSurfaceElevated)
            setStroke(dp(1), palette.sheetBorder)
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun styleButton(btn: Button, bgColor: Int, fgColor: Int, borderColor: Int?) {
        btn.setTextColor(fgColor)
        btn.background = GradientDrawable().apply {
            setColor(bgColor)
            if (borderColor != null) {
                setStroke(dp(1), borderColor)
            }
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun showStatus(msg: String) {
        statusView.text = msg
        statusView.setTextColor(currentPalette.statusSuccessText)
        statusView.visibility = View.VISIBLE
        onStatusFeedback(msg)
    }

    private fun makeEmpty(msg: String): TextView = TextView(activity).apply {
        tag = ROLE_EMPTY
        text = msg
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTextColor(currentPalette.inkMuted)
        layoutParams = matchWrap(topMarginDp = 6)
    }

    private fun makeButton(
        label: String,
        bgColor: Int,
        fgColor: Int,
        borderColor: Int?,
        desc: String,
        onClick: () -> Unit
    ): Button = Button(activity).apply {
        text = label
        isAllCaps = false
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        styleButton(this, bgColor, fgColor, borderColor)
        contentDescription = desc
        setOnClickListener { onClick() }
    }

    private fun matchWrap(topMarginDp: Int = 0) = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(topMarginDp)
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            activity.resources.displayMetrics
        ).toInt()

    companion object {
        private const val ROLE_BODY = "drawer_body"
        private const val ROLE_MUTED = "drawer_muted"
        private const val ROLE_EMPTY = "drawer_empty"
        private const val ROLE_PRIMARY_BUTTON = "drawer_primary_button"
        private const val ROLE_SURFACE_BUTTON = "drawer_surface_button"
        private const val ROLE_DANGER_BUTTON = "drawer_danger_button"
        private const val ROLE_WARNING_BUTTON = "drawer_warning_button"
    }
}
