package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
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

/**
 * Native Android Browsing Drawer controller for Bookmarks, History, Downloads, and Privacy/Grants
 * settings. Renders inside a phone modal sheet or inside the docked tablet split-pane rail.
 */
internal class BrowsingDrawerController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val onNavigateUrl: (String) -> Unit,
    private val onStatusFeedback: (String) -> Unit
) {
    enum class DrawerTab { BOOKMARKS, HISTORY, DOWNLOADS, SETTINGS }

    internal var activeDialog: AlertDialog? = null
        private set
    internal var activeConfirmationDialog: AlertDialog? = null
        private set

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

    fun buildPanelView(initialTab: DrawerTab = selectedTab): View {
        selectedTab = initialTab
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(Color.parseColor("#F8FAFC"))
        }

        val heading = TextView(activity).apply {
            text = "Library & Settings"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#0F172A"))
        }
        root.addView(heading)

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
            val btn = makeButton(label, "#E2E8F0", "#0F172A", "Open $label section") {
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
            contentDescription = "Search bookmarks, history, and downloads"
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        searchButton = makeButton("Find", "#2563EB", "#FFFFFF", "Filter library items") {
            refresh()
        }
        searchRow.addView(searchInput)
        searchRow.addView(searchButton)
        root.addView(searchRow)

        statusView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Color.parseColor("#15803D"))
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
            addView(buildPanelView(initialTab))
        }
        val dialog = AlertDialog.Builder(activity)
            .setView(scroll)
            .setNegativeButton("Close", null)
            .create()
        activeDialog = dialog
        dialog.show()
    }

    fun selectTab(tab: DrawerTab) {
        selectedTab = tab
        refresh()
    }

    fun refresh() {
        if (!::contentContainer.isInitialized) return
        updateTabHighlight()
        contentContainer.removeAllViews()

        val query = searchInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val raw = bridge.browsingDrawersJson(query)
        val obj = try {
            raw?.let { JSONObject(it) }
        } catch (_: Exception) {
            null
        }
        if (obj == null) {
            contentContainer.addView(makeEmpty("Library data unavailable."))
            return
        }

        when (selectedTab) {
            DrawerTab.BOOKMARKS -> renderBookmarks(obj)
            DrawerTab.HISTORY -> renderHistory(obj)
            DrawerTab.DOWNLOADS -> renderDownloads(obj)
            DrawerTab.SETTINGS -> renderSettings(obj)
        }
    }

    private fun renderBookmarks(obj: JSONObject) {
        val isBookmarked = obj.optBoolean("active_tab_bookmarked", false)
        val toggleLabel = if (isBookmarked) "Remove Current Page Bookmark" else "Bookmark Current Page"
        val toggleBtn = makeButton(toggleLabel, "#2563EB", "#FFFFFF", toggleLabel) {
            val res = bridge.toggleBookmark(null)
            if (res != null) {
                showStatus(if (isBookmarked) "Bookmark removed." else "Page bookmarked.")
                refresh()
            } else {
                showStatus("Could not update bookmark.")
            }
        }.apply {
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
            val openBtn = makeButton(title, "#FFFFFF", "#0F172A", "Open bookmark $title") {
                if (url.isNotBlank()) {
                    activeDialog?.dismiss()
                    onNavigateUrl(url)
                }
            }.apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            }
            row.addView(openBtn)
            if (id >= 0L) {
                val delBtn = makeButton("Remove", "#FEE2E2", "#B91C1C", "Remove bookmark $title") {
                    if (bridge.removeBookmark(id) >= 0) {
                        showStatus("Removed bookmark.")
                        refresh()
                    }
                }
                row.addView(delBtn)
            }
            contentContainer.addView(row)
        }
    }

    private fun renderHistory(obj: JSONObject) {
        val clearBtn = makeButton("Clear Browsing History", "#FEE2E2", "#B91C1C", "Clear all browsing history") {
            confirmClearHistory()
        }.apply {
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
            val openBtn = makeButton(title, "#FFFFFF", "#0F172A", "Open history item $title") {
                if (url.isNotBlank()) {
                    activeDialog?.dismiss()
                    onNavigateUrl(url)
                }
            }.apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            }
            row.addView(openBtn)
            if (id >= 0L) {
                val delBtn = makeButton("Remove", "#FEE2E2", "#B91C1C", "Delete history item $title") {
                    if (bridge.removeHistoryEntry(id) >= 0) {
                        showStatus("Removed history entry.")
                        refresh()
                    }
                }
                row.addView(delBtn)
            }
            contentContainer.addView(row)
        }
    }

    private fun renderDownloads(obj: JSONObject) {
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
                text = "$filename ($displayStatus)"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setTextColor(Color.parseColor("#1E293B"))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            row.addView(label)
            if (id >= 0L && canCancel) {
                val cancelBtn = makeButton("Cancel", "#FEF3C7", "#92400E", "Cancel download $filename") {
                    if (bridge.cancelDownload(id) != null) {
                        showStatus("Cancelled $filename.")
                        refresh()
                    }
                }.apply {
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(4) }
                }
                row.addView(cancelBtn)
            }
            if (id >= 0L) {
                val remBtn = makeButton("Remove", "#FEE2E2", "#B91C1C", "Remove download $filename") {
                    if (bridge.removeDownload(id) >= 0) {
                        showStatus("Removed $filename.")
                        refresh()
                    }
                }
                row.addView(remBtn)
            }
            contentContainer.addView(row)
        }
    }

    private fun renderSettings(obj: JSONObject) {
        val adblockAvailable = obj.optBoolean("adblock_available", false)
        val adblockEnabled = obj.optBoolean("adblock_enabled", false)
        val adblockSwitch = Switch(activity).apply {
            text = if (adblockAvailable) "Ad & Tracker Blocker" else "Ad & Tracker Blocker (Unavailable)"
            isEnabled = adblockAvailable
            isChecked = adblockEnabled
            minHeight = dp(48)
            contentDescription = "Toggle ad and tracker blocker"
            setOnCheckedChangeListener { _, checked ->
                val rc = bridge.setAdblockEnabled(checked)
                if (rc == BrowserFfiBridge.FFI_OK) {
                    showStatus(if (checked) "Ad blocker enabled." else "Ad blocker disabled.")
                } else {
                    showStatus("Could not update ad blocker setting.")
                }
            }
        }
        contentContainer.addView(adblockSwitch)

        val grantsTitle = TextView(activity).apply {
            text = "Saved AI Pre-Authorization Grants"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#0F172A"))
            layoutParams = matchWrap(topMarginDp = 12)
        }
        contentContainer.addView(grantsTitle)

        val grantsRaw = bridge.listPreAuthGrantsJson()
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
                text = labelText
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTextColor(Color.parseColor(if (isRevoked) "#64748B" else "#1E293B"))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            row.addView(label)
            if (id.isNotBlank() && !isRevoked) {
                val revokeBtn = makeButton("Revoke", "#FEE2E2", "#B91C1C", "Revoke permission grant for $origin") {
                    if (bridge.revokePreAuthGrant(id) >= 0) {
                        showStatus("Revoked permission for $origin.")
                        refresh()
                    }
                }
                row.addView(revokeBtn)
            }
            grantRows.add(row)
        }
        if (activeGrantIds.isNotEmpty()) {
            val revokeAllBtn = makeButton("Revoke All", "#FEE2E2", "#B91C1C", "Revoke all active AI permission grants") {
                confirmRevokeAllGrants(activeGrantIds.toList())
            }.apply {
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
                val removed = bridge.clearHistory()
                if (removed >= 0L) {
                    showStatus("Cleared $removed history entries.")
                    refresh()
                } else {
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
                var revokedCount = 0
                for (id in grantIds) {
                    if (bridge.revokePreAuthGrant(id) > 0) {
                        revokedCount++
                    }
                }
                showStatus("Revoked $revokedCount AI permission grant(s).")
                refresh()
            }
            .create()
        activeConfirmationDialog = dialog
        dialog.show()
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
            btn.setTextColor(if (active) Color.WHITE else Color.parseColor("#0F172A"))
            btn.background = GradientDrawable().apply {
                setColor(Color.parseColor(if (active) "#2563EB" else "#E2E8F0"))
                cornerRadius = dp(8).toFloat()
            }
        }
    }

    private fun showStatus(msg: String) {
        statusView.text = msg
        statusView.visibility = View.VISIBLE
        onStatusFeedback(msg)
    }

    private fun makeEmpty(msg: String): TextView = TextView(activity).apply {
        text = msg
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTextColor(Color.parseColor("#64748B"))
        layoutParams = matchWrap(topMarginDp = 6)
    }

    private fun makeButton(
        label: String,
        bgHex: String,
        fgHex: String,
        desc: String,
        onClick: () -> Unit
    ): Button = Button(activity).apply {
        text = label
        isAllCaps = false
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextColor(Color.parseColor(fgHex))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        background = GradientDrawable().apply {
            setColor(Color.parseColor(bgHex))
            cornerRadius = dp(8).toFloat()
        }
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
}
