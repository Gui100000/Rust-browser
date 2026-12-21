package dev.rustbrowser

import android.app.AlertDialog
import android.content.Context
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONArray
import kotlin.math.roundToInt

internal const val TAB_SWITCHER_ROW_TAG_PREFIX = "tab_switcher_row_"
internal const val TAB_SWITCHER_SELECT_TAG_PREFIX = "tab_switcher_select_"
internal const val TAB_SWITCHER_CLOSE_TAG_PREFIX = "tab_switcher_close_"

/**
 * Snapshot of a single open browser tab rendered inside the Android tab switcher dialog.
 */
internal data class TabSwitcherItem(
    val id: Long,
    val title: String,
    val url: String,
    val isActive: Boolean
)

/**
 * Parses the `tabs` array from `browser_app_ui_snapshot_json(include_tabs = true)`.
 */
internal fun parseTabSwitcherItems(tabsArray: JSONArray): List<TabSwitcherItem> {
    val items = ArrayList<TabSwitcherItem>(tabsArray.length())
    for (idx in 0 until tabsArray.length()) {
        val tab = tabsArray.optJSONObject(idx) ?: continue
        items.add(
            TabSwitcherItem(
                id = tab.optLong("id", -1L),
                title = tab.optString("title", ""),
                url = tab.optString("url", ""),
                isActive = tab.optBoolean("active", false)
            )
        )
    }
    return items
}

/**
 * Formats a plain-language TalkBack content description for switching to [item].
 */
internal fun formatSwitchTabContentDescription(item: TabSwitcherItem): String {
    val label = item.title.trim().ifEmpty { item.url.trim().ifEmpty { "Untitled tab" } }
    return if (item.isActive) {
        "Current tab $label"
    } else {
        "Switch to tab $label"
    }
}

/**
 * Formats a plain-language TalkBack content description for closing [item].
 */
internal fun formatCloseTabContentDescription(item: TabSwitcherItem): String {
    val label = item.title.trim().ifEmpty { item.url.trim().ifEmpty { "Untitled tab" } }
    return "Close tab $label"
}

/**
 * Builds and displays the Android tab switcher [AlertDialog] with per-tab rows offering:
 * - a `>= 48dp` tap target to switch to any tab, and
 * - a `>= 48dp` close button with a plain-language TalkBack description to close that tab directly
 *   without switching tabs first.
 *
 * Uses [AlertDialog.Builder.setAdapter] so `dialog.listView` remains populated for accessibility
 * navigation and existing UI automation harnesses while keeping the Privacy Settings footer and
 * dialog action buttons intact.
 */
internal fun createAndShowTabSwitcherDialog(
    context: Context,
    items: List<TabSwitcherItem>,
    palette: AndroidChromePalette,
    onSelectTab: (Long) -> Unit,
    onCloseTab: (Long) -> Unit,
    onCloseActiveTab: () -> Unit,
    onOpenPrivacySettings: () -> Unit,
    onOpenLicenses: () -> Unit
): AlertDialog {
    val density = context.resources.displayMetrics.density
    fun dpToPx(dp: Int): Int = (dp * density).roundToInt()
    val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)

    fun makeRoundedPill(fillColor: Int, strokeColor: Int, radiusPx: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx.toFloat()
            setColor(fillColor)
            setStroke(dpToPx(1).coerceAtLeast(1), strokeColor)
        }

    lateinit var tabDialog: AlertDialog

    val adapter = object : BaseAdapter() {
        override fun getCount(): Int = items.size

        override fun getItem(position: Int): TabSwitcherItem = items[position]

        override fun getItemId(position: Int): Long = items[position].id

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val item = items[position]
            val row = LinearLayout(context).apply {
                tag = "$TAB_SWITCHER_ROW_TAG_PREFIX${item.id}"
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = touchMinPx
                setPadding(dpToPx(16), dpToPx(4), dpToPx(12), dpToPx(4))
                setBackgroundColor(palette.rootSurface)
            }

            val selectLabel = TextView(context).apply {
                tag = "$TAB_SWITCHER_SELECT_TAG_PREFIX${item.id}"
                text = formatTabSwitcherLabel(
                    title = item.title,
                    url = item.url,
                    isActive = item.isActive
                )
                contentDescription = formatSwitchTabContentDescription(item)
                textSize = 14f
                typeface = if (item.isActive) {
                    Typeface.create("sans-serif-medium", Typeface.BOLD)
                } else {
                    Typeface.SANS_SERIF
                }
                setTextColor(palette.inkPrimary)
                gravity = Gravity.CENTER_VERTICAL
                minHeight = touchMinPx
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                setPadding(dpToPx(4), dpToPx(6), dpToPx(8), dpToPx(6))
                isClickable = true
                setOnClickListener {
                    tabDialog.dismiss()
                    if (item.id > 0L) {
                        onSelectTab(item.id)
                    }
                }
            }

            val closeButton = Button(context).apply {
                tag = "$TAB_SWITCHER_CLOSE_TAG_PREFIX${item.id}"
                text = "\u00D7"
                contentDescription = formatCloseTabContentDescription(item)
                textSize = 18f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                isAllCaps = false
                minWidth = touchMinPx
                minHeight = touchMinPx
                setPadding(0, 0, 0, 0)
                setTextColor(palette.inkPrimary)
                background = makeRoundedPill(
                    fillColor = palette.navPillBg,
                    strokeColor = palette.navPillBorder,
                    radiusPx = dpToPx(12)
                )
                stateListAnimator = null
                // Allow hardware keyboard (Tab/D-pad) and Switch Access focus while keeping
                // touch-mode ListView item selection unblocked.
                isFocusable = true
                isFocusableInTouchMode = false
                setOnClickListener {
                    tabDialog.dismiss()
                    if (item.id > 0L) {
                        onCloseTab(item.id)
                    }
                }
            }

            row.addView(
                selectLabel,
                LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    1f
                ).apply {
                    marginEnd = dpToPx(8)
                }
            )
            row.addView(
                closeButton,
                LinearLayout.LayoutParams(touchMinPx, touchMinPx)
            )
            return row
        }
    }

    val actionsFooter = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(palette.rootSurface)
        setPadding(dpToPx(16), dpToPx(8), dpToPx(16), dpToPx(8))
    }
    val privacyButton = Button(context).apply {
        tag = TAB_SWITCHER_PRIVACY_BUTTON_TAG
        text = PRIVACY_SETTINGS_DIALOG_TITLE
        contentDescription = "Open Privacy Settings and Ad & Tracker Blocker controls"
        textSize = 14f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        isAllCaps = false
        minHeight = touchMinPx
        minWidth = touchMinPx
        setTextColor(palette.inkPrimary)
        background = makeRoundedPill(
            fillColor = palette.navPillBg,
            strokeColor = palette.navPillBorder,
            radiusPx = dpToPx(12)
        )
        stateListAnimator = null
        setOnClickListener {
            tabDialog.dismiss()
            onOpenPrivacySettings()
        }
    }
    actionsFooter.addView(
        privacyButton,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
    )

    tabDialog = AlertDialog.Builder(context)
        .setTitle("Open Tabs (${items.size})")
        .setAdapter(adapter) { _, which ->
            val chosenId = items.getOrNull(which)?.id ?: -1L
            if (chosenId > 0L) {
                onSelectTab(chosenId)
            }
        }
        .setView(actionsFooter)
        .setPositiveButton("Open Source Licenses") { _, _ ->
            onOpenLicenses()
        }
        .setNeutralButton("Close Active Tab") { _, _ ->
            onCloseActiveTab()
        }
        .setNegativeButton("Dismiss", null)
        .show()

    return tabDialog
}
