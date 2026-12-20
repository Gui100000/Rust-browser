package dev.rustbrowser

import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject
import kotlin.math.roundToInt

/**
 * Runtime Ad & Tracker Blocker status parsed from `browser_app_status_summary_json`.
 */
internal data class AdblockStatus(
    val available: Boolean,
    val enabled: Boolean
)

internal const val PRIVACY_SETTINGS_DIALOG_TITLE = "Privacy Settings"
internal const val PRIVACY_ADBLOCK_SWITCH_LABEL = "Ad & Tracker Blocker"
internal const val PRIVACY_ADBLOCK_UNAVAILABLE_NOTICE =
    "Ad & Tracker Blocker is unavailable in this build because the optional adblock engine is not included."
internal const val PRIVACY_ADBLOCK_SWITCH_TAG = "privacy_adblock_switch"
internal const val PRIVACY_ADBLOCK_STATUS_TAG = "privacy_adblock_status"
internal const val PRIVACY_SETTINGS_CONTAINER_TAG = "privacy_settings_container"
internal const val TAB_SWITCHER_PRIVACY_BUTTON_TAG = "tab_switcher_privacy_settings_button"

/**
 * Parses `adblock_available` and `adblock_enabled` from `BrowserBridge.statusSummaryJson()`.
 *
 * Fails closed to `AdblockStatus(available = false, enabled = false)` when JSON is null,
 * malformed, or missing fields, and never reports `enabled = true` when `available = false`.
 */
internal fun parseAdblockStatusFromSummaryJson(summaryJson: String?): AdblockStatus {
    if (summaryJson.isNullOrBlank()) {
        return AdblockStatus(available = false, enabled = false)
    }
    return try {
        val parsed = JSONObject(summaryJson)
        val available = parsed.optBoolean("adblock_available", false)
        val enabled = available && parsed.optBoolean("adblock_enabled", false)
        AdblockStatus(available = available, enabled = enabled)
    } catch (_: Throwable) {
        AdblockStatus(available = false, enabled = false)
    }
}

/**
 * Returns plain-language status copy describing the current Ad & Tracker Blocker state.
 */
internal fun formatAdblockStatusText(status: AdblockStatus): String = when {
    !status.available -> PRIVACY_ADBLOCK_UNAVAILABLE_NOTICE
    status.enabled -> "Blocking ads and trackers on pages you visit."
    else -> "Off. Turn on to block ads and trackers while browsing."
}

/**
 * Returns an explicit TalkBack content description for the Ad & Tracker Blocker switch.
 */
internal fun formatAdblockSwitchContentDescription(status: AdblockStatus): String = when {
    !status.available -> "$PRIVACY_ADBLOCK_SWITCH_LABEL, unavailable in this build"
    status.enabled -> "$PRIVACY_ADBLOCK_SWITCH_LABEL, on. Double tap to turn off."
    else -> "$PRIVACY_ADBLOCK_SWITCH_LABEL, off. Double tap to turn on."
}

/**
 * Formats a plain-language feedback banner after attempting to toggle Ad & Tracker Blocker.
 */
internal fun formatAdblockToggleBanner(requestedEnabled: Boolean, statusCode: Int): String =
    if (statusCode == FFI_STATUS_OK) {
        if (requestedEnabled) {
            "Ad & Tracker Blocker turned on."
        } else {
            "Ad & Tracker Blocker turned off."
        }
    } else {
        "Unable to update Ad & Tracker Blocker. ${formatFfiStatusMessage(statusCode)}"
    }

/**
 * Controller handle returned alongside the shown Privacy Settings [AlertDialog] so [MainActivity]
 * can update switch and status copy after asynchronous FFI status reads or toggles complete.
 */
internal class PrivacySettingsDialogController(
    val dialog: AlertDialog,
    private val adblockSwitch: Switch,
    private val statusText: TextView,
    private val palette: AndroidChromePalette
) {
    private var suppressListener: Boolean = false

    fun applyStatus(status: AdblockStatus, overrideNotice: String? = null) {
        suppressListener = true
        try {
            adblockSwitch.isEnabled = status.available
            adblockSwitch.isChecked = status.available && status.enabled
            adblockSwitch.contentDescription = formatAdblockSwitchContentDescription(status)
            adblockSwitch.setTextColor(
                if (status.available) palette.inkPrimary else palette.inkMuted
            )
            statusText.text = overrideNotice ?: formatAdblockStatusText(status)
            statusText.setTextColor(
                if (overrideNotice != null) palette.statusErrorText else palette.inkMuted
            )
        } finally {
            suppressListener = false
        }
    }

    internal fun isSuppressingListener(): Boolean = suppressListener
}

/**
 * Builds and displays the accessible, light/dark-themed Privacy Settings dialog containing the
 * live Ad & Tracker Blocker switch (`>=48dp` touch target, explicit TalkBack descriptions, and
 * plain-language unavailable notice).
 */
internal fun createAndShowPrivacySettingsDialog(
    context: Context,
    palette: AndroidChromePalette,
    initialStatus: AdblockStatus,
    onToggleAdblock: (requestedEnabled: Boolean, controller: PrivacySettingsDialogController) -> Unit
): PrivacySettingsDialogController {
    val density = context.resources.displayMetrics.density.coerceAtLeast(1f)
    fun dpToPx(dp: Int): Int = (dp * density).roundToInt()
    val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)

    val container = LinearLayout(context).apply {
        tag = PRIVACY_SETTINGS_CONTAINER_TAG
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(palette.rootSurface)
        setPadding(dpToPx(16), dpToPx(12), dpToPx(16), dpToPx(12))
    }

    val card = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dpToPx(12).toFloat()
            setColor(palette.navPillBg)
            setStroke(dpToPx(1), palette.navPillBorder)
        }
        setPadding(dpToPx(14), dpToPx(10), dpToPx(14), dpToPx(12))
    }

    val adblockSwitch = Switch(context).apply {
        tag = PRIVACY_ADBLOCK_SWITCH_TAG
        text = PRIVACY_ADBLOCK_SWITCH_LABEL
        textSize = 15f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        minHeight = touchMinPx
        minWidth = touchMinPx
        gravity = Gravity.CENTER_VERTICAL
        isFocusable = true
        thumbTintList = ColorStateList(
            arrayOf(
                intArrayOf(-android.R.attr.state_enabled),
                intArrayOf(android.R.attr.state_checked),
                intArrayOf()
            ),
            intArrayOf(
                palette.inkMuted,
                palette.humanAccent,
                palette.inkPrimary
            )
        )
        trackTintList = ColorStateList(
            arrayOf(
                intArrayOf(-android.R.attr.state_enabled),
                intArrayOf(android.R.attr.state_checked),
                intArrayOf()
            ),
            intArrayOf(
                palette.bottomDivider,
                palette.humanBorder,
                palette.bottomDivider
            )
        )
    }

    val statusText = TextView(context).apply {
        tag = PRIVACY_ADBLOCK_STATUS_TAG
        textSize = 13f
        setTextColor(palette.inkMuted)
        setPadding(0, dpToPx(6), 0, 0)
        isFocusable = true
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }

    card.addView(
        adblockSwitch,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            height = LinearLayout.LayoutParams.WRAP_CONTENT
        }
    )
    card.addView(
        statusText,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
    )
    container.addView(
        card,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
    )

    val dialog = AlertDialog.Builder(context)
        .setTitle(PRIVACY_SETTINGS_DIALOG_TITLE)
        .setView(container)
        .setNegativeButton("Close", null)
        .show()

    val controller = PrivacySettingsDialogController(
        dialog = dialog,
        adblockSwitch = adblockSwitch,
        statusText = statusText,
        palette = palette
    )
    controller.applyStatus(initialStatus)

    adblockSwitch.setOnCheckedChangeListener { _, isChecked ->
        if (controller.isSuppressingListener()) {
            return@setOnCheckedChangeListener
        }
        onToggleAdblock(isChecked, controller)
    }

    return controller
}
