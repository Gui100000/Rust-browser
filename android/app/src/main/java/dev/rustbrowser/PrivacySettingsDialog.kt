package dev.rustbrowser

import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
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

internal const val PRIVACY_PREFS_NAME = "dev.rustbrowser.privacy_prefs"
internal const val PREF_KEY_OFFLINE_START_ENABLED = "offline_start_enabled"
internal const val PRIVACY_SUMMARY_TEXT_TAG = "privacy_summary_text"
internal const val PRIVACY_OFFLINE_START_SWITCH_TAG = "privacy_offline_start_switch"
internal const val PRIVACY_OFFLINE_START_STATUS_TAG = "privacy_offline_start_status"
internal const val PRIVACY_OFFLINE_START_SWITCH_LABEL = "Offline Start (about:blank)"
internal const val PRIVACY_ZERO_TELEMETRY_SUMMARY =
    "Zero telemetry and no analytics. Cloud backup and device-to-device data transfer are disabled. " +
        "When online, the default startup page is https://www.google.com unless Offline Start is enabled."

internal fun isOfflineStartEnabled(context: Context): Boolean =
    try {
        context.getSharedPreferences(PRIVACY_PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_KEY_OFFLINE_START_ENABLED, false)
    } catch (_: Throwable) {
        false
    }

internal fun setOfflineStartEnabled(context: Context, enabled: Boolean) {
    try {
        context.getSharedPreferences(PRIVACY_PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_KEY_OFFLINE_START_ENABLED, enabled)
            .apply()
    } catch (_: Throwable) {
        // Ignore storage write failures fail-closed.
    }
}

internal fun formatOfflineStartStatusText(enabled: Boolean): String =
    if (enabled) {
        "On. Starts on about:blank with zero outbound network requests until you submit a URL."
    } else {
        "Off. Starts on https://www.google.com when online. Turn on to start offline on about:blank."
    }

internal fun formatOfflineStartSwitchContentDescription(enabled: Boolean): String =
    if (enabled) {
        "$PRIVACY_OFFLINE_START_SWITCH_LABEL, on. Double tap to use default online homepage."
    } else {
        "$PRIVACY_OFFLINE_START_SWITCH_LABEL, off. Double tap to start offline on about:blank."
    }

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
    initialOfflineStartEnabled: Boolean = isOfflineStartEnabled(context),
    onToggleOfflineStart: ((enabled: Boolean) -> Unit)? = null,
    onOpenLicenses: (() -> Unit)? = null,
    onToggleAdblock: (requestedEnabled: Boolean, controller: PrivacySettingsDialogController) -> Unit
): PrivacySettingsDialogController {
    val density = context.resources.displayMetrics.density.coerceAtLeast(1f)
    fun dpToPx(dp: Int): Int = (dp * density).roundToInt()
    val touchMinPx = dpToPx(BOTTOM_BAR_MIN_TOUCH_DP)

    fun makeCardBackground(): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = dpToPx(12).toFloat()
        setColor(palette.navPillBg)
        setStroke(dpToPx(1), palette.navPillBorder)
    }

    fun makeSwitchThumbTint(): ColorStateList = ColorStateList(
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

    fun makeSwitchTrackTint(): ColorStateList = ColorStateList(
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

    val container = LinearLayout(context).apply {
        tag = PRIVACY_SETTINGS_CONTAINER_TAG
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(palette.rootSurface)
        setPadding(dpToPx(16), dpToPx(12), dpToPx(16), dpToPx(12))
    }

    val summaryCard = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = makeCardBackground()
        setPadding(dpToPx(14), dpToPx(10), dpToPx(14), dpToPx(12))
    }
    val summaryText = TextView(context).apply {
        tag = PRIVACY_SUMMARY_TEXT_TAG
        text = PRIVACY_ZERO_TELEMETRY_SUMMARY
        textSize = 13f
        setTextColor(palette.inkPrimary)
        isFocusable = true
    }
    summaryCard.addView(
        summaryText,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
    )
    container.addView(
        summaryCard,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            bottomMargin = dpToPx(10)
        }
    )

    val offlineStartCard = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = makeCardBackground()
        setPadding(dpToPx(14), dpToPx(10), dpToPx(14), dpToPx(12))
    }
    val offlineStartSwitch = Switch(context).apply {
        tag = PRIVACY_OFFLINE_START_SWITCH_TAG
        text = PRIVACY_OFFLINE_START_SWITCH_LABEL
        textSize = 15f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(palette.inkPrimary)
        minHeight = touchMinPx
        minWidth = touchMinPx
        gravity = Gravity.CENTER_VERTICAL
        isFocusable = true
        isChecked = initialOfflineStartEnabled
        contentDescription = formatOfflineStartSwitchContentDescription(initialOfflineStartEnabled)
        thumbTintList = makeSwitchThumbTint()
        trackTintList = makeSwitchTrackTint()
    }
    val offlineStartStatusText = TextView(context).apply {
        tag = PRIVACY_OFFLINE_START_STATUS_TAG
        text = formatOfflineStartStatusText(initialOfflineStartEnabled)
        textSize = 13f
        setTextColor(palette.inkMuted)
        setPadding(0, dpToPx(6), 0, 0)
        isFocusable = true
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }
    offlineStartSwitch.setOnCheckedChangeListener { _, isChecked ->
        setOfflineStartEnabled(context, isChecked)
        offlineStartSwitch.contentDescription = formatOfflineStartSwitchContentDescription(isChecked)
        offlineStartStatusText.text = formatOfflineStartStatusText(isChecked)
        onToggleOfflineStart?.invoke(isChecked)
    }
    offlineStartCard.addView(
        offlineStartSwitch,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
    )
    offlineStartCard.addView(
        offlineStartStatusText,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
    )
    container.addView(
        offlineStartCard,
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            bottomMargin = dpToPx(10)
        }
    )

    val card = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = makeCardBackground()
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
        thumbTintList = makeSwitchThumbTint()
        trackTintList = makeSwitchTrackTint()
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
        )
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

    val scrollView = ScrollView(context).apply {
        isFillViewport = true
        setBackgroundColor(palette.rootSurface)
        addView(
            container,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
    }

    val builder = AlertDialog.Builder(context)
        .setTitle(PRIVACY_SETTINGS_DIALOG_TITLE)
        .setView(scrollView)
        .setNegativeButton("Close", null)
    if (onOpenLicenses != null) {
        builder.setNeutralButton("Open Source Licenses") { _, _ ->
            onOpenLicenses()
        }
    }
    val dialog = builder.show()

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
