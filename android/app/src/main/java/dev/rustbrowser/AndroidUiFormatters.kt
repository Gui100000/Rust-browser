package dev.rustbrowser

/**
 * Pure-Kotlin UI copy formatters and bottom-bar touch-target layout math for Android.
 *
 * Kept free of `android.*` and `BrowserFfiBridge` companion references so host JVM JUnit tests
 * can exercise all formatting and layout paths without triggering `System.loadLibrary`.
 */
internal const val FFI_STATUS_OK = 0
internal const val FFI_STATUS_ERR_NULL_POINTER = 1
internal const val FFI_STATUS_ERR_INVALID_ARGUMENT = 2
internal const val FFI_STATUS_ERR_INVALID_UTF8 = 3
internal const val FFI_STATUS_ERR_NAVIGATION_BLOCKED = 4
internal const val FFI_STATUS_ERR_TAB_NOT_FOUND = 5
internal const val FFI_STATUS_ERR_SERIALIZATION = 6
internal const val FFI_STATUS_ERR_INTERNAL = 7
internal const val FFI_STATUS_ERR_NAVIGATION_FAILED = 8
internal const val FFI_STATUS_ERR_PANIC = 255

internal const val BOTTOM_BAR_MIN_TOUCH_DP = 48
internal const val BOTTOM_BAR_HORIZONTAL_PADDING_DP = 6
internal const val BOTTOM_BAR_ITEM_GAP_DP = 4

internal const val DEFAULT_ANDROID_HOME_URL = "https://www.google.com"
internal const val TAB_COUNTER_OVERFLOW_THRESHOLD = 99

internal const val STARTUP_ENGINE_ERROR_MESSAGE =
    "Unable to start the browser. Please close and reopen the app."

internal data class EmergencyStopBanner(
    val message: String,
    val isError: Boolean
)

internal data class BottomBarButtonWidthsDp(
    val backDp: Float,
    val forwardDp: Float,
    val tabsDp: Float,
    val newTabDp: Float,
    val stopAiDp: Float
) {
    fun allWidths(): List<Float> = listOf(backDp, forwardDp, tabsDp, newTabDp, stopAiDp)

    fun minWidthDp(): Float = allWidths().minOrNull() ?: 0f
}

/**
 * Maps an FFI status code to plain-language, user-facing copy without raw enum names or jargon.
 */
internal fun formatFfiStatusMessage(code: Int): String = when (code) {
    FFI_STATUS_OK -> "Done."
    FFI_STATUS_ERR_NULL_POINTER -> "The browser isn't ready yet. Please try again."
    FFI_STATUS_ERR_INVALID_ARGUMENT -> "That request wasn't valid. Check the web address and try again."
    FFI_STATUS_ERR_INVALID_UTF8 -> "That web address contains unsupported characters. Please check it and try again."
    FFI_STATUS_ERR_NAVIGATION_BLOCKED -> "This address was blocked for your safety."
    FFI_STATUS_ERR_TAB_NOT_FOUND -> "That tab is no longer open."
    FFI_STATUS_ERR_SERIALIZATION -> "Couldn't read the latest page information. Please try again."
    FFI_STATUS_ERR_INTERNAL -> "Something went wrong inside the browser. Please try again."
    FFI_STATUS_ERR_NAVIGATION_FAILED -> "Unable to load page. Check your connection or select Reload."
    FFI_STATUS_ERR_PANIC -> "The browser ran into an unexpected problem. Please try again."
    else -> "Something went wrong. Please try again."
}

/**
 * Formats a plain-language error banner for failed new-tab creation.
 */
internal fun formatOpenTabErrorMessage(errCode: Int): String =
    "Unable to open a new tab. ${formatFfiStatusMessage(errCode)}"

/**
 * Formats the Emergency Stop status banner.
 *
 * Returns a non-error confirmation banner (`isError = false`) on `FFI_OK`, and an error banner
 * (`isError = true`) with a plain-language retry prompt on any failure status.
 */
internal fun formatEmergencyStopBanner(status: Int): EmergencyStopBanner =
    if (status == FFI_STATUS_OK) {
        EmergencyStopBanner(
            message = "AI assistant stopped. You're in control.",
            isError = false
        )
    } else {
        EmergencyStopBanner(
            message = "Couldn't stop the AI assistant. Please try again.",
            isError = true
        )
    }

/**
 * Formats a tab switcher entry using the page [title] when meaningful, falling back to [url] or
 * `"Untitled tab"`, and marking the active tab with `" (Current)"` instead of numeric tab IDs.
 */
internal fun formatTabSwitcherLabel(
    title: String?,
    url: String?,
    isActive: Boolean
): String {
    val cleanedTitle = title?.trim().orEmpty()
    val cleanedUrl = url?.trim().orEmpty()
    val baseLabel = when {
        isMeaningfulTabText(cleanedTitle) -> cleanedTitle
        isMeaningfulTabText(cleanedUrl) -> cleanedUrl
        else -> "Untitled tab"
    }
    return if (isActive) "$baseLabel (Current)" else baseLabel
}

private fun isMeaningfulTabText(value: String): Boolean =
    value.isNotEmpty() && !value.equals("about:blank", ignoreCase = true)

/**
 * Formats the bottom-bar tab counter pill label so single-digit, multi-digit (`10`, `11`, `25`),
 * and 100+ (`99+`) tab counts stay readable without truncating to `Tab (...)`.
 */
internal fun formatTabCounterLabel(tabCount: Long): String {
    val safeCount = tabCount.coerceAtLeast(0L)
    val countText = if (safeCount > TAB_COUNTER_OVERFLOW_THRESHOLD) {
        "${TAB_COUNTER_OVERFLOW_THRESHOLD}+"
    } else {
        safeCount.toString()
    }
    return "Tabs ($countText)"
}

/**
 * Formats a TalkBack-friendly content description for the tab switcher button.
 */
internal fun formatTabCounterContentDescription(tabCount: Long): String {
    val safeCount = tabCount.coerceAtLeast(0L)
    val unit = if (safeCount == 1L) "open tab" else "open tabs"
    return "Open tab switcher, $safeCount $unit"
}

/**
 * Computes logical `dp` button widths for the 5-button bottom navigation bar:
 * fixed [minTouchDp] (48dp) for Back and Forward, with remaining width shared evenly across
 * Tabs, New Tab, and Stop AI.
 */
internal fun computeBottomBarButtonWidthsDp(
    screenWidthDp: Float,
    horizontalPaddingDp: Float = BOTTOM_BAR_HORIZONTAL_PADDING_DP.toFloat(),
    itemGapDp: Float = BOTTOM_BAR_ITEM_GAP_DP.toFloat(),
    minTouchDp: Float = BOTTOM_BAR_MIN_TOUCH_DP.toFloat(),
    safeInsetStartDp: Float = 0f,
    safeInsetEndDp: Float = 0f
): BottomBarButtonWidthsDp {
    val totalPadding = (horizontalPaddingDp * 2f) + safeInsetStartDp + safeInsetEndDp
    val totalGaps = itemGapDp * 4f
    val fixedWidth = minTouchDp * 2f
    val remaining = (screenWidthDp - totalPadding - totalGaps - fixedWidth).coerceAtLeast(0f)
    val flexibleWidth = remaining / 3f
    return BottomBarButtonWidthsDp(
        backDp = minTouchDp,
        forwardDp = minTouchDp,
        tabsDp = flexibleWidth,
        newTabDp = flexibleWidth,
        stopAiDp = flexibleWidth
    )
}
