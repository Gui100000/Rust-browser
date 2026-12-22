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
internal const val FFI_STATUS_ERR_POLICY_DENIED = 9
internal const val FFI_STATUS_ERR_FEATURE_DISABLED = 10
internal const val FFI_STATUS_ERR_UNSUPPORTED = 11
internal const val FFI_STATUS_ERR_PANIC = 255

internal const val BOTTOM_BAR_MIN_TOUCH_DP = 48
internal const val BOTTOM_BAR_HORIZONTAL_PADDING_DP = 6
internal const val BOTTOM_BAR_ITEM_GAP_DP = 4

internal const val DEFAULT_ANDROID_HOME_URL = "https://www.google.com"
internal const val DEFAULT_OMNIBOX_SEARCH_PREFIX = "https://www.google.com/search?q="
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
    FFI_STATUS_ERR_POLICY_DENIED -> "Offline mode: Live HTTPS is disabled by this build's security policy."
    FFI_STATUS_ERR_FEATURE_DISABLED -> "Offline mode: Live HTTPS networking is not included in this build."
    FFI_STATUS_ERR_UNSUPPORTED -> "This feature is not supported in this build."
    FFI_STATUS_ERR_PANIC -> "The browser ran into an unexpected problem. Please try again."
    else -> "Something went wrong. Please try again."
}

/**
 * Returns a plain-language offline/TLS-policy notice when live networking is unavailable,
 * or `null` when live HTTPS networking is active.
 */
internal fun formatOfflineTlsNotice(tlsStatus: Int, liveTlsActive: Boolean): String? {
    if (liveTlsActive) return null
    return when (tlsStatus) {
        FFI_STATUS_ERR_POLICY_DENIED ->
            "Offline mode: Live HTTPS is disabled by this build's TLS policy. Local pages remain available."
        FFI_STATUS_ERR_FEATURE_DISABLED ->
            "Offline mode: Live networking is not included in this build. Local pages remain available."
        FFI_STATUS_OK -> null
        else ->
            "Offline mode: Live HTTPS networking is unavailable. Local pages remain available."
    }
}

/**
 * Formats the primary AI Agent mode status line shown in `agentModePanel`.
 */
internal fun formatAgentModeStatus(
    executionMode: String,
    liveTlsActive: Boolean
): String {
    val modeLabel = if (executionMode.equals("gui", ignoreCase = true)) "GUI" else "Headless"
    val netLabel = if (liveTlsActive) "Live TLS" else "Offline"
    return "AI Agent • $modeLabel • $netLabel"
}

/**
 * Formats the compact semantic snapshot summary shown in AI Agent mode.
 */
internal fun formatAgentSemanticSummary(
    totalNodes: Int,
    interactiveNodes: Int
): String {
    val safeTotal = totalNodes.coerceAtLeast(0)
    val safeInteractive = interactiveNodes.coerceIn(0, safeTotal)
    return if (safeTotal == 0) {
        "Semantic tree: ready (0 elements)"
    } else {
        "Semantic tree: $safeTotal elements ($safeInteractive interactive)"
    }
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

private val KNOWN_URI_SCHEMES = setOf(
    "http",
    "https",
    "about",
    "file",
    "javascript",
    "data",
    "ftp",
    "mailto",
    "blob",
    "vbscript",
    "tel",
    "ws",
    "wss"
)

private val ALLOWED_OMNIBOX_SCHEMES = setOf("http", "https", "about")

private fun isAsciiAlpha(ch: Char): Boolean = ch in 'a'..'z' || ch in 'A'..'Z'
private fun isAsciiDigit(ch: Char): Boolean = ch in '0'..'9'
private fun isAsciiAlphaNum(ch: Char): Boolean = isAsciiAlpha(ch) || isAsciiDigit(ch)

private fun isKnownUriScheme(prefix: String): Boolean =
    prefix.lowercase() in KNOWN_URI_SCHEMES

private fun percentEncodeQueryComponent(input: String): String {
    val hex = "0123456789ABCDEF"
    val bytes = input.toByteArray(Charsets.UTF_8)
    val out = StringBuilder(bytes.size)
    for (b in bytes) {
        val value = b.toInt() and 0xFF
        val ch = value.toChar()
        if (isAsciiAlphaNum(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
            out.append(ch)
        } else {
            out.append('%')
            out.append(hex[(value ushr 4) and 0x0F])
            out.append(hex[value and 0x0F])
        }
    }
    return out.toString()
}

private fun splitAuthorityHostAndPort(authority: String): Pair<String, Int?>? {
    if (authority.isEmpty()) return null
    if (authority.startsWith('[')) {
        val close = authority.indexOf(']')
        if (close < 0) return null
        val host = authority.substring(0, close + 1)
        val rest = authority.substring(close + 1)
        if (rest.isEmpty()) return host to null
        if (!rest.startsWith(':')) return null
        val portStr = rest.substring(1)
        if (portStr.isEmpty() || !portStr.all(::isAsciiDigit)) return null
        val port = portStr.toIntOrNull()?.takeIf { it in 0..65535 } ?: return null
        return host to port
    }
    val colonIdx = authority.indexOf(':')
    if (colonIdx >= 0) {
        val host = authority.substring(0, colonIdx)
        val portStr = authority.substring(colonIdx + 1)
        if (host.isEmpty() || portStr.isEmpty() || !portStr.all(::isAsciiDigit)) return null
        val port = portStr.toIntOrNull()?.takeIf { it in 0..65535 } ?: return null
        return host to port
    }
    return authority to null
}

private fun isValidIpv4(host: String): Boolean {
    val parts = host.split('.')
    if (parts.size != 4) return false
    for (part in parts) {
        if (part.isEmpty() || part.length > 3 || !part.all(::isAsciiDigit)) return false
        if (part.length > 1 && part[0] == '0') return false
        val octet = part.toIntOrNull() ?: return false
        if (octet !in 0..255) return false
    }
    return true
}

private fun isValidBracketedIpv6(host: String): Boolean {
    if (!host.startsWith('[') || !host.endsWith(']')) return false
    val inner = host.substring(1, host.length - 1)
    if (inner.isEmpty() || !inner.contains(':')) return false
    val doubleColonParts = inner.split("::")
    if (doubleColonParts.size > 2) return false
    val hasCompression = doubleColonParts.size == 2

    fun countGroups(segment: String, allowEmbeddedIpv4: Boolean): Int? {
        if (segment.isEmpty()) return 0
        val tokens = segment.split(':')
        var groups = 0
        for ((idx, token) in tokens.withIndex()) {
            if (token.isEmpty()) return null
            if (allowEmbeddedIpv4 && idx == tokens.lastIndex && token.contains('.')) {
                if (!isValidIpv4(token)) return null
                groups += 2
            } else {
                if (token.length > 4 || !token.all {
                        isAsciiDigit(it) || it in 'a'..'f' || it in 'A'..'F'
                    }
                ) {
                    return null
                }
                groups += 1
            }
        }
        return groups
    }

    return if (hasCompression) {
        val left = countGroups(doubleColonParts[0], allowEmbeddedIpv4 = false) ?: return false
        val right = countGroups(doubleColonParts[1], allowEmbeddedIpv4 = true) ?: return false
        left + right < 8
    } else {
        val total = countGroups(inner, allowEmbeddedIpv4 = true) ?: return false
        total == 8
    }
}

private fun isExplicitDomainWithTld(host: String): Boolean {
    if (host.isEmpty() ||
        host.length > 253 ||
        host.startsWith('.') ||
        host.endsWith('.') ||
        host.contains("..")
    ) {
        return false
    }
    val labels = host.split('.')
    if (labels.size < 2) return false
    for (label in labels) {
        if (label.isEmpty() || label.length > 63) return false
        if (!isAsciiAlphaNum(label.first()) || !isAsciiAlphaNum(label.last())) return false
        if (!label.all { isAsciiAlphaNum(it) || it == '-' }) return false
    }
    val tld = labels.last()
    val isAlphaTld = tld.length >= 2 && tld.all(::isAsciiAlpha)
    val isPunycodeTld = tld.length >= 6 && tld.substring(0, 4).equals("xn--", ignoreCase = true)
    return isAlphaTld || isPunycodeTld
}

private fun classifyDirectAuthorityScheme(authority: String): String? {
    val (host, _) = splitAuthorityHostAndPort(authority) ?: return null
    if (host.equals("localhost", ignoreCase = true)) return "http"
    if (isValidIpv4(host) || isValidBracketedIpv6(host)) return "http"
    if (isExplicitDomainWithTld(host)) return "https"
    return null
}

/**
 * Pure-Kotlin mirror of Rust `BrowserApp::normalize_omnibox_url`:
 * - Preserves explicit schemes (`https://`, `http://`, `about:`, `javascript:`, `data:`, `file:`,
 *   etc.) and empty/control-character inputs verbatim so fail-closed navigation policies reject
 *   dangerous schemes rather than rewriting them.
 * - Prepends `http://` to bare `localhost` and IPv4/IPv6 hosts and `https://` to explicit
 *   `domain.tld` hosts.
 * - Routes non-URL single-word (`google`, `wikipedia`) and multi-word queries to
 *   `https://www.google.com/search?q=<RFC3986-percent-encoded>`.
 */
internal fun normalizeOmniboxUrl(raw: String): String {
    val trimmed = raw.trim()
    if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) {
        return trimmed
    }

    val firstColon = trimmed.indexOf(':')
    if (firstColon > 0) {
        val beforeColon = trimmed.substring(0, firstColon)
        if (!beforeColon.any { it.isWhitespace() } && isKnownUriScheme(beforeColon)) {
            return trimmed
        }
    }

    if (!trimmed.any { it.isWhitespace() }) {
        val authorityEnd = trimmed.indexOfFirst { it == '/' || it == '?' || it == '#' }
            .let { if (it < 0) trimmed.length else it }
        val prefix = trimmed.substring(0, authorityEnd)
        if (!prefix.startsWith('[')) {
            val prefixColon = prefix.indexOf(':')
            if (prefixColon >= 0) {
                val beforeColon = prefix.substring(0, prefixColon)
                val afterColon = prefix.substring(prefixColon + 1)
                val restAfterColon = trimmed.substring(prefixColon + 1)
                if (restAfterColon.startsWith("//") || isKnownUriScheme(beforeColon)) {
                    return trimmed
                }
                val validSchemeChars = beforeColon.isNotEmpty() &&
                    isAsciiAlpha(beforeColon.first()) &&
                    beforeColon.all { isAsciiAlphaNum(it) || it == '+' || it == '-' }
                val isPort = afterColon.isNotEmpty() &&
                    afterColon.all(::isAsciiDigit) &&
                    afterColon.toIntOrNull()?.let { it in 0..65535 } == true
                if (validSchemeChars && !isPort) {
                    return trimmed
                }
            }
        }

        val scheme = classifyDirectAuthorityScheme(prefix)
        if (scheme != null) {
            return "$scheme://$trimmed"
        }
    }

    return "$DEFAULT_OMNIBOX_SEARCH_PREFIX${percentEncodeQueryComponent(trimmed)}"
}

/**
 * Returns `true` when [url] declares an explicit URI scheme outside the allowed browsing set
 * (`http`, `https`, `about`), matching fail-closed `NavigationPolicy` behavior for schemes like
 * `javascript:`, `data:`, `file:`, and `vbscript:`.
 */
internal fun isBlockedOmniboxScheme(url: String): Boolean {
    val trimmed = url.trim()
    val colonIdx = trimmed.indexOf(':')
    if (colonIdx <= 0) return false
    val scheme = trimmed.substring(0, colonIdx)
    if (scheme.any { it.isWhitespace() }) return false
    return scheme.lowercase() !in ALLOWED_OMNIBOX_SCHEMES
}
