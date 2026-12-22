package dev.rustbrowser

import android.content.Intent
import android.net.Uri
import java.net.URI
import java.net.URISyntaxException

/**
 * Fail-closed Kotlin boundary validator for external Android [Intent.ACTION_VIEW] URLs.
 *
 * Only `http` and `https` hierarchical URIs with a non-empty host are accepted.
 * Unsupported or dangerous schemes (`file://`, `javascript:`, `content:`, `intent:`, `data:`,
 * `about:`, etc.), blank strings, control characters, and malformed URIs are rejected before
 * reaching the native FFI bridge.
 */
internal object ExternalIntentUrlValidator {

    /**
     * Extracts and validates an external URL from [intent] if and only if its action is
     * [Intent.ACTION_VIEW] and its data URI passes [validateExternalUrl].
     */
    fun extractValidExternalUrl(intent: Intent?): String? {
        if (intent == null || intent.action != Intent.ACTION_VIEW) {
            return null
        }
        if (intent.data == null) {
            return null
        }
        return validateExternalUrl(intent.dataString)
    }

    /**
     * Validates a raw external URI string fail-closed.
     *
     * Returns the trimmed URL string if it is a well-formed `http` or `https` URI with a
     * non-empty host, or `null` otherwise.
     */
    fun validateExternalUrl(rawUrl: String?): String? {
        val trimmed = rawUrl?.trim()
        if (trimmed.isNullOrEmpty()) {
            return null
        }
        if (trimmed.any { it.isISOControl() }) {
            return null
        }

        val androidUri = try {
            Uri.parse(trimmed)
        } catch (_: Exception) {
            return null
        }
        if (!isAllowedHttpScheme(androidUri.scheme)) {
            return null
        }
        val androidHost = androidUri.host?.trim()
        if (androidHost.isNullOrEmpty() || androidHost.any { it.isWhitespace() }) {
            return null
        }

        val javaUri = try {
            URI(trimmed)
        } catch (_: URISyntaxException) {
            return null
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (javaUri.isOpaque || !isAllowedHttpScheme(javaUri.scheme)) {
            return null
        }
        val javaHost = javaUri.host?.trim()
        if (javaHost.isNullOrEmpty() || javaHost.any { it.isWhitespace() }) {
            return null
        }

        return trimmed
    }

    private fun isAllowedHttpScheme(scheme: String?): Boolean {
        return scheme != null &&
            (scheme.equals("http", ignoreCase = true) || scheme.equals("https", ignoreCase = true))
    }
}
