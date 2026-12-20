package dev.rustbrowser

import android.text.SpannableString
import android.text.Spanned
import android.text.style.LocaleSpan
import android.view.View
import org.json.JSONObject
import java.util.IllformedLocaleException
import java.util.Locale
import kotlin.math.floor

/**
 * Pure-Android framework helpers for fail-closed parsing and TalkBack projection of PR #457
 * viewport ARIA metadata (`description`, `checked_mixed`, `pressed`, `pressed_mixed`, `required`,
 * `invalid`, `current`, `level`, `live`, `lang`, and `viewport_subtree.lang`).
 *
 * Mirrors desktop `ViewportAccessibilityNode` token validation rules in
 * `crates/browser-ui/src/accessibility/viewport.rs` and preserves `minSdk = 26` / `targetSdk = 35`
 * compatibility using only Android framework APIs.
 */
internal object ViewportAriaMetadata {

    /**
     * Extracts a trimmed non-blank [String] from [obj] at [key], returning `null` if missing,
     * `JSONObject.NULL`, blank, or a non-string JSON type.
     */
    internal fun optTrimmedNonBlankString(obj: JSONObject, key: String): String? {
        val raw = obj.opt(key)
        return if (raw is String) raw.trim().takeIf { it.isNotEmpty() } else null
    }

    /**
     * Extracts a strict nullable [Boolean] from [obj] at [key], returning `null` if missing,
     * `JSONObject.NULL`, or a non-boolean JSON type.
     */
    internal fun optStrictNullableBoolean(obj: JSONObject, key: String): Boolean? =
        when (val raw = obj.opt(key)) {
            is Boolean -> raw
            else -> null
        }

    /**
     * Extracts a strict [Boolean] from [obj] at [key], defaulting to `false` if missing,
     * `JSONObject.NULL`, or a non-boolean JSON type.
     */
    internal fun optStrictBoolean(obj: JSONObject, key: String): Boolean =
        when (val raw = obj.opt(key)) {
            is Boolean -> raw
            else -> false
        }

    /**
     * Extracts a strictly positive integer (`>= 1`) from [obj] at [key], returning `null` for
     * missing, zero, negative, fractional, non-finite, out-of-range, or non-numeric values.
     */
    internal fun optPositiveInt(obj: JSONObject, key: String): Int? =
        when (val raw = obj.opt(key)) {
            is Int -> raw.takeIf { it > 0 }
            is Long -> raw.takeIf { it in 1L..Int.MAX_VALUE.toLong() }?.toInt()
            is Number -> {
                val d = raw.toDouble()
                if (d.isFinite() && d >= 1.0 && d <= Int.MAX_VALUE.toDouble() && d == floor(d)) {
                    d.toInt()
                } else {
                    null
                }
            }
            else -> null
        }

    /**
     * Normalizes an `aria-invalid` token, accepting only `"true"`, `"grammar"`, or `"spelling"`
     * (case-insensitive) and returning `null` for `"false"`, blank, or unrecognized values.
     */
    internal fun normalizeInvalidToken(raw: String?): String? {
        val token = raw?.trim()?.lowercase(Locale.ROOT) ?: return null
        return when (token) {
            "true", "grammar", "spelling" -> token
            else -> null
        }
    }

    /**
     * Maps a validated `aria-invalid` token to a plain-language TalkBack error message, or `null`
     * when the node is not invalid.
     */
    internal fun mapInvalidErrorMessage(invalid: String?): String? =
        when (normalizeInvalidToken(invalid)) {
            "true" -> "Invalid input"
            "grammar" -> "Grammar error"
            "spelling" -> "Spelling error"
            else -> null
        }

    /**
     * Normalizes an `aria-current` token, accepting only `"page"`, `"step"`, `"location"`,
     * `"date"`, `"time"`, or `"true"` (case-insensitive) and ignoring `"false"` or unknown values.
     */
    internal fun normalizeCurrentToken(raw: String?): String? {
        val token = raw?.trim()?.lowercase(Locale.ROOT) ?: return null
        return when (token) {
            "page", "step", "location", "date", "time", "true" -> token
            else -> null
        }
    }

    /**
     * Formats a validated `aria-current` token into a concise plain-language TalkBack state cue.
     */
    internal fun formatCurrentStateCue(current: String?): String? =
        when (normalizeCurrentToken(current)) {
            "page" -> "current page"
            "step" -> "current step"
            "location" -> "current location"
            "date" -> "current date"
            "time" -> "current time"
            "true" -> "current"
            else -> null
        }

    /**
     * Normalizes an `aria-live` token, accepting only `"polite"` or `"assertive"`
     * (case-insensitive) and returning `null` for `"off"`, blank, or unknown values.
     */
    internal fun normalizeLiveToken(raw: String?): String? {
        val token = raw?.trim()?.lowercase(Locale.ROOT) ?: return null
        return when (token) {
            "polite", "assertive" -> token
            else -> null
        }
    }

    /**
     * Maps an `aria-live` token to the corresponding Android [View] accessibility live-region
     * mode constant, defaulting to [View.ACCESSIBILITY_LIVE_REGION_NONE].
     */
    internal fun mapLiveRegionMode(live: String?): Int =
        when (normalizeLiveToken(live)) {
            "polite" -> View.ACCESSIBILITY_LIVE_REGION_POLITE
            "assertive" -> View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE
            else -> View.ACCESSIBILITY_LIVE_REGION_NONE
        }

    /**
     * Strictly validates a BCP 47 language tag via [Locale.Builder.setLanguageTag], rejecting
     * blank, undetermined (`"und"`), or ill-formed tags.
     */
    internal fun parseValidBcp47Locale(rawTag: String?): Locale? {
        val trimmed = rawTag?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val locale = try {
            Locale.Builder().setLanguageTag(trimmed).build()
        } catch (_: IllformedLocaleException) {
            return null
        }
        if (locale.language.isEmpty() || locale.language.equals("und", ignoreCase = true)) {
            return null
        }
        return locale
    }

    /**
     * Returns the canonical BCP 47 language tag string for [rawTag], or `null` if invalid.
     */
    internal fun normalizeBcp47Tag(rawTag: String?): String? =
        parseValidBcp47Locale(rawTag)?.toLanguageTag()

    /**
     * Resolves the effective [Locale] from a node's own `lang` with fallback to `subtreeLang`.
     */
    internal fun resolveEffectiveLocale(nodeLang: String?, subtreeLang: String?): Locale? =
        parseValidBcp47Locale(nodeLang) ?: parseValidBcp47Locale(subtreeLang)

    /**
     * Wraps non-empty [text] in a [SpannableString] with a [LocaleSpan] when [locale] is non-null.
     */
    internal fun wrapWithLocaleSpan(text: CharSequence, locale: Locale?): CharSequence {
        if (locale == null || text.isEmpty()) {
            return text
        }
        return SpannableString(text).apply {
            setSpan(LocaleSpan(locale), 0, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
    }

    /**
     * Builds the plain-language TalkBack state summary covering disabled, tri-state checked,
     * toggle pressed, required, expanded/collapsed, selected, `aria-current`, and heading level.
     */
    internal fun buildStateSummary(node: AccessibleViewportView.VirtualA11yNode): String {
        val parts = mutableListOf<String>()
        if (node.disabled) parts.add("disabled")
        when {
            node.checkedMixed -> parts.add("partially checked")
            node.checked == true -> parts.add("checked")
            node.checked == false -> parts.add("unchecked")
        }
        when {
            node.pressedMixed -> parts.add("partially pressed")
            node.pressed == true -> parts.add("pressed")
            node.pressed == false -> parts.add("not pressed")
        }
        if (node.required) parts.add("required")
        if (node.expanded == true) parts.add("expanded")
        if (node.expanded == false) parts.add("collapsed")
        if (node.selected == true) parts.add("selected")
        formatCurrentStateCue(node.current)?.let { parts.add(it) }
        if (node.heading && node.level != null && node.level > 0) {
            parts.add("heading level ${node.level}")
        }
        return parts.joinToString(", ")
    }
}
