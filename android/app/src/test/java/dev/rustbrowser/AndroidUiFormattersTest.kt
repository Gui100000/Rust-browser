package dev.rustbrowser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidUiFormattersTest {

    @Test
    fun allFfiStatusCodesMapToPlainLanguageWithoutJargon() {
        val knownCodes = listOf(
            FFI_STATUS_OK,
            FFI_STATUS_ERR_NULL_POINTER,
            FFI_STATUS_ERR_INVALID_ARGUMENT,
            FFI_STATUS_ERR_INVALID_UTF8,
            FFI_STATUS_ERR_NAVIGATION_BLOCKED,
            FFI_STATUS_ERR_TAB_NOT_FOUND,
            FFI_STATUS_ERR_SERIALIZATION,
            FFI_STATUS_ERR_INTERNAL,
            FFI_STATUS_ERR_NAVIGATION_FAILED,
            FFI_STATUS_ERR_PANIC,
            FFI_STATUS_ERR_POLICY_DENIED,
            FFI_STATUS_ERR_FEATURE_DISABLED,
            999
        )
        val forbiddenTokens = listOf(
            "FFI",
            "ERR_",
            "NULL_POINTER",
            "INVALID_ARGUMENT",
            "UTF8",
            "SERIALIZATION",
            "PANIC",
            "999"
        )

        for (code in knownCodes) {
            val message = formatFfiStatusMessage(code)
            assertTrue("Message for code $code must not be blank", message.isNotBlank())
            for (token in forbiddenTokens) {
                assertFalse(
                    "Message '$message' for code $code must not expose developer token '$token'",
                    message.contains(token, ignoreCase = true)
                )
            }
        }

        assertEquals(
            "This address was blocked for your safety.",
            formatFfiStatusMessage(FFI_STATUS_ERR_NAVIGATION_BLOCKED)
        )
        assertEquals(
            "Unable to load page. Check your connection or select Reload.",
            formatFfiStatusMessage(FFI_STATUS_ERR_NAVIGATION_FAILED)
        )
        assertEquals(
            "That tab is no longer open.",
            formatFfiStatusMessage(FFI_STATUS_ERR_TAB_NOT_FOUND)
        )
    }

    @Test
    fun openTabErrorMessageUsesPlainLanguage() {
        val blocked = formatOpenTabErrorMessage(FFI_STATUS_ERR_NAVIGATION_BLOCKED)
        assertTrue(blocked.startsWith("Unable to open a new tab."))
        assertTrue(blocked.contains("blocked for your safety"))
        assertFalse(blocked.contains("ERR_"))
        assertFalse(blocked.contains("FFI"))
    }

    @Test
    fun emergencyStopBannerIsNonErrorOnOkAndErrorOnFailure() {
        val okBanner = formatEmergencyStopBanner(FFI_STATUS_OK)
        assertFalse(okBanner.isError)
        assertTrue(okBanner.message.isNotBlank())
        assertFalse(okBanner.message.contains("OK"))
        assertFalse(okBanner.message.contains("FFI"))

        val failureCodes = listOf(
            FFI_STATUS_ERR_NULL_POINTER,
            FFI_STATUS_ERR_INTERNAL,
            FFI_STATUS_ERR_PANIC,
            42
        )
        for (code in failureCodes) {
            val failBanner = formatEmergencyStopBanner(code)
            assertTrue("Failure code $code should style banner as error", failBanner.isError)
            assertTrue(failBanner.message.contains("try again", ignoreCase = true))
            assertFalse(failBanner.message.contains("ERR_"))
            assertFalse(failBanner.message.contains("FFI"))
            assertFalse(failBanner.message.contains(code.toString()))
        }
    }

    @Test
    fun tabSwitcherLabelPrefersTitleThenUrlThenUntitledWithCurrentMarker() {
        assertEquals(
            "Example Domain",
            formatTabSwitcherLabel(
                title = "Example Domain",
                url = "https://example.com",
                isActive = false
            )
        )
        assertEquals(
            "Example Domain (Current)",
            formatTabSwitcherLabel(
                title = "  Example Domain  ",
                url = "https://example.com",
                isActive = true
            )
        )
        assertEquals(
            "https://example.com/docs",
            formatTabSwitcherLabel(
                title = "",
                url = "https://example.com/docs",
                isActive = false
            )
        )
        assertEquals(
            "https://example.com/docs (Current)",
            formatTabSwitcherLabel(
                title = "   ",
                url = "https://example.com/docs",
                isActive = true
            )
        )
        assertEquals(
            "https://example.com",
            formatTabSwitcherLabel(
                title = "about:blank",
                url = "https://example.com",
                isActive = false
            )
        )
        assertEquals(
            "Untitled tab",
            formatTabSwitcherLabel(
                title = "",
                url = "about:blank",
                isActive = false
            )
        )
        assertEquals(
            "Untitled tab (Current)",
            formatTabSwitcherLabel(
                title = null,
                url = "ABOUT:BLANK",
                isActive = true
            )
        )
        assertEquals(
            "Untitled tab",
            formatTabSwitcherLabel(
                title = "",
                url = "",
                isActive = false
            )
        )
        val activeLabel = formatTabSwitcherLabel("Rust Docs", "https://doc.rust-lang.org", isActive = true)
        assertFalse(activeLabel.startsWith("* #"))
    }

    @Test
    fun bottomBarTargetsMeet48dpMinimumOn320dpAnd360dpDisplays() {
        val narrow = computeBottomBarButtonWidthsDp(screenWidthDp = 320f)
        assertEquals(48f, narrow.backDp, 0.01f)
        assertEquals(48f, narrow.forwardDp, 0.01f)
        assertEquals(196f / 3f, narrow.tabsDp, 0.01f)
        assertEquals(196f / 3f, narrow.newTabDp, 0.01f)
        assertEquals(196f / 3f, narrow.stopAiDp, 0.01f)
        assertTrue(
            "Every bottom-bar button on 320dp screen must be >= 48dp, got min=${narrow.minWidthDp()}",
            narrow.minWidthDp() >= 48f
        )

        val standard = computeBottomBarButtonWidthsDp(screenWidthDp = 360f)
        assertEquals(48f, standard.backDp, 0.01f)
        assertEquals(48f, standard.forwardDp, 0.01f)
        assertEquals(236f / 3f, standard.tabsDp, 0.01f)
        assertEquals(236f / 3f, standard.newTabDp, 0.01f)
        assertEquals(236f / 3f, standard.stopAiDp, 0.01f)
        assertTrue(
            "Every bottom-bar button on 360dp screen must be >= 48dp, got min=${standard.minWidthDp()}",
            standard.minWidthDp() >= 48f
        )
    }

    @Test
    fun tabCounterLabelFormatsSingleMultiDigitAnd99PlusWithoutTruncation() {
        assertEquals("Tabs (0)", formatTabCounterLabel(-3L))
        assertEquals("Tabs (1)", formatTabCounterLabel(1L))
        assertEquals("Tabs (10)", formatTabCounterLabel(10L))
        assertEquals("Tabs (11)", formatTabCounterLabel(11L))
        assertEquals("Tabs (25)", formatTabCounterLabel(25L))
        assertEquals("Tabs (99)", formatTabCounterLabel(99L))
        assertEquals("Tabs (99+)", formatTabCounterLabel(100L))
        assertEquals("Tabs (99+)", formatTabCounterLabel(250L))

        assertEquals("Open tab switcher, 1 open tab", formatTabCounterContentDescription(1L))
        assertEquals("Open tab switcher, 25 open tabs", formatTabCounterContentDescription(25L))
    }

    @Test
    fun normalizeOmniboxUrlRoutesSearchQueriesAndPreservesDirectUrlsAndBlockedSchemes() {
        // Single-word and multi-word search queries route to RFC 3986 percent-encoded Google Search.
        assertEquals(
            "https://www.google.com/search?q=google",
            normalizeOmniboxUrl("google")
        )
        assertEquals(
            "https://www.google.com/search?q=wikipedia",
            normalizeOmniboxUrl("  wikipedia  ")
        )
        assertEquals(
            "https://www.google.com/search?q=rust%20browser%20android",
            normalizeOmniboxUrl("rust browser android")
        )
        assertEquals(
            "https://www.google.com/search?q=c%2B%2B%20%26%20rust%20100%25",
            normalizeOmniboxUrl("c++ & rust 100%")
        )
        // Malformed dots or numeric-only TLDs route to search rather than invalid bare hosts.
        assertEquals(
            "https://www.google.com/search?q=foo..bar",
            normalizeOmniboxUrl("foo..bar")
        )
        assertEquals(
            "https://www.google.com/search?q=version.1",
            normalizeOmniboxUrl("version.1")
        )

        // Direct URLs and explicit domain.tld / localhost / IP authorities.
        assertEquals("https://rust-lang.org/learn", normalizeOmniboxUrl("https://rust-lang.org/learn"))
        assertEquals("http://example.com/path", normalizeOmniboxUrl("http://example.com/path"))
        assertEquals("about:blank", normalizeOmniboxUrl("about:blank"))
        assertEquals("https://example.com", normalizeOmniboxUrl("example.com"))
        assertEquals("https://sub.example.org:8443/api?q=1", normalizeOmniboxUrl("sub.example.org:8443/api?q=1"))
        assertEquals("http://localhost:8080/health", normalizeOmniboxUrl("localhost:8080/health"))
        assertEquals("http://127.0.0.1/status", normalizeOmniboxUrl("127.0.0.1/status"))
        assertEquals("http://[::1]:8080", normalizeOmniboxUrl("[::1]:8080"))

        // Fail-closed blocked schemes are preserved verbatim (never rewritten to Google search).
        val blockedInputs = listOf(
            "javascript:alert(1)",
            "javascript: alert(1)",
            "data:text/html,<h1>x</h1>",
            "file:///etc/passwd",
            "vbscript:msgbox(1)"
        )
        for (blocked in blockedInputs) {
            assertEquals(blocked, normalizeOmniboxUrl(blocked))
            assertTrue("Expected $blocked to be classified as blocked scheme", isBlockedOmniboxScheme(blocked))
        }

        // Allowed schemes are not classified as blocked.
        assertFalse(isBlockedOmniboxScheme("https://www.google.com/search?q=rust"))
        assertFalse(isBlockedOmniboxScheme("http://localhost:8080"))
        assertFalse(isBlockedOmniboxScheme("about:blank"))

        // Empty and control-character inputs stay verbatim for fail-closed validation.
        assertEquals("", normalizeOmniboxUrl("   "))
        assertEquals("foo\nbar", normalizeOmniboxUrl("foo\nbar"))
    }

    @Test
    fun offlineTlsNoticeAndAgentModeFormattersUsePlainLanguage() {
        assertEquals(
            null,
            formatOfflineTlsNotice(
                tlsStatus = FFI_STATUS_OK,
                liveTlsActive = true
            )
        )

        val deniedNotice = formatOfflineTlsNotice(
            tlsStatus = FFI_STATUS_ERR_POLICY_DENIED,
            liveTlsActive = false
        )
        assertTrue(deniedNotice != null && deniedNotice.contains("Offline mode", ignoreCase = true))
        assertTrue(deniedNotice != null && deniedNotice.contains("TLS policy", ignoreCase = true))
        assertFalse(deniedNotice!!.contains("FFI"))
        assertFalse(deniedNotice.contains("ERR_"))

        val featureDisabledNotice = formatOfflineTlsNotice(
            tlsStatus = FFI_STATUS_ERR_FEATURE_DISABLED,
            liveTlsActive = false
        )
        assertTrue(featureDisabledNotice != null && featureDisabledNotice.contains("Offline mode", ignoreCase = true))
        assertFalse(featureDisabledNotice!!.contains("FFI"))

        assertEquals(
            "AI Agent • Headless • Live TLS",
            formatAgentModeStatus(
                executionMode = "headless",
                liveTlsActive = true
            )
        )
        assertEquals(
            "AI Agent • GUI • Offline",
            formatAgentModeStatus(
                executionMode = "gui",
                liveTlsActive = false
            )
        )

        assertEquals(
            "Semantic tree: 12 elements (5 interactive)",
            formatAgentSemanticSummary(
                totalNodes = 12,
                interactiveNodes = 5
            )
        )
        assertEquals(
            "Semantic tree: ready (0 elements)",
            formatAgentSemanticSummary(
                totalNodes = 0,
                interactiveNodes = 0
            )
        )
    }
}
