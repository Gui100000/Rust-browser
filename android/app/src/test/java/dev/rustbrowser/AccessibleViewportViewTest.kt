package dev.rustbrowser

import android.content.Context
import android.os.Bundle
import android.os.Looper
import android.text.Spanned
import android.text.style.LocaleSpan
import android.view.View
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityNodeProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.concurrent.Executors

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AccessibleViewportViewTest {

    @Test
    fun acceptsValidFrameDimensionsAndBuffer() {
        assertEquals(16, AccessibleViewportView.validatedRgbaByteCount(2, 2, 16))
        // Oversized buffer (>= expectedBytes) is accepted and sliced to expectedBytes.
        assertEquals(16, AccessibleViewportView.validatedRgbaByteCount(2, 2, 32))
    }

    @Test
    fun rejectsNonPositiveDimensionsOrNegativeBufferSize() {
        assertNull(AccessibleViewportView.validatedRgbaByteCount(0, 10, 400))
        assertNull(AccessibleViewportView.validatedRgbaByteCount(10, 0, 400))
        assertNull(AccessibleViewportView.validatedRgbaByteCount(-4, 4, 64))
        assertNull(AccessibleViewportView.validatedRgbaByteCount(4, -4, 64))
        assertNull(AccessibleViewportView.validatedRgbaByteCount(4, 4, -1))
    }

    @Test
    fun rejectsShortBuffer() {
        assertNull(AccessibleViewportView.validatedRgbaByteCount(4, 4, 63))
        assertNull(AccessibleViewportView.validatedRgbaByteCount(1, 1, 3))
    }

    @Test
    fun rejects32BitSignedIntOverflowDimensions() {
        // In 32-bit signed Int arithmetic:
        // 65536 * 65536 * 4 wraps to 0 (would bypass rgbaBytes.size < expectedBytes).
        assertNull(AccessibleViewportView.validatedRgbaByteCount(65536, 65536, 16))
        // 32768 * 32768 * 4 = 4_294_967_296L (wraps to 0 in 32-bit Int).
        assertNull(AccessibleViewportView.validatedRgbaByteCount(32768, 32768, 16))
        // 46341 * 46341 * 4 wraps to a negative 32-bit Int.
        assertNull(AccessibleViewportView.validatedRgbaByteCount(46341, 46341, 16))
        // 16384 * 32768 * 4 = 2_147_483_648L = Int.MAX_VALUE + 1L (wraps to Int.MIN_VALUE).
        assertNull(AccessibleViewportView.validatedRgbaByteCount(16384, 32768, Int.MAX_VALUE))
    }

    @Test
    fun rejects64BitSignedLongOverflowDimensions() {
        // Int.MAX_VALUE.toLong() * Int.MAX_VALUE.toLong() * 4L overflows signed Long to negative.
        assertNull(
            AccessibleViewportView.validatedRgbaByteCount(
                Int.MAX_VALUE,
                Int.MAX_VALUE,
                Int.MAX_VALUE
            )
        )
    }

    @Test
    fun acceptsLargestByteCountWithinIntMaxValue() {
        // 536_870_911 * 1 * 4 = 2_147_483_644 <= Int.MAX_VALUE (2_147_483_647)
        assertEquals(
            2_147_483_644,
            AccessibleViewportView.validatedRgbaByteCount(536_870_911, 1, 2_147_483_644)
        )
        // 536_870_912 * 1 * 4 = 2_147_483_648 > Int.MAX_VALUE
        assertNull(
            AccessibleViewportView.validatedRgbaByteCount(536_870_912, 1, Int.MAX_VALUE)
        )
    }

    @Test
    fun prefersViewportBoundsOverWindowBoundsAndAddsScreenOffsetOnce() {
        val viewportBounds = floatArrayOf(10f, 20f, 100f, 44f)
        val windowBounds = floatArrayOf(10f, 96f, 100f, 44f)
        val selected = AccessibleViewportView.selectPreferredBounds(viewportBounds, windowBounds)
        assertEquals(20f, selected!![1], 0.001f)

        // View sits at screen (0, 180) with density 2.0: screen top must be 180 + 20 * 2 = 220
        // (no double chrome offset from window_bounds).
        val screenPx = AccessibleViewportView.computeScreenBoundsPx(
            screenX = 0,
            screenY = 180,
            density = 2.0f,
            x = selected[0],
            y = selected[1],
            width = selected[2],
            height = selected[3]
        )
        assertEquals(20, screenPx[0])
        assertEquals(220, screenPx[1])
        assertEquals(220, screenPx[2])
        assertEquals(308, screenPx[3])
    }

    @Test
    fun computesScrollCapabilitiesAndPageStep() {
        val nonScrollable = AccessibleViewportView.computeScrollCapabilities(0f, 0f, 0f, 0f)
        assertEquals(false, nonScrollable.isScrollable)
        assertEquals(false, nonScrollable.canScrollForward)
        assertEquals(false, nonScrollable.canScrollBackward)

        val atTop = AccessibleViewportView.computeScrollCapabilities(0f, 0f, 0f, 600f)
        assertEquals(true, atTop.isScrollable)
        assertEquals(true, atTop.canScrollForward)
        assertEquals(false, atTop.canScrollBackward)

        val midPage = AccessibleViewportView.computeScrollCapabilities(0f, 250f, 0f, 600f)
        assertEquals(true, midPage.isScrollable)
        assertEquals(true, midPage.canScrollForward)
        assertEquals(true, midPage.canScrollBackward)

        val atBottom = AccessibleViewportView.computeScrollCapabilities(0f, 600f, 0f, 600f)
        assertEquals(true, atBottom.isScrollable)
        assertEquals(false, atBottom.canScrollForward)
        assertEquals(true, atBottom.canScrollBackward)

        assertEquals(320f, AccessibleViewportView.computePageStepDp(800, 2.0f), 0.01f)
        assertEquals(160f, AccessibleViewportView.computePageStepDp(100, 2.0f), 0.01f)
    }

    @Test
    fun computes2DScrollDeltasAndRejectsNonFiniteInputs() {
        val deltas = AccessibleViewportView.computeScrollDeltasDp(24f, -36f, 2.0f)
        assertEquals(12f, deltas!!.first, 0.001f)
        assertEquals(-18f, deltas.second, 0.001f)

        // Horizontal-only pan is preserved (not dropped to deltaX = 0).
        val horizOnly = AccessibleViewportView.computeScrollDeltasDp(40f, 0f, 2.0f)
        assertEquals(20f, horizOnly!!.first, 0.001f)
        assertEquals(0f, horizOnly.second, 0.001f)

        assertNull(AccessibleViewportView.computeScrollDeltasDp(0f, 0f, 2.0f))
        assertNull(AccessibleViewportView.computeScrollDeltasDp(Float.NaN, 10f, 2.0f))
        assertNull(AccessibleViewportView.computeScrollDeltasDp(10f, Float.POSITIVE_INFINITY, 2.0f))
    }

    @Test
    fun computes2DFlingVelocitiesWithThresholdAndClamping() {
        // Swiping finger up (negative vy) and left (negative vx) produces positive scroll velocity.
        val fling = AccessibleViewportView.computeFlingVelocityPx(
            velocityXPx = -600f,
            velocityYPx = -1200f,
            minVelocityPx = 100,
            maxVelocityPx = 4000
        )
        assertEquals(600, fling!!.first)
        assertEquals(1200, fling.second)

        // Below threshold velocities are ignored.
        assertNull(
            AccessibleViewportView.computeFlingVelocityPx(
                velocityXPx = 50f,
                velocityYPx = -80f,
                minVelocityPx = 100,
                maxVelocityPx = 4000
            )
        )

        // Extreme velocities are clamped to maxVelocityPx.
        val clamped = AccessibleViewportView.computeFlingVelocityPx(
            velocityXPx = 99999f,
            velocityYPx = -99999f,
            minVelocityPx = 100,
            maxVelocityPx = 3000
        )
        assertEquals(-3000, clamped!!.first)
        assertEquals(3000, clamped.second)

        assertNull(
            AccessibleViewportView.computeFlingVelocityPx(
                Float.NaN,
                500f,
                100,
                3000
            )
        )
    }

    @Test
    fun clampsPinchZoomAndSuppressesTapsDuringMultiTouchOrDrag() {
        assertEquals(0.5f, AccessibleViewportView.clampViewportZoom(0.1f), 0.001f)
        assertEquals(4.0f, AccessibleViewportView.clampViewportZoom(9.5f), 0.001f)
        assertEquals(1.0f, AccessibleViewportView.clampViewportZoom(Float.NaN), 0.001f)
        assertEquals(1.0f, AccessibleViewportView.clampViewportZoom(0f), 0.001f)
        assertEquals(1.0f, AccessibleViewportView.clampViewportZoom(-2f), 0.001f)

        assertEquals(2.0f, AccessibleViewportView.computePinchZoomStep(1.0f, 2.0f)!!, 0.001f)
        assertEquals(4.0f, AccessibleViewportView.computePinchZoomStep(3.0f, 2.0f)!!, 0.001f)
        assertEquals(0.5f, AccessibleViewportView.computePinchZoomStep(0.8f, 0.25f)!!, 0.001f)
        assertNull(AccessibleViewportView.computePinchZoomStep(1.0f, Float.NaN))
        assertNull(AccessibleViewportView.computePinchZoomStep(1.0f, 0f))

        // Taps are allowed only when not dragging, not scaling, and not multi-touch suppressed.
        assertEquals(
            true,
            AccessibleViewportView.shouldDispatchTap(
                isDraggingScroll = false,
                isScaling = false,
                suppressTapUntilUp = false
            )
        )
        assertEquals(
            false,
            AccessibleViewportView.shouldDispatchTap(
                isDraggingScroll = true,
                isScaling = false,
                suppressTapUntilUp = false
            )
        )
        assertEquals(
            false,
            AccessibleViewportView.shouldDispatchTap(
                isDraggingScroll = false,
                isScaling = true,
                suppressTapUntilUp = false
            )
        )
        assertEquals(
            false,
            AccessibleViewportView.shouldDispatchTap(
                isDraggingScroll = false,
                isScaling = false,
                suppressTapUntilUp = true
            )
        )
    }

    @Test
    fun snapshotGraphBuilderPreservesPreOrderInsertionAndDescendantHitTestPrecedence() {
        val builder = AccessibleViewportView.Companion.SnapshotGraphBuilder()
        val rawNodes = linkedMapOf(
            1L to AccessibleViewportView.Companion.RawViewportNode(
                role = "main",
                name = "Main content",
                logicalBounds = AccessibleViewportView.LogicalBounds(0f, 0f, 400f, 600f),
                children = listOf(2L)
            ),
            2L to AccessibleViewportView.Companion.RawViewportNode(
                role = "form",
                name = "Login form",
                logicalBounds = AccessibleViewportView.LogicalBounds(10f, 20f, 380f, 200f),
                children = listOf(3L, 4L)
            ),
            3L to AccessibleViewportView.Companion.RawViewportNode(
                role = "text_input",
                name = "Email",
                logicalBounds = AccessibleViewportView.LogicalBounds(20f, 40f, 260f, 48f),
                children = emptyList()
            ),
            4L to AccessibleViewportView.Companion.RawViewportNode(
                role = "button",
                name = "Sign in",
                logicalBounds = AccessibleViewportView.LogicalBounds(20f, 100f, 160f, 48f),
                children = emptyList()
            )
        )
        builder.projectViewportNodes(rawNodes, listOf(1L))
        val snapshot = builder.finish()

        // LinkedHashMap iteration order must be strictly pre-order: parent before descendants.
        val insertionOrderRoles = snapshot.virtualNodes.values.map { it.role }
        assertEquals(listOf("main", "form", "text_input", "button"), insertionOrderRoles)

        val mainNode = snapshot.virtualNodes.values.first { it.role == "main" }
        val formNode = snapshot.virtualNodes.values.first { it.role == "form" }
        val inputNode = snapshot.virtualNodes.values.first { it.role == "text_input" }
        val buttonNode = snapshot.virtualNodes.values.first { it.role == "button" }

        assertEquals(listOf(formNode.virtualId), mainNode.childVirtualIds)
        assertEquals(listOf(inputNode.virtualId, buttonNode.virtualId), formNode.childVirtualIds)

        // Touch inside <button> (which also lies inside <form> and <main>) must hit <button>.
        val hitButton = AccessibleViewportView.hitTestVirtualNodes(
            virtualNodes = snapshot.virtualNodes,
            screenX = 100, // density 2.0 -> 50dp (inside x=[20..180])
            screenY = 240, // density 2.0 -> 120dp (inside y=[100..148])
            viewScreenX = 0,
            viewScreenY = 0,
            viewWidth = 800,
            paddingLeft = 0,
            paddingTop = 0,
            paddingRight = 0,
            density = 2.0f
        )
        assertEquals(buttonNode.virtualId, hitButton)

        // Touch inside <text_input> must hit <text_input>, not <form> or <main>.
        val hitInput = AccessibleViewportView.hitTestVirtualNodes(
            virtualNodes = snapshot.virtualNodes,
            screenX = 100, // 50dp
            screenY = 120, // 60dp (inside y=[40..88])
            viewScreenX = 0,
            viewScreenY = 0,
            viewWidth = 800,
            paddingLeft = 0,
            paddingTop = 0,
            paddingRight = 0,
            density = 2.0f
        )
        assertEquals(inputNode.virtualId, hitInput)

        // Touch inside <main> but outside <form> hits <main>.
        val hitMain = AccessibleViewportView.hitTestVirtualNodes(
            virtualNodes = snapshot.virtualNodes,
            screenX = 100, // 50dp
            screenY = 700, // 350dp (outside form y=[20..220], inside main y=[0..600])
            viewScreenX = 0,
            viewScreenY = 0,
            viewWidth = 800,
            paddingLeft = 0,
            paddingTop = 0,
            paddingRight = 0,
            density = 2.0f
        )
        assertEquals(mainNode.virtualId, hitMain)
    }

    @Test
    fun snapshotGraphBuilderPreservesPreOrderForSafetyPromptAndTabTree() {
        val safetyBuilder = AccessibleViewportView.Companion.SnapshotGraphBuilder()
        safetyBuilder.projectSafetyPrompt(
            AccessibleViewportView.Companion.RawSafetyPrompt(
                title = "Confirm action",
                description = "Allow form submit?",
                actionLabels = listOf("Allow", "Deny")
            )
        )
        val safetySnapshot = safetyBuilder.finish()
        assertEquals(
            listOf("alert_dialog", "button", "button"),
            safetySnapshot.virtualNodes.values.map { it.role }
        )
        val dialog = safetySnapshot.virtualNodes.values.first()
        assertEquals(2, dialog.childVirtualIds.size)

        val tabBuilder = AccessibleViewportView.Companion.SnapshotGraphBuilder()
        tabBuilder.projectTabTree(
            accessibleName = "Open tabs",
            tabItems = listOf(
                AccessibleViewportView.Companion.RawTabItem(
                    tabId = 1L,
                    accessibleName = "Tab 1",
                    url = "https://example.com",
                    active = true
                ),
                AccessibleViewportView.Companion.RawTabItem(
                    tabId = 2L,
                    accessibleName = "Tab 2",
                    url = "https://rust-lang.org",
                    active = false
                )
            )
        )
        val tabSnapshot = tabBuilder.finish()
        assertEquals(
            listOf("tree", "tree_item", "tree_item"),
            tabSnapshot.virtualNodes.values.map { it.role }
        )
        val tree = tabSnapshot.virtualNodes.values.first()
        assertEquals(2, tree.childVirtualIds.size)
    }

    private fun createViewportView(): Pair<AccessibleViewportView, java.util.concurrent.ExecutorService> {
        val executor = Executors.newSingleThreadExecutor()
        val view = AccessibleViewportView(
            context = RuntimeEnvironment.getApplication(),
            bridge = FakeBrowserBridge(),
            ffiExecutor = executor,
            onActionDispatched = {}
        )
        return view to executor
    }

    private fun extractLocaleSpanTag(text: CharSequence?): String? {
        val spanned = text as? Spanned ?: return null
        val spans = spanned.getSpans(0, spanned.length, LocaleSpan::class.java)
        return spans.firstOrNull()?.locale?.toLanguageTag()
    }

    private fun findVirtualNodeByLabel(
        snapshot: AccessibleViewportView.ParsedA11ySnapshot,
        label: String
    ): AccessibleViewportView.VirtualA11yNode =
        snapshot.virtualNodes.values.first { it.label == label }

    @Test
    fun parsesAllTenPr457AriaFieldsAndSubtreeLangFromSnapshotJson() {
        val snapshotJson = """
            {
              "viewport_subtree": {
                "title": "Checkout Form",
                "lang": "en-US",
                "root_ids": [1, 2, 3, 4, 5],
                "nodes": {
                  "1": {
                    "role": "heading",
                    "name": "Payment Details",
                    "level": 2,
                    "lang": "fr-FR"
                  },
                  "2": {
                    "role": "check_box",
                    "name": "Select all items",
                    "checked": null,
                    "checked_mixed": true,
                    "description": "Applies to all cart lines"
                  },
                  "3": {
                    "role": "button",
                    "name": "Bold",
                    "pressed": true,
                    "pressed_mixed": false
                  },
                  "4": {
                    "role": "text_box",
                    "name": "Email",
                    "value": "bad@",
                    "description": "Enter a valid work email",
                    "required": true,
                    "invalid": "spelling"
                  },
                  "5": {
                    "role": "link",
                    "name": "Billing Step",
                    "current": "step",
                    "live": "polite"
                  }
                }
              }
            }
        """.trimIndent()

        val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
        assertEquals("Checkout Form", parsed.viewportTitle)
        assertEquals("en-US", parsed.viewportLang)
        assertEquals(5, parsed.virtualNodes.size)

        val heading = findVirtualNodeByLabel(parsed, "Payment Details")
        assertTrue(heading.heading)
        assertEquals(2, heading.level)
        assertEquals("fr-FR", heading.lang)

        val checkbox = findVirtualNodeByLabel(parsed, "Select all items")
        assertNull(checkbox.checked)
        assertTrue(checkbox.checkedMixed)
        assertEquals("Applies to all cart lines", checkbox.description)
        assertNull(checkbox.lang)

        val toggle = findVirtualNodeByLabel(parsed, "Bold")
        assertEquals(true, toggle.pressed)
        assertFalse(toggle.pressedMixed)

        val email = findVirtualNodeByLabel(parsed, "Email")
        assertEquals("bad@", email.value)
        assertEquals("Enter a valid work email", email.description)
        assertTrue(email.required)
        assertEquals("spelling", email.invalid)

        val link = findVirtualNodeByLabel(parsed, "Billing Step")
        assertEquals("step", link.current)
        assertEquals("polite", link.live)
    }

    @Test
    fun parsesAriaFieldsFailClosedAgainstNullBlankMalformedAndUnknownTokens() {
        val snapshotJson = """
            {
              "viewport_subtree": {
                "title": "Malformed Test",
                "lang": "not a valid tag!!!",
                "root_ids": [1, 2],
                "nodes": {
                  "1": {
                    "role": "text_box",
                    "name": "Field A",
                    "description": "   ",
                    "checked": "yes",
                    "checked_mixed": "true",
                    "pressed": 1,
                    "pressed_mixed": null,
                    "required": "true",
                    "invalid": "false",
                    "current": "false",
                    "level": 0,
                    "live": "off",
                    "lang": "und"
                  },
                  "2": {
                    "role": "heading",
                    "name": "Field B",
                    "description": 42,
                    "invalid": "totally_unknown",
                    "current": "unknown_token",
                    "level": -3,
                    "live": "screaming",
                    "lang": "en_US"
                  }
                }
              }
            }
        """.trimIndent()

        val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
        assertNull(parsed.viewportLang)

        val fieldA = findVirtualNodeByLabel(parsed, "Field A")
        assertNull(fieldA.description)
        assertNull(fieldA.checked)
        assertFalse(fieldA.checkedMixed)
        assertNull(fieldA.pressed)
        assertFalse(fieldA.pressedMixed)
        assertFalse(fieldA.required)
        assertNull(fieldA.invalid)
        assertNull(fieldA.current)
        assertNull(fieldA.level)
        assertNull(fieldA.live)
        assertNull(fieldA.lang)

        val fieldB = findVirtualNodeByLabel(parsed, "Field B")
        assertNull(fieldB.description)
        assertNull(fieldB.invalid)
        assertNull(fieldB.current)
        assertNull(fieldB.level)
        assertNull(fieldB.live)
        assertNull(fieldB.lang)
    }

    @Test
    @Config(sdk = [35])
    fun projectsTriStateCheckboxToggleButtonsInvalidLiveHintAndCurrentOnApi35() {
        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "Interactive Controls",
                    "lang": "en-US",
                    "root_ids": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
                    "nodes": {
                      "1": {
                        "role": "check_box",
                        "name": "Select all",
                        "checked": null,
                        "checked_mixed": true
                      },
                      "2": {
                        "role": "button",
                        "name": "Mute",
                        "pressed": true
                      },
                      "3": {
                        "role": "button",
                        "name": "Italic",
                        "pressed": false
                      },
                      "4": {
                        "role": "button",
                        "name": "Align",
                        "pressed": null,
                        "pressed_mixed": true
                      },
                      "5": {
                        "role": "text_box",
                        "name": "Email",
                        "value": "not-an-email",
                        "description": "Must include @ symbol",
                        "required": true,
                        "invalid": "true"
                      },
                      "6": {
                        "role": "text_box",
                        "name": "Bio",
                        "value": "teh fox",
                        "invalid": "spelling"
                      },
                      "7": {
                        "role": "text_box",
                        "name": "Summary",
                        "value": "Me is here",
                        "invalid": "grammar"
                      },
                      "8": {
                        "role": "text_box",
                        "name": "Valid Field",
                        "value": "ok",
                        "invalid": "false"
                      },
                      "9": {
                        "role": "status",
                        "name": "Saved",
                        "live": "polite"
                      },
                      "10": {
                        "role": "alert",
                        "name": "Connection lost",
                        "live": "assertive"
                      },
                      "11": {
                        "role": "heading",
                        "name": "Overview",
                        "level": 2,
                        "current": "page"
                      }
                    }
                  }
                }
            """.trimIndent()

            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com", "")
            val provider = view.accessibilityNodeProvider

            fun nodeInfoFor(label: String): AccessibilityNodeInfo {
                val vid = findVirtualNodeByLabel(parsed, label).virtualId
                return requireNotNull(provider.createAccessibilityNodeInfo(vid))
            }

            // Tri-state checkbox: checked_mixed = true, checked = null
            val mixedCheckbox = nodeInfoFor("Select all")
            assertTrue(mixedCheckbox.isCheckable)
            assertFalse(mixedCheckbox.isChecked)
            assertEquals("partially checked", mixedCheckbox.stateDescription?.toString())

            // Toggle buttons: pressed = true, false, mixed
            val pressedTrue = nodeInfoFor("Mute")
            assertTrue(pressedTrue.isCheckable)
            assertTrue(pressedTrue.isChecked)
            assertEquals("pressed", pressedTrue.stateDescription?.toString())

            val pressedFalse = nodeInfoFor("Italic")
            assertTrue(pressedFalse.isCheckable)
            assertFalse(pressedFalse.isChecked)
            assertEquals("not pressed", pressedFalse.stateDescription?.toString())

            val pressedMixed = nodeInfoFor("Align")
            assertTrue(pressedMixed.isCheckable)
            assertFalse(pressedMixed.isChecked)
            assertEquals("partially pressed", pressedMixed.stateDescription?.toString())

            // Invalid inputs + required + description -> hintText
            val invalidEmail = nodeInfoFor("Email")
            assertTrue(invalidEmail.isContentInvalid)
            assertEquals("Invalid input", invalidEmail.error?.toString())
            assertEquals("Must include @ symbol", invalidEmail.hintText?.toString())
            assertEquals("required", invalidEmail.stateDescription?.toString())

            val spellingBio = nodeInfoFor("Bio")
            assertTrue(spellingBio.isContentInvalid)
            assertEquals("Spelling error", spellingBio.error?.toString())

            val grammarSummary = nodeInfoFor("Summary")
            assertTrue(grammarSummary.isContentInvalid)
            assertEquals("Grammar error", grammarSummary.error?.toString())

            val validField = nodeInfoFor("Valid Field")
            assertFalse(validField.isContentInvalid)
            assertNull(validField.error)
            assertNull(validField.hintText)

            // Live regions
            val politeStatus = nodeInfoFor("Saved")
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_POLITE, politeStatus.liveRegion)

            val assertiveAlert = nodeInfoFor("Connection lost")
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE, assertiveAlert.liveRegion)
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_NONE, validField.liveRegion)

            // Heading level + aria-current on API 35: stateDescription set, contentDescription clean
            val heading = nodeInfoFor("Overview")
            assertTrue(heading.isHeading)
            assertEquals("current page, heading level 2", heading.stateDescription?.toString())
            assertEquals("Overview", heading.contentDescription?.toString())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [26])
    fun appendsStateSummaryToContentDescriptionAndProjectsHintAndLocaleOnApi26() {
        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "API 26 Form",
                    "lang": "de-DE",
                    "root_ids": [1, 2],
                    "nodes": {
                      "1": {
                        "role": "check_box",
                        "name": "AGB akzeptieren",
                        "checked": null,
                        "checked_mixed": true,
                        "required": true,
                        "description": "Pflichtfeld"
                      },
                      "2": {
                        "role": "heading",
                        "name": "Abschnitt",
                        "level": 3,
                        "current": "location"
                      }
                    }
                  }
                }
            """.trimIndent()

            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.de", "")
            val provider = view.accessibilityNodeProvider

            val cbInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "AGB akzeptieren").virtualId)
            )
            assertTrue(cbInfo.isCheckable)
            assertFalse(cbInfo.isChecked)
            assertEquals("Pflichtfeld", cbInfo.hintText?.toString())
            assertEquals(
                "AGB akzeptieren, partially checked, required",
                cbInfo.contentDescription?.toString()
            )
            assertEquals("de-DE", extractLocaleSpanTag(cbInfo.text))
            assertEquals("de-DE", extractLocaleSpanTag(cbInfo.contentDescription))

            val headingInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "Abschnitt").virtualId)
            )
            assertEquals(
                "Abschnitt, current location, heading level 3",
                headingInfo.contentDescription?.toString()
            )
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [29])
    fun appendsStateSummaryToContentDescriptionOnApi29() {
        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "API 29 Toggle",
                    "root_ids": [1],
                    "nodes": {
                      "1": {
                        "role": "button",
                        "name": "Notifications",
                        "pressed": true,
                        "current": "true"
                      }
                    }
                  }
                }
            """.trimIndent()

            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com", "")
            val provider = view.accessibilityNodeProvider
            val info = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "Notifications").virtualId)
            )
            assertTrue(info.isCheckable)
            assertTrue(info.isChecked)
            assertEquals("Notifications, pressed, current", info.contentDescription?.toString())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [30])
    fun setsStateDescriptionWithoutMutatingContentDescriptionOnApi30() {
        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "API 30 Nav",
                    "root_ids": [1, 2],
                    "nodes": {
                      "1": {
                        "role": "link",
                        "name": "Today",
                        "current": "date"
                      },
                      "2": {
                        "role": "link",
                        "name": "3 PM",
                        "current": "time"
                      }
                    }
                  }
                }
            """.trimIndent()

            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com", "")
            val provider = view.accessibilityNodeProvider

            val dateInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "Today").virtualId)
            )
            assertEquals("current date", dateInfo.stateDescription?.toString())
            assertEquals("Today", dateInfo.contentDescription?.toString())

            val timeInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "3 PM").virtualId)
            )
            assertEquals("current time", timeInfo.stateDescription?.toString())
            assertEquals("3 PM", timeInfo.contentDescription?.toString())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun attachesLocaleSpanFromNodeLangWithSubtreeFallbackAndOmitsWhenAbsent() {
        val (view, executor) = createViewportView()
        try {
            val multilingualSnapshot = """
                {
                  "viewport_subtree": {
                    "title": "Multilingual",
                    "lang": "en-US",
                    "root_ids": [1, 2, 3],
                    "nodes": {
                      "1": {
                        "role": "paragraph",
                        "name": "Bonjour le monde",
                        "lang": "fr-FR"
                      },
                      "2": {
                        "role": "paragraph",
                        "name": "Inherited English text"
                      },
                      "3": {
                        "role": "paragraph",
                        "name": "Malformed node lang falls back",
                        "lang": "bad tag!"
                      }
                    }
                  }
                }
            """.trimIndent()

            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(multilingualSnapshot)
            view.applyParsedSnapshot(parsed, "https://example.com", "")
            val provider = view.accessibilityNodeProvider

            val frenchInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "Bonjour le monde").virtualId)
            )
            assertEquals("fr-FR", extractLocaleSpanTag(frenchInfo.text))
            assertEquals("fr-FR", extractLocaleSpanTag(frenchInfo.contentDescription))

            val inheritedInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "Inherited English text").virtualId)
            )
            assertEquals("en-US", extractLocaleSpanTag(inheritedInfo.text))
            assertEquals("en-US", extractLocaleSpanTag(inheritedInfo.contentDescription))

            val fallbackInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsed, "Malformed node lang falls back").virtualId)
            )
            assertEquals("en-US", extractLocaleSpanTag(fallbackInfo.text))
            assertEquals("en-US", extractLocaleSpanTag(fallbackInfo.contentDescription))

            // Snapshot without any valid lang attaches no LocaleSpan.
            val noLangSnapshot = """
                {
                  "viewport_subtree": {
                    "title": "No Lang",
                    "root_ids": [1],
                    "nodes": {
                      "1": {
                        "role": "paragraph",
                        "name": "Plain text"
                      }
                    }
                  }
                }
            """.trimIndent()
            val parsedNoLang = AccessibleViewportView.parseAccessibilitySnapshotJson(noLangSnapshot)
            view.applyParsedSnapshot(parsedNoLang, "https://example.com", "")
            val plainInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(findVirtualNodeByLabel(parsedNoLang, "Plain text").virtualId)
            )
            assertNotNull(plainInfo.text)
            assertNull(extractLocaleSpanTag(plainInfo.text))
            assertNull(extractLocaleSpanTag(plainInfo.contentDescription))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun liveRegionUsesWindowContentChangedWithoutDeprecatedAnnouncement() {
        val context = RuntimeEnvironment.getApplication()
        val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val shadowManager = shadowOf(manager)
        shadowManager.setEnabled(true)

        val (view, executor) = createViewportView()
        try {
            view.announceLiveRegion(
                AccessibleViewportView.ParsedLiveAnnouncement(
                    sequence = 1L,
                    message = "Page loaded",
                    politeness = "polite"
                )
            )
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_POLITE, view.accessibilityLiveRegion)

            view.announceLiveRegion(
                AccessibleViewportView.ParsedLiveAnnouncement(
                    sequence = 2L,
                    message = "Connection blocked",
                    politeness = "assertive"
                )
            )
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE, view.accessibilityLiveRegion)

            val events = shadowManager.sentAccessibilityEvents
            assertTrue("Expected live-region events to be emitted", events.size >= 2)
            @Suppress("DEPRECATION")
            assertTrue(
                "Must not emit deprecated TYPE_ANNOUNCEMENT events",
                events.none { it.eventType == AccessibilityEvent.TYPE_ANNOUNCEMENT }
            )
            val contentEvents = events.filter {
                it.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
            }
            assertEquals(2, contentEvents.size)
            assertEquals(
                AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT,
                contentEvents[0].contentChangeTypes
            )
            assertEquals("Page loaded", contentEvents[0].text.firstOrNull()?.toString())
            assertEquals(
                AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT,
                contentEvents[1].contentChangeTypes
            )
            assertEquals("Connection blocked", contentEvents[1].text.firstOrNull()?.toString())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun safetyPromptProjectsAgentMessageAndEditableHumanMessageDispatchesSetValue() {
        val bridge = FakeBrowserBridge().apply { create(360, 800, 2.0f) }
        val directExecutor = java.util.concurrent.AbstractExecutorService::class.java.let {
            object : java.util.concurrent.AbstractExecutorService() {
                private var shutdown = false
                override fun shutdown() { shutdown = true }
                override fun shutdownNow(): MutableList<Runnable> { shutdown = true; return mutableListOf() }
                override fun isShutdown(): Boolean = shutdown
                override fun isTerminated(): Boolean = shutdown
                override fun awaitTermination(timeout: Long, unit: java.util.concurrent.TimeUnit): Boolean = true
                override fun execute(command: Runnable) { command.run() }
            }
        }
        val view = AccessibleViewportView(
            context = RuntimeEnvironment.getApplication(),
            bridge = bridge,
            ffiExecutor = directExecutor,
            onActionDispatched = {}
        )
        val snapshotJson = """
            {
              "safety_prompt": {
                "title": "Pre-authorization required",
                "description": "Allow agent to submit checkout form?",
                "agent_message": "I need to submit the shipping form.",
                "human_message_draft": "Use test address",
                "pre_auth_details": {
                  "origin": "https://shop.example"
                },
                "actions": [
                  { "label": "Deny" },
                  { "label": "Allow Once" }
                ]
              }
            }
        """.trimIndent()

        val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
        val agentNode = parsed.virtualNodes.values.firstOrNull {
            it.ffiNodeId == AccessibleViewportView.SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID
        }
        assertNotNull("Expected SAFETY_PROMPT_AGENT_MESSAGE (node 20)", agentNode)
        assertEquals("Message from AI Agent", agentNode!!.label)
        assertEquals("I need to submit the shipping form.", agentNode.value)

        val humanNode = parsed.virtualNodes.values.firstOrNull {
            it.ffiNodeId == AccessibleViewportView.SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID
        }
        assertNotNull("Expected SAFETY_PROMPT_HUMAN_MESSAGE (node 21)", humanNode)
        assertTrue(humanNode!!.editable)
        assertEquals("Use test address", humanNode.value)

        view.applyParsedSnapshot(parsed, "https://shop.example", "")
        val provider = view.accessibilityNodeProvider
        val humanInfo = requireNotNull(provider.createAccessibilityNodeInfo(humanNode.virtualId))
        assertTrue(humanInfo.isEditable)
        assertEquals("android.widget.EditText", humanInfo.className?.toString())
        assertTrue(
            humanInfo.actionList.contains(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT)
        )

        val args = Bundle().apply {
            putCharSequence(
                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                "Approve sandbox order only"
            )
        }
        assertTrue(
            provider.performAction(
                humanNode.virtualId,
                AccessibilityNodeInfo.ACTION_SET_TEXT,
                args
            )
        )
        shadowOf(Looper.getMainLooper()).idle()

        val setValCall = bridge.dispatchedAccessibilityActions.lastOrNull()
        assertNotNull("Expected SetValue action to be dispatched to bridge", setValCall)
        assertEquals(AccessibleViewportView.SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID, setValCall!!.targetNodeId)
        assertEquals(BrowserFfiBridge.A11Y_ACTION_SET_VALUE, setValCall.action)
        assertEquals("Approve sandbox order only", setValCall.value)
    }

    @Test
    @Config(sdk = [35])
    fun omitsTabTreeWhenViewportSubtreePresentAndPrioritizesExplicitBoundsInHitTest() {
        val snapshotJson = """
            {
              "viewport_subtree": {
                "title": "Web Page",
                "root_ids": [1],
                "nodes": {
                  "1": {
                    "role": "link",
                    "name": "Read article",
                    "viewport_bounds": [10.0, 10.0, 180.0, 40.0]
                  }
                }
              },
              "tab_tree": {
                "accessible_name": "Open tabs",
                "nodes": [
                  {
                    "tab_id": 1,
                    "visible": true,
                    "accessible_name": "Tab 1",
                    "url": "https://example.com",
                    "active": true
                  }
                ]
              }
            }
        """.trimIndent()

        val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
        assertTrue(
            "Expected viewport_subtree link node to be projected",
            parsed.virtualNodes.values.any { it.label == "Read article" }
        )
        assertFalse(
            "tab_tree must be omitted when viewport_subtree is present",
            parsed.virtualNodes.values.any { it.role == "tree" || it.role == "tree_item" }
        )

        // Even if a node map mixes an explicit-bounds web node before a null-bounds fallback node,
        // hitTestVirtualNodes must prioritize the explicit logicalBounds node.
        val mixedNodes = linkedMapOf(
            1 to AccessibleViewportView.VirtualA11yNode(
                virtualId = 1,
                ffiNodeId = (1L shl 32) + 1L,
                parentVirtualId = -1,
                role = "link",
                label = "Web Link",
                value = null,
                logicalBounds = AccessibleViewportView.LogicalBounds(0f, 0f, 200f, 48f),
                focusable = true,
                clickable = true,
                editable = false,
                disabled = false,
                checked = null,
                expanded = null,
                selected = null,
                heading = false
            ),
            2 to AccessibleViewportView.VirtualA11yNode(
                virtualId = 2,
                ffiNodeId = 1_000_001L,
                parentVirtualId = -1,
                role = "tree_item",
                label = "Fallback Tab Row",
                value = null,
                logicalBounds = null,
                focusable = true,
                clickable = true,
                editable = false,
                disabled = false,
                checked = null,
                expanded = null,
                selected = true,
                heading = false
            )
        )

        val hitId = AccessibleViewportView.hitTestVirtualNodes(
            virtualNodes = mixedNodes,
            screenX = 50,
            screenY = 60,
            viewScreenX = 0,
            viewScreenY = 0,
            viewWidth = 360,
            paddingLeft = 0,
            paddingTop = 0,
            paddingRight = 0,
            density = 2.0f
        )
        assertEquals(1, hitId)
    }

    @Test
    fun parsesOptionalProgrammaticallyFocusableAndExposesActionFocus() {
        val snapshotJson = """
            {
              "viewport_subtree": {
                "url": "https://a11y.example/skip",
                "title": "Skip Link Demo",
                "lang": "en-US",
                "root_ids": [1, 2, 3],
                "nodes": {
                  "1": {
                    "id": 1,
                    "role": "main",
                    "name": "Main Content",
                    "focusable": false,
                    "programmatically_focusable": true,
                    "disabled": false,
                    "hidden": false
                  },
                  "2": {
                    "id": 2,
                    "role": "region",
                    "name": "Disabled Modal",
                    "focusable": false,
                    "programmatically_focusable": true,
                    "disabled": true,
                    "hidden": false
                  },
                  "3": {
                    "id": 3,
                    "role": "paragraph",
                    "name": "Legacy Static Text",
                    "focusable": false,
                    "disabled": false,
                    "hidden": false
                  }
                }
              }
            }
        """.trimIndent()

        val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
        val mainNode = findVirtualNodeByLabel(parsed, "Main Content")
        val disabledNode = findVirtualNodeByLabel(parsed, "Disabled Modal")
        val legacyNode = findVirtualNodeByLabel(parsed, "Legacy Static Text")

        assertFalse(mainNode.focusable)
        assertTrue(mainNode.programmaticallyFocusable)
        assertFalse(disabledNode.focusable)
        assertTrue(disabledNode.programmaticallyFocusable)
        assertFalse(legacyNode.focusable)
        assertFalse(legacyNode.programmaticallyFocusable)

        val context = RuntimeEnvironment.getApplication()
        val executor = Executors.newSingleThreadExecutor()
        try {
            val view = AccessibleViewportView(
                context = context,
                bridge = FakeBrowserBridge(),
                ffiExecutor = executor,
                onActionDispatched = {}
            )
            view.applyParsedSnapshot(parsed, "https://a11y.example/skip", "")
            val provider = view.accessibilityNodeProvider

            val mainInfo = requireNotNull(provider.createAccessibilityNodeInfo(mainNode.virtualId))
            assertTrue("tabindex=-1 enabled node must be focusable", mainInfo.isFocusable)
            assertTrue(
                "tabindex=-1 enabled node must expose ACTION_FOCUS",
                mainInfo.actionList.contains(AccessibilityNodeInfo.AccessibilityAction.ACTION_FOCUS)
            )

            val disabledInfo = requireNotNull(provider.createAccessibilityNodeInfo(disabledNode.virtualId))
            assertFalse("disabled tabindex=-1 node must not be focusable", disabledInfo.isFocusable)
            assertFalse(
                "disabled tabindex=-1 node must not expose ACTION_FOCUS",
                disabledInfo.actionList.contains(AccessibilityNodeInfo.AccessibilityAction.ACTION_FOCUS)
            )

            val legacyInfo = requireNotNull(provider.createAccessibilityNodeInfo(legacyNode.virtualId))
            assertFalse("legacy non-focusable node must not be focusable", legacyInfo.isFocusable)
            assertFalse(
                "legacy non-focusable node must not expose ACTION_FOCUS",
                legacyInfo.actionList.contains(AccessibilityNodeInfo.AccessibilityAction.ACTION_FOCUS)
            )
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [36])
    fun api36VirtualTreeAndLiveRegionUseModernAccessibilityApis() {
        val context = RuntimeEnvironment.getApplication()
        val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val shadowManager = shadowOf(manager)
        shadowManager.setEnabled(true)

        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "API 36 Viewport",
                    "root_ids": [1],
                    "nodes": {
                      "1": {
                        "id": 1,
                        "role": "button",
                        "name": "Continue",
                        "focusable": true,
                        "clickable": true,
                        "disabled": false,
                        "hidden": false
                      }
                    }
                  },
                  "latest_announcement": {
                    "sequence": 42,
                    "message": "Ready on Android 16",
                    "politeness": "polite"
                  }
                }
            """.trimIndent()

            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com/api36", "")
            val provider = view.accessibilityNodeProvider

            val hostInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(AccessibilityNodeProvider.HOST_VIEW_ID)
            )
            assertEquals("API 36 Viewport", hostInfo.contentDescription?.toString())

            val buttonNode = findVirtualNodeByLabel(parsed, "Continue")
            val buttonInfo = requireNotNull(provider.createAccessibilityNodeInfo(buttonNode.virtualId))
            assertEquals("Continue", buttonInfo.contentDescription?.toString())
            assertTrue(buttonInfo.isClickable)

            assertEquals(View.ACCESSIBILITY_LIVE_REGION_POLITE, view.accessibilityLiveRegion)
            val events = shadowManager.sentAccessibilityEvents
            @Suppress("DEPRECATION")
            assertTrue(
                "API 36 must not emit deprecated TYPE_ANNOUNCEMENT events",
                events.none { it.eventType == AccessibilityEvent.TYPE_ANNOUNCEMENT }
            )
            val textContentEvents = events.filter {
                it.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED &&
                    (it.contentChangeTypes and AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT) != 0
            }
            assertTrue(
                "API 36 live-region announcement must emit TYPE_WINDOW_CONTENT_CHANGED with TEXT",
                textContentEvents.any { event ->
                    event.text.any { it.toString() == "Ready on Android 16" }
                }
            )
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun scrollOffsetsSubtractFromVirtualNodeBoundsAndClipOffscreenNodes() {
        val (view, executor) = createViewportView()
        try {
            // Lay out viewport at 720x400px (360x200dp at 2x density).
            view.resources.displayMetrics.density = 2.0f
            view.measure(
                View.MeasureSpec.makeMeasureSpec(720, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(400, View.MeasureSpec.EXACTLY)
            )
            view.layout(0, 0, 720, 400)

            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "Scrollable Page",
                    "root_ids": [1, 2],
                    "nodes": {
                      "1": {
                        "id": 1,
                        "role": "button",
                        "name": "Top Action",
                        "focusable": true,
                        "clickable": true,
                        "viewport_bounds": { "x": 10.0, "y": 20.0, "width": 180.0, "height": 40.0 }
                      },
                      "2": {
                        "id": 2,
                        "role": "button",
                        "name": "Lower Action",
                        "focusable": true,
                        "clickable": true,
                        "viewport_bounds": { "x": 10.0, "y": 260.0, "width": 180.0, "height": 40.0 }
                      }
                    }
                  }
                }
            """.trimIndent()
            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com/scroll", "")

            val topNode = findVirtualNodeByLabel(parsed, "Top Action")
            val lowerNode = findVirtualNodeByLabel(parsed, "Lower Action")
            val provider = view.accessibilityNodeProvider

            // At scrollY = 0: Top Action is visible, Lower Action (y=260dp -> 520px > 400px) is offscreen.
            val topInfoBefore = requireNotNull(provider.createAccessibilityNodeInfo(topNode.virtualId))
            val lowerInfoBefore = requireNotNull(provider.createAccessibilityNodeInfo(lowerNode.virtualId))
            assertTrue("Top Action must be visible before scrolling", topInfoBefore.isVisibleToUser)
            assertFalse("Lower Action must be invisible before scrolling", lowerInfoBefore.isVisibleToUser)

            // Scroll down by 200dp -> Top Action (20 - 200 = -180dp) goes offscreen,
            // Lower Action (260 - 200 = 60dp -> 120px..200px) moves into viewport.
            view.updateScrollOffsets(0f, 200f)
            assertEquals(200f, view.currentScrollYForTesting, 0.001f)

            val topInfoAfter = requireNotNull(provider.createAccessibilityNodeInfo(topNode.virtualId))
            val lowerInfoAfter = requireNotNull(provider.createAccessibilityNodeInfo(lowerNode.virtualId))
            assertFalse("Top Action must be marked invisible after scrolling past it", topInfoAfter.isVisibleToUser)
            assertTrue("Lower Action must become visible after scrolling into viewport", lowerInfoAfter.isVisibleToUser)

            val lowerBounds = android.graphics.Rect()
            lowerInfoAfter.getBoundsInScreen(lowerBounds)
            assertEquals(120, lowerBounds.top)
            assertEquals(200, lowerBounds.bottom)

            // Hit-testing at scrolled coordinates (x=40px, y=150px) must resolve Lower Action.
            val hitId = AccessibleViewportView.hitTestVirtualNodes(
                virtualNodes = parsed.virtualNodes,
                screenX = 40,
                screenY = 150,
                viewScreenX = 0,
                viewScreenY = 0,
                viewWidth = 720,
                viewHeight = 400,
                paddingLeft = 0,
                paddingTop = 0,
                paddingRight = 0,
                density = 2.0f,
                scrollX = 0f,
                scrollY = 200f
            )
            assertEquals(lowerNode.virtualId, hitId)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun scrolledSnapshotBoundsDoNotDoubleSubtractAndSupportSignedScrollUpDelta() {
        val (view, executor) = createViewportView()
        try {
            // Lay out viewport at 720x400px (360x200dp at 2x density).
            view.resources.displayMetrics.density = 2.0f
            view.measure(
                View.MeasureSpec.makeMeasureSpec(720, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(400, View.MeasureSpec.EXACTLY)
            )
            view.layout(0, 0, 720, 400)

            // Snapshot already projected by Rust at scroll_y = 200dp:
            // - "Above Fold" was at document y=180dp -> viewport_bounds.y = -20dp (partially offscreen top)
            // - "Scrolled Visible" was at document y=260dp -> viewport_bounds.y = 60dp (visible at 120..200px)
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "Already Scrolled Page",
                    "scroll_x": 0.0,
                    "scroll_y": 200.0,
                    "max_scroll_y": 600.0,
                    "root_ids": [1, 2],
                    "nodes": {
                      "1": {
                        "id": 1,
                        "role": "button",
                        "name": "Above Fold",
                        "focusable": true,
                        "clickable": true,
                        "viewport_bounds": { "x": 10.0, "y": -50.0, "width": 180.0, "height": 40.0 }
                      },
                      "2": {
                        "id": 2,
                        "role": "button",
                        "name": "Scrolled Visible",
                        "focusable": true,
                        "clickable": true,
                        "viewport_bounds": { "x": 10.0, "y": 60.0, "width": 180.0, "height": 40.0 }
                      }
                    }
                  }
                }
            """.trimIndent()
            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com/scrolled", "")

            val aboveNode = findVirtualNodeByLabel(parsed, "Above Fold")
            val visibleNode = findVirtualNodeByLabel(parsed, "Scrolled Visible")
            val provider = view.accessibilityNodeProvider

            // Delta is (200 - 200) = 0: must NOT double-subtract scroll_y = 200dp.
            val visibleInfo = requireNotNull(provider.createAccessibilityNodeInfo(visibleNode.virtualId))
            assertTrue("Scrolled Visible must remain visible (no double subtraction)", visibleInfo.isVisibleToUser)
            val visibleRect = android.graphics.Rect()
            visibleInfo.getBoundsInScreen(visibleRect)
            assertEquals(120, visibleRect.top)
            assertEquals(200, visibleRect.bottom)

            val aboveInfoBefore = requireNotNull(provider.createAccessibilityNodeInfo(aboveNode.virtualId))
            assertFalse("Above Fold (-50..-10dp) must be offscreen at scroll_y=200", aboveInfoBefore.isVisibleToUser)

            // Syncing the same clamped scroll offset (200dp) is a no-op (delta stays 0).
            view.updateScrollOffsets(0f, 200f)
            val visibleRectAfterSame = android.graphics.Rect()
            requireNotNull(provider.createAccessibilityNodeInfo(visibleNode.virtualId))
                .getBoundsInScreen(visibleRectAfterSame)
            assertEquals(120, visibleRectAfterSame.top)
            assertEquals(200, visibleRectAfterSame.bottom)

            // Scrolling further down to 230dp applies only the unapplied +30dp delta (60 - 30 = 30dp -> 60..140px).
            view.updateScrollOffsets(0f, 230f)
            val visibleRectDown = android.graphics.Rect()
            requireNotNull(provider.createAccessibilityNodeInfo(visibleNode.virtualId))
                .getBoundsInScreen(visibleRectDown)
            assertEquals(60, visibleRectDown.top)
            assertEquals(140, visibleRectDown.bottom)

            // Scrolling UP to 120dp applies the negative signed delta (-80dp) without clamping to 0:
            // Above Fold (-50 - (-80) = +30dp -> 60..140px) re-enters the viewport.
            view.updateScrollOffsets(0f, 120f)
            val aboveInfoUp = requireNotNull(provider.createAccessibilityNodeInfo(aboveNode.virtualId))
            assertTrue("Above Fold must re-enter viewport on negative scroll-up delta", aboveInfoUp.isVisibleToUser)
            val aboveRectUp = android.graphics.Rect()
            aboveInfoUp.getBoundsInScreen(aboveRectUp)
            assertEquals(60, aboveRectUp.top)
            assertEquals(140, aboveRectUp.bottom)

            // clearAccessibilityTree resets snapshotScroll offsets cleanly.
            view.clearAccessibilityTree()
            assertNull(provider.createAccessibilityNodeInfo(visibleNode.virtualId))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun nonEditableNodeWithValueExposesLabelInTextAndValueInStateDescriptionWithoutDuplicationOnApi30Plus() {
        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "Progress Page",
                    "root_ids": [1, 2],
                    "nodes": {
                      "1": {
                        "id": 1,
                        "role": "progressbar",
                        "name": "Download progress",
                        "value": "65%",
                        "required": true,
                        "editable": false,
                        "focusable": true
                      },
                      "2": {
                        "id": 2,
                        "role": "",
                        "name": "",
                        "value": "40%",
                        "editable": false,
                        "focusable": true
                      }
                    }
                  }
                }
            """.trimIndent()
            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com/progress", "")
            val provider = view.accessibilityNodeProvider

            val labeledNode = findVirtualNodeByLabel(parsed, "Download progress")
            val labeledInfo = requireNotNull(provider.createAccessibilityNodeInfo(labeledNode.virtualId))
            assertNull(
                "Non-editable node with value must clear contentDescription so TalkBack reads text + stateDescription",
                labeledInfo.contentDescription
            )
            assertEquals(
                "API 30+ text must contain only the label without duplicating value",
                "Download progress",
                labeledInfo.text?.toString()
            )
            assertEquals(
                "API 30+ stateDescription must combine value and stateSummary",
                "65%, required",
                labeledInfo.stateDescription?.toString()
            )

            val unlabeledNode = parsed.virtualNodes.values.first { it.value == "40%" }
            val unlabeledInfo = requireNotNull(provider.createAccessibilityNodeInfo(unlabeledNode.virtualId))
            assertNull(unlabeledInfo.contentDescription)
            assertEquals(
                "API 30+ text must fall back to value when label is empty",
                "40%",
                unlabeledInfo.text?.toString()
            )
            assertEquals("40%", unlabeledInfo.stateDescription?.toString())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [29])
    fun nonEditableNodeWithValueCombinesLabelAndValueInTextOnApi29() {
        val (view, executor) = createViewportView()
        try {
            val snapshotJson = """
                {
                  "viewport_subtree": {
                    "title": "API 29 Progress Page",
                    "root_ids": [1, 2],
                    "nodes": {
                      "1": {
                        "id": 1,
                        "role": "progressbar",
                        "name": "Download progress",
                        "value": "65%",
                        "editable": false,
                        "focusable": true
                      },
                      "2": {
                        "id": 2,
                        "role": "progressbar",
                        "name": "Upload progress",
                        "value": "80%",
                        "required": true,
                        "editable": false,
                        "focusable": true
                      }
                    }
                  }
                }
            """.trimIndent()
            val parsed = AccessibleViewportView.parseAccessibilitySnapshotJson(snapshotJson)
            view.applyParsedSnapshot(parsed, "https://example.com/progress29", "")
            val provider = view.accessibilityNodeProvider

            val downloadNode = findVirtualNodeByLabel(parsed, "Download progress")
            val downloadInfo = requireNotNull(provider.createAccessibilityNodeInfo(downloadNode.virtualId))
            assertNull(downloadInfo.contentDescription)
            assertEquals("Download progress: 65%", downloadInfo.text?.toString())

            val uploadNode = findVirtualNodeByLabel(parsed, "Upload progress")
            val uploadInfo = requireNotNull(provider.createAccessibilityNodeInfo(uploadNode.virtualId))
            assertNull(uploadInfo.contentDescription)
            assertEquals("Upload progress: 80%, required", uploadInfo.text?.toString())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    @Config(sdk = [35])
    fun overlayLoadingAndErrorStatesExposeVirtualNodesAndTalkBackAnnouncements() {
        val context = RuntimeEnvironment.getApplication()
        val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val shadowManager = shadowOf(manager)
        shadowManager.setEnabled(true)
        shadowManager.setTouchExplorationEnabled(true)

        val (view, executor) = createViewportView()
        try {
            view.measure(
                View.MeasureSpec.makeMeasureSpec(720, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(400, View.MeasureSpec.EXACTLY)
            )
            view.layout(0, 0, 720, 400)
            val provider = view.accessibilityNodeProvider

            // Loading overlay -> virtual status node + polite announcement + focusable + hittable.
            val eventsBeforeLoading = shadowManager.sentAccessibilityEvents.size
            view.setOverlayState(loading = true, errorMessage = null)

            val loadingInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID)
            )
            assertEquals("loading", loadingInfo.stateDescription?.toString())
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_POLITE, loadingInfo.liveRegion)
            assertTrue(loadingInfo.text?.toString()?.contains("Loading", ignoreCase = true) == true)
            assertFalse(loadingInfo.isAccessibilityFocused)
            assertTrue(
                loadingInfo.actionList.contains(AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS)
            )

            // Hit-testing hits the loading overlay when no bitmap is rendered.
            assertEquals(
                "Hit-testing loading overlay without bitmap must return OVERLAY_LOADING_VIRTUAL_ID",
                AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID,
                view.hitTestVirtualNode(100f, 100f)
            )

            // Focus and clear focus on OVERLAY_LOADING_VIRTUAL_ID.
            assertTrue(
                "performAction(ACTION_ACCESSIBILITY_FOCUS) must succeed for loading overlay",
                provider.performAction(
                    AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID,
                    AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS,
                    null
                )
            )
            val focusedLoadingInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID)
            )
            assertTrue(focusedLoadingInfo.isAccessibilityFocused)
            assertTrue(
                focusedLoadingInfo.actionList.contains(
                    AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS
                )
            )
            assertFalse(
                focusedLoadingInfo.actionList.contains(
                    AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS
                )
            )
            assertNotNull(provider.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY))

            assertTrue(
                "performAction(ACTION_CLEAR_ACCESSIBILITY_FOCUS) must succeed for loading overlay",
                provider.performAction(
                    AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID,
                    AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS,
                    null
                )
            )
            assertNull(provider.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY))

            // Re-focus loading overlay so we verify switching to error overlay clears loading focus.
            assertTrue(
                provider.performAction(
                    AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID,
                    AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS,
                    null
                )
            )

            val loadingEvents = shadowManager.sentAccessibilityEvents.drop(eventsBeforeLoading)
            @Suppress("DEPRECATION")
            assertTrue(loadingEvents.none { it.eventType == AccessibilityEvent.TYPE_ANNOUNCEMENT })
            assertTrue(
                "Loading overlay must emit TYPE_WINDOW_CONTENT_CHANGED with TEXT",
                loadingEvents.any {
                    it.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED &&
                        (it.contentChangeTypes and AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT) != 0 &&
                        it.text.any { txt -> txt.toString().contains("Loading", ignoreCase = true) }
                }
            )

            // Error overlay -> virtual alert node + assertive announcement + clears stale loading focus.
            val eventsBeforeError = shadowManager.sentAccessibilityEvents.size
            view.setOverlayState(loading = false, errorMessage = "Unable to reach host")

            assertNull(
                "Dismissing loading overlay must clear its accessibility focus",
                provider.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
            )
            assertNull(
                "Loading virtual node must be absent when loading is false",
                provider.createAccessibilityNodeInfo(AccessibleViewportView.OVERLAY_LOADING_VIRTUAL_ID)
            )
            val errorInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(AccessibleViewportView.OVERLAY_ERROR_VIRTUAL_ID)
            )
            assertEquals("alert", errorInfo.stateDescription?.toString())
            assertEquals(View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE, errorInfo.liveRegion)
            assertTrue(errorInfo.text?.toString()?.contains("Unable to reach host") == true)
            assertFalse(errorInfo.isAccessibilityFocused)

            assertEquals(
                "Hit-testing error overlay must return OVERLAY_ERROR_VIRTUAL_ID",
                AccessibleViewportView.OVERLAY_ERROR_VIRTUAL_ID,
                view.hitTestVirtualNode(120f, 120f)
            )

            assertTrue(
                "performAction(ACTION_ACCESSIBILITY_FOCUS) must succeed for error overlay",
                provider.performAction(
                    AccessibleViewportView.OVERLAY_ERROR_VIRTUAL_ID,
                    AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS,
                    null
                )
            )
            val focusedErrorInfo = requireNotNull(
                provider.createAccessibilityNodeInfo(AccessibleViewportView.OVERLAY_ERROR_VIRTUAL_ID)
            )
            assertTrue(focusedErrorInfo.isAccessibilityFocused)
            assertTrue(
                focusedErrorInfo.actionList.contains(
                    AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS
                )
            )

            val errorEvents = shadowManager.sentAccessibilityEvents.drop(eventsBeforeError)
            @Suppress("DEPRECATION")
            assertTrue(errorEvents.none { it.eventType == AccessibilityEvent.TYPE_ANNOUNCEMENT })
            assertTrue(
                "Error overlay must emit TYPE_WINDOW_CONTENT_CHANGED with TEXT",
                errorEvents.any {
                    it.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED &&
                        (it.contentChangeTypes and AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT) != 0 &&
                        it.text.any { txt -> txt.toString().contains("Unable to reach host") }
                }
            )

            // Dismissing error overlay clears accessibility focus and rejects further overlay actions.
            view.setOverlayState(loading = false, errorMessage = null)
            assertNull(
                "Dismissing error overlay must clear accessibility focus",
                provider.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
            )
            assertFalse(
                "performAction on dismissed error overlay must return false",
                provider.performAction(
                    AccessibleViewportView.OVERLAY_ERROR_VIRTUAL_ID,
                    AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS,
                    null
                )
            )
        } finally {
            executor.shutdownNow()
        }
    }
}
