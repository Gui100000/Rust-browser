package dev.rustbrowser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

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
}
