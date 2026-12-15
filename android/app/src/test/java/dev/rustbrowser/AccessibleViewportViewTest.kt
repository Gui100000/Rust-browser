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
}
