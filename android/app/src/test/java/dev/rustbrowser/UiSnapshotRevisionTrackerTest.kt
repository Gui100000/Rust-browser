package dev.rustbrowser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiSnapshotRevisionTrackerTest {

    @Test
    fun inactiveAccessibilityNeverAdvancesRevision() {
        val tracker = UiSnapshotRevisionTracker()

        val initialReq = tracker.nextRequest(isAccessibilityActive = false)
        assertFalse(initialReq.includeA11y)
        assertEquals(0L, initialReq.lastA11yRevision)

        // Even though the engine reports revision 5, includeA11y was false so we must not
        // advance lastA11yRevision; otherwise enabling TalkBack later would skip building the tree.
        assertFalse(
            tracker.recordSnapshotResult(
                includeA11y = false,
                reportedRevision = 5L,
                hasParsedA11y = false,
                a11yUnchanged = false
            )
        )
        assertEquals(0L, tracker.lastA11yRevision)
    }

    @Test
    fun activeAccessibilityAdvancesRevisionAndGatesSubsequentRefreshes() {
        val tracker = UiSnapshotRevisionTracker()

        // First active snapshot requests revision 0 (full accessibility payload).
        val firstReq = tracker.nextRequest(isAccessibilityActive = true)
        assertTrue(firstReq.includeA11y)
        assertEquals(0L, firstReq.lastA11yRevision)

        assertTrue(
            tracker.recordSnapshotResult(
                includeA11y = true,
                reportedRevision = 3L,
                hasParsedA11y = true,
                a11yUnchanged = false
            )
        )
        assertEquals(3L, tracker.lastA11yRevision)

        // Second request passes revision 3 so Rust can return a11y_unchanged = true.
        val secondReq = tracker.nextRequest(isAccessibilityActive = true)
        assertTrue(secondReq.includeA11y)
        assertEquals(3L, secondReq.lastA11yRevision)

        assertTrue(
            tracker.recordSnapshotResult(
                includeA11y = true,
                reportedRevision = 3L,
                hasParsedA11y = false,
                a11yUnchanged = true
            )
        )
        assertEquals(3L, tracker.lastA11yRevision)

        // After a mutation bumps the Rust revision to 4, the full snapshot advances to 4.
        assertTrue(
            tracker.recordSnapshotResult(
                includeA11y = true,
                reportedRevision = 4L,
                hasParsedA11y = true,
                a11yUnchanged = false
            )
        )
        assertEquals(4L, tracker.lastA11yRevision)
    }

    @Test
    fun enablingTalkBackMidSessionResetsRevisionAndRequestsImmediateRefresh() {
        val tracker = UiSnapshotRevisionTracker()
        tracker.recordSnapshotResult(
            includeA11y = true,
            reportedRevision = 9L,
            hasParsedA11y = true,
            a11yUnchanged = false
        )
        assertEquals(9L, tracker.lastA11yRevision)

        // Disabling accessibility resets revision and does not request an immediate refresh.
        assertFalse(tracker.onAccessibilityStateChanged(enabled = false))
        assertEquals(0L, tracker.lastA11yRevision)

        // Enabling TalkBack/Switch Access mid-session resets revision to 0 and triggers refresh.
        assertTrue(tracker.onAccessibilityStateChanged(enabled = true))
        assertEquals(0L, tracker.lastA11yRevision)

        val forcedReq = tracker.nextRequest(
            isAccessibilityActive = false,
            forceA11yRefresh = true
        )
        assertTrue(forcedReq.includeA11y)
        assertEquals(0L, forcedReq.lastA11yRevision)
    }

    @Test
    fun malformedOrZeroRevisionSnapshotDoesNotAdvanceRevision() {
        val tracker = UiSnapshotRevisionTracker()

        assertFalse(
            tracker.recordSnapshotResult(
                includeA11y = true,
                reportedRevision = 0L,
                hasParsedA11y = true,
                a11yUnchanged = false
            )
        )
        assertEquals(0L, tracker.lastA11yRevision)

        // Neither parsed nor unchanged (e.g. malformed accessibility payload): do not advance.
        assertFalse(
            tracker.recordSnapshotResult(
                includeA11y = true,
                reportedRevision = 7L,
                hasParsedA11y = false,
                a11yUnchanged = false
            )
        )
        assertEquals(0L, tracker.lastA11yRevision)
    }

    @Test
    fun formatsHandoffSummaryConsistently() {
        assertEquals("HUMAN", formatHandoffSummary("human", "", false))
        assertEquals("AI_AGENT (Running)", formatHandoffSummary("ai_agent", "Running", false))
        assertEquals("HUMAN (Halted) [STOPPED]", formatHandoffSummary("human", "Halted", true))
        assertEquals("HUMAN", formatHandoffSummary("", "", false))
    }

    @Test
    fun emptyParsedA11ySnapshotHasSafeDefaults() {
        val empty = AccessibleViewportView.emptyParsedA11ySnapshot()
        assertTrue(empty.virtualNodes.isEmpty())
        assertTrue(empty.rootVirtualIds.isEmpty())
        assertEquals("Browser viewport", empty.viewportTitle)
        assertEquals(0f, empty.viewportScrollX, 0.001f)
        assertEquals(0f, empty.viewportScrollY, 0.001f)
        assertEquals(0f, empty.viewportMaxScrollX, 0.001f)
        assertEquals(0f, empty.viewportMaxScrollY, 0.001f)
        assertNull(empty.latestAnnouncement)
    }
}
