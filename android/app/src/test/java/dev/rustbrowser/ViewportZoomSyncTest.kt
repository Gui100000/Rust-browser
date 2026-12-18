package dev.rustbrowser

import android.os.Looper
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.ArrayDeque
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.TimeUnit

/**
 * Unit tests verifying synchronized Kotlin <-> FFI viewport zoom reset across reload, same-URL
 * tab switch, queued pinch-zoom flushes, and stale delayed `postToUi` motion callbacks.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ViewportZoomSyncTest {

    /**
     * Controllable FIFO [ExecutorService] that lets tests interleave UI-thread resets with
     * queued or in-flight `ffiExecutor` tasks deterministically.
     */
    private class ManualFifoExecutorService : AbstractExecutorService() {
        private val queue = ArrayDeque<Runnable>()

        @Volatile
        private var shutdown = false

        override fun shutdown() {
            shutdown = true
        }

        override fun shutdownNow(): MutableList<Runnable> {
            shutdown = true
            val remaining = queue.toMutableList()
            queue.clear()
            return remaining
        }

        override fun isShutdown(): Boolean = shutdown

        override fun isTerminated(): Boolean = shutdown && queue.isEmpty()

        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = isTerminated

        override fun execute(command: Runnable) {
            if (!shutdown) {
                queue.addLast(command)
            }
        }

        fun runNext(): Boolean {
            val next = queue.pollFirst() ?: return false
            next.run()
            return true
        }

        fun drainAll() {
            while (runNext()) {
                // Keep draining FIFO tasks until queue is empty.
            }
        }
    }

    @Test
    fun reloadAndSameUrlTabSwitchReset3xZoomTo1xAcrossKotlinAndBridge() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val sharedUrl = "https://example.com/shared"
            harness.enterUrlAndSubmit(sharedUrl)

            // Zoom Tab 1 to 3.0x and reload -> resets to 1.0f everywhere.
            assertTrue(harness.pinchZoomViewport(scaleFactor = 3.0f))
            assertEquals(3.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(3.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(3.0f, harness.bridge.activeTabZoom(), 0.01f)

            harness.tapGoOrReload()
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.bridge.activeTabZoom(), 0.01f)
            assertEquals(1.0f, harness.bridge.recordedZoomRequests.last(), 0.01f)

            // Open Tab 2 on the exact same URL, zoom to 3.0x, then switch back to Tab 1.
            harness.openNewTab()
            harness.enterUrlAndSubmit(sharedUrl)
            assertTrue(harness.pinchZoomViewport(scaleFactor = 3.0f))
            assertEquals(3.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(3.0f, harness.bridge.activeTabZoom(), 0.01f)

            harness.selectTabFromSwitcher(tabIndex = 0)
            assertEquals(1.0f, harness.activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.0f, harness.bridge.activeTabZoom(), 0.01f)
        }
    }

    @Test
    fun resetViewportZoomStateClearsQueuedPendingZoomBeforeMotionFlushExecutes() {
        val bridge = FakeBrowserBridge()
        val executor = ManualFifoExecutorService()
        RuntimeEnvironment.setQualifiers(DeviceProfile.PHONE_PORTRAIT.qualifier)
        MainActivity.testStartupUrlOverride = "https://example.com/queued-pinch"
        MainActivity.testBridgeFactory = { bridge }
        MainActivity.testExecutorFactory = { executor }

        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        try {
            // Drain startup tasks and clear recorded zoom requests.
            executor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            bridge.recordedZoomRequests.clear()

            val activity = controller.get()

            // Queue a 3.0x pinch-zoom (enqueues scheduleViewportMotionFlush, NOT yet executed).
            assertTrue(activity.viewportSurface.dispatchScaleForTesting(3.0f, 150f, 240f))
            assertEquals(3.0f, activity.viewportSurface.currentZoomForTesting, 0.01f)

            // Trigger reload before the queued motion flush executes -> clears pendingZoomFactor
            // and enqueues bridge.setViewportZoom(1.0f) before reloadActiveTab().
            activity.goReloadButton.performClick()
            assertEquals(1.0f, activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, activity.viewportSurface.currentZoomForTesting, 0.01f)

            // Now run all queued executor tasks and main-looper callbacks.
            executor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()

            assertFalse(
                "Queued 3.0x pendingZoomFactor must be cleared before flush executes",
                bridge.recordedZoomRequests.any { it > 1.5f }
            )
            assertTrue(
                "resetViewportZoomState must send bridge.setViewportZoom(1.0f)",
                bridge.recordedZoomRequests.contains(1.0f)
            )
            assertEquals(1.0f, activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.0f, bridge.activeTabZoom(), 0.01f)
        } finally {
            controller.pause().stop().destroy()
            shadowOf(Looper.getMainLooper()).idle()
            MainActivity.testStartupUrlOverride = null
            MainActivity.testBridgeFactory = null
            MainActivity.testExecutorFactory = null
        }
    }

    @Test
    fun staleInFlightMotionFlushPostToUiDoesNotOverwriteResetZoom() {
        val bridge = FakeBrowserBridge()
        val executor = ManualFifoExecutorService()
        RuntimeEnvironment.setQualifiers(DeviceProfile.PHONE_PORTRAIT.qualifier)
        MainActivity.testStartupUrlOverride = "https://example.com/stale-callback"
        MainActivity.testBridgeFactory = { bridge }
        MainActivity.testExecutorFactory = { executor }

        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        try {
            executor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()
            bridge.recordedZoomRequests.clear()

            val activity = controller.get()

            // Trigger 3.0x pinch and execute ONLY the FFI motion flush task so its postToUi
            // callback is queued on the main looper with the old generation, NOT yet executed.
            assertTrue(activity.viewportSurface.dispatchScaleForTesting(3.0f, 120f, 200f))
            assertTrue(executor.runNext())
            assertEquals(3.0f, bridge.activeTabZoom(), 0.01f)

            // Before the stale postToUi runs, trigger reload on the UI thread -> increments
            // viewportZoomGeneration, resets viewportSurface to 1.0f, and queues setViewportZoom(1.0f).
            activity.goReloadButton.performClick()
            assertEquals(1.0f, activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, activity.viewportSurface.currentZoomForTesting, 0.01f)

            // Flush the stale main-looper callback BEFORE draining the reload FFI tasks:
            // generation mismatch must prevent the stale 3.0x callback from overwriting viewportSurface.
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(
                "Stale postToUi callback must not overwrite viewportSurface zoom after reset",
                1.0f,
                activity.viewportSurface.currentZoomForTesting,
                0.01f
            )

            // Drain remaining FFI tasks (setViewportZoom(1.0f) + reloadActiveTab) and UI callbacks.
            executor.drainAll()
            shadowOf(Looper.getMainLooper()).idle()

            assertEquals(1.0f, activity.currentViewportZoomForTesting, 0.01f)
            assertEquals(1.0f, activity.viewportSurface.currentZoomForTesting, 0.01f)
            assertEquals(1.0f, bridge.activeTabZoom(), 0.01f)
        } finally {
            controller.pause().stop().destroy()
            shadowOf(Looper.getMainLooper()).idle()
            MainActivity.testStartupUrlOverride = null
            MainActivity.testBridgeFactory = null
            MainActivity.testExecutorFactory = null
        }
    }
}
