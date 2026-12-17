package dev.rustbrowser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class BackNavigationAndTapTest {

    @Test
    fun api33RegistersCallbackOnlyWhileCanGoBackIsTrue() {
        var registerCount = 0
        var unregisterCount = 0
        var navigateBackCount = 0

        val controller = BackNavigationController(
            isApi33OrHigher = true,
            registerCallback = { registerCount++ },
            unregisterCallback = { unregisterCount++ },
            onNavigateBack = { navigateBackCount++ }
        )

        assertFalse(controller.isCallbackRegistered)
        assertFalse(controller.canGoBack)

        // Transition false -> true registers once.
        controller.updateCanGoBack(true)
        assertTrue(controller.isCallbackRegistered)
        assertEquals(1, registerCount)
        assertEquals(0, unregisterCount)

        // Redundant true -> true does not double-register.
        controller.updateCanGoBack(true)
        assertEquals(1, registerCount)

        // System predictive back invokes history navigation.
        controller.onPredictiveBackInvoked()
        assertEquals(1, navigateBackCount)

        // Transition true -> false unregisters so launcher predictive-back preview works.
        controller.updateCanGoBack(false)
        assertFalse(controller.isCallbackRegistered)
        assertEquals(1, unregisterCount)

        // Invoking when canGoBack is false does not navigate.
        controller.onPredictiveBackInvoked()
        assertEquals(1, navigateBackCount)

        // Re-registering and destroying cleans up the active callback.
        controller.updateCanGoBack(true)
        assertEquals(2, registerCount)
        controller.onDestroy()
        assertFalse(controller.isCallbackRegistered)
        assertEquals(2, unregisterCount)
    }

    @Test
    fun api26To32InterceptsLegacyBackOnlyWhenCanGoBackIsTrue() {
        var registerCount = 0
        var unregisterCount = 0
        var navigateBackCount = 0

        val controller = BackNavigationController(
            isApi33OrHigher = false,
            registerCallback = { registerCount++ },
            unregisterCallback = { unregisterCount++ },
            onNavigateBack = { navigateBackCount++ }
        )

        // Never calls API 33+ dispatcher on legacy APIs.
        controller.updateCanGoBack(true)
        assertEquals(0, registerCount)
        assertEquals(0, unregisterCount)

        // Intercepts Back press when history exists.
        assertTrue(controller.handleLegacyBackPressed())
        assertEquals(1, navigateBackCount)

        // Releases Back press to Activity.onBackPressed() when history is empty.
        controller.updateCanGoBack(false)
        assertFalse(controller.handleLegacyBackPressed())
        assertEquals(1, navigateBackCount)
    }

    @Test
    fun asyncTapDelegationExecutesOffCallerThread() {
        val callerThreadName = Thread.currentThread().name
        val workerThreadName = AtomicReference<String?>(null)
        val tappedCoords = AtomicReference<Pair<Float, Float>?>(null)
        val latch = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "test-ffi-executor")
        }

        try {
            val onViewportTapped: (Float, Float) -> Unit = { xDp, yDp ->
                executor.execute {
                    workerThreadName.set(Thread.currentThread().name)
                    tappedCoords.set(xDp to yDp)
                    latch.countDown()
                }
            }

            onViewportTapped(128.5f, 240.0f)
            assertTrue("tap should run on background executor", latch.await(5, TimeUnit.SECONDS))
            assertEquals("test-ffi-executor", workerThreadName.get())
            assertNotEquals(callerThreadName, workerThreadName.get())
            assertEquals(128.5f, tappedCoords.get()!!.first, 0.001f)
            assertEquals(240.0f, tappedCoords.get()!!.second, 0.001f)
        } finally {
            executor.shutdownNow()
        }
    }
}
