package dev.rustbrowser

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AndroidProfilePersistenceTest {

    private class DirectExecutorService : AbstractExecutorService() {
        @Volatile
        private var shutdownFlag = false

        override fun shutdown() {
            shutdownFlag = true
        }

        override fun shutdownNow(): MutableList<Runnable> {
            shutdownFlag = true
            return mutableListOf()
        }

        override fun isShutdown(): Boolean = shutdownFlag
        override fun isTerminated(): Boolean = shutdownFlag
        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = true
        override fun execute(command: Runnable) {
            command.run()
        }
    }

    @After
    fun tearDown() {
        MainActivity.testBridgeFactory = null
        MainActivity.testExecutorFactory = null
        MainActivity.testStartupUrlOverride = null
    }

    @Test
    fun onCreatePassesFilesDirProfilePathAndDestroysBridgeOnTeardown() {
        val fakeBridge = FakeBrowserBridge()
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        val expectedProfilePath = File(activity.filesDir, "profile").absolutePath
        assertEquals(listOf(expectedProfilePath), fakeBridge.createdProfileDirs.toList())
        assertTrue(fakeBridge.isInitialized)

        controller.destroy()
        assertFalse(fakeBridge.isInitialized)
    }

    @Test
    fun restoredTabsFromProfileSkipDefaultHomepageAndReloadOverLiveTls() {
        val fakeBridge = FakeBrowserBridge().apply {
            seedRestoredTab("https://www.rust-lang.org/")
            enableExperimentalTlsResult = BrowserFfiBridge.FFI_OK
        }
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertTrue(
            "Restored profile tabs must not be overwritten with DEFAULT_HOME_URL",
            fakeBridge.submittedOmniboxInputs.isEmpty()
        )
        assertEquals(
            "Restored non-blank tabs must reload once live TLS is enabled",
            listOf(1L),
            fakeBridge.reloadedTabIds.toList()
        )
        assertEquals("https://www.rust-lang.org/", activity.activeTabUrlForTesting)
        assertEquals("https://www.rust-lang.org/", activity.urlInput.text.toString())
        assertEquals("Tabs (1)", activity.tabSwitcherButton.text.toString())

        controller.destroy()
    }

    @Test
    fun restoredTabsOfflinePreserveUrlWithoutTriggeringTlsReload() {
        val fakeBridge = FakeBrowserBridge().apply {
            seedRestoredTab("https://www.rust-lang.org/")
            enableExperimentalTlsResult = BrowserFfiBridge.FFI_ERR_POLICY_DENIED
        }
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertTrue(fakeBridge.submittedOmniboxInputs.isEmpty())
        assertTrue(
            "Offline restored tabs must not trigger live TLS reload",
            fakeBridge.reloadedTabIds.isEmpty()
        )
        assertEquals("https://www.rust-lang.org/", activity.activeTabUrlForTesting)

        controller.destroy()
    }

    @Test
    fun fallbackCreateWithDefaultAboutBlankTabStillLoadsDefaultHomeUrl() {
        val fakeBridge = FakeBrowserBridge().apply {
            createWithProfileResult = false
            createDefaultBlankTabOnCreate = true
        }
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        assertEquals(
            "Fallback about:blank tab from bridge.create() must still load DEFAULT_HOME_URL",
            listOf(DEFAULT_ANDROID_HOME_URL),
            fakeBridge.submittedOmniboxInputs.toList()
        )
        assertEquals(DEFAULT_ANDROID_HOME_URL, activity.activeTabUrlForTesting)

        controller.destroy()
    }
}
