package dev.rustbrowser

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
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
        val activeTabPayload = fakeBridge.activeTabJson()
        assertNotNull("activeTabJson() must return the FFI wrapper payload", activeTabPayload)
        val root = JSONObject(activeTabPayload!!)
        assertEquals(1, root.getInt("tab_count"))
        assertFalse(
            "activeTabJson() must wrap active_tab rather than exposing top-level url",
            root.has("url")
        )
        val activeTab = root.optJSONObject("active_tab")
        assertNotNull("activeTabJson() must include nested active_tab object", activeTab)
        assertEquals("https://www.rust-lang.org/", activeTab!!.getString("url"))
        assertTrue(
            "Restored profile tabs must not be overwritten with DEFAULT_HOME_URL",
            fakeBridge.submittedOmniboxInputs.isEmpty()
        )
        assertEquals(
            "Restored non-blank tab should reload over live TLS when isLiveTlsActive is true",
            listOf(1L),
            fakeBridge.reloadedTabIds.toList()
        )
        assertEquals("https://www.rust-lang.org/", fakeBridge.activeTabUrl())
        assertNotEquals(MainActivity.DEFAULT_HOME_URL, fakeBridge.activeTabUrl())
        assertEquals("https://www.rust-lang.org/", activity.activeTabUrlForTesting)
        assertEquals("https://www.rust-lang.org/", activity.urlInput.text.toString())
        assertEquals("Tabs (1)", activity.tabSwitcherButton.text.toString())

        controller.destroy()
    }

    @Test
    fun restoredTabsFromProfileUseViewportRefreshWithoutReloadWhenOffline() {
        val fakeBridge = FakeBrowserBridge().apply {
            seedRestoredTab("https://www.rust-lang.org/")
            enableExperimentalTlsResult = BrowserFfiBridge.FFI_ERR_POLICY_DENIED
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
        assertTrue(
            "Offline startup should use scheduleViewportRefresh without triggering live reload",
            fakeBridge.reloadedTabIds.isEmpty()
        )
        assertEquals("https://www.rust-lang.org/", activity.activeTabUrlForTesting)
        assertEquals("https://www.rust-lang.org/", activity.urlInput.text.toString())
        assertEquals("Tabs (1)", activity.tabSwitcherButton.text.toString())

        controller.destroy()
    }

    @Test
    fun singleDefaultAboutBlankTabFallsBackToDefaultHomeUrl() {
        val fakeBridge = FakeBrowserBridge().apply {
            createWithProfileResult = false
        }
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals(
            listOf(MainActivity.DEFAULT_HOME_URL),
            fakeBridge.submittedOmniboxInputs.toList()
        )
        assertEquals(MainActivity.DEFAULT_HOME_URL, activity.activeTabUrlForTesting)
        assertEquals(MainActivity.DEFAULT_HOME_URL, activity.urlInput.text.toString())

        controller.destroy()
    }
}
