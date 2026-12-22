package dev.rustbrowser

import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.net.Uri
import android.os.Looper
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AndroidExternalIntentTest {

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
            if (!shutdownFlag) {
                command.run()
            }
        }
    }

    @After
    fun tearDown() {
        MainActivity.testBridgeFactory = null
        MainActivity.testExecutorFactory = null
        MainActivity.testStartupUrlOverride = null
    }

    private fun drainMainLooper() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun tabUrlsFromBridge(bridge: FakeBrowserBridge): List<String> {
        val raw = bridge.activeTabJson() ?: return emptyList()
        val tabs = JSONObject(raw).getJSONArray("tabs")
        return (0 until tabs.length()).map { idx -> tabs.getJSONObject(idx).getString("url") }
    }

    // -------------------------------------------------------------------------
    // 1. Manifest configuration: singleTask + browsable ACTION_VIEW http/https
    // -------------------------------------------------------------------------

    @Test
    fun manifestDeclaresSingleTaskAndBrowsableHttpHttpsActionViewFilter() {
        val app = RuntimeEnvironment.getApplication()
        val pm = app.packageManager
        val component = ComponentName(app, MainActivity::class.java)
        val activityInfo = pm.getActivityInfo(component, 0)

        assertEquals(
            "MainActivity must declare android:launchMode=\"singleTask\"",
            ActivityInfo.LAUNCH_SINGLE_TASK,
            activityInfo.launchMode
        )

        for (url in listOf("http://example.com/path", "https://example.com/secure")) {
            val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addCategory(Intent.CATEGORY_DEFAULT)
                addCategory(Intent.CATEGORY_BROWSABLE)
            }
            val resolved = pm.queryIntentActivities(viewIntent, 0)
            assertTrue(
                "Expected MainActivity to resolve browsable ACTION_VIEW for $url",
                resolved.any { it.activityInfo.name == MainActivity::class.java.name }
            )
        }
    }

    // -------------------------------------------------------------------------
    // 2. Strict fail-closed Kotlin URL validator
    // -------------------------------------------------------------------------

    @Test
    fun validatorAcceptsValidHttpAndHttpsUrlsOnly() {
        val validUrls = listOf(
            "http://example.com",
            "https://rust-lang.org/learn?tab=docs#intro",
            "HTTPS://Example.ORG:8443/path",
            "http://127.0.0.1:8080/local",
            "https://[::1]:8443/ipv6"
        )
        for (url in validUrls) {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            assertEquals(
                "Expected valid external URL to pass validator: $url",
                url,
                ExternalIntentUrlValidator.extractValidExternalUrl(intent)
            )
        }
    }

    @Test
    fun validatorRejectsDangerousBlankMalformedAndNonViewIntentsFailClosed() {
        val rejectedUris = listOf(
            "file:///etc/passwd",
            "javascript:alert(1)",
            "content://com.android.contacts/contacts/1",
            "intent://example.com#Intent;scheme=https;end",
            "data:text/html,<h1>x</h1>",
            "about:blank",
            "",
            "   ",
            "https://",
            "http:///missing-host",
            "https:opaque.example.com",
            "https://example.com:notaport/path",
            "https://[invalid-host]/path",
            "https://example.com/\nX-Injected: 1"
        )
        for (raw in rejectedUris) {
            assertNull(
                "Validator must reject raw URI: $raw",
                ExternalIntentUrlValidator.validateExternalUrl(raw)
            )
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(raw))
            assertNull(
                "Validator must reject ACTION_VIEW intent with URI: $raw",
                ExternalIntentUrlValidator.extractValidExternalUrl(intent)
            )
        }

        val nonViewIntent = Intent(Intent.ACTION_MAIN, Uri.parse("https://example.com"))
        assertNull(
            "Validator must reject non-ACTION_VIEW intents even with https data",
            ExternalIntentUrlValidator.extractValidExternalUrl(nonViewIntent)
        )

        val nullDataIntent = Intent(Intent.ACTION_VIEW)
        assertNull(
            "Validator must reject ACTION_VIEW intents with null data",
            ExternalIntentUrlValidator.extractValidExternalUrl(nullDataIntent)
        )
    }

    // -------------------------------------------------------------------------
    // 3. Cold-start ACTION_VIEW behavior
    // -------------------------------------------------------------------------

    @Test
    fun coldStartActionViewHttpAndHttpsLoadsUrlIntoOmniboxAndViewport() {
        for (url in listOf("http://example.com/news", "https://rust-lang.org/tools")) {
            val fakeBridge = FakeBrowserBridge()
            MainActivity.testBridgeFactory = { fakeBridge }
            MainActivity.testExecutorFactory = { DirectExecutorService() }

            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            val controller = Robolectric.buildActivity(MainActivity::class.java, intent).setup()
            drainMainLooper()
            val activity = controller.get()

            assertEquals(1L, fakeBridge.tabCount())
            assertEquals(url, fakeBridge.activeTabUrl())
            assertEquals(url, activity.activeTabUrlForTesting)
            assertEquals(url, activity.urlInput.text.toString())
            assertEquals("Tabs (1)", activity.tabSwitcherButton.text.toString())
            assertEquals(listOf(url), fakeBridge.submittedOmniboxInputs.toList())
            assertTrue(
                "Viewport should render bitmap after cold-start ACTION_VIEW for $url",
                activity.viewportSurface.hasRenderedBitmapForTesting()
            )

            controller.destroy()
        }
    }

    @Test
    fun coldStartActionViewReusesSingleAboutBlankStartupTab() {
        val fakeBridge = FakeBrowserBridge().apply {
            createWithProfileResult = false // fallback create() seeds a single about:blank tab
        }
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val targetUrl = "https://example.org/blank-reuse"
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(targetUrl))
        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).setup()
        drainMainLooper()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals(targetUrl, fakeBridge.activeTabUrl())
        assertEquals(listOf(targetUrl), fakeBridge.submittedOmniboxInputs.toList())
        assertEquals(targetUrl, activity.urlInput.text.toString())
        assertEquals("Tabs (1)", activity.tabSwitcherButton.text.toString())

        controller.destroy()
    }

    @Test
    fun coldStartActionViewPreservesRestoredProfileTabsAndOpensNewTab() {
        val fakeBridge = FakeBrowserBridge().apply {
            seedRestoredTab("https://www.rust-lang.org/")
        }
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val externalUrl = "https://docs.rs/crates"
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(externalUrl))
        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).setup()
        drainMainLooper()
        val activity = controller.get()

        assertEquals(2L, fakeBridge.tabCount())
        assertEquals(
            "Restored tab must be preserved while external link opens in a new tab",
            listOf("https://www.rust-lang.org/", externalUrl),
            tabUrlsFromBridge(fakeBridge)
        )
        assertTrue(
            "Cold-start ACTION_VIEW with restored tabs should use openTab rather than submitOmniboxUrl",
            fakeBridge.submittedOmniboxInputs.isEmpty()
        )
        assertEquals(externalUrl, fakeBridge.activeTabUrl())
        assertEquals(externalUrl, activity.activeTabUrlForTesting)
        assertEquals(externalUrl, activity.urlInput.text.toString())
        assertEquals("Tabs (2)", activity.tabSwitcherButton.text.toString())

        controller.destroy()
    }

    @Test
    fun coldStartActionViewWithDangerousSchemesFailsClosed() {
        val dangerousUris = listOf(
            "file:///etc/passwd",
            "javascript:alert(1)",
            "content://com.example.provider/secret",
            "intent://example.com#Intent;scheme=https;end"
        )
        for (badUri in dangerousUris) {
            val fakeBridge = FakeBrowserBridge().apply {
                seedRestoredTab("https://www.rust-lang.org/")
            }
            MainActivity.testBridgeFactory = { fakeBridge }
            MainActivity.testExecutorFactory = { DirectExecutorService() }

            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(badUri))
            val controller = Robolectric.buildActivity(MainActivity::class.java, intent).setup()
            drainMainLooper()
            val activity = controller.get()

            assertEquals(1L, fakeBridge.tabCount())
            assertEquals("https://www.rust-lang.org/", fakeBridge.activeTabUrl())
            assertEquals("https://www.rust-lang.org/", activity.activeTabUrlForTesting)
            assertTrue(
                "Dangerous URI $badUri must never be passed to submitOmniboxUrl",
                fakeBridge.submittedOmniboxInputs.isEmpty()
            )
            assertFalse(
                "Dangerous URI $badUri must never appear in open tabs",
                tabUrlsFromBridge(fakeBridge).contains(badUri)
            )

            controller.destroy()
        }
    }

    @Test
    fun extraStartupUrlPreservesExistingExplicitStartupBehavior() {
        val fakeBridge = FakeBrowserBridge()
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val intent = Intent(Intent.ACTION_MAIN).apply {
            putExtra(MainActivity.EXTRA_STARTUP_URL, "about:blank")
        }
        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).setup()
        drainMainLooper()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals("about:blank", activity.activeTabUrlForTesting)
        assertEquals(listOf("about:blank"), fakeBridge.submittedOmniboxInputs.toList())

        controller.destroy()
    }

    // -------------------------------------------------------------------------
    // 4. Warm-start onNewIntent behavior
    // -------------------------------------------------------------------------

    @Test
    fun warmOnNewIntentOpensNewTabWhenNonBlankTabsExistAndUpdatesIntent() {
        val fakeBridge = FakeBrowserBridge()
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        drainMainLooper()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals(MainActivity.DEFAULT_HOME_URL, activity.activeTabUrlForTesting)

        val secondUrl = "https://example.com/from-messaging-app"
        val warmIntent = Intent(Intent.ACTION_VIEW, Uri.parse(secondUrl))
        controller.newIntent(warmIntent)
        drainMainLooper()

        assertEquals(secondUrl, activity.intent?.dataString)
        assertEquals(2L, fakeBridge.tabCount())
        assertEquals(
            listOf(MainActivity.DEFAULT_HOME_URL, secondUrl),
            tabUrlsFromBridge(fakeBridge)
        )
        assertEquals(secondUrl, fakeBridge.activeTabUrl())
        assertEquals(secondUrl, activity.activeTabUrlForTesting)
        assertEquals(secondUrl, activity.urlInput.text.toString())
        assertEquals("Tabs (2)", activity.tabSwitcherButton.text.toString())
        assertEquals(
            "Warm onNewIntent with existing non-blank tab must use openTab, not submitOmniboxUrl",
            listOf(MainActivity.DEFAULT_HOME_URL),
            fakeBridge.submittedOmniboxInputs.toList()
        )
        assertTrue(activity.viewportSurface.hasRenderedBitmapForTesting())

        val thirdUrl = "http://example.org/third-link"
        controller.newIntent(Intent(Intent.ACTION_VIEW, Uri.parse(thirdUrl)))
        drainMainLooper()

        assertEquals(3L, fakeBridge.tabCount())
        assertEquals(
            listOf(MainActivity.DEFAULT_HOME_URL, secondUrl, thirdUrl),
            tabUrlsFromBridge(fakeBridge)
        )
        assertEquals(thirdUrl, activity.activeTabUrlForTesting)
        assertEquals("Tabs (3)", activity.tabSwitcherButton.text.toString())

        controller.destroy()
    }

    @Test
    fun warmOnNewIntentReusesSingleAboutBlankTabViaSubmitOmniboxInput() {
        val fakeBridge = FakeBrowserBridge()
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }
        MainActivity.testStartupUrlOverride = "about:blank"

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        drainMainLooper()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals("about:blank", activity.activeTabUrlForTesting)

        val incomingUrl = "https://example.com/reuse-blank"
        controller.newIntent(Intent(Intent.ACTION_VIEW, Uri.parse(incomingUrl)))
        drainMainLooper()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals(incomingUrl, fakeBridge.activeTabUrl())
        assertEquals(incomingUrl, activity.activeTabUrlForTesting)
        assertEquals(incomingUrl, activity.urlInput.text.toString())
        assertEquals("Tabs (1)", activity.tabSwitcherButton.text.toString())
        assertEquals(
            listOf("about:blank", incomingUrl),
            fakeBridge.submittedOmniboxInputs.toList()
        )

        controller.destroy()
    }

    @Test
    fun warmOnNewIntentRejectsDangerousSchemesFailClosedWithoutCallingBridge() {
        val fakeBridge = FakeBrowserBridge()
        MainActivity.testBridgeFactory = { fakeBridge }
        MainActivity.testExecutorFactory = { DirectExecutorService() }

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        drainMainLooper()
        val activity = controller.get()

        assertEquals(1L, fakeBridge.tabCount())
        assertEquals(MainActivity.DEFAULT_HOME_URL, activity.activeTabUrlForTesting)
        val initialSubmittedCount = fakeBridge.submittedOmniboxInputs.size

        val dangerousUris = listOf(
            "file:///etc/passwd",
            "javascript:alert(1)",
            "content://com.example.provider/item",
            "intent://example.com#Intent;scheme=https;end"
        )
        for (badUri in dangerousUris) {
            val badIntent = Intent(Intent.ACTION_VIEW, Uri.parse(badUri))
            controller.newIntent(badIntent)
            drainMainLooper()

            assertNotNull(activity.intent)
            assertEquals(badUri, activity.intent?.dataString)
            assertEquals(
                "Dangerous URI $badUri must not open a new tab",
                1L,
                fakeBridge.tabCount()
            )
            assertEquals(
                "Dangerous URI $badUri must not invoke submitOmniboxUrl",
                initialSubmittedCount,
                fakeBridge.submittedOmniboxInputs.size
            )
            assertEquals(
                "Active tab URL must remain unchanged after rejecting $badUri",
                MainActivity.DEFAULT_HOME_URL,
                activity.activeTabUrlForTesting
            )
            assertEquals(
                "Omnibox text must remain unchanged after rejecting $badUri",
                MainActivity.DEFAULT_HOME_URL,
                activity.urlInput.text.toString()
            )
        }

        controller.destroy()
    }
}
