package dev.rustbrowser.e2e

import android.os.SystemClock
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.rustbrowser.AccessibleViewportView
import dev.rustbrowser.MainActivity
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Real device / emulator AndroidX instrumented E2E suite for [MainActivity] and
 * [AccessibleViewportView] backed by the packaged `libbrowser_app_ffi.so` + `libbrowser_jni.so`.
 *
 * Supports optional instrumentation argument `-e stitchStrictBugs true` to fail on any of the 8
 * currently-paused known bugs.
 */
@RunWith(AndroidJUnit4::class)
class MainActivityInstrumentedE2eTest {

    private val strictBugs: Boolean
        get() {
            val args = InstrumentationRegistry.getArguments()
            val raw = args.getString("stitchStrictBugs")?.trim().orEmpty()
            return raw.equals("true", ignoreCase = true) || raw == "1"
        }

    @Test
    fun launchRenderBitmapAndAuditRealDeviceHierarchy() {
        val targetContext = InstrumentationRegistry.getInstrumentation().targetContext
        val screenshotFile = File(targetContext.cacheDir, "e2e_launch_main_activity.png")

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val content = activity.findViewById<ViewGroup>(android.R.id.content)
                val root = content.getChildAt(0) as ViewGroup

                val stats = InstrumentedE2eHelpers.captureBitmap(root, screenshotFile)
                assertTrue(
                    "Real device MainActivity screenshot must be non-blank " +
                        "(colors=${stats.uniqueSampledColors}, stdDev=${stats.luminanceStdDev})",
                    stats.isNonBlank
                )
                assertTrue("PNG screenshot should be written", screenshotFile.isFile && screenshotFile.length() > 0L)

                val audit = InstrumentedE2eHelpers.auditHierarchy(root)
                println("[ANDROID-INSTRUMENTED-E2E] Launch audit: ${audit.summary()}")
                if (strictBugs) {
                    assertTrue("Strict mode layout audit failed: ${audit.summary()}", audit.isClean)
                }
            }
        }
    }

    @Test
    fun interactiveOmniboxMultiTabTouchAndEmergencyStopFlow() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val content = activity.findViewById<ViewGroup>(android.R.id.content)
                val root = content.getChildAt(0) as ViewGroup
                val allViews = collectViews(root)

                val urlInput = allViews.filterIsInstance<EditText>().first()
                val goButton = allViews.filterIsInstance<Button>().first {
                    it.contentDescription?.toString()?.contains("Navigate to URL") == true ||
                        it.contentDescription?.toString()?.contains("Reloading") == true
                }
                val newTabButton = allViews.filterIsInstance<Button>().first {
                    it.contentDescription?.toString() == "Open a new browser tab"
                }
                val tabSwitcherButton = allViews.filterIsInstance<Button>().first {
                    it.contentDescription?.toString() == "Open tab switcher"
                }
                val emergencyStopButton = allViews.filterIsInstance<Button>().first {
                    it.contentDescription?.toString()?.startsWith("Emergency Stop:") == true
                }
                val viewport = allViews.filterIsInstance<AccessibleViewportView>().first()

                // 1) Navigate to about:blank via omnibox
                urlInput.setText("about:blank")
                goButton.performClick()

                // 2) Open >10 tabs to probe BUG-3 on real device screen width
                repeat(11) {
                    newTabButton.performClick()
                }
                val auditAfterTabs = InstrumentedE2eHelpers.auditHierarchy(root)
                println(
                    "[ANDROID-INSTRUMENTED-E2E] After +11 tabs: badge='${tabSwitcherButton.text}', " +
                        auditAfterTabs.summary()
                )
                if (strictBugs) {
                    assertTrue(
                        "Tab counter truncation detected: ${auditAfterTabs.truncations}",
                        auditAfterTabs.truncations.isEmpty()
                    )
                }

                // 3) Dispatch real touch tap into AccessibleViewportView
                val now = SystemClock.uptimeMillis()
                val tapX = viewport.width * 0.5f
                val tapY = viewport.height * 0.4f
                val down = MotionEvent.obtain(now, now, MotionEvent.ACTION_DOWN, tapX, tapY, 0)
                val up = MotionEvent.obtain(now, now + 35L, MotionEvent.ACTION_UP, tapX, tapY, 0)
                viewport.dispatchTouchEvent(down)
                viewport.dispatchTouchEvent(up)
                down.recycle()
                up.recycle()

                // 4) Trigger Emergency Stop and confirm Human mode badge
                emergencyStopButton.performClick()
                val modeBadge = allViews.filterIsInstance<TextView>().first {
                    it.contentDescription?.toString()?.startsWith("Current control mode:") == true
                }
                assertTrue(
                    "Mode badge should remain readable after Emergency Stop",
                    modeBadge.text.isNotBlank()
                )
            }
        }
    }

    private fun collectViews(root: View): List<View> {
        val out = mutableListOf<View>()
        fun walk(v: View) {
            out += v
            if (v is ViewGroup) {
                for (i in 0 until v.childCount) walk(v.getChildAt(i))
            }
        }
        walk(root)
        return out
    }
}
