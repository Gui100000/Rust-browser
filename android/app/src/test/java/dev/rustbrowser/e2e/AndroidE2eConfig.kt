package dev.rustbrowser.e2e

import android.app.Activity
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import dev.rustbrowser.AccessibleViewportView
import dev.rustbrowser.MainActivity
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.fail
import org.robolectric.Shadows.shadowOf
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit

/**
 * Runtime configuration and structured diagnostic reporting for the Android E2E harness.
 *
 * - Default mode (`strictBugs = false`): validates all harness invariants and records known-bug
 *   probes as structured diagnostics so CI remains green while browser bug fixes are paused.
 * - Strict mode (`-PstitchStrictBugs=true` or `STITCH_E2E_STRICT_BUGS=1`): turns any failed
 *   known-bug probe into an immediate test assertion failure.
 */
object AndroidE2eConfig {

    val strictBugs: Boolean
        get() {
            val prop = System.getProperty("stitch.strictBugs")?.trim()
            val env = System.getenv("STITCH_E2E_STRICT_BUGS")?.trim()
            val raw = prop ?: env ?: return false
            return raw.equals("true", ignoreCase = true) || raw == "1"
        }

    val artifactDir: File?
        get() {
            val raw = System.getProperty("stitch.artifactDir")?.trim()
                ?: System.getenv("STITCH_E2E_ARTIFACT_DIR")?.trim()
            if (raw.isNullOrEmpty()) return null
            return File(raw).apply { mkdirs() }
        }

    val nativeJniDir: File?
        get() {
            val raw = System.getProperty("stitch.nativeJniDir")?.trim()
                ?: System.getenv("STITCH_ANDROID_NATIVE_JNI_DIR")?.trim()
            if (raw.isNullOrEmpty()) return null
            return File(raw)
        }
}

data class KnownBugProbeResult(
    val bugId: String,
    val title: String,
    val passed: Boolean,
    val observed: String,
    val expected: String,
    val runtimeBackend: String
)

class KnownBugDiagnosticCollector(private val suiteName: String) {
    private val results = mutableListOf<KnownBugProbeResult>()

    fun recordProbe(
        bugId: String,
        title: String,
        passed: Boolean,
        observed: String,
        expected: String,
        runtimeBackend: String = if (AndroidE2eRobolectricTestRunner.hasRealHostNativeLibs() || ShadowBrowserFfiBridge.isUsingRealNative) "real-jni" else "ci-jvm-bridge"
    ) {
        val entry = KnownBugProbeResult(
            bugId = bugId,
            title = title,
            passed = passed,
            observed = observed,
            expected = expected,
            runtimeBackend = runtimeBackend
        )
        results += entry
        val status = if (passed) "PASS" else "KNOWN_BUG_DETECTED"
        println(
            "[ANDROID-E2E][$suiteName][$bugId][$status][$runtimeBackend] $title | " +
                "observed=$observed | expected=$expected"
        )
        if (!passed && AndroidE2eConfig.strictBugs) {
            fail("[$bugId] $title failed in strict mode: observed=$observed, expected=$expected")
        }
    }

    fun snapshot(): List<KnownBugProbeResult> = results.toList()

    fun writeJsonReportIfConfigured(fileName: String = "${suiteName.lowercase()}-diagnostics.json"): File? {
        val dir = AndroidE2eConfig.artifactDir ?: return null
        val outFile = File(dir, fileName)
        val merged = mutableListOf<JSONObject>()
        val seenIds = HashSet<String>()
        if (outFile.isFile) {
            try {
                val existing = JSONObject(outFile.readText()).optJSONArray("probes")
                if (existing != null) {
                    for (i in 0 until existing.length()) {
                        val obj = existing.optJSONObject(i) ?: continue
                        val id = obj.optString("bug_id", "")
                        if (id.isNotEmpty() && seenIds.add(id)) {
                            merged += obj
                        }
                    }
                }
            } catch (_: Throwable) {
                // Start fresh if previous report is unreadable.
            }
        }
        for (item in results) {
            val obj = JSONObject().apply {
                put("bug_id", item.bugId)
                put("title", item.title)
                put("passed", item.passed)
                put("observed", item.observed)
                put("expected", item.expected)
                put("runtime_backend", item.runtimeBackend)
            }
            merged.removeAll { it.optString("bug_id") == item.bugId }
            merged += obj
        }
        val arr = JSONArray()
        merged.forEach { arr.put(it) }
        val root = JSONObject().apply {
            put("suite", suiteName)
            put("strict_bugs", AndroidE2eConfig.strictBugs)
            put("real_native_jni", AndroidE2eRobolectricTestRunner.hasRealHostNativeLibs() || ShadowBrowserFfiBridge.isUsingRealNative)
            put("probes", arr)
        }
        outFile.writeText(root.toString(2))
        return outFile
    }
}

/**
 * Resolved view references for [MainActivity] discovered directly from the live Android view tree
 * without requiring any production code modifications.
 */
data class MainActivityViews(
    val rootLayout: ViewGroup,
    val modeBadge: TextView,
    val urlInput: EditText,
    val goReloadButton: Button,
    val statusBanner: TextView,
    val viewportSurface: AccessibleViewportView,
    val backButton: Button,
    val forwardButton: Button,
    val tabSwitcherButton: Button,
    val newTabButton: Button,
    val emergencyStopButton: Button
)

object MainActivityHarness {

    fun findViews(activity: Activity): MainActivityViews {
        val content = activity.findViewById<ViewGroup>(android.R.id.content)
        val rootLayout = content.getChildAt(0) as? ViewGroup
            ?: error("MainActivity content root ViewGroup was not inflated")
        val allViews = collectAllViews(rootLayout)

        fun <T : View> findByDesc(clazz: Class<T>, prefix: String): T =
            allViews.firstOrNull {
                clazz.isInstance(it) &&
                    it.contentDescription?.toString()?.startsWith(prefix) == true
            }?.let(clazz::cast)
                ?: error("Could not locate ${clazz.simpleName} with contentDescription starting with '$prefix'")

        val modeBadge = findByDesc(TextView::class.java, "Current control mode:")
        val urlInput = allViews.filterIsInstance<EditText>().firstOrNull()
            ?: error("Could not locate omnibox EditText")
        val goReloadButton = allViews.filterIsInstance<Button>().firstOrNull {
            val desc = it.contentDescription?.toString().orEmpty()
            desc.contains("Navigate to URL") || desc.contains("Reloading active tab")
        } ?: error("Could not locate Go/Reload button")
        val statusBanner = findByDesc(TextView::class.java, "Browser status and AI handoff state")
        val viewportSurface = allViews.filterIsInstance<AccessibleViewportView>().firstOrNull()
            ?: error("Could not locate AccessibleViewportView")
        val backButton = findByDesc(Button::class.java, "Navigate back")
        val forwardButton = findByDesc(Button::class.java, "Navigate forward")
        val tabSwitcherButton = findByDesc(Button::class.java, "Open tab switcher")
        val newTabButton = findByDesc(Button::class.java, "Open a new browser tab")
        val emergencyStopButton = findByDesc(Button::class.java, "Emergency Stop:")

        return MainActivityViews(
            rootLayout = rootLayout,
            modeBadge = modeBadge,
            urlInput = urlInput,
            goReloadButton = goReloadButton,
            statusBanner = statusBanner,
            viewportSurface = viewportSurface,
            backButton = backButton,
            forwardButton = forwardButton,
            tabSwitcherButton = tabSwitcherButton,
            newTabButton = newTabButton,
            emergencyStopButton = emergencyStopButton
        )
    }

    /**
     * Deterministically drains [MainActivity]'s single-threaded FFI executor and the Robolectric
     * main [Looper] so asynchronous FFI + UI snapshot updates complete before assertions.
     */
    fun drainAsync(activity: MainActivity, rounds: Int = 3) {
        val executorField = MainActivity::class.java.getDeclaredField("ffiExecutor").apply {
            isAccessible = true
        }
        val executor = executorField.get(activity) as? ExecutorService
        repeat(rounds) {
            shadowOf(Looper.getMainLooper()).idle()
            if (executor != null && !executor.isShutdown) {
                try {
                    executor.submit {}.get(5, TimeUnit.SECONDS)
                } catch (_: Throwable) {
                    // Executor may have shut down during activity teardown.
                }
            }
            shadowOf(Looper.getMainLooper()).idle()
        }
    }

    /**
     * Forces an explicit Android measure + layout pass at the exact window pixel dimensions so
     * bounding boxes, text layouts, and [android.graphics.Bitmap] captures reflect real geometry.
     */
    fun forceMeasureAndLayout(activity: Activity, widthPx: Int, heightPx: Int) {
        val decor = activity.window.decorView
        val widthSpec = View.MeasureSpec.makeMeasureSpec(widthPx, View.MeasureSpec.EXACTLY)
        val heightSpec = View.MeasureSpec.makeMeasureSpec(heightPx, View.MeasureSpec.EXACTLY)
        decor.measure(widthSpec, heightSpec)
        decor.layout(0, 0, widthPx, heightPx)
        shadowOf(Looper.getMainLooper()).idle()
    }

    fun collectAllViews(root: View): List<View> {
        val result = mutableListOf<View>()
        fun walk(view: View) {
            result += view
            if (view is ViewGroup) {
                for (i in 0 until view.childCount) {
                    walk(view.getChildAt(i))
                }
            }
        }
        walk(root)
        return result
    }
}
