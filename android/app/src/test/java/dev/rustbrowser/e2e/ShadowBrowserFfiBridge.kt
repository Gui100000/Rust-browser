package dev.rustbrowser.e2e

import dev.rustbrowser.BrowserFfiBridge
import org.json.JSONArray
import org.json.JSONObject
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.shadow.api.Shadow
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/**
 * Robolectric shadow for [BrowserFfiBridge.Companion] that loads the real host-compiled
 * `libbrowser_app_ffi.so` + `libbrowser_jni.so` when available, and avoids throwing
 * `UnsatisfiedLinkError` on JDK-only CI runners that do not compile Rust native `.so` artifacts.
 */
@Implements(BrowserFfiBridge.Companion::class)
class ShadowBrowserFfiBridgeCompanion {
    @Implementation
    fun __constructor__() {
        ShadowBrowserFfiBridge.ensureNativeLoadAttempted()
    }
}

/**
 * Robolectric shadow for [BrowserFfiBridge].
 *
 * - **Real native JNI mode** (when `libbrowser_app_ffi.so` + `libbrowser_jni.so` are built and
 *   discovered via `-PstitchNativeJniDir` / `STITCH_ANDROID_NATIVE_JNI_DIR` / `java.library.path`):
 *   every method delegates directly to the real [BrowserFfiBridge] JNI methods backed by the live
 *   Rust `crates/browser-app-ffi` + C99 `browser_jni.c` shared libraries.
 * - **JDK-only CI fallback mode** (when native `.so` binaries are absent on the runner): provides
 *   a deterministic in-process diagnostic bridge preserving the same contract so real
 *   [dev.rustbrowser.MainActivity] UI layout, `Bitmap` rendering, overlap detection, and
 *   truncation tests still execute cleanly in CI.
 */
@Implements(BrowserFfiBridge::class)
class ShadowBrowserFfiBridge {

    @RealObject
    private lateinit var realBridge: BrowserFfiBridge

    private data class SimTab(
        val id: Long,
        var url: String,
        var title: String,
        val history: MutableList<String> = mutableListOf(),
        var historyIndex: Int = 0
    )

    private var simInitialized: Boolean = false
    private val simTabs = mutableListOf<SimTab>()
    private var simActiveTabId: Long = -1L
    private var simHandoffMode: Int = BrowserFfiBridge.HANDOFF_HUMAN
    private var simEmergencyStopped: Boolean = false
    private var simZoom: Float = 1.0f
    private var simScrollX: Float = 0f
    private var simScrollY: Float = 0f
    private var simA11yRev: Long = 1L

    @Implementation
    fun isInitialized(): Boolean {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "isInitialized")
        }
        return simInitialized
    }

    @Implementation
    fun create(
        viewportWidth: Int,
        viewportHeight: Int,
        scaleFactor: Float,
        executionMode: Int
    ): Boolean {
        ensureNativeLoadAttempted()
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "create",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, viewportWidth),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, viewportHeight),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, scaleFactor),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, executionMode)
            )
        }
        simInitialized = true
        simHandoffMode = forcedHandoffModeOverride ?: BrowserFfiBridge.HANDOFF_HUMAN
        simEmergencyStopped = false
        simZoom = 1.0f
        simScrollX = 0f
        simScrollY = 0f
        return true
    }

    @Implementation
    fun destroy(): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "destroy")
        }
        simInitialized = false
        simTabs.clear()
        simActiveTabId = -1L
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun hotSwapMode(executionMode: Int): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "hotSwapMode",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, executionMode)
            )
        }
        return if (simInitialized) BrowserFfiBridge.FFI_OK else BrowserFfiBridge.FFI_ERR_NULL_POINTER
    }

    @Implementation
    fun updateViewportGeometryJson(
        width: Int,
        height: Int,
        devicePixelRatio: Float,
        safeTop: Int,
        safeRight: Int,
        safeBottom: Int,
        safeLeft: Int,
        orientation: Int
    ): String? {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "updateViewportGeometryJson",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, width),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, height),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, devicePixelRatio),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, safeTop),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, safeRight),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, safeBottom),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, safeLeft),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, orientation)
            )
        }
        if (!simInitialized) return null
        return JSONObject().apply {
            put("orientation", if (orientation == BrowserFfiBridge.ORIENTATION_LANDSCAPE) "landscape" else "portrait")
            put("touch_target_min_px", 48)
        }.toString()
    }

    @Implementation
    fun openTab(url: String): Long {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "openTab",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(String::class.java, url)
            )
        }
        if (!simInitialized) return -BrowserFfiBridge.FFI_ERR_NULL_POINTER.toLong()
        val id = nextSimTabId.incrementAndGet()
        val tab = SimTab(id = id, url = url, title = "Page $id", history = mutableListOf(url), historyIndex = 0)
        simTabs += tab
        simActiveTabId = id
        simA11yRev++
        return id
    }

    @Implementation
    fun switchTab(tabId: Long): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "switchTab",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Long::class.javaPrimitiveType, tabId)
            )
        }
        if (!simInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        val tab = simTabs.firstOrNull { it.id == tabId } ?: return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        simActiveTabId = tab.id
        simA11yRev++
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun closeTab(tabId: Long): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "closeTab",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Long::class.javaPrimitiveType, tabId)
            )
        }
        if (!simInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        val removed = simTabs.removeAll { it.id == tabId }
        if (!removed) return BrowserFfiBridge.FFI_ERR_TAB_NOT_FOUND
        if (simActiveTabId == tabId) {
            simActiveTabId = simTabs.lastOrNull()?.id ?: -1L
        }
        simA11yRev++
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun tabCount(): Long {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "tabCount")
        }
        return simTabs.size.toLong()
    }

    @Implementation
    fun submitOmniboxUrl(rawUrl: String): Int {
        recordedOmniboxSubmissions += rawUrl
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "submitOmniboxUrl",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(String::class.java, rawUrl)
            )
        }
        if (!simInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return BrowserFfiBridge.FFI_ERR_INVALID_ARGUMENT
        // Mirror current production behavior (bare words with spaces fail URL validation).
        if (trimmed.contains(' ') && !trimmed.contains("://")) {
            return BrowserFfiBridge.FFI_ERR_NAVIGATION_BLOCKED
        }
        val normalized = if (trimmed.contains("://") || trimmed.startsWith("about:")) trimmed else "https://$trimmed"
        val active = simTabs.firstOrNull { it.id == simActiveTabId }
        if (active == null) {
            val id = nextSimTabId.incrementAndGet()
            simTabs += SimTab(id = id, url = normalized, title = normalized, history = mutableListOf(normalized), historyIndex = 0)
            simActiveTabId = id
        } else {
            active.url = normalized
            active.title = normalized
            active.history.add(normalized)
            active.historyIndex = active.history.lastIndex
        }
        simA11yRev++
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun goBack(): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "goBack")
        }
        val active = simTabs.firstOrNull { it.id == simActiveTabId } ?: return BrowserFfiBridge.FFI_OK
        if (active.historyIndex > 0) {
            active.historyIndex--
            active.url = active.history[active.historyIndex]
        }
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun goForward(): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "goForward")
        }
        val active = simTabs.firstOrNull { it.id == simActiveTabId } ?: return BrowserFfiBridge.FFI_OK
        if (active.historyIndex + 1 < active.history.size) {
            active.historyIndex++
            active.url = active.history[active.historyIndex]
        }
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun reloadActiveTab(): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "reloadActiveTab")
        }
        return if (simInitialized) BrowserFfiBridge.FFI_OK else BrowserFfiBridge.FFI_ERR_NULL_POINTER
    }

    @Implementation
    fun dispatchTouchTap(x: Float, y: Float, fingerId: Int): String? {
        recordedTouchTaps += Triple(x, y, fingerId)
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "dispatchTouchTap",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, x),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, y),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, fingerId)
            )
        }
        if (!simInitialized) return null
        return JSONObject().apply {
            put("handled", false)
            put("x", x)
            put("y", y)
            put("finger_id", fingerId)
        }.toString()
    }

    @Implementation
    fun emergencyStop(): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(realBridge, BrowserFfiBridge::class.java, "emergencyStop")
        }
        if (!simInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        simHandoffMode = BrowserFfiBridge.HANDOFF_HUMAN
        simEmergencyStopped = true
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun setMediaPreferences(colorScheme: Int, contrast: Int, reducedMotion: Int): Int {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "setMediaPreferences",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, colorScheme),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, contrast),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, reducedMotion)
            )
        }
        return if (simInitialized) BrowserFfiBridge.FFI_OK else BrowserFfiBridge.FFI_ERR_NULL_POINTER
    }

    @Implementation
    fun uiSnapshotJson(
        includeTabs: Boolean,
        includeA11y: Boolean,
        lastA11yRevision: Long
    ): String? {
        if (isUsingRealNative) {
            val raw: String? = Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "uiSnapshotJson",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Boolean::class.javaPrimitiveType, includeTabs),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Boolean::class.javaPrimitiveType, includeA11y),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Long::class.javaPrimitiveType, lastA11yRevision)
            )
            val override = forcedHandoffModeOverride ?: return raw
            if (raw.isNullOrBlank()) return raw
            return try {
                val obj = JSONObject(raw)
                val handoff = obj.optJSONObject("handoff") ?: JSONObject().also { obj.put("handoff", it) }
                handoff.put("mode_code", override)
                handoff.put("mode", if (override == BrowserFfiBridge.HANDOFF_AI_AGENT) "ai_agent" else "human")
                obj.toString()
            } catch (_: Throwable) {
                raw
            }
        }
        if (!simInitialized) return null
        val active = simTabs.firstOrNull { it.id == simActiveTabId }
        val modeCode = forcedHandoffModeOverride ?: simHandoffMode
        return JSONObject().apply {
            put("tab_count", simTabs.size)
            put("can_go_back", active != null && active.historyIndex > 0)
            put("can_go_forward", active != null && active.historyIndex + 1 < active.history.size)
            put("is_loading", false)
            if (active != null) {
                put("active_tab", JSONObject().apply {
                    put("id", active.id)
                    put("url", active.url)
                    put("title", active.title)
                })
            }
            put("handoff", JSONObject().apply {
                put("mode_code", modeCode)
                put("mode", if (modeCode == BrowserFfiBridge.HANDOFF_AI_AGENT) "ai_agent" else "human")
                put("status_badge", if (modeCode == BrowserFfiBridge.HANDOFF_AI_AGENT) "AI Active" else "Human")
                put("emergency_stop_triggered", simEmergencyStopped)
            })
            put("a11y_revision", simA11yRev)
            put("a11y_unchanged", lastA11yRevision == simA11yRev)
            if (includeTabs) {
                val tabsArr = JSONArray()
                for (t in simTabs) {
                    tabsArr.put(JSONObject().apply {
                        put("id", t.id)
                        put("url", t.url)
                        put("title", t.title)
                        put("active", t.id == simActiveTabId)
                    })
                }
                put("tabs", tabsArr)
            }
        }.toString()
    }

    @Implementation
    fun renderViewportRgba(width: Int, height: Int): BrowserFfiBridge.ViewportRgbaFrame? {
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "renderViewportRgba",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, width),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, height)
            )
        }
        if (!simInitialized || width <= 0 || height <= 0) return null
        val w = width.coerceAtMost(512)
        val h = height.coerceAtMost(512)
        val rgba = ByteArray(w * h * 4)
        val activeIdx = simTabs.indexOfFirst { it.id == simActiveTabId }.coerceAtLeast(0)
        // Render a deterministic non-blank page surface whose accent band varies by active tab & scroll.
        val bandShift = ((simScrollY.toInt() / 4) + activeIdx * 23) and 0xFF
        for (y in 0 until h) {
            for (x in 0 until w) {
                val off = (y * w + x) * 4
                val isHeader = y < (h / 6).coerceAtLeast(16)
                val isCard = x in (w / 10)..(w * 9 / 10) && y in (h / 4)..(h / 2)
                when {
                    isHeader -> {
                        rgba[off] = ((53 + bandShift) and 0xFF).toByte()
                        rgba[off + 1] = 37.toByte()
                        rgba[off + 2] = 205.toByte()
                        rgba[off + 3] = 255.toByte()
                    }
                    isCard -> {
                        rgba[off] = 240.toByte()
                        rgba[off + 1] = ((242 - (activeIdx * 7)) and 0xFF).toByte()
                        rgba[off + 2] = 255.toByte()
                        rgba[off + 3] = 255.toByte()
                    }
                    else -> {
                        rgba[off] = 255.toByte()
                        rgba[off + 1] = 255.toByte()
                        rgba[off + 2] = 255.toByte()
                        rgba[off + 3] = 255.toByte()
                    }
                }
            }
        }
        return BrowserFfiBridge.ViewportRgbaFrame(w, h, rgba)
    }

    @Implementation
    fun scrollViewport(deltaY: Float, deltaX: Float): Int {
        recordedScrolls += Pair(deltaX, deltaY)
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "scrollViewport",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, deltaY),
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, deltaX)
            )
        }
        if (!simInitialized) return BrowserFfiBridge.FFI_ERR_NULL_POINTER
        simScrollX = (simScrollX + deltaX).coerceAtLeast(0f)
        simScrollY = (simScrollY + deltaY).coerceAtLeast(0f)
        return BrowserFfiBridge.FFI_OK
    }

    @Implementation
    fun setViewportZoom(zoomFactor: Float): Float? {
        recordedZooms += zoomFactor
        if (isUsingRealNative) {
            return Shadow.directlyOn(
                realBridge,
                BrowserFfiBridge::class.java,
                "setViewportZoom",
                org.robolectric.util.ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, zoomFactor)
            )
        }
        if (!simInitialized || !zoomFactor.isFinite() || zoomFactor <= 0f) return null
        simZoom = zoomFactor.coerceIn(0.5f, 4.0f)
        return simZoom
    }

    companion object {
        private val nextSimTabId = AtomicLong(0L)

        @Volatile
        private var loadAttempted: Boolean = false

        @Volatile
        var isUsingRealNative: Boolean = false
            private set

        @Volatile
        var forcedHandoffModeOverride: Int? = null

        val recordedOmniboxSubmissions = mutableListOf<String>()
        val recordedTouchTaps = mutableListOf<Triple<Float, Float, Int>>()
        val recordedScrolls = mutableListOf<Pair<Float, Float>>()
        val recordedZooms = mutableListOf<Float>()

        fun resetTelemetry() {
            forcedHandoffModeOverride = null
            recordedOmniboxSubmissions.clear()
            recordedTouchTaps.clear()
            recordedScrolls.clear()
            recordedZooms.clear()
        }

        @Synchronized
        fun ensureNativeLoadAttempted() {
            if (loadAttempted) return
            loadAttempted = true
            val dir = AndroidE2eConfig.nativeJniDir
            if (dir != null && dir.isDirectory) {
                val ffiLib = File(dir, System.mapLibraryName("browser_app_ffi"))
                val jniLib = File(dir, System.mapLibraryName("browser_jni"))
                if (ffiLib.isFile && jniLib.isFile) {
                    try {
                        System.load(ffiLib.absolutePath)
                        System.load(jniLib.absolutePath)
                        isUsingRealNative = true
                        println("[ANDROID-E2E] Loaded REAL native libraries from ${dir.absolutePath}")
                        return
                    } catch (err: Throwable) {
                        println("[ANDROID-E2E] Failed loading native libs from ${dir.absolutePath}: ${err.message}")
                    }
                }
            }
            try {
                System.loadLibrary("browser_app_ffi")
                System.loadLibrary("browser_jni")
                isUsingRealNative = true
                println("[ANDROID-E2E] Loaded REAL native libraries from java.library.path")
            } catch (_: UnsatisfiedLinkError) {
                isUsingRealNative = false
                println("[ANDROID-E2E] Native host .so not present on runner; using CI JVM fallback bridge.")
            }
        }
    }
}
