package dev.rustbrowser.e2e

import org.robolectric.RobolectricTestRunner
import org.robolectric.internal.bytecode.InstrumentationConfiguration
import java.io.File

/**
 * Custom [RobolectricTestRunner] that enables 100% real, un-instrumented JNI execution against
 * host-compiled `libbrowser_app_ffi.so` + `libbrowser_jni.so` whenever the native libraries are
 * available (`-PstitchNativeJniDir` / `STITCH_ANDROID_NATIVE_JNI_DIR`), while transparently
 * falling back to [ShadowBrowserFfiBridge] on JDK-only CI runners without Rust native artifacts.
 */
class AndroidE2eRobolectricTestRunner(testClass: Class<*>) : RobolectricTestRunner(testClass) {

    override fun createClassLoaderConfig(method: org.junit.runners.model.FrameworkMethod): InstrumentationConfiguration {
        val base = super.createClassLoaderConfig(method)
        if (!hasRealHostNativeLibs()) {
            return base
        }
        val builder = InstrumentationConfiguration.Builder(base)
        builder.doNotAcquireClass("dev.rustbrowser.BrowserFfiBridge")
        builder.doNotAcquireClass("dev.rustbrowser.BrowserFfiBridge\$Companion")
        builder.doNotAcquireClass("dev.rustbrowser.BrowserFfiBridge\$ViewportRgbaFrame")
        builder.doNotAcquireClass("dev.rustbrowser.AndroidUiFormattersKt")
        builder.doNotAcquireClass("dev.rustbrowser.EmergencyStopBanner")
        builder.doNotAcquireClass("dev.rustbrowser.BottomBarButtonWidthsDp")
        return builder.build()
    }

    companion object {
        fun hasRealHostNativeLibs(): Boolean {
            val dir = AndroidE2eConfig.nativeJniDir ?: return false
            if (!dir.isDirectory) return false
            val ffiLib = File(dir, System.mapLibraryName("browser_app_ffi"))
            val jniLib = File(dir, System.mapLibraryName("browser_jni"))
            return ffiLib.isFile && jniLib.isFile
        }
    }
}
