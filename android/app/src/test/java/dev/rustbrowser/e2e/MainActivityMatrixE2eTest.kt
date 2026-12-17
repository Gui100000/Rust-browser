package dev.rustbrowser.e2e

import dev.rustbrowser.MainActivity
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Real `MainActivity` + `AccessibleViewportView` lifecycle, layout audit, and `Bitmap` screenshot
 * verification across Phone (`412x915dp`), Small Phone (`360x640dp`), and Tablet (`800x1280dp`)
 * in both Portrait and Landscape orientations.
 */
@RunWith(AndroidE2eRobolectricTestRunner::class)
@Config(
    sdk = [34],
    shadows = [ShadowBrowserFfiBridgeCompanion::class, ShadowBrowserFfiBridge::class]
)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class MainActivityMatrixE2eTest {

    private val diagnostics = KnownBugDiagnosticCollector("MainActivityMatrixE2e")

    @Before
    fun setUp() {
        ShadowBrowserFfiBridge.resetTelemetry()
    }

    @After
    fun tearDown() {
        diagnostics.writeJsonReportIfConfigured()
    }

    @Test
    @Config(qualifiers = "w412dp-h915dp-port-xhdpi")
    fun phonePortrait412x915RendersNonBlankAndAuditsLayout() {
        runMatrixCase("phone_portrait_412x915", 412, 915)
    }

    @Test
    @Config(qualifiers = "w915dp-h412dp-land-xhdpi")
    fun phoneLandscape915x412RendersNonBlankAndAuditsLayout() {
        runMatrixCase("phone_landscape_915x412", 915, 412)
    }

    @Test
    @Config(qualifiers = "w360dp-h640dp-port-xhdpi")
    fun smallPhonePortrait360x640RendersNonBlankAndAuditsLayout() {
        runMatrixCase("small_phone_portrait_360x640", 360, 640)
    }

    @Test
    @Config(qualifiers = "w640dp-h360dp-land-xhdpi")
    fun smallPhoneLandscape640x360RendersNonBlankAndAuditsLayout() {
        runMatrixCase("small_phone_landscape_640x360", 640, 360)
    }

    @Test
    @Config(qualifiers = "w800dp-h1280dp-port-xhdpi")
    fun tabletPortrait800x1280RendersNonBlankAndAuditsLayout() {
        runMatrixCase("tablet_portrait_800x1280", 800, 1280)
    }

    @Test
    @Config(qualifiers = "w1280dp-h800dp-land-xhdpi")
    fun tabletLandscape1280x800RendersNonBlankAndAuditsLayout() {
        runMatrixCase("tablet_landscape_1280x800", 1280, 800)
    }

    private fun runMatrixCase(label: String, widthDp: Int, heightDp: Int) {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        try {
            val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
            val widthPx = (widthDp * density).toInt()
            val heightPx = (heightDp * density).toInt()

            MainActivityHarness.drainAsync(activity)
            MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)
            MainActivityHarness.drainAsync(activity)
            MainActivityHarness.forceMeasureAndLayout(activity, widthPx, heightPx)

            val views = MainActivityHarness.findViews(activity)
            assertTrue("Viewport width must be > 0 in $label", views.viewportSurface.width > 0)
            assertTrue("Viewport height must be > 0 in $label", views.viewportSurface.height > 0)

            // Capture full Activity chrome + viewport Bitmap and verify real non-blank pixels.
            val fullStats = AndroidScreenshotCapture.captureView(
                views.rootLayout,
                artifactName = "matrix_$label"
            )
            assertTrue(
                "Rendered MainActivity bitmap must be non-blank in $label " +
                    "(colors=${fullStats.uniqueSampledColors}, stdDev=${fullStats.luminanceStdDev})",
                fullStats.isNonBlank
            )

            // Run automated view hierarchy overlap, clipping, touch-target, and truncation audit.
            val audit = AndroidLayoutAudit.auditViewHierarchy(views.rootLayout, density = density)
            println("[ANDROID-E2E][Matrix][$label] ${audit.summary()} | screenshot=${fullStats.savedPngFile?.name ?: "memory-only"}")

            diagnostics.recordProbe(
                bugId = "BUG-5-$label",
                title = "Layout overlap/clipping/touch-target/truncation audit ($label)",
                passed = audit.isClean,
                observed = audit.summary(),
                expected = "0 overlaps, 0 clippings, 0 sub-48dp touch targets, 0 truncations"
            )
        } finally {
            controller.destroy()
        }
    }
}
