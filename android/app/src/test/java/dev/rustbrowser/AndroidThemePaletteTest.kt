package dev.rustbrowser

import android.content.res.Configuration
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.pow

class AndroidThemePaletteTest {

    private fun srgbChannelToLinear(channel: Int): Double {
        val normalized = (channel and 0xFF) / 255.0
        return if (normalized <= 0.04045) {
            normalized / 12.92
        } else {
            ((normalized + 0.055) / 1.055).pow(2.4)
        }
    }

    private fun relativeLuminance(argb: Int): Double {
        val r = srgbChannelToLinear((argb shr 16) and 0xFF)
        val g = srgbChannelToLinear((argb shr 8) and 0xFF)
        val b = srgbChannelToLinear(argb and 0xFF)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    private fun contrastRatio(a: Int, b: Int): Double {
        val la = relativeLuminance(a)
        val lb = relativeLuminance(b)
        val lighter = maxOf(la, lb)
        val darker = minOf(la, lb)
        return (lighter + 0.05) / (darker + 0.05)
    }

    @Test
    fun nightModeDetectionHandlesAllUiModeStates() {
        assertTrue(isNightModeUiMode(Configuration.UI_MODE_NIGHT_YES))
        assertTrue(
            isNightModeUiMode(
                Configuration.UI_MODE_TYPE_NORMAL or Configuration.UI_MODE_NIGHT_YES
            )
        )
        assertFalse(isNightModeUiMode(Configuration.UI_MODE_NIGHT_NO))
        assertFalse(isNightModeUiMode(Configuration.UI_MODE_NIGHT_UNDEFINED))
    }

    @Test
    fun chromePaletteDistinguishesLightDarkAndAiMode() {
        val light = AndroidChromePalette.forNightMode(false)
        val dark = AndroidChromePalette.forNightMode(true)

        assertFalse(light.isDark)
        assertTrue(dark.isDark)
        assertTrue(light.useLightStatusBarIcons)
        assertTrue(light.useLightNavBarIcons)
        assertFalse(dark.useLightStatusBarIcons)
        assertFalse(dark.useLightNavBarIcons)

        // Human chrome surfaces switch cleanly between light and dark.
        assertNotEquals(light.rootSurface, dark.rootSurface)
        assertNotEquals(light.humanTopBg, dark.humanTopBg)
        assertNotEquals(light.humanOmniboxBg, dark.humanOmniboxBg)
        assertNotEquals(light.bottomBarBg, dark.bottomBarBg)
        assertNotEquals(light.navPillBg, dark.navPillBg)

        // AI-mode indigo styling remains visually distinct from Human mode in both themes.
        assertNotEquals(light.humanTopBg, light.aiTopBg)
        assertNotEquals(dark.humanTopBg, dark.aiTopBg)
        assertNotEquals(dark.humanOmniboxBg, dark.aiOmniboxBg)
        assertNotEquals(dark.humanAccent, dark.aiAccent)
        assertEquals(light.aiTopBg, dark.aiTopBg)
        assertEquals(light.aiAccent, dark.aiAccent)
    }

    @Test
    fun chromePalettesMeetWcagAaContrastThresholds() {
        for (palette in listOf(AndroidChromePalette.LIGHT, AndroidChromePalette.DARK)) {
            val tag = if (palette.isDark) "dark" else "light"

            // Normal text >= 4.5:1
            assertTrue(
                "$tag: inkPrimary on humanOmniboxBg",
                contrastRatio(palette.inkPrimary, palette.humanOmniboxBg) >= 4.5
            )
            assertTrue(
                "$tag: inkMuted on humanOmniboxBg",
                contrastRatio(palette.inkMuted, palette.humanOmniboxBg) >= 4.5
            )
            assertTrue(
                "$tag: inkPrimary on navPillBg",
                contrastRatio(palette.inkPrimary, palette.navPillBg) >= 4.5
            )
            assertTrue(
                "$tag: humanOnAccent on humanAccent",
                contrastRatio(palette.humanOnAccent, palette.humanAccent) >= 4.5
            )
            assertTrue(
                "$tag: aiOnAccent on aiAccent",
                contrastRatio(palette.aiOnAccent, palette.aiAccent) >= 4.5
            )
            assertTrue(
                "$tag: white text on aiOmniboxBg",
                contrastRatio(0xFFFFFFFF.toInt(), palette.aiOmniboxBg) >= 4.5
            )
            assertTrue(
                "$tag: aiHintText on aiOmniboxBg",
                contrastRatio(palette.aiHintText, palette.aiOmniboxBg) >= 4.5
            )
            assertTrue(
                "$tag: white text on crimsonStopBg",
                contrastRatio(0xFFFFFFFF.toInt(), palette.crimsonStopBg) >= 4.5
            )
            assertTrue(
                "$tag: statusInfoText on statusInfoBg",
                contrastRatio(palette.statusInfoText, palette.statusInfoBg) >= 4.5
            )
            assertTrue(
                "$tag: statusErrorText on statusErrorBg",
                contrastRatio(palette.statusErrorText, palette.statusErrorBg) >= 4.5
            )

            // UI borders & non-text controls >= 3.0:1
            assertTrue(
                "$tag: humanBorder on humanTopBg",
                contrastRatio(palette.humanBorder, palette.humanTopBg) >= 3.0
            )
            assertTrue(
                "$tag: humanBorder on humanOmniboxBg",
                contrastRatio(palette.humanBorder, palette.humanOmniboxBg) >= 3.0
            )
            assertTrue(
                "$tag: navPillBorder on navPillBg",
                contrastRatio(palette.navPillBorder, palette.navPillBg) >= 3.0
            )
            assertTrue(
                "$tag: aiOmniboxBorder on aiTopBg",
                contrastRatio(palette.aiOmniboxBorder, palette.aiTopBg) >= 3.0
            )

            // Sheet, rail, warning, success, and risk-badge tokens: WCAG 2.2 AA
            assertTrue(
                "$tag: inkPrimary on sheetSurface",
                contrastRatio(palette.inkPrimary, palette.sheetSurface) >= 4.5
            )
            assertTrue(
                "$tag: inkMuted on sheetSurface",
                contrastRatio(palette.inkMuted, palette.sheetSurface) >= 4.5
            )
            assertTrue(
                "$tag: inkPrimary on sheetSurfaceElevated",
                contrastRatio(palette.inkPrimary, palette.sheetSurfaceElevated) >= 4.5
            )
            assertTrue(
                "$tag: inkMuted on sheetSurfaceElevated",
                contrastRatio(palette.inkMuted, palette.sheetSurfaceElevated) >= 4.5
            )
            assertTrue(
                "$tag: inkPrimary on sheetHeaderSurface",
                contrastRatio(palette.inkPrimary, palette.sheetHeaderSurface) >= 4.5
            )
            assertTrue(
                "$tag: sheetButtonSecondaryText on sheetButtonSecondaryBg",
                contrastRatio(palette.sheetButtonSecondaryText, palette.sheetButtonSecondaryBg) >= 4.5
            )
            assertTrue(
                "$tag: sheetWarningText on sheetWarningBg",
                contrastRatio(palette.sheetWarningText, palette.sheetWarningBg) >= 4.5
            )
            assertTrue(
                "$tag: statusSuccessText on sheetSurface",
                contrastRatio(palette.statusSuccessText, palette.sheetSurface) >= 4.5
            )
            assertTrue(
                "$tag: statusErrorText on sheetSurface",
                contrastRatio(palette.statusErrorText, palette.sheetSurface) >= 4.5
            )
            assertTrue(
                "$tag: riskBadgeText on riskCriticalBg",
                contrastRatio(palette.riskBadgeText, palette.riskCriticalBg) >= 4.5
            )
            assertTrue(
                "$tag: riskBadgeText on crimsonStopBg",
                contrastRatio(palette.riskBadgeText, palette.crimsonStopBg) >= 4.5
            )
            assertTrue(
                "$tag: riskBadgeText on riskMediumBg",
                contrastRatio(palette.riskBadgeText, palette.riskMediumBg) >= 4.5
            )
            assertTrue(
                "$tag: sheetBorder on sheetSurface",
                contrastRatio(palette.sheetBorder, palette.sheetSurface) >= 3.0
            )
            assertTrue(
                "$tag: sheetBorder on sheetSurfaceElevated",
                contrastRatio(palette.sheetBorder, palette.sheetSurfaceElevated) >= 3.0
            )
        }

        // Light vs dark sheet surface distinction
        assertNotEquals(AndroidChromePalette.LIGHT.sheetSurface, AndroidChromePalette.DARK.sheetSurface)
        assertNotEquals(AndroidChromePalette.LIGHT.sheetSurfaceElevated, AndroidChromePalette.DARK.sheetSurfaceElevated)
        assertNotEquals(AndroidChromePalette.LIGHT.sheetHeaderSurface, AndroidChromePalette.DARK.sheetHeaderSurface)
        assertNotEquals(AndroidChromePalette.LIGHT.sheetButtonSecondaryBg, AndroidChromePalette.DARK.sheetButtonSecondaryBg)
        assertNotEquals(AndroidChromePalette.LIGHT.sheetWarningBg, AndroidChromePalette.DARK.sheetWarningBg)
    }

    @Test
    fun viewportOverlayPalettesDistinguishLightAndDarkAndMeetWcagAa() {
        val light = ViewportOverlayPalette.forNightMode(false)
        val dark = ViewportOverlayPalette.forNightMode(true)

        assertNotEquals(light.canvasBg, dark.canvasBg)
        assertNotEquals(light.emptyBg, dark.emptyBg)
        assertNotEquals(light.cardBg, dark.cardBg)
        assertNotEquals(light.headerText, dark.headerText)

        for ((tag, palette) in listOf("light" to light, "dark" to dark)) {
            assertTrue(
                "$tag: headerText on cardBg",
                contrastRatio(palette.headerText, palette.cardBg) >= 4.5
            )
            assertTrue(
                "$tag: errorHeaderText on cardBg",
                contrastRatio(palette.errorHeaderText, palette.cardBg) >= 4.5
            )
            assertTrue(
                "$tag: bodyText on cardBg",
                contrastRatio(palette.bodyText, palette.cardBg) >= 4.5
            )
            assertTrue(
                "$tag: cardBorder on cardBg",
                contrastRatio(palette.cardBorder, palette.cardBg) >= 3.0
            )
            assertTrue(
                "$tag: loadingBar on canvasBg",
                contrastRatio(palette.loadingBar, palette.canvasBg) >= 3.0
            )
            assertTrue(
                "$tag: focusOutline on canvasBg",
                contrastRatio(palette.focusOutline, palette.canvasBg) >= 3.0
            )
        }
    }

    @Test
    fun highContrastPalettesMeetEnhancedWcagThresholds() {
        assertEquals(
            AndroidChromePalette.LIGHT_HIGH_CONTRAST,
            AndroidChromePalette.forTheme(isNightMode = false, isHighContrast = true)
        )
        assertEquals(
            AndroidChromePalette.DARK_HIGH_CONTRAST,
            AndroidChromePalette.forTheme(isNightMode = true, isHighContrast = true)
        )

        for ((tag, palette) in listOf(
            "light-hc" to AndroidChromePalette.LIGHT_HIGH_CONTRAST,
            "dark-hc" to AndroidChromePalette.DARK_HIGH_CONTRAST
        )) {
            assertTrue(
                "$tag: inkPrimary on humanOmniboxBg >= 7.0",
                contrastRatio(palette.inkPrimary, palette.humanOmniboxBg) >= 7.0
            )
            assertTrue(
                "$tag: inkMuted on humanOmniboxBg >= 7.0",
                contrastRatio(palette.inkMuted, palette.humanOmniboxBg) >= 7.0
            )
            assertTrue(
                "$tag: humanOnAccent on humanAccent >= 7.0",
                contrastRatio(palette.humanOnAccent, palette.humanAccent) >= 7.0
            )
            assertTrue(
                "$tag: aiOnAccent on aiAccent >= 7.0",
                contrastRatio(palette.aiOnAccent, palette.aiAccent) >= 7.0
            )
            assertTrue(
                "$tag: white text on crimsonStopBg >= 4.5",
                contrastRatio(0xFFFFFFFF.toInt(), palette.crimsonStopBg) >= 4.5
            )
            assertTrue(
                "$tag: statusInfoText on statusInfoBg >= 7.0",
                contrastRatio(palette.statusInfoText, palette.statusInfoBg) >= 7.0
            )
            assertTrue(
                "$tag: statusErrorText on statusErrorBg >= 7.0",
                contrastRatio(palette.statusErrorText, palette.statusErrorBg) >= 7.0
            )
            assertTrue(
                "$tag: humanBorder on humanTopBg >= 7.0",
                contrastRatio(palette.humanBorder, palette.humanTopBg) >= 7.0
            )
            assertTrue(
                "$tag: navPillBorder on navPillBg >= 7.0",
                contrastRatio(palette.navPillBorder, palette.navPillBg) >= 7.0
            )
            assertTrue(
                "$tag: inkPrimary on sheetSurface >= 7.0",
                contrastRatio(palette.inkPrimary, palette.sheetSurface) >= 7.0
            )
            assertTrue(
                "$tag: inkMuted on sheetSurface >= 7.0",
                contrastRatio(palette.inkMuted, palette.sheetSurface) >= 7.0
            )
            assertTrue(
                "$tag: inkPrimary on sheetSurfaceElevated >= 7.0",
                contrastRatio(palette.inkPrimary, palette.sheetSurfaceElevated) >= 7.0
            )
            assertTrue(
                "$tag: inkPrimary on sheetHeaderSurface >= 7.0",
                contrastRatio(palette.inkPrimary, palette.sheetHeaderSurface) >= 7.0
            )
            assertTrue(
                "$tag: sheetButtonSecondaryText on sheetButtonSecondaryBg >= 7.0",
                contrastRatio(palette.sheetButtonSecondaryText, palette.sheetButtonSecondaryBg) >= 7.0
            )
            assertTrue(
                "$tag: sheetWarningText on sheetWarningBg >= 7.0",
                contrastRatio(palette.sheetWarningText, palette.sheetWarningBg) >= 7.0
            )
            assertTrue(
                "$tag: statusSuccessText on sheetSurface >= 7.0",
                contrastRatio(palette.statusSuccessText, palette.sheetSurface) >= 7.0
            )
            assertTrue(
                "$tag: statusErrorText on sheetSurface >= 7.0",
                contrastRatio(palette.statusErrorText, palette.sheetSurface) >= 7.0
            )
            assertTrue(
                "$tag: riskBadgeText on riskCriticalBg >= 7.0",
                contrastRatio(palette.riskBadgeText, palette.riskCriticalBg) >= 7.0
            )
            assertTrue(
                "$tag: riskBadgeText on riskMediumBg >= 7.0",
                contrastRatio(palette.riskBadgeText, palette.riskMediumBg) >= 7.0
            )
            assertTrue(
                "$tag: sheetBorder on sheetSurface >= 7.0",
                contrastRatio(palette.sheetBorder, palette.sheetSurface) >= 7.0
            )
            assertTrue(
                "$tag: sheetBorder on sheetSurfaceElevated >= 7.0",
                contrastRatio(palette.sheetBorder, palette.sheetSurfaceElevated) >= 7.0
            )
        }

        val lightOverlayHc = ViewportOverlayPalette.forTheme(isNightMode = false, isHighContrast = true)
        val darkOverlayHc = ViewportOverlayPalette.forTheme(isNightMode = true, isHighContrast = true)
        assertEquals(ViewportOverlayPalette.LIGHT_HIGH_CONTRAST, lightOverlayHc)
        assertEquals(ViewportOverlayPalette.DARK_HIGH_CONTRAST, darkOverlayHc)

        for ((tag, palette) in listOf("light-hc" to lightOverlayHc, "dark-hc" to darkOverlayHc)) {
            assertTrue(
                "$tag: headerText on cardBg >= 7.0",
                contrastRatio(palette.headerText, palette.cardBg) >= 7.0
            )
            assertTrue(
                "$tag: errorHeaderText on cardBg >= 7.0",
                contrastRatio(palette.errorHeaderText, palette.cardBg) >= 7.0
            )
            assertTrue(
                "$tag: bodyText on cardBg >= 7.0",
                contrastRatio(palette.bodyText, palette.cardBg) >= 7.0
            )
            assertTrue(
                "$tag: cardBorder on cardBg >= 7.0",
                contrastRatio(palette.cardBorder, palette.cardBg) >= 7.0
            )
            assertTrue(
                "$tag: focusOutline on canvasBg >= 4.5",
                contrastRatio(palette.focusOutline, palette.canvasBg) >= 4.5
            )
        }
    }
}
