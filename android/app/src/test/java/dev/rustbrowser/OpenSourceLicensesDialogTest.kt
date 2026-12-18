package dev.rustbrowser

import android.view.ViewGroup
import android.widget.Button
import android.widget.ScrollView
import android.widget.TextView
import dev.rustbrowser.AndroidBrowserE2EHarness.DeviceProfile
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Verifies that `assets/legal/{LICENSE,THIRD_PARTY_LICENSES.txt,NOTICE}` are packaged by Gradle
 * and rendered cleanly in the TalkBack-accessible Open Source Licenses dialog in [MainActivity].
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34])
class OpenSourceLicensesDialogTest {

    @Test
    fun bundledLegalAssetsAreReadableOffline() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val assets = harness.activity.assets
            for (doc in LegalDocument.values()) {
                val text = LegalAssets.loadDocument(assets, doc)
                assertTrue(
                    "Expected non-empty bundled legal asset for ${doc.assetPath}",
                    text.isNotBlank()
                )
                assertFalse(
                    "Expected real legal asset instead of fallback for ${doc.assetPath}",
                    text == LegalAssets.FALLBACK_UNAVAILABLE_MESSAGE
                )
            }
        }
    }

    @Test
    fun openSourceLicensesDialogDisplaysAndSwitchesDocumentsWithAccessibleControls() {
        AndroidBrowserE2EHarness.launch(DeviceProfile.PHONE_PORTRAIT).use { harness ->
            val dialog = harness.activity.showOpenSourceLicensesDialog()
            assertTrue("Dialog should be showing", dialog.isShowing)

            val root = dialog.window?.decorView as? ViewGroup
            assertNotNull("Dialog decorView should be available", root)

            val buttons = collectViews<Button>(root!!)
            val licenseBtn = buttons.firstOrNull { it.text.toString() == "License" }
            val thirdPartyBtn = buttons.firstOrNull { it.text.toString() == "Third-Party" }
            val noticesBtn = buttons.firstOrNull { it.text.toString() == "Notices" }

            assertNotNull("License selector button must exist", licenseBtn)
            assertNotNull("Third-Party selector button must exist", thirdPartyBtn)
            assertNotNull("Notices selector button must exist", noticesBtn)

            val minTouchPx = (BOTTOM_BAR_MIN_TOUCH_DP * harness.activity.resources.displayMetrics.density).toInt()
            for (btn in listOf(licenseBtn!!, thirdPartyBtn!!, noticesBtn!!)) {
                assertTrue(
                    "Selector button '${btn.text}' minHeight must be >= 48dp",
                    btn.minHeight >= minTouchPx
                )
                assertFalse(
                    "Selector button '${btn.text}' must have TalkBack contentDescription",
                    btn.contentDescription.isNullOrBlank()
                )
            }

            val scrollView = root.findViewWithTag<ScrollView>(MainActivity.LEGAL_DOCUMENT_SCROLL_TAG)
            assertNotNull("Dialog must contain the tagged legal document ScrollView", scrollView)
            val bodyText =
                scrollView!!.findViewWithTag<TextView>(MainActivity.LEGAL_DOCUMENT_BODY_TAG)
            assertNotNull("ScrollView must contain the tagged legal document TextView", bodyText)

            val initialText = bodyText!!.text.toString()
            assertTrue("Initial LICENSE text should be non-empty", initialText.isNotBlank())

            thirdPartyBtn.performClick()
            val thirdPartyText = bodyText.text.toString()
            assertTrue("Third-party license text should be non-empty", thirdPartyText.isNotBlank())
            assertFalse(
                "Switching to Third-Party should update displayed content",
                thirdPartyText == initialText
            )

            noticesBtn.performClick()
            val noticesText = bodyText.text.toString()
            assertTrue("NOTICE text should be non-empty", noticesText.isNotBlank())
            assertFalse(
                "Switching to Notices should update displayed content",
                noticesText == thirdPartyText
            )
            assertFalse(
                "NOTICE text should differ from LICENSE text",
                noticesText == initialText
            )

            dialog.dismiss()
        }
    }

    private inline fun <reified T> collectViews(root: ViewGroup): List<T> {
        val result = mutableListOf<T>()
        val queue = ArrayDeque<ViewGroup>()
        queue.add(root)
        while (queue.isNotEmpty()) {
            val group = queue.removeFirst()
            for (i in 0 until group.childCount) {
                val child = group.getChildAt(i)
                if (child is T) {
                    result.add(child)
                }
                if (child is ViewGroup) {
                    queue.add(child)
                }
            }
        }
        return result
    }
}
