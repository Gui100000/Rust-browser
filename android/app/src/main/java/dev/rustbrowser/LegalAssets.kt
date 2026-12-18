package dev.rustbrowser

import android.content.res.AssetManager
import java.io.IOException

/**
 * Bundled offline legal documents packaged under `assets/legal/` in the Android APK.
 */
internal enum class LegalDocument(
    val assetPath: String,
    val buttonLabel: String,
    val heading: String,
    val contentDescription: String
) {
    PROJECT_LICENSE(
        assetPath = "legal/LICENSE",
        buttonLabel = "License",
        heading = "Rust-browser License",
        contentDescription = "Show Rust-browser project license"
    ),
    THIRD_PARTY_LICENSES(
        assetPath = "legal/THIRD_PARTY_LICENSES.txt",
        buttonLabel = "Third-Party",
        heading = "Third-Party Open Source Licenses",
        contentDescription = "Show third-party open source crate licenses"
    ),
    UPSTREAM_NOTICES(
        assetPath = "legal/NOTICE",
        buttonLabel = "Notices",
        heading = "Third-Party Copyright Notices",
        contentDescription = "Show upstream third-party copyright notices"
    )
}

internal object LegalAssets {
    internal const val FALLBACK_UNAVAILABLE_MESSAGE =
        "This license document is unavailable in this build. Please reinstall the app or check the repository for full license texts."

    fun loadDocument(assets: AssetManager, document: LegalDocument): String {
        return try {
            assets.open(document.assetPath).bufferedReader(Charsets.UTF_8).use { reader ->
                reader.readText().trim().ifEmpty { FALLBACK_UNAVAILABLE_MESSAGE }
            }
        } catch (_: IOException) {
            FALLBACK_UNAVAILABLE_MESSAGE
        }
    }
}
