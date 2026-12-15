# Rust-browser Android Shell (`android/`)

Minimal, installable Android host shell (`dev.rustbrowser`) packaged over the Pure-Rust [`crates/browser-app-ffi`](../crates/browser-app-ffi/README.md) C-ABI shared library (`libbrowser_app_ffi.so`).

## Architecture & Privacy Guarantees

- **Zero telemetry & zero proprietary Google Play Services** — uses only the Android SDK stdlib (`minSdk = 26`, `targetSdk = 35`, `compileSdk = 35`), Kotlin stdlib, and a C99 JNI shim (`app/src/main/cpp/browser_jni.c`) bridging [`crates/browser-app-ffi/include/browser_app_ffi.h`](../crates/browser-app-ffi/include/browser_app_ffi.h).
- **Browser parity controls** (`MainActivity.kt`):
  - Omnibox URL bar + Go/Navigate with live Pure-Rust HTTP/HTTPS fetching (`net` feature)
  - Live RGBA Bitmap viewport rendering (`vector-render` + `layout`) with vertical touch scrolling
  - Back, Forward, and Reload navigation controls
  - New Tab and Tab Switcher dialog (list, switch, close)
  - Responsive Portrait/Landscape + safe-area inset viewport geometry reporting (`browser_app_update_viewport_geometry_json`) and WCAG 2.2 media preference sync (`browser_app_set_media_preferences`)
  - Instant Emergency Stop (`browser_app_emergency_stop`) and GUI/Headless execution mode + AI Handoff status toggle (`browser_app_hot_swap_mode`, `browser_app_handoff_state_json`)
  - TalkBack Accessibility Snapshot and `AccessibilityNodeProvider` virtual tree (`AccessibleViewportView.kt`, `browser_app_accessibility_snapshot_json`)

## Building Locally

1. Build `libbrowser_app_ffi.so` for Android ARM64 (`aarch64-linux-android`) with `--no-default-features --features net,vector-render,layout --release` and copy it into `android/app/src/main/jniLibs/arm64-v8a/libbrowser_app_ffi.so`.
2. Run the committed Gradle wrapper inside `android/` to build the debug-signed installable APK (or pass `-PrustBrowserVersionCode` and `-PrustBrowserVersionName` to override defaults `1` / `"0.1.0"`):

   ```bash
   cd android && ./gradlew --no-daemon assembleDebug
   ```

   Output APK: `android/app/build/outputs/apk/debug/app-debug.apk`.

## Release Signing & Monotonic Upgrades

`android/app/build.gradle.kts` supports optional v2/v3 release signing driven by either environment variables (`ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) or Gradle properties (`-PandroidKeystorePath`, `-PandroidKeystorePassword`, `-PandroidKeyAlias`, `-PandroidKeyPassword`):

- When all four signing credentials are present and the keystore file exists, `./gradlew assembleRelease` signs `app-release.apk` with v2/v3 signatures.
- When signing credentials are omitted (for local builds or CI runners without secrets configured), Gradle falls back gracefully to `app-release-unsigned.apk` alongside `app-debug.apk`.
- Release `versionCode` is driven monotonically from `.github/prerelease-manifest.json` (`android.version_code`) via `-PrustBrowserVersionCode` and `-PrustBrowserVersionName`.

### In-Place Upgrades via External Updaters (Obtainium / F-Droid)

To keep the Android permission footprint minimal (`android.permission.INTERNET` only, zero `REQUEST_INSTALL_PACKAGES` and `android:allowBackup="false"`), in-place upgrades are supported via external updaters once persistent CI signing secrets (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) are configured:

- **GitHub Releases / Obtainium:** Track `https://github.com/Gui100000/Rust-browser` prereleases matching `rust-browser-<version>-android-arm64-release.apk` and verify the release certificate SHA-256 fingerprint published in the release notes.
- **Note for early debug-APK testers:** Installing a persistently signed release APK over an ephemeral debug-signed APK requires one initial uninstall/reinstall; subsequent signed releases with strictly increasing `versionCode` upgrade in place while preserving local app data.

## CI Artifact Packaging

- On-demand builds in [`.github/workflows/build-artifacts.yml`](../.github/workflows/build-artifacts.yml) run the `android-apk` job (dependent on `mobile-ffi-android`), verify the APK contents (`AndroidManifest.xml`, `classes.dex`, `lib/arm64-v8a/libbrowser_app_ffi.so`, `lib/arm64-v8a/libbrowser_jni.so`), and upload `rust-browser-android-arm64-apk` with `SHA256SUMS.txt`.
- Manifest-driven prereleases in [`.github/workflows/prerelease-windows-android.yml`](../.github/workflows/prerelease-windows-android.yml) validate `android.version_code`, pass `-PrustBrowserVersionCode` / `-PrustBrowserVersionName` to Gradle, verify `aapt2 dump badging` (and `apksigner verify --print-certs` when signed), and publish the Android ARM64 prerelease with `SHA256SUMS.txt`.
