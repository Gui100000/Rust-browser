# Rust-browser Android Shell (`android/`)

Minimal, installable Android host shell (`dev.rustbrowser`) packaged over the Pure-Rust [`crates/browser-app-ffi`](../crates/browser-app-ffi/README.md) C-ABI shared library (`libbrowser_app_ffi.so`).

## Architecture & Privacy Guarantees

- **Zero telemetry & zero proprietary Google Play Services** — uses only the Android SDK stdlib (`minSdk = 26`, `targetSdk = 35`, `compileSdk = 35`), Kotlin stdlib, and a C99 JNI shim (`app/src/main/cpp/browser_jni.c`) bridging [`crates/browser-app-ffi/include/browser_app_ffi.h`](../crates/browser-app-ffi/include/browser_app_ffi.h).
- **Browser parity controls** (`MainActivity.kt`):
  - Omnibox URL bar + Go/Navigate
  - Back, Forward, and Reload navigation controls
  - New Tab and Tab Switcher dialog (list, switch, close)
  - Responsive Portrait/Landscape + safe-area inset viewport geometry reporting (`browser_app_update_viewport_geometry_json`) and WCAG 2.2 media preference sync (`browser_app_set_media_preferences`)
  - Instant Emergency Stop (`browser_app_emergency_stop`) and GUI/Headless execution mode + AI Handoff status toggle (`browser_app_hot_swap_mode`, `browser_app_handoff_state_json`)
  - TalkBack Accessibility Snapshot hook (`browser_app_accessibility_snapshot_json`)

## Building Locally

1. Build `libbrowser_app_ffi.so` for Android ARM64 (`aarch64-linux-android`) with `--no-default-features --release` and copy it into `android/app/src/main/jniLibs/arm64-v8a/libbrowser_app_ffi.so`.
2. Run the committed Gradle wrapper inside `android/` to build the debug-signed installable APK:

   ```bash
   cd android && ./gradlew --no-daemon assembleDebug
   ```

   Output APK: `android/app/build/outputs/apk/debug/app-debug.apk`.

## CI Artifact Packaging

On-demand builds in [`.github/workflows/build-artifacts.yml`](../.github/workflows/build-artifacts.yml) run the `android-apk` job (dependent on `mobile-ffi-android`), verify the APK contents (`AndroidManifest.xml`, `classes.dex`, `lib/arm64-v8a/libbrowser_app_ffi.so`, `lib/arm64-v8a/libbrowser_jni.so`), and upload `rust-browser-android-arm64-apk` with `SHA256SUMS.txt`.
