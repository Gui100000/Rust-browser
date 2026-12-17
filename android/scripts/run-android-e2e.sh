#!/usr/bin/env bash
# End-to-end Android test harness runner.
#
# Builds the real host `libbrowser_app_ffi.so` (Rust) and `libbrowser_jni.so` (C99 JNI shim),
# executes the Robolectric real-UI + real-JNI suite with optional PNG screenshot capture,
# verifies `androidTest` compilation, runs the C99 JNI ASan/UBSan test, and runs the Rust-side
# `android_ffi_e2e_harness` suite.
#
# Usage:
#   ./android/scripts/run-android-e2e.sh
#   STITCH_E2E_ARTIFACT_DIR=/tmp/android-e2e-artifacts ./android/scripts/run-android-e2e.sh
#   STITCH_E2E_STRICT_BUGS=1 ./android/scripts/run-android-e2e.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${ANDROID_DIR}/.." && pwd)"

HOST_JNI_DIR="${ANDROID_DIR}/app/build/host-jni"
ARTIFACT_DIR="${STITCH_E2E_ARTIFACT_DIR:-${ANDROID_DIR}/app/build/e2e-artifacts}"
STRICT_BUGS="${STITCH_E2E_STRICT_BUGS:-false}"
MOBILE_FFI_FEATURES="${MOBILE_FFI_FEATURES:-net,vector-render,layout,js,persistence,adblock,wasmi}"

mkdir -p "${HOST_JNI_DIR}" "${ARTIFACT_DIR}"

echo "==> [1/5] Building real host libbrowser_app_ffi shared library (${MOBILE_FFI_FEATURES})"
(
  cd "${REPO_ROOT}"
  cargo build -p browser-app-ffi --no-default-features --features "${MOBILE_FFI_FEATURES}"
)

UNAME_S="$(uname -s)"
if [ "${UNAME_S}" = "Darwin" ]; then
  JNI_OS_INC="${JAVA_HOME}/include/darwin"
  LIB_EXT="dylib"
  SHARED_FLAG="-dynamiclib"
  RPATH_FLAG="-Wl,-rpath,@loader_path"
else
  JNI_OS_INC="${JAVA_HOME}/include/linux"
  LIB_EXT="so"
  SHARED_FLAG="-shared"
  RPATH_FLAG="-Wl,-rpath,\$ORIGIN"
fi

FFI_SRC_LIB="${REPO_ROOT}/target/debug/libbrowser_app_ffi.${LIB_EXT}"
if [ ! -f "${FFI_SRC_LIB}" ]; then
  echo "ERROR: Expected built Rust FFI library at ${FFI_SRC_LIB}" >&2
  exit 1
fi
cp -f "${FFI_SRC_LIB}" "${HOST_JNI_DIR}/libbrowser_app_ffi.${LIB_EXT}"

echo "==> [2/5] Compiling real host libbrowser_jni.${LIB_EXT} linked against libbrowser_app_ffi.${LIB_EXT}"
cc -std=c99 -Wall -Wextra -Werror -fPIC ${SHARED_FLAG} \
  -I"${JAVA_HOME}/include" \
  -I"${JNI_OS_INC}" \
  -I"${REPO_ROOT}/crates/browser-app-ffi/include" \
  "${ANDROID_DIR}/app/src/main/cpp/browser_jni.c" \
  -L"${HOST_JNI_DIR}" -lbrowser_app_ffi "${RPATH_FLAG}" \
  -o "${HOST_JNI_DIR}/libbrowser_jni.${LIB_EXT}"

echo "==> [3/5] Running C99 JNI ASan/UBSan unit tests"
JNI_TEST_BIN="${ARTIFACT_DIR}/browser_jni_test"
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -I"${JAVA_HOME}/include" \
  -I"${JNI_OS_INC}" \
  -I"${REPO_ROOT}/crates/browser-app-ffi/include" \
  "${ANDROID_DIR}/app/src/main/cpp/browser_jni.c" \
  "${ANDROID_DIR}/app/src/test/cpp/browser_jni_test.c" \
  -o "${JNI_TEST_BIN}"
"${JNI_TEST_BIN}"
rm -f "${JNI_TEST_BIN}"

echo "==> [4/5] Running Robolectric real-JNI Android UI E2E suite & compiling androidTest"
(
  cd "${ANDROID_DIR}"
  ./gradlew --no-daemon --max-workers=2 \
    testDebugUnitTest \
    compileDebugAndroidTestKotlin \
    -PstitchNativeJniDir="${HOST_JNI_DIR}" \
    -PstitchArtifactDir="${ARTIFACT_DIR}" \
    -PstitchStrictBugs="${STRICT_BUGS}"
)

echo "==> [5/5] Running Rust Android FFI E2E harness (${MOBILE_FFI_FEATURES})"
(
  cd "${REPO_ROOT}"
  STITCH_E2E_STRICT_BUGS="${STRICT_BUGS}" \
    cargo test -p browser-app-ffi --test android_ffi_e2e_harness \
      --no-default-features --features "${MOBILE_FFI_FEATURES}" -- --nocapture
)

echo "==> Android E2E harness complete. Artifacts & diagnostics: ${ARTIFACT_DIR}"
ls -la "${ARTIFACT_DIR}"
