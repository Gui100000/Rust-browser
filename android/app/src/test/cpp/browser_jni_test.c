/*
 * Host C99 unit tests for android/app/src/main/cpp/browser_jni.c using a mock
 * JNIEnv and stubbed FFI symbols.
 *
 * Compile and run directly from the repository root (set JAVA_HOME to a JDK;
 * on macOS replace "${JAVA_HOME}/include/linux" with "${JAVA_HOME}/include/darwin"):
 *
 *   cc -std=c99 -Wall -Wextra -Werror \
 *     -I"${JAVA_HOME}/include" \
 *     -I"${JAVA_HOME}/include/linux" \
 *     -Icrates/browser-app-ffi/include \
 *     android/app/src/main/cpp/browser_jni.c \
 *     android/app/src/test/cpp/browser_jni_test.c \
 *     -o /tmp/browser_jni_test && /tmp/browser_jni_test
 *
 * Or build and run via CMake with -DBROWSER_JNI_BUILD_HOST_TESTS=ON.
 */

#include <assert.h>
#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "browser_app_ffi.h"

/* Declarations of JNI entrypoints compiled from android/app/src/main/cpp/browser_jni.c */
JNIEXPORT jlong JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
    JNIEnv *env, jobject thiz, jint host_target, jint execution_mode, jint viewport_width,
    jint viewport_height, jfloat scale_factor, jbyteArray profile_dir_utf8);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeEnableExperimentalTls(
    JNIEnv *env, jobject thiz, jlong handle, jboolean explicit_non_production_opt_in);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeSetAdblockEnabled(
    JNIEnv *env, jobject thiz, jlong handle, jboolean enabled);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeUpdateViewportGeometryJson(
    JNIEnv *env, jobject thiz, jlong handle, jint width, jint height, jfloat device_pixel_ratio,
    jint safe_top, jint safe_right, jint safe_bottom, jint safe_left, jint orientation);
JNIEXPORT jlong JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
    JNIEnv *env, jobject thiz, jlong handle, jbyteArray url);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeNavigateTab(
    JNIEnv *env, jobject thiz, jlong handle, jlong tab_id, jbyteArray url);
JNIEXPORT jlong JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeActiveTabJson(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitOmniboxUrl(
    JNIEnv *env, jobject thiz, jlong handle, jbyteArray raw_url);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeAccessibilitySnapshotJson(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
    JNIEnv *env, jobject thiz, jlong handle, jlong target_node_id, jint action, jbyteArray value);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeSetFontScale(
    JNIEnv *env, jobject thiz, jlong handle, jfloat font_scale);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeStatusSummaryJson(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
    JNIEnv *env, jobject thiz, jlong handle, jboolean include_tabs, jboolean include_a11y,
    jlong last_a11y_revision);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
    JNIEnv *env, jobject thiz, jlong handle, jint width, jint height, jintArray out_dimensions);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
    JNIEnv *env, jobject thiz, jlong handle, jfloat delta_x, jfloat delta_y,
    jfloatArray out_scroll_offsets);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeCheckUpdateJson(
    JNIEnv *env, jobject thiz, jlong handle, jint channel, jbyteArray current_version_utf8,
    jintArray out_status);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeDownloadVerifiedUpdateApk(
    JNIEnv *env, jobject thiz, jlong handle, jbyteArray artifact_url_utf8,
    jbyteArray expected_sha256_utf8, jlong expected_size_bytes, jbyteArray dest_path_utf8,
    jintArray out_status);

/* ---- Mock FFI state ---- */

static int32_t g_create_with_profile_status = BROWSER_APP_FFI_OK;
static int g_create_with_profile_calls = 0;
static int g_last_profile_dir_was_null = 0;
static char g_last_profile_dir[256];
static int g_fake_created_handle_token = 99;

static int32_t g_enable_experimental_tls_status = BROWSER_APP_FFI_OK;
static int g_enable_experimental_tls_calls = 0;
static uint32_t g_last_enable_experimental_tls_opt_in = 0;

static int32_t g_set_adblock_enabled_status = BROWSER_APP_FFI_OK;
static int g_set_adblock_enabled_calls = 0;
static uint32_t g_last_set_adblock_enabled = 0;

static int32_t g_open_tab_status = BROWSER_APP_FFI_OK;
static uint64_t g_open_tab_id = 0;
static int g_open_tab_calls = 0;
static char g_last_open_tab_url[256];

static int32_t g_navigate_tab_status = BROWSER_APP_FFI_OK;
static int g_navigate_tab_calls = 0;
static uint64_t g_last_navigate_tab_id = 0;
static char g_last_navigate_tab_url[256];

static int32_t g_submit_omnibox_status = BROWSER_APP_FFI_OK;
static int g_submit_omnibox_calls = 0;
static char g_last_omnibox_url[256];

static int32_t g_tab_count_status = BROWSER_APP_FFI_OK;
static uint64_t g_tab_count = 0;

static int32_t g_handoff_mode_status = BROWSER_APP_FFI_OK;
static uint32_t g_handoff_mode = 0;

static int32_t g_json_status = BROWSER_APP_FFI_OK;
static char g_json_payload[256];
static int g_json_return_null = 0;

static int g_ui_snapshot_calls = 0;
static uint32_t g_last_ui_snapshot_include_tabs = 0;
static uint32_t g_last_ui_snapshot_include_a11y = 0;
static uint64_t g_last_ui_snapshot_revision = 0;

static int32_t g_a11y_action_status = BROWSER_APP_FFI_OK;
static int g_a11y_action_calls = 0;
static int g_last_a11y_value_was_null = 0;
static char g_last_a11y_value[256];

static int32_t g_set_font_scale_status = BROWSER_APP_FFI_OK;
static int g_set_font_scale_calls = 0;
static float g_last_font_scale = 0.0f;

static int32_t g_scroll_viewport_status = BROWSER_APP_FFI_OK;
static int g_scroll_viewport_calls = 0;
static float g_scroll_out_x = 0.0f;
static float g_scroll_out_y = 0.0f;

static int g_string_free_calls = 0;
static char *g_last_freed_string = NULL;

static int32_t g_render_status = BROWSER_APP_FFI_OK;
static uint8_t g_rgba_storage[256];
static uint8_t *g_render_rgba_ptr = NULL;
static size_t g_render_rgba_len = 0;
static uint32_t g_render_out_w = 0;
static uint32_t g_render_out_h = 0;

static int g_bytes_free_calls = 0;
static uint8_t *g_last_freed_ptr = NULL;
static size_t g_last_freed_len = 0;

/* ---- Mock JNIEnv state ---- */

static int g_fake_output_byte_array_token = 1;
static int g_fake_int_array_token = 2;
static int g_fake_input_byte_array_token = 3;
static int g_fake_long_array_token = 4;
static int g_fake_float_array_token = 5;
static jlong g_input_longs[8] = { 10, 20, 30, 0, 0, 0, 0, 0 };
static jsize g_input_longs_len = 2;

static const uint8_t *g_input_bytes_ptr = NULL;
static jsize g_input_bytes_len = 0;
static int g_override_input_array_len = 0;
static jsize g_overridden_input_array_len = 0;

static jboolean g_jni_exception_pending = JNI_FALSE;
static int g_new_byte_array_return_null = 0;
static int g_new_byte_array_throw = 0;
static int g_set_byte_array_region_throw = 0;
static int g_get_array_length_throw = 0;
static int g_get_byte_array_region_throw = 0;
static int g_set_int_array_region_throw = 0;
static int g_set_float_array_region_throw = 0;
static jsize g_out_dims_len = 2;
static jsize g_out_scroll_len = 2;

static int g_new_byte_array_calls = 0;
static int g_set_byte_array_region_calls = 0;
static int g_get_byte_array_region_calls = 0;
static int g_get_array_length_calls = 0;
static int g_set_int_array_region_calls = 0;
static int g_set_float_array_region_calls = 0;
static int g_delete_local_ref_calls = 0;
static int g_exception_check_calls = 0;
static int g_jni_called_with_pending_exception = 0;

static jbyte g_copied_bytes[256];
static jsize g_copied_bytes_len = 0;
static jint g_copied_dims[2] = {0, 0};
static jfloat g_copied_scroll[2] = {0.0f, 0.0f};

static void set_mock_input_bytes(const void *data, size_t len) {
    g_input_bytes_ptr = (const uint8_t *)data;
    g_input_bytes_len = (jsize)len;
    g_override_input_array_len = 0;
}

static void set_mock_json_payload(const char *payload) {
    size_t len = strlen(payload);
    assert(len < sizeof(g_json_payload));
    memcpy(g_json_payload, payload, len + 1u);
    g_json_return_null = 0;
}

static void reset_mocks(void) {
    static const char kDefaultUrl[] = "https://example.com";
    g_create_with_profile_status = BROWSER_APP_FFI_OK;
    g_create_with_profile_calls = 0;
    g_last_profile_dir_was_null = 0;
    memset(g_last_profile_dir, 0, sizeof(g_last_profile_dir));

    g_enable_experimental_tls_status = BROWSER_APP_FFI_OK;
    g_enable_experimental_tls_calls = 0;
    g_last_enable_experimental_tls_opt_in = 0;

    g_set_adblock_enabled_status = BROWSER_APP_FFI_OK;
    g_set_adblock_enabled_calls = 0;
    g_last_set_adblock_enabled = 0;

    g_open_tab_status = BROWSER_APP_FFI_OK;
    g_open_tab_id = 0;
    g_open_tab_calls = 0;
    memset(g_last_open_tab_url, 0, sizeof(g_last_open_tab_url));

    g_navigate_tab_status = BROWSER_APP_FFI_OK;
    g_navigate_tab_calls = 0;
    g_last_navigate_tab_id = 0;
    memset(g_last_navigate_tab_url, 0, sizeof(g_last_navigate_tab_url));

    g_submit_omnibox_status = BROWSER_APP_FFI_OK;
    g_submit_omnibox_calls = 0;
    memset(g_last_omnibox_url, 0, sizeof(g_last_omnibox_url));

    g_tab_count_status = BROWSER_APP_FFI_OK;
    g_tab_count = 0;
    g_handoff_mode_status = BROWSER_APP_FFI_OK;
    g_handoff_mode = 0;

    g_json_status = BROWSER_APP_FFI_OK;
    set_mock_json_payload("{\"ok\":true}");

    g_ui_snapshot_calls = 0;
    g_last_ui_snapshot_include_tabs = 0;
    g_last_ui_snapshot_include_a11y = 0;
    g_last_ui_snapshot_revision = 0;

    g_a11y_action_status = BROWSER_APP_FFI_OK;
    g_a11y_action_calls = 0;
    g_last_a11y_value_was_null = 0;
    memset(g_last_a11y_value, 0, sizeof(g_last_a11y_value));

    g_set_font_scale_status = BROWSER_APP_FFI_OK;
    g_set_font_scale_calls = 0;
    g_last_font_scale = 0.0f;

    g_scroll_viewport_status = BROWSER_APP_FFI_OK;
    g_scroll_viewport_calls = 0;
    g_scroll_out_x = 0.0f;
    g_scroll_out_y = 0.0f;

    g_string_free_calls = 0;
    g_last_freed_string = NULL;

    g_render_status = BROWSER_APP_FFI_OK;
    memset(g_rgba_storage, 0x5A, sizeof(g_rgba_storage));
    g_render_rgba_ptr = g_rgba_storage;
    g_render_rgba_len = 16;
    g_render_out_w = 2;
    g_render_out_h = 2;

    g_bytes_free_calls = 0;
    g_last_freed_ptr = NULL;
    g_last_freed_len = 0;

    set_mock_input_bytes(kDefaultUrl, strlen(kDefaultUrl));

    g_jni_exception_pending = JNI_FALSE;
    g_new_byte_array_return_null = 0;
    g_new_byte_array_throw = 0;
    g_set_byte_array_region_throw = 0;
    g_get_array_length_throw = 0;
    g_get_byte_array_region_throw = 0;
    g_set_int_array_region_throw = 0;
    g_set_float_array_region_throw = 0;
    g_out_dims_len = 2;
    g_out_scroll_len = 2;

    g_new_byte_array_calls = 0;
    g_set_byte_array_region_calls = 0;
    g_get_byte_array_region_calls = 0;
    g_get_array_length_calls = 0;
    g_set_int_array_region_calls = 0;
    g_set_float_array_region_calls = 0;
    g_delete_local_ref_calls = 0;
    g_exception_check_calls = 0;
    g_jni_called_with_pending_exception = 0;

    memset(g_copied_bytes, 0, sizeof(g_copied_bytes));
    g_copied_bytes_len = 0;
    g_copied_dims[0] = 0;
    g_copied_dims[1] = 0;
    g_copied_scroll[0] = 0.0f;
    g_copied_scroll[1] = 0.0f;
}

/* ---- Mock JNIEnv functions ---- */

static jboolean JNICALL mock_exception_check(JNIEnv *env) {
    (void)env;
    g_exception_check_calls++;
    return g_jni_exception_pending;
}

static void JNICALL mock_delete_local_ref(JNIEnv *env, jobject obj) {
    (void)env;
    (void)obj;
    /* DeleteLocalRef is explicitly safe to invoke while a JNI exception is pending. */
    g_delete_local_ref_calls++;
}

static jbyteArray JNICALL mock_new_byte_array(JNIEnv *env, jsize len) {
    (void)env;
    (void)len;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_new_byte_array_calls++;
    if (g_new_byte_array_throw) {
        g_jni_exception_pending = JNI_TRUE;
    }
    if (g_new_byte_array_return_null) {
        return NULL;
    }
    return (jbyteArray)&g_fake_output_byte_array_token;
}

static void JNICALL mock_set_byte_array_region(
    JNIEnv *env, jbyteArray array, jsize start, jsize len, const jbyte *buf
) {
    (void)env;
    (void)array;
    (void)start;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_set_byte_array_region_calls++;
    if (g_set_byte_array_region_throw) {
        g_jni_exception_pending = JNI_TRUE;
        return;
    }
    if (len > 0 && (size_t)len <= sizeof(g_copied_bytes)) {
        memcpy(g_copied_bytes, buf, (size_t)len);
        g_copied_bytes_len = len;
    }
}

static void JNICALL mock_get_byte_array_region(
    JNIEnv *env, jbyteArray array, jsize start, jsize len, jbyte *buf
) {
    (void)env;
    (void)array;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_get_byte_array_region_calls++;
    if (g_get_byte_array_region_throw) {
        g_jni_exception_pending = JNI_TRUE;
        return;
    }
    if (len > 0 && g_input_bytes_ptr != NULL && start >= 0 &&
        start + len <= g_input_bytes_len) {
        memcpy(buf, g_input_bytes_ptr + start, (size_t)len);
    }
}

static jsize JNICALL mock_get_array_length(JNIEnv *env, jarray array) {
    (void)env;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_get_array_length_calls++;
    if (g_get_array_length_throw) {
        g_jni_exception_pending = JNI_TRUE;
        return 0;
    }
    if (array == (jarray)&g_fake_input_byte_array_token) {
        return g_override_input_array_len ? g_overridden_input_array_len : g_input_bytes_len;
    }
    if (array == (jarray)&g_fake_long_array_token) {
        return g_input_longs_len;
    }
    if (array == (jarray)&g_fake_float_array_token) {
        return g_out_scroll_len;
    }
    return g_out_dims_len;
}

static void JNICALL mock_set_float_array_region(
    JNIEnv *env, jfloatArray array, jsize start, jsize len, const jfloat *buf
) {
    (void)env;
    (void)array;
    (void)start;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_set_float_array_region_calls++;
    if (g_set_float_array_region_throw) {
        g_jni_exception_pending = JNI_TRUE;
        return;
    }
    if (len >= 2) {
        g_copied_scroll[0] = buf[0];
        g_copied_scroll[1] = buf[1];
    }
}

static void JNICALL mock_set_int_array_region(
    JNIEnv *env, jintArray array, jsize start, jsize len, const jint *buf
) {
    (void)env;
    (void)array;
    (void)start;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_set_int_array_region_calls++;
    if (g_set_int_array_region_throw) {
        g_jni_exception_pending = JNI_TRUE;
        return;
    }
    if (len >= 2) {
        g_copied_dims[0] = buf[0];
        g_copied_dims[1] = buf[1];
    } else if (len == 1) {
        g_copied_dims[0] = buf[0];
    }
}

/* ---- Stub FFI implementations required by browser_jni.c ---- */

static char *alloc_mock_json(void) {
    if (g_json_return_null) {
        return NULL;
    }
    size_t len = strlen(g_json_payload);
    char *copy = (char *)malloc(len + 1u);
    assert(copy != NULL);
    memcpy(copy, g_json_payload, len + 1u);
    return copy;
}

int32_t browser_app_create(
    uint32_t host_target, uint32_t execution_mode, uint32_t viewport_width,
    uint32_t viewport_height, float scale_factor, BrowserAppHandle **out_handle
) {
    (void)host_target; (void)execution_mode; (void)viewport_width;
    (void)viewport_height; (void)scale_factor; (void)out_handle;
    return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_create_with_profile(
    uint32_t host_target, uint32_t execution_mode, uint32_t viewport_width,
    uint32_t viewport_height, float scale_factor, const char *profile_dir_utf8,
    BrowserAppHandle **out_handle
) {
    (void)host_target; (void)execution_mode; (void)viewport_width;
    (void)viewport_height; (void)scale_factor;
    g_create_with_profile_calls++;
    if (profile_dir_utf8 == NULL) {
        g_last_profile_dir_was_null = 1;
        g_last_profile_dir[0] = '\0';
    } else {
        g_last_profile_dir_was_null = 0;
        size_t len = strlen(profile_dir_utf8);
        assert(len < sizeof(g_last_profile_dir));
        memcpy(g_last_profile_dir, profile_dir_utf8, len + 1u);
    }
    if (g_create_with_profile_status == BROWSER_APP_FFI_OK && out_handle != NULL) {
        *out_handle = (BrowserAppHandle *)(intptr_t)&g_fake_created_handle_token;
    } else if (out_handle != NULL) {
        *out_handle = NULL;
    }
    return g_create_with_profile_status;
}
int32_t browser_app_destroy(BrowserAppHandle *handle) { (void)handle; return BROWSER_APP_FFI_OK; }
int32_t browser_app_enable_experimental_tls(
    BrowserAppHandle *handle, uint32_t explicit_non_production_opt_in
) {
    (void)handle;
    g_enable_experimental_tls_calls++;
    g_last_enable_experimental_tls_opt_in = explicit_non_production_opt_in;
    return g_enable_experimental_tls_status;
}
int32_t browser_app_hot_swap_mode(BrowserAppHandle *handle, uint32_t execution_mode) {
    (void)handle; (void)execution_mode; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_set_adblock_enabled(BrowserAppHandle *handle, uint32_t enabled) {
    (void)handle;
    g_set_adblock_enabled_calls++;
    g_last_set_adblock_enabled = enabled;
    return g_set_adblock_enabled_status;
}
int32_t browser_app_update_viewport_geometry_json(
    BrowserAppHandle *handle, uint32_t width, uint32_t height, float device_pixel_ratio,
    uint32_t safe_top, uint32_t safe_right, uint32_t safe_bottom, uint32_t safe_left,
    uint32_t orientation, char **out_layout_json
) {
    (void)handle; (void)width; (void)height; (void)device_pixel_ratio;
    (void)safe_top; (void)safe_right; (void)safe_bottom; (void)safe_left;
    (void)orientation;
    *out_layout_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_open_tab(BrowserAppHandle *handle, const char *url_utf8, uint64_t *out_tab_id) {
    (void)handle;
    g_open_tab_calls++;
    if (url_utf8 != NULL) {
        strncpy(g_last_open_tab_url, url_utf8, sizeof(g_last_open_tab_url) - 1u);
        g_last_open_tab_url[sizeof(g_last_open_tab_url) - 1u] = '\0';
    }
    *out_tab_id = g_open_tab_id;
    return g_open_tab_status;
}
int32_t browser_app_navigate_tab(BrowserAppHandle *handle, uint64_t tab_id, const char *url_utf8) {
    (void)handle;
    g_navigate_tab_calls++;
    g_last_navigate_tab_id = tab_id;
    if (url_utf8 != NULL) {
        strncpy(g_last_navigate_tab_url, url_utf8, sizeof(g_last_navigate_tab_url) - 1u);
        g_last_navigate_tab_url[sizeof(g_last_navigate_tab_url) - 1u] = '\0';
    }
    return g_navigate_tab_status;
}
int32_t browser_app_switch_tab(BrowserAppHandle *handle, uint64_t tab_id) {
    (void)handle; (void)tab_id; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_close_tab(BrowserAppHandle *handle, uint64_t tab_id) {
    (void)handle; (void)tab_id; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_tab_count(const BrowserAppHandle *handle, uint64_t *out_count) {
    (void)handle;
    *out_count = g_tab_count;
    return g_tab_count_status;
}
int32_t browser_app_active_tab_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle;
    *out_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_submit_omnibox_url(BrowserAppHandle *handle, const char *raw_url_utf8) {
    (void)handle;
    g_submit_omnibox_calls++;
    if (raw_url_utf8 != NULL) {
        strncpy(g_last_omnibox_url, raw_url_utf8, sizeof(g_last_omnibox_url) - 1u);
        g_last_omnibox_url[sizeof(g_last_omnibox_url) - 1u] = '\0';
    }
    return g_submit_omnibox_status;
}
int32_t browser_app_go_back(BrowserAppHandle *handle) {
    (void)handle; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_go_forward(BrowserAppHandle *handle) {
    (void)handle; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_reload_active_tab(BrowserAppHandle *handle) {
    (void)handle; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_dispatch_touch_tap(
    BrowserAppHandle *handle, float x, float y, uint32_t finger_id, char **out_outcome_json
) {
    (void)handle; (void)x; (void)y; (void)finger_id;
    *out_outcome_json = alloc_mock_json();
    return g_json_status;
}

static int g_viewport_text_input_calls = 0;
static uint32_t g_last_viewport_backspace_count = 0;
static int g_last_viewport_text_was_null = 0;
static char g_last_viewport_text[128] = {0};

int32_t browser_app_dispatch_viewport_text_input(
    BrowserAppHandle *handle,
    const char *text_utf8,
    uint32_t backspace_count,
    char **out_outcome_json
) {
    (void)handle;
    g_viewport_text_input_calls++;
    g_last_viewport_backspace_count = backspace_count;
    if (text_utf8 == NULL) {
        g_last_viewport_text_was_null = 1;
        g_last_viewport_text[0] = '\0';
    } else {
        g_last_viewport_text_was_null = 0;
        strncpy(g_last_viewport_text, text_utf8, sizeof(g_last_viewport_text) - 1u);
        g_last_viewport_text[sizeof(g_last_viewport_text) - 1u] = '\0';
    }
    *out_outcome_json = alloc_mock_json();
    return g_json_status;
}

static int g_find_in_page_calls = 0;
static uint32_t g_last_find_case_sensitive = 0;
static char g_last_find_query[128] = {0};
static int g_find_step_calls = 0;
static uint32_t g_last_find_forward = 0;
static int g_find_close_calls = 0;

int32_t browser_app_find_in_page_json(
    BrowserAppHandle *handle,
    const char *query_utf8,
    uint32_t case_sensitive,
    char **out_json
) {
    (void)handle;
    g_find_in_page_calls++;
    g_last_find_case_sensitive = case_sensitive;
    if (query_utf8 != NULL) {
        strncpy(g_last_find_query, query_utf8, sizeof(g_last_find_query) - 1u);
        g_last_find_query[sizeof(g_last_find_query) - 1u] = '\0';
    } else {
        g_last_find_query[0] = '\0';
    }
    *out_json = alloc_mock_json();
    return g_json_status;
}

int32_t browser_app_find_in_page_step_json(
    BrowserAppHandle *handle,
    uint32_t forward,
    char **out_json
) {
    (void)handle;
    g_find_step_calls++;
    g_last_find_forward = forward;
    *out_json = alloc_mock_json();
    return g_json_status;
}

int32_t browser_app_find_in_page_close(BrowserAppHandle *handle) {
    (void)handle;
    g_find_close_calls++;
    return BROWSER_APP_FFI_OK;
}

int32_t browser_app_dispatch_touch_swipe(
    BrowserAppHandle *handle, uint32_t direction, float distance_px, char **out_outcome_json
) {
    (void)handle; (void)direction; (void)distance_px;
    *out_outcome_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_dismiss_overlay(BrowserAppHandle *handle, char **out_outcome_json) {
    (void)handle;
    *out_outcome_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_handoff_mode(const BrowserAppHandle *handle, uint32_t *out_mode) {
    (void)handle;
    *out_mode = g_handoff_mode;
    return g_handoff_mode_status;
}
int32_t browser_app_handoff_state_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle;
    *out_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_emergency_stop(BrowserAppHandle *handle) {
    (void)handle; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_accessibility_snapshot_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle;
    *out_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_dispatch_accessibility_action(
    BrowserAppHandle *handle, uint64_t target_node_id, int32_t action,
    const char *value_utf8, char **out_outcome_json
) {
    (void)handle; (void)target_node_id; (void)action;
    g_a11y_action_calls++;
    if (value_utf8 == NULL) {
        g_last_a11y_value_was_null = 1;
        g_last_a11y_value[0] = '\0';
    } else {
        g_last_a11y_value_was_null = 0;
        strncpy(g_last_a11y_value, value_utf8, sizeof(g_last_a11y_value) - 1u);
        g_last_a11y_value[sizeof(g_last_a11y_value) - 1u] = '\0';
    }
    *out_outcome_json = alloc_mock_json();
    return g_a11y_action_status;
}
int32_t browser_app_set_media_preferences(
    BrowserAppHandle *handle, uint32_t color_scheme, uint32_t contrast, uint32_t reduced_motion
) {
    (void)handle; (void)color_scheme; (void)contrast; (void)reduced_motion;
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_set_font_scale(BrowserAppHandle *handle, float font_scale) {
    (void)handle;
    g_set_font_scale_calls++;
    g_last_font_scale = font_scale;
    return g_set_font_scale_status;
}
int32_t browser_app_status_summary_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle;
    *out_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_ui_snapshot_json(
    const BrowserAppHandle *handle, uint32_t include_tabs, uint32_t include_a11y,
    uint64_t last_a11y_revision, char **out_json
) {
    (void)handle;
    g_ui_snapshot_calls++;
    g_last_ui_snapshot_include_tabs = include_tabs;
    g_last_ui_snapshot_include_a11y = include_a11y;
    g_last_ui_snapshot_revision = last_a11y_revision;
    *out_json = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_render_viewport_rgba(
    BrowserAppHandle *handle, uint32_t width, uint32_t height,
    uint8_t **out_rgba_ptr, size_t *out_rgba_len, uint32_t *out_width, uint32_t *out_height
) {
    (void)handle; (void)width; (void)height;
    *out_rgba_ptr = g_render_rgba_ptr;
    *out_rgba_len = g_render_rgba_len;
    *out_width = g_render_out_w;
    *out_height = g_render_out_h;
    return g_render_status;
}
int32_t browser_app_bytes_free(uint8_t *ptr, size_t len) {
    g_bytes_free_calls++;
    g_last_freed_ptr = ptr;
    g_last_freed_len = len;
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_scroll_viewport(
    BrowserAppHandle *handle, float delta_x, float delta_y,
    float *out_scroll_x, float *out_scroll_y
) {
    (void)handle; (void)delta_x; (void)delta_y;
    g_scroll_viewport_calls++;
    if (out_scroll_x != NULL) {
        *out_scroll_x = g_scroll_out_x;
    }
    if (out_scroll_y != NULL) {
        *out_scroll_y = g_scroll_out_y;
    }
    return g_scroll_viewport_status;
}
int32_t browser_app_set_viewport_zoom(
    BrowserAppHandle *handle, float zoom_factor, float *out_zoom_factor
) {
    (void)handle;
    if (out_zoom_factor != NULL) {
        *out_zoom_factor = zoom_factor;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_string_free(char *ptr) {
    g_string_free_calls++;
    g_last_freed_string = ptr;
    free(ptr);
    return BROWSER_APP_FFI_OK;
}

/* ---- Test cases ---- */

static void test_utf8_emoji_inputs_and_outputs(JNIEnv *env, jlong handle) {
    /* 4-byte UTF-8 emojis: crab (F0 9F A6 80), rocket (F0 9F 9A 80), globe (F0 9F 8C 8D) */
    static const char kEmojiUrl[] =
        "https://example.org/\xF0\x9F\xA6\x80/\xF0\x9F\x9A\x80?q=\xF0\x9F\x8C\x8D";
    static const char kEmojiText[] =
        "Rust \xF0\x9F\xA6\x80 Browser \xF0\x9F\x9A\x80 \xF0\x9F\x94\xA5";
    static const char kEmojiJson[] =
        "{\"title\":\"\xF0\x9F\xA6\x80 Rust \xF0\x9F\x9A\x80\",\"url\":\"https://example.org/\xF0\x9F\x8C\x8D\"}";
    jbyteArray input_arr = (jbyteArray)&g_fake_input_byte_array_token;

    /* nativeOpenTab preserves exact 4-byte UTF-8 bytes */
    reset_mocks();
    set_mock_input_bytes(kEmojiUrl, strlen(kEmojiUrl));
    g_open_tab_id = 17ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == 17);
    assert(g_open_tab_calls == 1);
    assert(strcmp(g_last_open_tab_url, kEmojiUrl) == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* nativeNavigateTab preserves exact 4-byte UTF-8 bytes */
    reset_mocks();
    set_mock_input_bytes(kEmojiUrl, strlen(kEmojiUrl));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeNavigateTab(
        env, NULL, handle, 9, input_arr) == BROWSER_APP_FFI_OK);
    assert(g_navigate_tab_calls == 1);
    assert(g_last_navigate_tab_id == 9ULL);
    assert(strcmp(g_last_navigate_tab_url, kEmojiUrl) == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* nativeSubmitOmniboxUrl preserves exact 4-byte UTF-8 bytes */
    reset_mocks();
    set_mock_input_bytes(kEmojiUrl, strlen(kEmojiUrl));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitOmniboxUrl(
        env, NULL, handle, input_arr) == BROWSER_APP_FFI_OK);
    assert(g_submit_omnibox_calls == 1);
    assert(strcmp(g_last_omnibox_url, kEmojiUrl) == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* nativeDispatchAccessibilityAction preserves 4-byte UTF-8 input AND output */
    reset_mocks();
    set_mock_input_bytes(kEmojiText, strlen(kEmojiText));
    set_mock_json_payload(kEmojiJson);
    jbyteArray out_action = Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
        env, NULL, handle, 42, BROWSER_APP_A11Y_ACTION_SET_VALUE, input_arr);
    assert(out_action != NULL);
    assert(g_a11y_action_calls == 1);
    assert(g_last_a11y_value_was_null == 0);
    assert(strcmp(g_last_a11y_value, kEmojiText) == 0);
    assert(g_string_free_calls == 1);
    assert((size_t)g_copied_bytes_len == strlen(kEmojiJson));
    assert(memcmp(g_copied_bytes, kEmojiJson, strlen(kEmojiJson)) == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* nativeDispatchAccessibilityAction with NULL value (e.g. CLICK) */
    reset_mocks();
    set_mock_json_payload(kEmojiJson);
    jbyteArray out_click = Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
        env, NULL, handle, 42, BROWSER_APP_A11Y_ACTION_CLICK, NULL);
    assert(out_click != NULL);
    assert(g_a11y_action_calls == 1);
    assert(g_last_a11y_value_was_null == 1);
    assert(g_string_free_calls == 1);

    /* nativeDispatchAccessibilityAction with empty byte array ("") */
    reset_mocks();
    set_mock_input_bytes("", 0);
    set_mock_json_payload(kEmojiJson);
    jbyteArray out_empty = Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
        env, NULL, handle, 42, BROWSER_APP_A11Y_ACTION_SET_VALUE, input_arr);
    assert(out_empty != NULL);
    assert(g_a11y_action_calls == 1);
    assert(g_last_a11y_value_was_null == 0);
    assert(strcmp(g_last_a11y_value, "") == 0);
    assert(g_get_byte_array_region_calls == 0);

    /* consume_ffi_json via nativeActiveTabJson / nativeAccessibilitySnapshotJson / nativeStatusSummaryJson */
    reset_mocks();
    set_mock_json_payload(kEmojiJson);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActiveTabJson(env, NULL, handle) != NULL);
    assert(g_string_free_calls == 1);
    assert((size_t)g_copied_bytes_len == strlen(kEmojiJson));
    assert(memcmp(g_copied_bytes, kEmojiJson, strlen(kEmojiJson)) == 0);

    reset_mocks();
    set_mock_json_payload(kEmojiJson);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeAccessibilitySnapshotJson(env, NULL, handle) != NULL);
    assert(g_string_free_calls == 1);
    assert((size_t)g_copied_bytes_len == strlen(kEmojiJson));
    assert(memcmp(g_copied_bytes, kEmojiJson, strlen(kEmojiJson)) == 0);

    /* Empty JSON string still allocates 0-length jbyteArray without calling SetByteArrayRegion */
    reset_mocks();
    set_mock_json_payload("");
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeStatusSummaryJson(env, NULL, handle) != NULL);
    assert(g_string_free_calls == 1);
    assert(g_new_byte_array_calls == 1);
    assert(g_set_byte_array_region_calls == 0);
}

static void test_utf8_input_validation_and_jni_exceptions(JNIEnv *env, jlong handle) {
    jbyteArray input_arr = (jbyteArray)&g_fake_input_byte_array_token;

    /* Embedded NUL byte in UTF-8 input is rejected across all byte-array entrypoints */
    static const uint8_t kEmbeddedNul[] = { 'h', 't', 't', 'p', '\0', 'x' };

    reset_mocks();
    set_mock_input_bytes(kEmbeddedNul, sizeof(kEmbeddedNul));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == -(jlong)BROWSER_APP_FFI_ERR_INVALID_UTF8);
    assert(g_open_tab_calls == 0);

    reset_mocks();
    set_mock_input_bytes(kEmbeddedNul, sizeof(kEmbeddedNul));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeNavigateTab(
        env, NULL, handle, 1, input_arr) == BROWSER_APP_FFI_ERR_INVALID_UTF8);
    assert(g_navigate_tab_calls == 0);

    reset_mocks();
    set_mock_input_bytes(kEmbeddedNul, sizeof(kEmbeddedNul));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitOmniboxUrl(
        env, NULL, handle, input_arr) == BROWSER_APP_FFI_ERR_INVALID_UTF8);
    assert(g_submit_omnibox_calls == 0);

    reset_mocks();
    set_mock_input_bytes(kEmbeddedNul, sizeof(kEmbeddedNul));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
        env, NULL, handle, 1, BROWSER_APP_A11Y_ACTION_SET_VALUE, input_arr) == NULL);
    assert(g_a11y_action_calls == 0);

    /* Negative array length from GetArrayLength is rejected without allocation or copy */
    reset_mocks();
    g_override_input_array_len = 1;
    g_overridden_input_array_len = -1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeNavigateTab(
        env, NULL, handle, 1, input_arr) == BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);
    assert(g_get_byte_array_region_calls == 0);
    assert(g_navigate_tab_calls == 0);

    /* Pending JNI exception during GetArrayLength */
    reset_mocks();
    g_get_array_length_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == -(jlong)BROWSER_APP_FFI_ERR_INTERNAL);
    assert(g_get_byte_array_region_calls == 0);
    assert(g_open_tab_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    reset_mocks();
    g_get_array_length_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
        env, NULL, handle, 1, BROWSER_APP_A11Y_ACTION_SET_VALUE, input_arr) == NULL);
    assert(g_get_byte_array_region_calls == 0);
    assert(g_a11y_action_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* Pending JNI exception during GetByteArrayRegion */
    reset_mocks();
    g_get_byte_array_region_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeNavigateTab(
        env, NULL, handle, 1, input_arr) == BROWSER_APP_FFI_ERR_INTERNAL);
    assert(g_get_byte_array_region_calls == 1);
    assert(g_navigate_tab_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    reset_mocks();
    g_get_byte_array_region_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitOmniboxUrl(
        env, NULL, handle, input_arr) == BROWSER_APP_FFI_ERR_INTERNAL);
    assert(g_get_byte_array_region_calls == 1);
    assert(g_submit_omnibox_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* consume_ffi_json: non-OK status still frees FFI string and skips NewByteArray */
    reset_mocks();
    g_json_status = BROWSER_APP_FFI_ERR_INTERNAL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActiveTabJson(env, NULL, handle) == NULL);
    assert(g_string_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* consume_ffi_json: NewByteArray returns NULL */
    reset_mocks();
    g_new_byte_array_return_null = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActiveTabJson(env, NULL, handle) == NULL);
    assert(g_string_free_calls == 1);
    assert(g_set_byte_array_region_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* consume_ffi_json: NewByteArray sets pending exception (with non-NULL local ref) */
    reset_mocks();
    g_new_byte_array_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActiveTabJson(env, NULL, handle) == NULL);
    assert(g_string_free_calls == 1);
    assert(g_delete_local_ref_calls == 1);
    assert(g_set_byte_array_region_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* consume_ffi_json: SetByteArrayRegion sets pending exception */
    reset_mocks();
    g_set_byte_array_region_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeUpdateViewportGeometryJson(
        env, NULL, handle, 360, 640, 2.0f, 0, 0, 0, 0, 0) == NULL);
    assert(g_string_free_calls == 1);
    assert(g_set_byte_array_region_calls == 1);
    assert(g_delete_local_ref_calls == 1);
    assert(g_jni_called_with_pending_exception == 0);
}

static void test_render_viewport_happy_path(JNIEnv *env, jlong handle) {
    reset_mocks();
    g_render_out_w = 4;
    g_render_out_h = 3;
    g_render_rgba_len = 4u * 3u * 4u;

    jbyteArray out = Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 4, 3, (jintArray)&g_fake_int_array_token);

    assert(out != NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_last_freed_ptr == g_rgba_storage);
    assert(g_last_freed_len == 48u);
    assert(g_copied_bytes_len == 48);
    assert(g_copied_dims[0] == 4);
    assert(g_copied_dims[1] == 3);
    assert(g_jni_called_with_pending_exception == 0);
}

static void test_render_viewport_dimension_and_overflow_guards(JNIEnv *env, jlong handle) {
    /* out_w > INT32_MAX */
    reset_mocks();
    g_render_out_w = (uint32_t)INT32_MAX + 1u;
    g_render_out_h = 1u;
    g_render_rgba_len = 16u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 10, 10, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* out_h > INT32_MAX */
    reset_mocks();
    g_render_out_w = 1u;
    g_render_out_h = (uint32_t)INT32_MAX + 1u;
    g_render_rgba_len = 16u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 10, 10, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* 32-bit multiplication wraparound: 65536 * 65536 * 4 wraps to 0 in 32-bit */
    reset_mocks();
    g_render_out_w = 65536u;
    g_render_out_h = 65536u;
    g_render_rgba_len = 64u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 10, 10, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* Exceeds INT32_MAX bytes: 32768 * 32768 * 4 = 4 GiB */
    reset_mocks();
    g_render_out_w = 32768u;
    g_render_out_h = 32768u;
    g_render_rgba_len = 64u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 10, 10, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* Short rgba_len: 4 * 4 * 4 = 64 required, only 63 provided */
    reset_mocks();
    g_render_out_w = 4u;
    g_render_out_h = 4u;
    g_render_rgba_len = 63u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 4, 4, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* Oversized rgba_len > INT32_MAX */
    reset_mocks();
    g_render_out_w = 2u;
    g_render_out_h = 2u;
    g_render_rgba_len = (size_t)INT32_MAX + 1u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 2, 2, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_new_byte_array_calls == 0);
}

static void test_render_viewport_jni_exception_guards(JNIEnv *env, jlong handle) {
    /* NewByteArray returns NULL */
    reset_mocks();
    g_new_byte_array_return_null = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 2, 2, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_set_byte_array_region_calls == 0);
    assert(g_set_int_array_region_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* NewByteArray sets pending exception */
    reset_mocks();
    g_new_byte_array_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 2, 2, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_exception_check_calls >= 1);
    assert(g_set_byte_array_region_calls == 0);
    assert(g_get_array_length_calls == 0);
    assert(g_set_int_array_region_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* SetByteArrayRegion sets pending exception */
    reset_mocks();
    g_set_byte_array_region_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 2, 2, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_set_byte_array_region_calls == 1);
    assert(g_get_array_length_calls == 0);
    assert(g_set_int_array_region_calls == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* SetIntArrayRegion sets pending exception */
    reset_mocks();
    g_set_int_array_region_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
        env, NULL, handle, 2, 2, (jintArray)&g_fake_int_array_token) == NULL);
    assert(g_bytes_free_calls == 1);
    assert(g_set_byte_array_region_calls == 1);
    assert(g_set_int_array_region_calls == 1);
    assert(g_jni_called_with_pending_exception == 0);
}

static void test_unsigned_ffi_output_upper_bounds(JNIEnv *env, jlong handle) {
    jbyteArray input_arr = (jbyteArray)&g_fake_input_byte_array_token;

    /* nativeOpenTab: valid, INT64_MAX, INT64_MAX + 1, UINT64_MAX */
    reset_mocks();
    g_open_tab_id = 42ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == 42);

    reset_mocks();
    g_open_tab_id = (uint64_t)INT64_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == INT64_MAX);

    reset_mocks();
    g_open_tab_id = (uint64_t)INT64_MAX + 1ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == -(jlong)BROWSER_APP_FFI_ERR_INTERNAL);

    reset_mocks();
    g_open_tab_id = UINT64_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, input_arr) == -(jlong)BROWSER_APP_FFI_ERR_INTERNAL);

    /* nativeTabCount: valid, INT64_MAX, INT64_MAX + 1, UINT64_MAX */
    reset_mocks();
    g_tab_count = 7ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(env, NULL, handle) == 7);

    reset_mocks();
    g_tab_count = (uint64_t)INT64_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(env, NULL, handle) == INT64_MAX);

    reset_mocks();
    g_tab_count = (uint64_t)INT64_MAX + 1ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(env, NULL, handle) == -1);

    reset_mocks();
    g_tab_count = UINT64_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(env, NULL, handle) == -1);

    /* nativeHandoffMode: valid, INT32_MAX, INT32_MAX + 1, UINT32_MAX */
    reset_mocks();
    g_handoff_mode = BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(env, NULL, handle) ==
        (jint)BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    reset_mocks();
    g_handoff_mode = (uint32_t)INT32_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(env, NULL, handle) == INT32_MAX);

    reset_mocks();
    g_handoff_mode = (uint32_t)INT32_MAX + 1u;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(env, NULL, handle) == -1);

    reset_mocks();
    g_handoff_mode = UINT32_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(env, NULL, handle) == -1);
}

static void test_ui_snapshot_json(JNIEnv *env, jlong handle) {
    static const char kSnapshotJson[] =
        "{\"tab_count\":2,\"a11y_revision\":7,\"a11y_unchanged\":true,\"title\":\"\xF0\x9F\xA6\x80\"}";

    /* Happy path: forwards flags and revision, copies UTF-8 bytes, and frees FFI string. */
    reset_mocks();
    set_mock_json_payload(kSnapshotJson);
    jbyteArray out = Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
        env, NULL, handle, JNI_TRUE, JNI_FALSE, 7);
    assert(out != NULL);
    assert(g_ui_snapshot_calls == 1);
    assert(g_last_ui_snapshot_include_tabs == 1u);
    assert(g_last_ui_snapshot_include_a11y == 0u);
    assert(g_last_ui_snapshot_revision == 7ULL);
    assert(g_string_free_calls == 1);
    assert((size_t)g_copied_bytes_len == strlen(kSnapshotJson));
    assert(memcmp(g_copied_bytes, kSnapshotJson, strlen(kSnapshotJson)) == 0);
    assert(g_jni_called_with_pending_exception == 0);

    /* include_tabs = false, include_a11y = true, last_a11y_revision = 0 */
    reset_mocks();
    set_mock_json_payload(kSnapshotJson);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
        env, NULL, handle, JNI_FALSE, JNI_TRUE, 0) != NULL);
    assert(g_ui_snapshot_calls == 1);
    assert(g_last_ui_snapshot_include_tabs == 0u);
    assert(g_last_ui_snapshot_include_a11y == 1u);
    assert(g_last_ui_snapshot_revision == 0ULL);
    assert(g_string_free_calls == 1);

    /* Fail-closed guards: NULL handle and negative revision skip FFI call. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
        env, NULL, 0, JNI_FALSE, JNI_FALSE, 0) == NULL);
    assert(g_ui_snapshot_calls == 0);

    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
        env, NULL, handle, JNI_FALSE, JNI_TRUE, -1) == NULL);
    assert(g_ui_snapshot_calls == 0);

    /* Non-OK FFI status frees string and returns NULL without JNI allocation. */
    reset_mocks();
    g_json_status = BROWSER_APP_FFI_ERR_INTERNAL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
        env, NULL, handle, JNI_FALSE, JNI_FALSE, 3) == NULL);
    assert(g_ui_snapshot_calls == 1);
    assert(g_string_free_calls == 1);
    assert(g_new_byte_array_calls == 0);

    /* Pending JNI exception during NewByteArray frees FFI string and local ref. */
    reset_mocks();
    g_new_byte_array_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
        env, NULL, handle, JNI_TRUE, JNI_TRUE, 0) == NULL);
    assert(g_string_free_calls == 1);
    assert(g_delete_local_ref_calls == 1);
    assert(g_jni_called_with_pending_exception == 0);
}

static void test_enable_experimental_tls(JNIEnv *env, jlong handle) {
    /* NULL handle fails closed without calling FFI. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeEnableExperimentalTls(
        env, NULL, 0, JNI_TRUE) == BROWSER_APP_FFI_ERR_NULL_POINTER);
    assert(g_enable_experimental_tls_calls == 0);

    /* Explicit non-production opt-in forwards 1u and propagates OK. */
    reset_mocks();
    g_enable_experimental_tls_status = BROWSER_APP_FFI_OK;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeEnableExperimentalTls(
        env, NULL, handle, JNI_TRUE) == BROWSER_APP_FFI_OK);
    assert(g_enable_experimental_tls_calls == 1);
    assert(g_last_enable_experimental_tls_opt_in == 1u);

    /* False opt-in forwards 0u and propagates PolicyDenied. */
    reset_mocks();
    g_enable_experimental_tls_status = BROWSER_APP_FFI_ERR_POLICY_DENIED;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeEnableExperimentalTls(
        env, NULL, handle, JNI_FALSE) == BROWSER_APP_FFI_ERR_POLICY_DENIED);
    assert(g_enable_experimental_tls_calls == 1);
    assert(g_last_enable_experimental_tls_opt_in == 0u);

    /* FeatureDisabled status propagates cleanly. */
    reset_mocks();
    g_enable_experimental_tls_status = BROWSER_APP_FFI_ERR_FEATURE_DISABLED;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeEnableExperimentalTls(
        env, NULL, handle, JNI_TRUE) == BROWSER_APP_FFI_ERR_FEATURE_DISABLED);
    assert(g_enable_experimental_tls_calls == 1);
    assert(g_last_enable_experimental_tls_opt_in == 1u);
}

static void test_set_adblock_enabled(JNIEnv *env, jlong handle) {
    /* NULL handle fails closed without calling FFI. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetAdblockEnabled(
        env, NULL, 0, JNI_TRUE) == BROWSER_APP_FFI_ERR_NULL_POINTER);
    assert(g_set_adblock_enabled_calls == 0);

    /* JNI_TRUE forwards 1u and propagates OK. */
    reset_mocks();
    g_set_adblock_enabled_status = BROWSER_APP_FFI_OK;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetAdblockEnabled(
        env, NULL, handle, JNI_TRUE) == BROWSER_APP_FFI_OK);
    assert(g_set_adblock_enabled_calls == 1);
    assert(g_last_set_adblock_enabled == 1u);

    /* JNI_FALSE forwards 0u and propagates OK. */
    reset_mocks();
    g_set_adblock_enabled_status = BROWSER_APP_FFI_OK;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetAdblockEnabled(
        env, NULL, handle, JNI_FALSE) == BROWSER_APP_FFI_OK);
    assert(g_set_adblock_enabled_calls == 1);
    assert(g_last_set_adblock_enabled == 0u);

    /* Non-OK FFI status (e.g. InvalidArgument when adblock feature is disabled) propagates cleanly. */
    reset_mocks();
    g_set_adblock_enabled_status = BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetAdblockEnabled(
        env, NULL, handle, JNI_TRUE) == BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);
    assert(g_set_adblock_enabled_calls == 1);
    assert(g_last_set_adblock_enabled == 1u);
}

static void test_create_with_profile(JNIEnv *env) {
    static const char kProfilePath[] = "/data/user/0/dev.rustbrowser/files/profile";
    jbyteArray profile_arg = (jbyteArray)&g_fake_input_byte_array_token;

    /* Valid profile path forwards UTF-8 C string and returns non-zero handle. */
    reset_mocks();
    set_mock_input_bytes(kProfilePath, strlen(kProfilePath));
    jlong created = Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
        env, NULL, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, 412, 915, 2.625f, profile_arg);
    assert(created == (jlong)(intptr_t)&g_fake_created_handle_token);
    assert(g_create_with_profile_calls == 1);
    assert(g_last_profile_dir_was_null == 0);
    assert(strcmp(g_last_profile_dir, kProfilePath) == 0);

    /* NULL profile path forwards NULL for in-memory mode. */
    reset_mocks();
    jlong in_mem = Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
        env, NULL, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, 412, 915, 2.625f, NULL);
    assert(in_mem == (jlong)(intptr_t)&g_fake_created_handle_token);
    assert(g_create_with_profile_calls == 1);
    assert(g_last_profile_dir_was_null == 1);

    /* Invalid viewport dimensions fail closed without calling FFI. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
        env, NULL, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, 0, 915, 2.625f, profile_arg) == 0);
    assert(g_create_with_profile_calls == 0);

    /* Embedded NUL byte in profile path fails closed without calling FFI. */
    reset_mocks();
    static const char kWithNul[6] = {'a', '/', '\0', 'b', 'c', 'd'};
    set_mock_input_bytes(kWithNul, sizeof(kWithNul));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
        env, NULL, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, 412, 915, 2.625f, profile_arg) == 0);
    assert(g_create_with_profile_calls == 0);

    /* Non-OK FFI status returns 0. */
    reset_mocks();
    g_create_with_profile_status = BROWSER_APP_FFI_ERR_FEATURE_DISABLED;
    set_mock_input_bytes(kProfilePath, strlen(kProfilePath));
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
        env, NULL, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, 412, 915, 2.625f, profile_arg) == 0);
    assert(g_create_with_profile_calls == 1);
}

static void test_set_font_scale(JNIEnv *env, jlong handle) {
    /* Null handle fails closed without invoking FFI. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetFontScale(env, NULL, 0, 1.5f) ==
        BROWSER_APP_FFI_ERR_NULL_POINTER);
    assert(g_set_font_scale_calls == 0);

    /* Valid handle forwards float font_scale and returns FFI status. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetFontScale(env, NULL, handle, 2.0f) ==
        BROWSER_APP_FFI_OK);
    assert(g_set_font_scale_calls == 1);
    assert(g_last_font_scale == 2.0f);

    /* Non-OK FFI status is propagated unchanged. */
    reset_mocks();
    g_set_font_scale_status = BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSetFontScale(env, NULL, handle, -1.0f) ==
        BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);
    assert(g_set_font_scale_calls == 1);
}

static void test_scroll_viewport_clamped_offsets(JNIEnv *env, jlong handle) {
    jfloatArray out_arr = (jfloatArray)&g_fake_float_array_token;

    /* Null handle fails closed without invoking FFI. */
    reset_mocks();
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
        env, NULL, 0, 10.0f, 20.0f, out_arr) == BROWSER_APP_FFI_ERR_NULL_POINTER);
    assert(g_scroll_viewport_calls == 0);
    assert(g_set_float_array_region_calls == 0);

    /* Happy path writes clamped out_scroll_x and out_scroll_y into out_scroll_offsets. */
    reset_mocks();
    g_scroll_out_x = 12.5f;
    g_scroll_out_y = 240.0f;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
        env, NULL, handle, 15.0f, 300.0f, out_arr) == BROWSER_APP_FFI_OK);
    assert(g_scroll_viewport_calls == 1);
    assert(g_set_float_array_region_calls == 1);
    assert(g_copied_scroll[0] == 12.5f);
    assert(g_copied_scroll[1] == 240.0f);
    assert(g_jni_called_with_pending_exception == 0);

    /* NULL out_scroll_offsets succeeds without touching JNI array functions. */
    reset_mocks();
    g_scroll_out_x = 5.0f;
    g_scroll_out_y = 10.0f;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
        env, NULL, handle, 5.0f, 10.0f, NULL) == BROWSER_APP_FFI_OK);
    assert(g_scroll_viewport_calls == 1);
    assert(g_set_float_array_region_calls == 0);

    /* Short out_scroll_offsets (< 2 elements) skips SetFloatArrayRegion safely. */
    reset_mocks();
    g_out_scroll_len = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
        env, NULL, handle, 5.0f, 10.0f, out_arr) == BROWSER_APP_FFI_OK);
    assert(g_scroll_viewport_calls == 1);
    assert(g_set_float_array_region_calls == 0);

    /* Pending JNI exception during SetFloatArrayRegion fails closed with INTERNAL. */
    reset_mocks();
    g_set_float_array_region_throw = 1;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
        env, NULL, handle, 5.0f, 10.0f, out_arr) == BROWSER_APP_FFI_ERR_INTERNAL);
    assert(g_set_float_array_region_calls == 1);
}

#include "browser_jni_oversight_test.h"

static int32_t g_check_update_status = BROWSER_APP_FFI_OK;
static int g_check_update_calls = 0;
static uint32_t g_last_check_update_channel = 0;
static char g_last_check_update_version[128];

static int32_t g_download_apk_status = BROWSER_APP_FFI_OK;
static int g_download_apk_calls = 0;
static uint64_t g_last_download_apk_size = 0;
static char g_last_download_apk_url[256];
static char g_last_download_apk_sha[128];
static char g_last_download_apk_dest[256];

int32_t browser_app_check_update_json(
    const BrowserAppHandle *handle,
    uint32_t channel,
    const char *current_version_utf8,
    char **out_json
) {
    if (handle == NULL || current_version_utf8 == NULL || out_json == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    g_check_update_calls++;
    g_last_check_update_channel = channel;
    snprintf(g_last_check_update_version, sizeof(g_last_check_update_version), "%s", current_version_utf8);
    if (g_check_update_status != BROWSER_APP_FFI_OK) {
        *out_json = NULL;
        return g_check_update_status;
    }
    const char *payload = "{\"status\":\"update_available\",\"version\":\"0.2.0\"}";
    size_t len = strlen(payload);
    char *copy = (char *)malloc(len + 1u);
    assert(copy != NULL);
    memcpy(copy, payload, len + 1u);
    *out_json = copy;
    return BROWSER_APP_FFI_OK;
}

int32_t browser_app_download_verified_update_apk(
    const BrowserAppHandle *handle,
    const char *artifact_url_utf8,
    const char *expected_sha256_utf8,
    uint64_t expected_size_bytes,
    const char *dest_path_utf8,
    char **out_result_json
) {
    if (handle == NULL || artifact_url_utf8 == NULL || expected_sha256_utf8 == NULL ||
        dest_path_utf8 == NULL || out_result_json == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    g_download_apk_calls++;
    g_last_download_apk_size = expected_size_bytes;
    snprintf(g_last_download_apk_url, sizeof(g_last_download_apk_url), "%s", artifact_url_utf8);
    snprintf(g_last_download_apk_sha, sizeof(g_last_download_apk_sha), "%s", expected_sha256_utf8);
    snprintf(g_last_download_apk_dest, sizeof(g_last_download_apk_dest), "%s", dest_path_utf8);
    if (g_download_apk_status != BROWSER_APP_FFI_OK) {
        *out_result_json = NULL;
        return g_download_apk_status;
    }
    const char *payload = "{\"status\":\"verified\",\"size_bytes\":4096}";
    size_t len = strlen(payload);
    char *copy = (char *)malloc(len + 1u);
    assert(copy != NULL);
    memcpy(copy, payload, len + 1u);
    *out_result_json = copy;
    return BROWSER_APP_FFI_OK;
}

static void test_updater_jni_marshalling(JNIEnv *env, jlong handle) {
    jbyteArray input_arr = (jbyteArray)&g_fake_input_byte_array_token;
    jintArray status_arr = (jintArray)&g_fake_int_array_token;
    const char *ver_str = "0.1.0";
    const char *apk_str = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/app.apk";

    /* 1. Null handle fails closed with ERR_NULL_POINTER. */
    reset_mocks();
    set_mock_input_bytes(ver_str, strlen(ver_str));
    g_check_update_calls = 0;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCheckUpdateJson(
        env, NULL, 0, BROWSER_APP_UPDATE_CHANNEL_STABLE, input_arr, status_arr) == NULL);
    assert(g_check_update_calls == 0);
    assert(g_copied_dims[0] == BROWSER_APP_FFI_ERR_NULL_POINTER);

    /* 2. Negative channel fails closed with ERR_INVALID_ARGUMENT. */
    reset_mocks();
    set_mock_input_bytes(ver_str, strlen(ver_str));
    g_check_update_calls = 0;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCheckUpdateJson(
        env, NULL, handle, -1, input_arr, status_arr) == NULL);
    assert(g_check_update_calls == 0);
    assert(g_copied_dims[0] == BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);

    /* 3. Happy path check update marshals channel, version, status, and JSON. */
    reset_mocks();
    set_mock_input_bytes(ver_str, strlen(ver_str));
    g_check_update_status = BROWSER_APP_FFI_OK;
    g_check_update_calls = 0;
    g_last_check_update_version[0] = '\0';
    jbyteArray check_out = Java_dev_rustbrowser_BrowserFfiBridge_nativeCheckUpdateJson(
        env, NULL, handle, BROWSER_APP_UPDATE_CHANNEL_STABLE, input_arr, status_arr);
    assert(check_out != NULL);
    assert(g_check_update_calls == 1);
    assert(g_last_check_update_channel == BROWSER_APP_UPDATE_CHANNEL_STABLE);
    assert(strcmp(g_last_check_update_version, "0.1.0") == 0);
    assert(g_copied_dims[0] == BROWSER_APP_FFI_OK);
    assert(g_copied_bytes_len > 0);
    assert(memcmp(g_copied_bytes, "{\"status\":\"update_available\"", 28) == 0);

    /* 4. Unsupported status propagates cleanly with NULL JSON. */
    reset_mocks();
    set_mock_input_bytes(ver_str, strlen(ver_str));
    g_check_update_status = BROWSER_APP_FFI_ERR_UNSUPPORTED;
    g_check_update_calls = 0;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCheckUpdateJson(
        env, NULL, handle, BROWSER_APP_UPDATE_CHANNEL_PRERELEASE, input_arr, status_arr) == NULL);
    assert(g_check_update_calls == 1);
    assert(g_copied_dims[0] == BROWSER_APP_FFI_ERR_UNSUPPORTED);

    /* 5. Download verified APK: invalid size <= 0 fails closed before FFI call. */
    reset_mocks();
    set_mock_input_bytes(apk_str, strlen(apk_str));
    g_download_apk_calls = 0;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeDownloadVerifiedUpdateApk(
        env, NULL, handle, input_arr, input_arr, 0, input_arr, status_arr) == NULL);
    assert(g_download_apk_calls == 0);
    assert(g_copied_dims[0] == BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);

    /* 6. Download verified APK happy path. */
    reset_mocks();
    set_mock_input_bytes(apk_str, strlen(apk_str));
    g_download_apk_status = BROWSER_APP_FFI_OK;
    g_download_apk_calls = 0;
    jbyteArray dl_out = Java_dev_rustbrowser_BrowserFfiBridge_nativeDownloadVerifiedUpdateApk(
        env, NULL, handle, input_arr, input_arr, 4096, input_arr, status_arr);
    assert(dl_out != NULL);
    assert(g_download_apk_calls == 1);
    assert(g_last_download_apk_size == 4096u);
    assert(strcmp(g_last_download_apk_url, apk_str) == 0);
    assert(g_copied_dims[0] == BROWSER_APP_FFI_OK);
    assert(g_copied_bytes_len > 0);
    assert(memcmp(g_copied_bytes, "{\"status\":\"verified\"", 20) == 0);
}

static void test_viewport_text_input_jni(JNIEnv *env, jlong handle) {
    extern JNIEXPORT jbyteArray JNICALL
    Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchViewportTextInput(
        JNIEnv *env, jobject thiz, jlong handle, jbyteArray text_utf8, jint backspace_count);
    jbyteArray text_arr = (jbyteArray)&g_fake_input_byte_array_token;
    const char *hello = "hello";

    /* 1. Null handle or negative backspace_count rejected fail-closed. */
    reset_mocks();
    g_viewport_text_input_calls = 0;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchViewportTextInput(
               env, NULL, 0, text_arr, 0) == NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchViewportTextInput(
               env, NULL, handle, text_arr, -1) == NULL);
    assert(g_viewport_text_input_calls == 0);

    /* 2. UTF-8 text commit path. */
    reset_mocks();
    g_viewport_text_input_calls = 0;
    set_mock_input_bytes(hello, strlen(hello));
    set_mock_json_payload("{\"consumed\":true,\"node_id\":7,\"value\":\"hello\"}");
    jbyteArray res = Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchViewportTextInput(
        env, NULL, handle, text_arr, 0);
    assert(res != NULL);
    assert(g_viewport_text_input_calls == 1);
    assert(g_last_viewport_text_was_null == 0);
    assert(g_last_viewport_backspace_count == 0u);
    assert(strcmp(g_last_viewport_text, hello) == 0);

    /* 3. Pure backspace with NULL text_utf8. */
    reset_mocks();
    g_viewport_text_input_calls = 0;
    set_mock_json_payload("{\"consumed\":true,\"node_id\":7,\"value\":\"hell\"}");
    jbyteArray del_res = Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchViewportTextInput(
        env, NULL, handle, NULL, 1);
    assert(del_res != NULL);
    assert(g_viewport_text_input_calls == 1);
    assert(g_last_viewport_text_was_null == 1);
    assert(g_last_viewport_backspace_count == 1u);
}

static void test_find_in_page_jni(JNIEnv *env, jlong handle) {
    extern JNIEXPORT jbyteArray JNICALL
    Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageJson(
        JNIEnv *env, jobject thiz, jlong handle, jbyteArray query_utf8, jboolean case_sensitive);
    extern JNIEXPORT jbyteArray JNICALL
    Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageStepJson(
        JNIEnv *env, jobject thiz, jlong handle, jboolean forward);
    extern JNIEXPORT jint JNICALL
    Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageClose(
        JNIEnv *env, jobject thiz, jlong handle);

    jbyteArray query_arr = (jbyteArray)&g_fake_input_byte_array_token;
    const char *needle = "rust";

    /* 1. Null handle or NULL query rejected fail-closed. */
    reset_mocks();
    g_find_in_page_calls = 0;
    g_find_step_calls = 0;
    g_find_close_calls = 0;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageJson(
               env, NULL, 0, query_arr, JNI_FALSE) == NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageJson(
               env, NULL, handle, NULL, JNI_FALSE) == NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageStepJson(
               env, NULL, 0, JNI_TRUE) == NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageClose(
               env, NULL, 0) == BROWSER_APP_FFI_ERR_NULL_POINTER);
    assert(g_find_in_page_calls == 0);
    assert(g_find_step_calls == 0);
    assert(g_find_close_calls == 0);

    /* 2. Query + step + close happy path. */
    reset_mocks();
    set_mock_input_bytes(needle, strlen(needle));
    set_mock_json_payload("{\"open\":true,\"query\":\"rust\",\"total_matches\":3,\"counter_label\":\"1/3\"}");
    jbyteArray res = Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageJson(
        env, NULL, handle, query_arr, JNI_TRUE);
    assert(res != NULL);
    assert(g_find_in_page_calls == 1);
    assert(g_last_find_case_sensitive == 1u);
    assert(strcmp(g_last_find_query, needle) == 0);

    set_mock_json_payload("{\"open\":true,\"query\":\"rust\",\"total_matches\":3,\"counter_label\":\"2/3\"}");
    jbyteArray step_res = Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageStepJson(
        env, NULL, handle, JNI_TRUE);
    assert(step_res != NULL);
    assert(g_find_step_calls == 1);
    assert(g_last_find_forward == 1u);

    jint close_status = Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageClose(
        env, NULL, handle);
    assert(close_status == BROWSER_APP_FFI_OK);
    assert(g_find_close_calls == 1);
}

int main(void) {
    struct JNINativeInterface_ table;
    memset(&table, 0, sizeof(table));
    table.ExceptionCheck = mock_exception_check;
    table.DeleteLocalRef = mock_delete_local_ref;
    table.NewByteArray = mock_new_byte_array;
    table.SetByteArrayRegion = mock_set_byte_array_region;
    table.GetByteArrayRegion = mock_get_byte_array_region;
    table.GetLongArrayRegion = mock_get_long_array_region;
    table.GetArrayLength = mock_get_array_length;
    table.SetIntArrayRegion = mock_set_int_array_region;
    table.SetFloatArrayRegion = mock_set_float_array_region;

    JNIEnv env_val = &table;
    JNIEnv *env = &env_val;
    int dummy_handle = 1;
    jlong handle = (jlong)(intptr_t)&dummy_handle;

    test_utf8_emoji_inputs_and_outputs(env, handle);
    test_utf8_input_validation_and_jni_exceptions(env, handle);
    test_render_viewport_happy_path(env, handle);
    test_render_viewport_dimension_and_overflow_guards(env, handle);
    test_render_viewport_jni_exception_guards(env, handle);
    test_unsigned_ffi_output_upper_bounds(env, handle);
    test_ui_snapshot_json(env, handle);
    test_enable_experimental_tls(env, handle);
    test_set_adblock_enabled(env, handle);
    test_create_with_profile(env);
    test_set_font_scale(env, handle);
    test_scroll_viewport_clamped_offsets(env, handle);
    test_oversight_action_log_and_browsing_jni(env, handle);
    test_updater_jni_marshalling(env, handle);
    test_viewport_text_input_jni(env, handle);
    test_find_in_page_jni(env, handle);

    printf("browser_jni_test: all assertions passed\n");
    return 0;
}
