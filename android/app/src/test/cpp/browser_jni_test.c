#include <assert.h>
#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "browser_app_ffi.h"

/* Declarations of JNI entrypoints compiled from android/app/src/main/cpp/browser_jni.c */
JNIEXPORT jlong JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
    JNIEnv *env, jobject thiz, jlong handle, jstring url);
JNIEXPORT jlong JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jint JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(
    JNIEnv *env, jobject thiz, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
    JNIEnv *env, jobject thiz, jlong handle, jint width, jint height, jintArray out_dimensions);

/* ---- Mock FFI state ---- */

static int32_t g_open_tab_status = BROWSER_APP_FFI_OK;
static uint64_t g_open_tab_id = 0;

static int32_t g_tab_count_status = BROWSER_APP_FFI_OK;
static uint64_t g_tab_count = 0;

static int32_t g_handoff_mode_status = BROWSER_APP_FFI_OK;
static uint32_t g_handoff_mode = 0;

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

static int g_fake_byte_array_token = 1;
static int g_fake_int_array_token = 2;
static int g_fake_string_token = 3;

static jboolean g_jni_exception_pending = JNI_FALSE;
static int g_new_byte_array_return_null = 0;
static int g_new_byte_array_throw = 0;
static int g_set_byte_array_region_throw = 0;
static int g_set_int_array_region_throw = 0;
static jsize g_out_dims_len = 2;

static int g_new_byte_array_calls = 0;
static int g_set_byte_array_region_calls = 0;
static int g_get_array_length_calls = 0;
static int g_set_int_array_region_calls = 0;
static int g_exception_check_calls = 0;
static int g_jni_called_with_pending_exception = 0;

static jbyte g_copied_bytes[256];
static jsize g_copied_bytes_len = 0;
static jint g_copied_dims[2] = {0, 0};

static void reset_mocks(void) {
    g_open_tab_status = BROWSER_APP_FFI_OK;
    g_open_tab_id = 0;
    g_tab_count_status = BROWSER_APP_FFI_OK;
    g_tab_count = 0;
    g_handoff_mode_status = BROWSER_APP_FFI_OK;
    g_handoff_mode = 0;

    g_render_status = BROWSER_APP_FFI_OK;
    memset(g_rgba_storage, 0x5A, sizeof(g_rgba_storage));
    g_render_rgba_ptr = g_rgba_storage;
    g_render_rgba_len = 16;
    g_render_out_w = 2;
    g_render_out_h = 2;

    g_bytes_free_calls = 0;
    g_last_freed_ptr = NULL;
    g_last_freed_len = 0;

    g_jni_exception_pending = JNI_FALSE;
    g_new_byte_array_return_null = 0;
    g_new_byte_array_throw = 0;
    g_set_byte_array_region_throw = 0;
    g_set_int_array_region_throw = 0;
    g_out_dims_len = 2;

    g_new_byte_array_calls = 0;
    g_set_byte_array_region_calls = 0;
    g_get_array_length_calls = 0;
    g_set_int_array_region_calls = 0;
    g_exception_check_calls = 0;
    g_jni_called_with_pending_exception = 0;

    memset(g_copied_bytes, 0, sizeof(g_copied_bytes));
    g_copied_bytes_len = 0;
    g_copied_dims[0] = 0;
    g_copied_dims[1] = 0;
}

/* ---- Mock JNIEnv functions ---- */

static jboolean JNICALL mock_exception_check(JNIEnv *env) {
    (void)env;
    g_exception_check_calls++;
    return g_jni_exception_pending;
}

static const char *JNICALL mock_get_string_utf_chars(JNIEnv *env, jstring str, jboolean *is_copy) {
    (void)env;
    (void)str;
    if (is_copy != NULL) {
        *is_copy = JNI_FALSE;
    }
    return "https://example.com";
}

static void JNICALL mock_release_string_utf_chars(JNIEnv *env, jstring str, const char *chars) {
    (void)env;
    (void)str;
    (void)chars;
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
    return (jbyteArray)&g_fake_byte_array_token;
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

static jsize JNICALL mock_get_array_length(JNIEnv *env, jarray array) {
    (void)env;
    (void)array;
    if (g_jni_exception_pending) {
        g_jni_called_with_pending_exception = 1;
    }
    g_get_array_length_calls++;
    return g_out_dims_len;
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
    }
}

/* ---- Stub FFI implementations required by browser_jni.c ---- */

int32_t browser_app_create(
    uint32_t host_target, uint32_t execution_mode, uint32_t viewport_width,
    uint32_t viewport_height, float scale_factor, BrowserAppHandle **out_handle
) {
    (void)host_target; (void)execution_mode; (void)viewport_width;
    (void)viewport_height; (void)scale_factor; (void)out_handle;
    return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_destroy(BrowserAppHandle *handle) { (void)handle; return BROWSER_APP_FFI_OK; }
int32_t browser_app_hot_swap_mode(BrowserAppHandle *handle, uint32_t execution_mode) {
    (void)handle; (void)execution_mode; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_update_viewport_geometry_json(
    BrowserAppHandle *handle, uint32_t width, uint32_t height, float device_pixel_ratio,
    uint32_t safe_top, uint32_t safe_right, uint32_t safe_bottom, uint32_t safe_left,
    uint32_t orientation, char **out_layout_json
) {
    (void)handle; (void)width; (void)height; (void)device_pixel_ratio;
    (void)safe_top; (void)safe_right; (void)safe_bottom; (void)safe_left;
    (void)orientation; (void)out_layout_json;
    return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_open_tab(BrowserAppHandle *handle, const char *url_utf8, uint64_t *out_tab_id) {
    (void)handle; (void)url_utf8;
    *out_tab_id = g_open_tab_id;
    return g_open_tab_status;
}
int32_t browser_app_navigate_tab(BrowserAppHandle *handle, uint64_t tab_id, const char *url_utf8) {
    (void)handle; (void)tab_id; (void)url_utf8; return BROWSER_APP_FFI_OK;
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
    (void)handle; (void)out_json; return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_dispatch_touch_tap(
    BrowserAppHandle *handle, float x, float y, uint32_t finger_id, char **out_outcome_json
) {
    (void)handle; (void)x; (void)y; (void)finger_id; (void)out_outcome_json;
    return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_dispatch_touch_swipe(
    BrowserAppHandle *handle, uint32_t direction, float distance_px, char **out_outcome_json
) {
    (void)handle; (void)direction; (void)distance_px; (void)out_outcome_json;
    return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_dismiss_overlay(BrowserAppHandle *handle, char **out_outcome_json) {
    (void)handle; (void)out_outcome_json; return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_handoff_mode(const BrowserAppHandle *handle, uint32_t *out_mode) {
    (void)handle;
    *out_mode = g_handoff_mode;
    return g_handoff_mode_status;
}
int32_t browser_app_handoff_state_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle; (void)out_json; return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_emergency_stop(BrowserAppHandle *handle) {
    (void)handle; return BROWSER_APP_FFI_OK;
}
int32_t browser_app_accessibility_snapshot_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle; (void)out_json; return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_dispatch_accessibility_action(
    BrowserAppHandle *handle, uint64_t target_node_id, int32_t action,
    const char *value_utf8, char **out_outcome_json
) {
    (void)handle; (void)target_node_id; (void)action; (void)value_utf8; (void)out_outcome_json;
    return BROWSER_APP_FFI_ERR_INTERNAL;
}
int32_t browser_app_set_media_preferences(
    BrowserAppHandle *handle, uint32_t color_scheme, uint32_t contrast, uint32_t reduced_motion
) {
    (void)handle; (void)color_scheme; (void)contrast; (void)reduced_motion;
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_status_summary_json(const BrowserAppHandle *handle, char **out_json) {
    (void)handle; (void)out_json; return BROWSER_APP_FFI_ERR_INTERNAL;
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
    (void)handle; (void)delta_x; (void)delta_y; (void)out_scroll_x; (void)out_scroll_y;
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_string_free(char *ptr) {
    (void)ptr; return BROWSER_APP_FFI_OK;
}

/* ---- Test cases ---- */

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
    /* nativeOpenTab: valid, INT64_MAX, INT64_MAX + 1, UINT64_MAX */
    reset_mocks();
    g_open_tab_id = 42ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, (jstring)&g_fake_string_token) == 42);

    reset_mocks();
    g_open_tab_id = (uint64_t)INT64_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, (jstring)&g_fake_string_token) == INT64_MAX);

    reset_mocks();
    g_open_tab_id = (uint64_t)INT64_MAX + 1ULL;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, (jstring)&g_fake_string_token) == -(jlong)BROWSER_APP_FFI_ERR_INTERNAL);

    reset_mocks();
    g_open_tab_id = UINT64_MAX;
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
        env, NULL, handle, (jstring)&g_fake_string_token) == -(jlong)BROWSER_APP_FFI_ERR_INTERNAL);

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

int main(void) {
    struct JNINativeInterface_ table;
    memset(&table, 0, sizeof(table));
    table.ExceptionCheck = mock_exception_check;
    table.GetStringUTFChars = mock_get_string_utf_chars;
    table.ReleaseStringUTFChars = mock_release_string_utf_chars;
    table.NewByteArray = mock_new_byte_array;
    table.SetByteArrayRegion = mock_set_byte_array_region;
    table.GetArrayLength = mock_get_array_length;
    table.SetIntArrayRegion = mock_set_int_array_region;

    JNIEnv env_val = &table;
    JNIEnv *env = &env_val;
    int dummy_handle = 1;
    jlong handle = (jlong)(intptr_t)&dummy_handle;

    test_render_viewport_happy_path(env, handle);
    test_render_viewport_dimension_and_overflow_guards(env, handle);
    test_render_viewport_jni_exception_guards(env, handle);
    test_unsigned_ffi_output_upper_bounds(env, handle);

    printf("browser_jni_test: all assertions passed\n");
    return 0;
}
