#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "browser_app_ffi.h"

static BrowserAppHandle *handle_from_jlong(jlong raw) {
    if (raw == 0) {
        return NULL;
    }
    return (BrowserAppHandle *)(intptr_t)raw;
}

static jbyteArray consume_ffi_json(JNIEnv *env, int32_t status, char *json_ptr) {
    if (json_ptr == NULL) {
        return NULL;
    }
    jbyteArray result = NULL;
    if (status == BROWSER_APP_FFI_OK) {
        size_t len = strlen(json_ptr);
        if (len <= (size_t)INT32_MAX) {
            jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
            if (arr != NULL) {
                if ((*env)->ExceptionCheck(env)) {
                    (*env)->DeleteLocalRef(env, arr);
                } else {
                    if (len > 0) {
                        (*env)->SetByteArrayRegion(
                            env,
                            arr,
                            0,
                            (jsize)len,
                            (const jbyte *)json_ptr
                        );
                    }
                    if ((*env)->ExceptionCheck(env)) {
                        (*env)->DeleteLocalRef(env, arr);
                    } else {
                        result = arr;
                    }
                }
            }
        }
    }
    (void)browser_app_string_free(json_ptr);
    return result;
}

static int32_t copy_jbyte_array_to_cstr(
    JNIEnv *env,
    jbyteArray bytes,
    char **out_cstr
) {
    if (out_cstr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    *out_cstr = NULL;
    if (bytes == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    jsize len = (*env)->GetArrayLength(env, bytes);
    if ((*env)->ExceptionCheck(env)) {
        return BROWSER_APP_FFI_ERR_INTERNAL;
    }
    if (len < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    size_t ulen = (size_t)len;
    if (ulen >= SIZE_MAX) {
        return BROWSER_APP_FFI_ERR_INTERNAL;
    }
    char *buf = (char *)malloc(ulen + 1u);
    if (buf == NULL) {
        return BROWSER_APP_FFI_ERR_INTERNAL;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, bytes, 0, len, (jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            free(buf);
            return BROWSER_APP_FFI_ERR_INTERNAL;
        }
        if (memchr(buf, '\0', ulen) != NULL) {
            free(buf);
            return BROWSER_APP_FFI_ERR_INVALID_UTF8;
        }
    }
    buf[ulen] = '\0';
    *out_cstr = buf;
    return BROWSER_APP_FFI_OK;
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeCreate(
    JNIEnv *env,
    jobject thiz,
    jint host_target,
    jint execution_mode,
    jint viewport_width,
    jint viewport_height,
    jfloat scale_factor
) {
    (void)env;
    (void)thiz;
    if (host_target < 0 || execution_mode < 0 || viewport_width <= 0 || viewport_height <= 0) {
        return 0;
    }
    BrowserAppHandle *handle = NULL;
    int32_t status = browser_app_create(
        (uint32_t)host_target,
        (uint32_t)execution_mode,
        (uint32_t)viewport_width,
        (uint32_t)viewport_height,
        (float)scale_factor,
        &handle
    );
    if (status != BROWSER_APP_FFI_OK || handle == NULL) {
        return 0;
    }
    return (jlong)(intptr_t)handle;
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeCreateWithProfile(
    JNIEnv *env,
    jobject thiz,
    jint host_target,
    jint execution_mode,
    jint viewport_width,
    jint viewport_height,
    jfloat scale_factor,
    jbyteArray profile_dir_utf8
) {
    (void)thiz;
    if (host_target < 0 || execution_mode < 0 || viewport_width <= 0 || viewport_height <= 0) {
        return 0;
    }
    char *profile_dir_cstr = NULL;
    if (profile_dir_utf8 != NULL) {
        int32_t copy_status = copy_jbyte_array_to_cstr(env, profile_dir_utf8, &profile_dir_cstr);
        if (copy_status != BROWSER_APP_FFI_OK) {
            return 0;
        }
    }
    BrowserAppHandle *handle = NULL;
    int32_t status = browser_app_create_with_profile(
        (uint32_t)host_target,
        (uint32_t)execution_mode,
        (uint32_t)viewport_width,
        (uint32_t)viewport_height,
        (float)scale_factor,
        profile_dir_cstr,
        &handle
    );
    free(profile_dir_cstr);
    if (status != BROWSER_APP_FFI_OK || handle == NULL) {
        return 0;
    }
    return (jlong)(intptr_t)handle;
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDestroy(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_destroy(ptr);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeEnableExperimentalTls(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jboolean explicit_non_production_opt_in
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_enable_experimental_tls(
        ptr,
        explicit_non_production_opt_in ? 1u : 0u
    );
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeHotSwapMode(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint execution_mode
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (execution_mode < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    return (jint)browser_app_hot_swap_mode(ptr, (uint32_t)execution_mode);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSetAdblockEnabled(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jboolean enabled
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_set_adblock_enabled(ptr, enabled ? 1u : 0u);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeUpdateViewportGeometryJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint width,
    jint height,
    jfloat device_pixel_ratio,
    jint safe_top,
    jint safe_right,
    jint safe_bottom,
    jint safe_left,
    jint orientation
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || width <= 0 || height <= 0 || orientation < 0) {
        return NULL;
    }
    uint32_t top = safe_top > 0 ? (uint32_t)safe_top : 0u;
    uint32_t right = safe_right > 0 ? (uint32_t)safe_right : 0u;
    uint32_t bottom = safe_bottom > 0 ? (uint32_t)safe_bottom : 0u;
    uint32_t left = safe_left > 0 ? (uint32_t)safe_left : 0u;

    char *out_json = NULL;
    int32_t status = browser_app_update_viewport_geometry_json(
        ptr,
        (uint32_t)width,
        (uint32_t)height,
        (float)device_pixel_ratio,
        top,
        right,
        bottom,
        left,
        (uint32_t)orientation,
        &out_json
    );
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeOpenTab(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray url
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || url == NULL) {
        return -(jlong)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    char *url_utf8 = NULL;
    int32_t copy_status = copy_jbyte_array_to_cstr(env, url, &url_utf8);
    if (copy_status != BROWSER_APP_FFI_OK) {
        return -(jlong)copy_status;
    }
    uint64_t tab_id = 0;
    int32_t status = browser_app_open_tab(ptr, url_utf8, &tab_id);
    free(url_utf8);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jlong)status;
    }
    if (tab_id > (uint64_t)INT64_MAX) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    return (jlong)tab_id;
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeNavigateTab(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong tab_id,
    jbyteArray url
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || url == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (tab_id < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    char *url_utf8 = NULL;
    int32_t copy_status = copy_jbyte_array_to_cstr(env, url, &url_utf8);
    if (copy_status != BROWSER_APP_FFI_OK) {
        return (jint)copy_status;
    }
    int32_t status = browser_app_navigate_tab(ptr, (uint64_t)tab_id, url_utf8);
    free(url_utf8);
    return (jint)status;
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSwitchTab(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong tab_id
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (tab_id < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    return (jint)browser_app_switch_tab(ptr, (uint64_t)tab_id);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeCloseTab(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong tab_id
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (tab_id < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    return (jint)browser_app_close_tab(ptr, (uint64_t)tab_id);
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeTabCount(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -1;
    }
    uint64_t count = 0;
    int32_t status = browser_app_tab_count(ptr, &count);
    if (status != BROWSER_APP_FFI_OK || count > (uint64_t)INT64_MAX) {
        return -1;
    }
    return (jlong)count;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActiveTabJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_active_tab_json(ptr, &out_json);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitOmniboxUrl(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray raw_url
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || raw_url == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    char *raw_url_utf8 = NULL;
    int32_t copy_status = copy_jbyte_array_to_cstr(env, raw_url, &raw_url_utf8);
    if (copy_status != BROWSER_APP_FFI_OK) {
        return (jint)copy_status;
    }
    int32_t status = browser_app_submit_omnibox_url(ptr, raw_url_utf8);
    free(raw_url_utf8);
    return (jint)status;
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeGoBack(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_go_back(ptr);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeGoForward(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_go_forward(ptr);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeReloadActiveTab(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_reload_active_tab(ptr);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchTouchTap(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jfloat x,
    jfloat y,
    jint finger_id
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || finger_id < 0) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_dispatch_touch_tap(
        ptr,
        (float)x,
        (float)y,
        (uint32_t)finger_id,
        &out_json
    );
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchTouchSwipe(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint direction,
    jfloat distance_px
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || direction < 0) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_dispatch_touch_swipe(
        ptr,
        (uint32_t)direction,
        (float)distance_px,
        &out_json
    );
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDismissOverlay(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_dismiss_overlay(ptr, &out_json);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffMode(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -1;
    }
    uint32_t mode = 0;
    int32_t status = browser_app_handoff_mode(ptr, &mode);
    if (status != BROWSER_APP_FFI_OK || mode > (uint32_t)INT32_MAX) {
        return -1;
    }
    return (jint)mode;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeHandoffStateJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_handoff_state_json(ptr, &out_json);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeEmergencyStop(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_emergency_stop(ptr);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAccessibilitySnapshotJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_accessibility_snapshot_json(ptr, &out_json);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong target_node_id,
    jint action,
    jbyteArray value
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || target_node_id < 0 || action < 0) {
        return NULL;
    }
    char *value_utf8 = NULL;
    if (value != NULL) {
        int32_t copy_status = copy_jbyte_array_to_cstr(env, value, &value_utf8);
        if (copy_status != BROWSER_APP_FFI_OK) {
            return NULL;
        }
    }
    char *out_json = NULL;
    int32_t status = browser_app_dispatch_accessibility_action(
        ptr,
        (uint64_t)target_node_id,
        (int32_t)action,
        value_utf8,
        &out_json
    );
    free(value_utf8);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSetMediaPreferences(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint color_scheme,
    jint contrast,
    jint reduced_motion
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (color_scheme < 0 || contrast < 0 || reduced_motion < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    return (jint)browser_app_set_media_preferences(
        ptr,
        (uint32_t)color_scheme,
        (uint32_t)contrast,
        (uint32_t)reduced_motion
    );
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSetFontScale(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jfloat font_scale
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_set_font_scale(ptr, (float)font_scale);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeStatusSummaryJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_status_summary_json(ptr, &out_json);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeUiSnapshotJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jboolean include_tabs,
    jboolean include_a11y,
    jlong last_a11y_revision
) {
    (void)thiz;
    const BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || last_a11y_revision < 0) {
        return NULL;
    }
    char *out_json = NULL;
    int32_t status = browser_app_ui_snapshot_json(
        ptr,
        include_tabs ? 1u : 0u,
        include_a11y ? 1u : 0u,
        (uint64_t)last_a11y_revision,
        &out_json
    );
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRenderViewportRgba(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint width,
    jint height,
    jintArray out_dimensions
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || width <= 0 || height <= 0) {
        return NULL;
    }

    uint8_t *rgba_ptr = NULL;
    size_t rgba_len = 0;
    uint32_t out_w = 0;
    uint32_t out_h = 0;
    int32_t status = browser_app_render_viewport_rgba(
        ptr,
        (uint32_t)width,
        (uint32_t)height,
        &rgba_ptr,
        &rgba_len,
        &out_w,
        &out_h
    );
    if (status != BROWSER_APP_FFI_OK || rgba_ptr == NULL || rgba_len == 0 ||
        rgba_len > (size_t)INT32_MAX || out_w == 0 || out_h == 0 ||
        out_w > (uint32_t)INT32_MAX || out_h > (uint32_t)INT32_MAX) {
        if (rgba_ptr != NULL) {
            (void)browser_app_bytes_free(rgba_ptr, rgba_len);
        }
        return NULL;
    }

    size_t max_pixels = (size_t)INT32_MAX / 4u;
    if ((size_t)out_w > max_pixels / (size_t)out_h) {
        (void)browser_app_bytes_free(rgba_ptr, rgba_len);
        return NULL;
    }
    size_t expected_len = (size_t)out_w * (size_t)out_h * 4u;
    if (rgba_len < expected_len) {
        (void)browser_app_bytes_free(rgba_ptr, rgba_len);
        return NULL;
    }

    jbyteArray result = (*env)->NewByteArray(env, (jsize)rgba_len);
    if (result == NULL || (*env)->ExceptionCheck(env)) {
        (void)browser_app_bytes_free(rgba_ptr, rgba_len);
        return NULL;
    }

    (*env)->SetByteArrayRegion(env, result, 0, (jsize)rgba_len, (const jbyte *)rgba_ptr);
    if ((*env)->ExceptionCheck(env)) {
        (void)browser_app_bytes_free(rgba_ptr, rgba_len);
        return NULL;
    }

    if (out_dimensions != NULL && (*env)->GetArrayLength(env, out_dimensions) >= 2) {
        jint dims[2] = { (jint)out_w, (jint)out_h };
        (*env)->SetIntArrayRegion(env, out_dimensions, 0, 2, dims);
        if ((*env)->ExceptionCheck(env)) {
            (void)browser_app_bytes_free(rgba_ptr, rgba_len);
            return NULL;
        }
    }

    (void)browser_app_bytes_free(rgba_ptr, rgba_len);
    return result;
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeScrollViewport(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jfloat delta_x,
    jfloat delta_y,
    jfloatArray out_scroll_offsets
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    float scroll_x = 0.0f;
    float scroll_y = 0.0f;
    int32_t status = browser_app_scroll_viewport(
        ptr,
        (float)delta_x,
        (float)delta_y,
        &scroll_x,
        &scroll_y
    );
    if (status == BROWSER_APP_FFI_OK && out_scroll_offsets != NULL) {
        jsize arr_len = (*env)->GetArrayLength(env, out_scroll_offsets);
        if ((*env)->ExceptionCheck(env)) {
            return BROWSER_APP_FFI_ERR_INTERNAL;
        }
        if (arr_len >= 2) {
            jfloat offsets[2] = { (jfloat)scroll_x, (jfloat)scroll_y };
            (*env)->SetFloatArrayRegion(env, out_scroll_offsets, 0, 2, offsets);
            if ((*env)->ExceptionCheck(env)) {
                return BROWSER_APP_FFI_ERR_INTERNAL;
            }
        }
    }
    return (jint)status;
}

JNIEXPORT jfloat JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSetViewportZoom(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jfloat zoom_factor
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -1.0f;
    }
    float applied = 0.0f;
    int32_t status = browser_app_set_viewport_zoom(ptr, (float)zoom_factor, &applied);
    if (status != BROWSER_APP_FFI_OK) {
        return -1.0f;
    }
    return (jfloat)applied;
}

static void write_optional_status(JNIEnv *env, jintArray out_status, int32_t status) {
    if (out_status == NULL || (*env)->ExceptionCheck(env)) {
        return;
    }
    jsize len = (*env)->GetArrayLength(env, out_status);
    if ((*env)->ExceptionCheck(env) || len < 1) {
        return;
    }
    jint val = (jint)status;
    (*env)->SetIntArrayRegion(env, out_status, 0, 1, &val);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeCheckUpdateJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint channel,
    jbyteArray current_version_utf8,
    jintArray out_status
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        write_optional_status(env, out_status, BROWSER_APP_FFI_ERR_NULL_POINTER);
        return NULL;
    }
    if (channel < 0) {
        write_optional_status(env, out_status, BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);
        return NULL;
    }
    char *version_cstr = NULL;
    int32_t copy_status = copy_jbyte_array_to_cstr(env, current_version_utf8, &version_cstr);
    if (copy_status != BROWSER_APP_FFI_OK) {
        write_optional_status(env, out_status, copy_status);
        return NULL;
    }
    char *json_ptr = NULL;
    int32_t status = browser_app_check_update_json(
        ptr,
        (uint32_t)channel,
        version_cstr,
        &json_ptr
    );
    free(version_cstr);
    write_optional_status(env, out_status, status);
    return consume_ffi_json(env, status, json_ptr);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDownloadVerifiedUpdateApk(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray artifact_url_utf8,
    jbyteArray expected_sha256_utf8,
    jlong expected_size_bytes,
    jbyteArray dest_path_utf8,
    jintArray out_status
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        write_optional_status(env, out_status, BROWSER_APP_FFI_ERR_NULL_POINTER);
        return NULL;
    }
    if (expected_size_bytes <= 0) {
        write_optional_status(env, out_status, BROWSER_APP_FFI_ERR_INVALID_ARGUMENT);
        return NULL;
    }
    char *url_cstr = NULL;
    int32_t url_status = copy_jbyte_array_to_cstr(env, artifact_url_utf8, &url_cstr);
    if (url_status != BROWSER_APP_FFI_OK) {
        write_optional_status(env, out_status, url_status);
        return NULL;
    }
    char *sha_cstr = NULL;
    int32_t sha_status = copy_jbyte_array_to_cstr(env, expected_sha256_utf8, &sha_cstr);
    if (sha_status != BROWSER_APP_FFI_OK) {
        free(url_cstr);
        write_optional_status(env, out_status, sha_status);
        return NULL;
    }
    char *dest_cstr = NULL;
    int32_t dest_status = copy_jbyte_array_to_cstr(env, dest_path_utf8, &dest_cstr);
    if (dest_status != BROWSER_APP_FFI_OK) {
        free(url_cstr);
        free(sha_cstr);
        write_optional_status(env, out_status, dest_status);
        return NULL;
    }
    char *json_ptr = NULL;
    int32_t status = browser_app_download_verified_update_apk(
        ptr,
        url_cstr,
        sha_cstr,
        (uint64_t)expected_size_bytes,
        dest_cstr,
        &json_ptr
    );
    free(url_cstr);
    free(sha_cstr);
    free(dest_cstr);
    write_optional_status(env, out_status, status);
    return consume_ffi_json(env, status, json_ptr);
}

#include "browser_jni_oversight.h"
#include "browser_jni_ime.h"
#include "browser_jni_find.h"
