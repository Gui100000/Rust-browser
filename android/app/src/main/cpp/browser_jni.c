#include <jni.h>
#include <stddef.h>
#include <stdint.h>

#include "browser_app_ffi.h"

static BrowserAppHandle *handle_from_jlong(jlong raw) {
    if (raw == 0) {
        return NULL;
    }
    return (BrowserAppHandle *)(intptr_t)raw;
}

static jstring consume_ffi_json(JNIEnv *env, int32_t status, char *json_ptr) {
    if (json_ptr == NULL) {
        return NULL;
    }
    jstring result = NULL;
    if (status == BROWSER_APP_FFI_OK) {
        result = (*env)->NewStringUTF(env, json_ptr);
    }
    (void)browser_app_string_free(json_ptr);
    return result;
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

JNIEXPORT jstring JNICALL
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
    jstring url
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || url == NULL) {
        return -(jlong)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    const char *url_utf8 = (*env)->GetStringUTFChars(env, url, NULL);
    if (url_utf8 == NULL) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    uint64_t tab_id = 0;
    int32_t status = browser_app_open_tab(ptr, url_utf8, &tab_id);
    (*env)->ReleaseStringUTFChars(env, url, url_utf8);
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
    jstring url
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || url == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (tab_id < 0) {
        return BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    const char *url_utf8 = (*env)->GetStringUTFChars(env, url, NULL);
    if (url_utf8 == NULL) {
        return BROWSER_APP_FFI_ERR_INTERNAL;
    }
    int32_t status = browser_app_navigate_tab(ptr, (uint64_t)tab_id, url_utf8);
    (*env)->ReleaseStringUTFChars(env, url, url_utf8);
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

JNIEXPORT jstring JNICALL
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

JNIEXPORT jstring JNICALL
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

JNIEXPORT jstring JNICALL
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

JNIEXPORT jstring JNICALL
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

JNIEXPORT jstring JNICALL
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

JNIEXPORT jstring JNICALL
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

JNIEXPORT jstring JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchAccessibilityAction(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong target_node_id,
    jint action,
    jstring value
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || target_node_id < 0 || action < 0) {
        return NULL;
    }
    const char *value_utf8 = NULL;
    if (value != NULL) {
        value_utf8 = (*env)->GetStringUTFChars(env, value, NULL);
        if (value_utf8 == NULL) {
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
    if (value != NULL && value_utf8 != NULL) {
        (*env)->ReleaseStringUTFChars(env, value, value_utf8);
    }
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

JNIEXPORT jstring JNICALL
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
    jfloat delta_y
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_scroll_viewport(ptr, (float)delta_x, (float)delta_y, NULL, NULL);
}
