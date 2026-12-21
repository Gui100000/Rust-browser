#ifndef BROWSER_JNI_OVERSIGHT_H
#define BROWSER_JNI_OVERSIGHT_H

/*
 * Included by android/app/src/main/cpp/browser_jni.c so both CMake and direct
 * C99 host test compilations automatically link all Pre-Auth, Live AI Inspector,
 * Segmented Action Log, and Browsing Drawer JNI entrypoints while keeping each
 * source file concise (<1,000 LOC).
 */

static int32_t copy_optional_jbyte_array_to_cstr(
    JNIEnv *env,
    jbyteArray bytes,
    char **out_cstr
) {
    if (out_cstr == NULL) {
        return BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    *out_cstr = NULL;
    if (bytes == NULL) {
        return BROWSER_APP_FFI_OK;
    }
    return copy_jbyte_array_to_cstr(env, bytes, out_cstr);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativePendingPreAuthJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_pending_preauth_json(ptr, &json);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitPreAuthDecisionWithMessage(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray origin_utf8,
    jbyteArray action_kind_utf8,
    jint decision,
    jint allow_times_count,
    jint max_risk_level,
    jbyteArray rationale_utf8,
    jbyteArray human_message_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || decision < 0 || allow_times_count < 0 || max_risk_level < 0) {
        return NULL;
    }
    char *origin = NULL;
    char *action_kind = NULL;
    char *rationale = NULL;
    char *human_message = NULL;
    if (copy_jbyte_array_to_cstr(env, origin_utf8, &origin) != BROWSER_APP_FFI_OK ||
        copy_jbyte_array_to_cstr(env, action_kind_utf8, &action_kind) != BROWSER_APP_FFI_OK ||
        copy_optional_jbyte_array_to_cstr(env, rationale_utf8, &rationale) != BROWSER_APP_FFI_OK ||
        copy_optional_jbyte_array_to_cstr(env, human_message_utf8, &human_message) != BROWSER_APP_FFI_OK) {
        free(origin);
        free(action_kind);
        free(rationale);
        free(human_message);
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_submit_preauth_decision_with_message(
        ptr,
        origin,
        action_kind,
        (uint32_t)decision,
        (uint32_t)allow_times_count,
        (uint32_t)max_risk_level,
        rationale,
        human_message,
        &json
    );
    free(origin);
    free(action_kind);
    free(rationale);
    free(human_message);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeListPreAuthGrantsJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_list_preauth_grants_json(ptr, &json);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRevokePreAuthGrant(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray grant_id_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -(jint)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    char *grant_id = NULL;
    int32_t copy_status = copy_jbyte_array_to_cstr(env, grant_id_utf8, &grant_id);
    if (copy_status != BROWSER_APP_FFI_OK) {
        return -(jint)copy_status;
    }
    uint32_t revoked = 0;
    int32_t status = browser_app_revoke_preauth_grant(ptr, grant_id, &revoked);
    free(grant_id);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jint)status;
    }
    return revoked != 0u ? 1 : 0;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorSnapshotJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_ai_inspector_snapshot_json(ptr, &json);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorPause(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray reason_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *reason = NULL;
    if (copy_jbyte_array_to_cstr(env, reason_utf8, &reason) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_ai_inspector_pause(ptr, reason, &json);
    free(reason);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorResume(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_ai_inspector_resume(ptr, &json);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorInjectDirective(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray directive_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *directive = NULL;
    if (copy_jbyte_array_to_cstr(env, directive_utf8, &directive) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_ai_inspector_inject_directive(ptr, directive, &json);
    free(directive);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRollbackAgentSteps(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint steps,
    jbyteArray reason_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || steps <= 0) {
        return NULL;
    }
    char *reason = NULL;
    if (copy_jbyte_array_to_cstr(env, reason_utf8, &reason) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_rollback_agent_steps(ptr, (uint32_t)steps, reason, &json);
    free(reason);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRestoreCheckpoint(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong checkpoint_id,
    jbyteArray reason_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || checkpoint_id < 0) {
        return NULL;
    }
    char *reason = NULL;
    if (copy_jbyte_array_to_cstr(env, reason_utf8, &reason) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_restore_checkpoint(ptr, (uint64_t)checkpoint_id, reason, &json);
    free(reason);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogQueryJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint segment_filter,
    jbyteArray search_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || segment_filter < 0) {
        return NULL;
    }
    char *search = NULL;
    if (copy_optional_jbyte_array_to_cstr(env, search_utf8, &search) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_action_log_query_json(ptr, (uint32_t)segment_filter, search, &json);
    free(search);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogDeleteIds(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlongArray ids_array
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || ids_array == NULL) {
        return -(jlong)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    jsize len = (*env)->GetArrayLength(env, ids_array);
    if ((*env)->ExceptionCheck(env)) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    if (len < 0) {
        return -(jlong)BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    if (len == 0) {
        uint64_t removed = 0;
        int32_t status = browser_app_action_log_delete_ids(ptr, NULL, 0u, &removed);
        if (status != BROWSER_APP_FFI_OK) {
            return -(jlong)status;
        }
        return (jlong)removed;
    }
    size_t count = (size_t)len;
    if (count > SIZE_MAX / sizeof(uint64_t)) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    jlong *tmp = (jlong *)malloc(count * sizeof(jlong));
    uint64_t *u64_ids = (uint64_t *)malloc(count * sizeof(uint64_t));
    if (tmp == NULL || u64_ids == NULL) {
        free(tmp);
        free(u64_ids);
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    (*env)->GetLongArrayRegion(env, ids_array, 0, len, tmp);
    if ((*env)->ExceptionCheck(env)) {
        free(tmp);
        free(u64_ids);
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    for (size_t i = 0; i < count; i++) {
        if (tmp[i] < 0) {
            free(tmp);
            free(u64_ids);
            return -(jlong)BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
        }
        u64_ids[i] = (uint64_t)tmp[i];
    }
    free(tmp);
    uint64_t removed = 0;
    int32_t status = browser_app_action_log_delete_ids(ptr, u64_ids, count, &removed);
    free(u64_ids);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jlong)status;
    }
    if (removed > (uint64_t)INT64_MAX) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    return (jlong)removed;
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogClearAll(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -(jlong)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    uint64_t removed = 0;
    int32_t status = browser_app_action_log_clear_all(ptr, &removed);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jlong)status;
    }
    if (removed > (uint64_t)INT64_MAX) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    return (jlong)removed;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogExport(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint format,
    jint segment_filter
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || format < 0 || segment_filter < 0) {
        return NULL;
    }
    char *payload = NULL;
    int32_t status = browser_app_action_log_export(
        ptr,
        (uint32_t)format,
        (uint32_t)segment_filter,
        &payload
    );
    return consume_ffi_json(env, status, payload);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogImport(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jint format,
    jint import_mode,
    jbyteArray payload_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || format < 0 || import_mode < 0) {
        return NULL;
    }
    char *payload = NULL;
    if (copy_jbyte_array_to_cstr(env, payload_utf8, &payload) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *report = NULL;
    int32_t status = browser_app_action_log_import(
        ptr,
        (uint32_t)format,
        (uint32_t)import_mode,
        payload,
        &report
    );
    free(payload);
    return consume_ffi_json(env, status, report);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeBrowsingDrawersJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray search_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *search = NULL;
    if (copy_optional_jbyte_array_to_cstr(env, search_utf8, &search) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_browsing_drawers_json(ptr, search, &json);
    free(search);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeToggleBookmark(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray folder_utf8
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }
    char *folder = NULL;
    if (copy_optional_jbyte_array_to_cstr(env, folder_utf8, &folder) != BROWSER_APP_FFI_OK) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_toggle_bookmark(ptr, folder, &json);
    free(folder);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveBookmark(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong bookmark_id
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -(jint)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (bookmark_id < 0) {
        return -(jint)BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    uint32_t removed = 0;
    int32_t status = browser_app_remove_bookmark(ptr, (uint64_t)bookmark_id, &removed);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jint)status;
    }
    return removed != 0u ? 1 : 0;
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveHistoryEntry(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong history_id
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -(jint)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (history_id < 0) {
        return -(jint)BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    uint32_t removed = 0;
    int32_t status = browser_app_remove_history_entry(ptr, (uint64_t)history_id, &removed);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jint)status;
    }
    return removed != 0u ? 1 : 0;
}

JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeClearHistory(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -(jlong)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    uint64_t removed = 0;
    int32_t status = browser_app_clear_history(ptr, &removed);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jlong)status;
    }
    if (removed > (uint64_t)INT64_MAX) {
        return -(jlong)BROWSER_APP_FFI_ERR_INTERNAL;
    }
    return (jlong)removed;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeCancelDownload(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong download_id
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || download_id < 0) {
        return NULL;
    }
    char *json = NULL;
    int32_t status = browser_app_cancel_download(ptr, (uint64_t)download_id, &json);
    return consume_ffi_json(env, status, json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveDownload(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jlong download_id
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return -(jint)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    if (download_id < 0) {
        return -(jint)BROWSER_APP_FFI_ERR_INVALID_ARGUMENT;
    }
    uint32_t removed = 0;
    int32_t status = browser_app_remove_download(ptr, (uint64_t)download_id, &removed);
    if (status != BROWSER_APP_FFI_OK) {
        return -(jint)status;
    }
    return removed != 0u ? 1 : 0;
}

#endif /* BROWSER_JNI_OVERSIGHT_H */
