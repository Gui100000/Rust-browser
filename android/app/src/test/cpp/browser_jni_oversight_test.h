#ifndef BROWSER_JNI_OVERSIGHT_TEST_H
#define BROWSER_JNI_OVERSIGHT_TEST_H

/* Declarations of oversight JNI entrypoints compiled via browser_jni.c */
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativePendingPreAuthJson(JNIEnv *, jobject, jlong);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitPreAuthDecisionWithMessage(
    JNIEnv *, jobject, jlong, jbyteArray, jbyteArray, jint, jint, jint, jbyteArray, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeListPreAuthGrantsJson(JNIEnv *, jobject, jlong);
extern JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRevokePreAuthGrant(JNIEnv *, jobject, jlong, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorSnapshotJson(JNIEnv *, jobject, jlong);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorPause(JNIEnv *, jobject, jlong, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorResume(JNIEnv *, jobject, jlong);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorInjectDirective(JNIEnv *, jobject, jlong, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRollbackAgentSteps(JNIEnv *, jobject, jlong, jint, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRestoreCheckpoint(JNIEnv *, jobject, jlong, jlong, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogQueryJson(JNIEnv *, jobject, jlong, jint, jbyteArray);
extern JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogDeleteIds(JNIEnv *, jobject, jlong, jlongArray);
extern JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogClearAll(JNIEnv *, jobject, jlong);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogExport(JNIEnv *, jobject, jlong, jint, jint);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogImport(JNIEnv *, jobject, jlong, jint, jint, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeBrowsingDrawersJson(JNIEnv *, jobject, jlong, jbyteArray);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeToggleBookmark(JNIEnv *, jobject, jlong, jbyteArray);
extern JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveBookmark(JNIEnv *, jobject, jlong, jlong);
extern JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveHistoryEntry(JNIEnv *, jobject, jlong, jlong);
extern JNIEXPORT jlong JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeClearHistory(JNIEnv *, jobject, jlong);
extern JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeCancelDownload(JNIEnv *, jobject, jlong, jlong);
extern JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveDownload(JNIEnv *, jobject, jlong, jlong);

/* ---- Mock state for oversight FFI stubs ---- */
static int g_oversight_calls = 0;
static uint32_t g_last_rollback_steps = 0;
static uint64_t g_last_checkpoint_id = 0;
static size_t g_last_deleted_ids_len = 0;

static void JNICALL mock_get_long_array_region(
    JNIEnv *env, jlongArray array, jsize start, jsize len, jlong *buf
) {
    (void)env;
    (void)array;
    if (len > 0 && start >= 0 && start + len <= g_input_longs_len) {
        memcpy(buf, g_input_longs + start, (size_t)len * sizeof(jlong));
    }
}

/* ---- Stub FFI implementations for oversight/action_log/browsing ---- */
int32_t browser_app_pending_preauth_json(const BrowserAppHandle *h, char **out) {
    (void)h;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_submit_preauth_decision_with_message(
    BrowserAppHandle *h,
    const char *origin,
    const char *action_kind,
    uint32_t decision,
    uint32_t allow_times_count,
    uint32_t max_risk_level,
    const char *rationale,
    const char *human_message,
    char **out
) {
    (void)h;
    (void)origin;
    (void)action_kind;
    (void)decision;
    (void)allow_times_count;
    (void)max_risk_level;
    (void)rationale;
    (void)human_message;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_list_preauth_grants_json(const BrowserAppHandle *h, char **out) {
    (void)h;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_revoke_preauth_grant(BrowserAppHandle *h, const char *id, uint32_t *out_revoked) {
    (void)h;
    (void)id;
    g_oversight_calls++;
    if (out_revoked != NULL) {
        *out_revoked = 1u;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_ai_inspector_snapshot_json(BrowserAppHandle *h, char **out) {
    (void)h;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_ai_inspector_pause(BrowserAppHandle *h, const char *reason, char **out) {
    (void)h;
    (void)reason;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_ai_inspector_resume(BrowserAppHandle *h, char **out) {
    (void)h;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_ai_inspector_inject_directive(BrowserAppHandle *h, const char *dir, char **out) {
    (void)h;
    (void)dir;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_rollback_agent_steps(BrowserAppHandle *h, uint32_t steps, const char *reason, char **out) {
    (void)h;
    (void)reason;
    g_oversight_calls++;
    g_last_rollback_steps = steps;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_restore_checkpoint(BrowserAppHandle *h, uint64_t cp_id, const char *reason, char **out) {
    (void)h;
    (void)reason;
    g_oversight_calls++;
    g_last_checkpoint_id = cp_id;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_action_log_query_json(const BrowserAppHandle *h, uint32_t seg, const char *s, char **out) {
    (void)h;
    (void)seg;
    (void)s;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_action_log_delete_ids(BrowserAppHandle *h, const uint64_t *ids, size_t len, uint64_t *out_removed) {
    (void)h;
    (void)ids;
    g_oversight_calls++;
    g_last_deleted_ids_len = len;
    if (out_removed != NULL) {
        *out_removed = (uint64_t)len;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_action_log_clear_all(BrowserAppHandle *h, uint64_t *out_removed) {
    (void)h;
    g_oversight_calls++;
    if (out_removed != NULL) {
        *out_removed = 5u;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_action_log_export(const BrowserAppHandle *h, uint32_t fmt, uint32_t seg, char **out) {
    (void)h;
    (void)fmt;
    (void)seg;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_action_log_import(BrowserAppHandle *h, uint32_t fmt, uint32_t mode, const char *p, char **out) {
    (void)h;
    (void)fmt;
    (void)mode;
    (void)p;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_browsing_drawers_json(const BrowserAppHandle *h, const char *s, char **out) {
    (void)h;
    (void)s;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_toggle_bookmark(BrowserAppHandle *h, const char *folder, char **out) {
    (void)h;
    (void)folder;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_remove_bookmark(BrowserAppHandle *h, uint64_t id, uint32_t *out_removed) {
    (void)h;
    (void)id;
    g_oversight_calls++;
    if (out_removed != NULL) {
        *out_removed = 1u;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_remove_history_entry(BrowserAppHandle *h, uint64_t id, uint32_t *out_removed) {
    (void)h;
    (void)id;
    g_oversight_calls++;
    if (out_removed != NULL) {
        *out_removed = 1u;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_clear_history(BrowserAppHandle *h, uint64_t *out_removed) {
    (void)h;
    g_oversight_calls++;
    if (out_removed != NULL) {
        *out_removed = 3u;
    }
    return BROWSER_APP_FFI_OK;
}
int32_t browser_app_cancel_download(BrowserAppHandle *h, uint64_t id, char **out) {
    (void)h;
    (void)id;
    g_oversight_calls++;
    *out = alloc_mock_json();
    return g_json_status;
}
int32_t browser_app_remove_download(BrowserAppHandle *h, uint64_t id, uint32_t *out_removed) {
    (void)h;
    (void)id;
    g_oversight_calls++;
    if (out_removed != NULL) {
        *out_removed = 1u;
    }
    return BROWSER_APP_FFI_OK;
}

static void test_oversight_action_log_and_browsing_jni(JNIEnv *env, jlong handle) {
    jbyteArray bytes = (jbyteArray)&g_fake_input_byte_array_token;
    jlongArray longs = (jlongArray)&g_fake_long_array_token;

    reset_mocks();
    g_oversight_calls = 0;
    set_mock_input_bytes("reason", 6);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativePendingPreAuthJson(env, NULL, handle) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeSubmitPreAuthDecisionWithMessage(
        env, NULL, handle, bytes, bytes, 1, 1, 2, bytes, bytes) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeListPreAuthGrantsJson(env, NULL, handle) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRevokePreAuthGrant(env, NULL, handle, bytes) == 1);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorSnapshotJson(env, NULL, handle) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorPause(env, NULL, handle, bytes) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorResume(env, NULL, handle) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeAiInspectorInjectDirective(env, NULL, handle, bytes) != NULL);

    /* Rollback rejects steps <= 0 fail-closed, forwards valid steps */
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRollbackAgentSteps(env, NULL, handle, 0, bytes) == NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRollbackAgentSteps(env, NULL, handle, 3, bytes) != NULL);
    assert(g_last_rollback_steps == 3u);

    /* Restore checkpoint rejects negative IDs fail-closed */
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRestoreCheckpoint(env, NULL, handle, -1, bytes) == NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRestoreCheckpoint(env, NULL, handle, 42, bytes) != NULL);
    assert(g_last_checkpoint_id == 42ULL);

    /* Action log query, delete IDs, clear, export, import */
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogQueryJson(env, NULL, handle, 0, NULL) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogDeleteIds(env, NULL, handle, longs) == 2);
    assert(g_last_deleted_ids_len == 2u);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogClearAll(env, NULL, handle) == 5);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogExport(env, NULL, handle, 0, 0) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeActionLogImport(env, NULL, handle, 0, 0, bytes) != NULL);

    /* Browsing drawers */
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeBrowsingDrawersJson(env, NULL, handle, NULL) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeToggleBookmark(env, NULL, handle, NULL) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveBookmark(env, NULL, handle, 7) == 1);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveHistoryEntry(env, NULL, handle, 8) == 1);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeClearHistory(env, NULL, handle) == 3);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeCancelDownload(env, NULL, handle, 9) != NULL);
    assert(Java_dev_rustbrowser_BrowserFfiBridge_nativeRemoveDownload(env, NULL, handle, 9) == 1);
    assert(g_oversight_calls == 22);
    assert(g_jni_called_with_pending_exception == 0);
}

#endif /* BROWSER_JNI_OVERSIGHT_TEST_H */
