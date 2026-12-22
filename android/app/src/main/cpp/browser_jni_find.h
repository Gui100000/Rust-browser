/*
 * Find-in-Page JNI entrypoints extracted into a dedicated included header
 * to keep browser_jni.c strictly below the 1,000-line module-size limit.
 */

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray query_utf8,
    jboolean case_sensitive
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || query_utf8 == NULL) {
        return NULL;
    }

    char *query_cstr = NULL;
    int32_t copy_status = copy_jbyte_array_to_cstr(env, query_utf8, &query_cstr);
    if (copy_status != BROWSER_APP_FFI_OK) {
        return NULL;
    }

    char *out_json = NULL;
    int32_t status = browser_app_find_in_page_json(
        ptr,
        query_cstr,
        case_sensitive ? 1u : 0u,
        &out_json
    );
    free(query_cstr);
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageStepJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jboolean forward
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return NULL;
    }

    char *out_json = NULL;
    int32_t status = browser_app_find_in_page_step_json(
        ptr,
        forward ? 1u : 0u,
        &out_json
    );
    return consume_ffi_json(env, status, out_json);
}

JNIEXPORT jint JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeFindInPageClose(
    JNIEnv *env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL) {
        return (jint)BROWSER_APP_FFI_ERR_NULL_POINTER;
    }
    return (jint)browser_app_find_in_page_close(ptr);
}
