/*
 * Viewport IME text-input JNI entrypoint extracted into a dedicated included header
 * to keep browser_jni.c strictly below the 1,000-line module-size limit.
 */

JNIEXPORT jbyteArray JNICALL
Java_dev_rustbrowser_BrowserFfiBridge_nativeDispatchViewportTextInput(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jbyteArray text_utf8,
    jint backspace_count
) {
    (void)thiz;
    BrowserAppHandle *ptr = handle_from_jlong(handle);
    if (ptr == NULL || backspace_count < 0) {
        return NULL;
    }

    char *text_cstr = NULL;
    if (text_utf8 != NULL) {
        int32_t copy_status = copy_jbyte_array_to_cstr(env, text_utf8, &text_cstr);
        if (copy_status != BROWSER_APP_FFI_OK) {
            return NULL;
        }
    }

    char *out_json = NULL;
    int32_t status = browser_app_dispatch_viewport_text_input(
        ptr,
        text_cstr,
        (uint32_t)backspace_count,
        &out_json
    );
    free(text_cstr);
    return consume_ffi_json(env, status, out_json);
}
