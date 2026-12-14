#ifndef BROWSER_APP_FFI_H
#define BROWSER_APP_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Opaque handle owning a heap-allocated BrowserApp instance.
 *
 * Manage its lifetime exclusively through browser_app_create() and
 * browser_app_destroy().
 */
typedef struct BrowserAppHandle BrowserAppHandle;

/* Host target discriminants */
#define BROWSER_APP_HOST_DESKTOP ((uint32_t)0)
#define BROWSER_APP_HOST_ANDROID ((uint32_t)1)
#define BROWSER_APP_HOST_IOS     ((uint32_t)2)

/* Execution mode discriminants */
#define BROWSER_APP_MODE_HEADLESS ((uint32_t)0)
#define BROWSER_APP_MODE_GUI      ((uint32_t)1)

/* Explicit integer status codes */
#define BROWSER_APP_FFI_OK                     ((int32_t)0)
#define BROWSER_APP_FFI_ERR_NULL_POINTER       ((int32_t)1)
#define BROWSER_APP_FFI_ERR_INVALID_ARGUMENT   ((int32_t)2)
#define BROWSER_APP_FFI_ERR_INVALID_UTF8       ((int32_t)3)
#define BROWSER_APP_FFI_ERR_NAVIGATION_BLOCKED ((int32_t)4)
#define BROWSER_APP_FFI_ERR_TAB_NOT_FOUND      ((int32_t)5)
#define BROWSER_APP_FFI_ERR_SERIALIZATION      ((int32_t)6)
#define BROWSER_APP_FFI_ERR_INTERNAL           ((int32_t)7)
#define BROWSER_APP_FFI_ERR_PANIC              ((int32_t)255)

/**
 * Creates a new BrowserAppHandle for the given host target, execution mode,
 * and initial viewport dimensions.
 *
 * On success, writes a non-null handle into *out_handle and returns
 * BROWSER_APP_FFI_OK. The caller must release the handle with
 * browser_app_destroy().
 */
int32_t browser_app_create(
    uint32_t host_target,
    uint32_t execution_mode,
    uint32_t viewport_width,
    uint32_t viewport_height,
    float scale_factor,
    BrowserAppHandle **out_handle
);

/**
 * Destroys a BrowserAppHandle allocated by browser_app_create().
 */
int32_t browser_app_destroy(BrowserAppHandle *handle);

/**
 * Hot-swaps the execution mode (BROWSER_APP_MODE_HEADLESS or
 * BROWSER_APP_MODE_GUI) without losing open tabs or session state.
 */
int32_t browser_app_hot_swap_mode(
    BrowserAppHandle *handle,
    uint32_t execution_mode
);

/**
 * Updates logical viewport dimensions, display scale factor, and mobile
 * safe-area insets (top, bottom, left, right).
 */
int32_t browser_app_handle_viewport_resize(
    BrowserAppHandle *handle,
    uint32_t width,
    uint32_t height,
    float scale_factor,
    uint32_t safe_top,
    uint32_t safe_bottom,
    uint32_t safe_left,
    uint32_t safe_right
);

/**
 * Opens a new tab after validating the NUL-terminated UTF-8 URL against the
 * active navigation/SSRF policy. On success, writes the tab ID into
 * *out_tab_id.
 */
int32_t browser_app_open_tab(
    BrowserAppHandle *handle,
    const char *url_utf8,
    uint64_t *out_tab_id
);

/**
 * Closes an existing tab by its numeric tab_id.
 */
int32_t browser_app_close_tab(
    BrowserAppHandle *handle,
    uint64_t tab_id
);

/**
 * Serializes the current AppStatusSummary snapshot as a NUL-terminated UTF-8
 * JSON string. On success, writes a heap-allocated string pointer into
 * *out_json. The caller must free the string with browser_app_string_free().
 */
int32_t browser_app_status_summary_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Frees a UTF-8 C string returned by browser_app_status_summary_json().
 */
int32_t browser_app_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* BROWSER_APP_FFI_H */
