#ifndef BROWSER_APP_FFI_H
#define BROWSER_APP_FFI_H

#include <stddef.h>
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

/* Viewport orientation discriminants */
#define BROWSER_APP_ORIENTATION_PORTRAIT  ((uint32_t)0)
#define BROWSER_APP_ORIENTATION_LANDSCAPE ((uint32_t)1)

/* Touch swipe direction discriminants */
#define BROWSER_APP_SWIPE_LEFT  ((uint32_t)0)
#define BROWSER_APP_SWIPE_RIGHT ((uint32_t)1)
#define BROWSER_APP_SWIPE_UP    ((uint32_t)2)
#define BROWSER_APP_SWIPE_DOWN  ((uint32_t)3)

/* Pointer button discriminants */
#define BROWSER_APP_POINTER_PRIMARY   ((uint32_t)0)
#define BROWSER_APP_POINTER_SECONDARY ((uint32_t)1)
#define BROWSER_APP_POINTER_MIDDLE    ((uint32_t)2)

/* Handoff control mode discriminants */
#define BROWSER_APP_HANDOFF_HUMAN             ((uint32_t)0)
#define BROWSER_APP_HANDOFF_AI_AGENT          ((uint32_t)1)
#define BROWSER_APP_HANDOFF_COLLABORATIVE     ((uint32_t)2)
#define BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN ((uint32_t)3)

/* Granular human pre-authorization decision discriminants */
#define BROWSER_APP_PREAUTH_DENY              ((uint32_t)0)
#define BROWSER_APP_PREAUTH_ALLOW_ONCE        ((uint32_t)1)
#define BROWSER_APP_PREAUTH_ALLOW_TIMES       ((uint32_t)2)
#define BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION ((uint32_t)3)
#define BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY ((uint32_t)4)

/* Maximum risk level discriminants for pre-authorization grants */
#define BROWSER_APP_RISK_LOW      ((uint32_t)0)
#define BROWSER_APP_RISK_MEDIUM   ((uint32_t)1)
#define BROWSER_APP_RISK_HIGH     ((uint32_t)2)
#define BROWSER_APP_RISK_CRITICAL ((uint32_t)3)

/* CSS prefers-color-scheme discriminants */
#define BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE ((uint32_t)0)
#define BROWSER_APP_COLOR_SCHEME_LIGHT         ((uint32_t)1)
#define BROWSER_APP_COLOR_SCHEME_DARK          ((uint32_t)2)

/* CSS prefers-contrast discriminants (WCAG 2.2) */
#define BROWSER_APP_CONTRAST_NO_PREFERENCE ((uint32_t)0)
#define BROWSER_APP_CONTRAST_MORE          ((uint32_t)1)
#define BROWSER_APP_CONTRAST_LESS          ((uint32_t)2)

/* CSS prefers-reduced-motion discriminants (WCAG 2.2) */
#define BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE ((uint32_t)0)
#define BROWSER_APP_REDUCED_MOTION_REDUCE        ((uint32_t)1)

/* Per-tab dual/secondary browser context mode discriminants */
#define BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED  ((uint32_t)0)
#define BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED ((uint32_t)1)

/* Selective Human -> Agent copy item kind discriminants */
#define BROWSER_APP_SELECTIVE_COPY_SETTING      ((uint32_t)0)
#define BROWSER_APP_SELECTIVE_COPY_COOKIE       ((uint32_t)1)
#define BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE ((uint32_t)2)
#define BROWSER_APP_SELECTIVE_COPY_STORAGE      ((uint32_t)3)

/* Active-tab agent translation override discriminants */
#define BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH   ((uint32_t)0)
#define BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE ((uint32_t)1)
#define BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED    ((uint32_t)2)

/* Assistive accessibility action discriminants */
#define BROWSER_APP_A11Y_ACTION_FOCUS            ((int32_t)0)
#define BROWSER_APP_A11Y_ACTION_CLICK            ((int32_t)1)
#define BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW ((int32_t)2)
#define BROWSER_APP_A11Y_ACTION_SET_VALUE        ((int32_t)3)
#define BROWSER_APP_A11Y_ACTION_EXPAND           ((int32_t)4)
#define BROWSER_APP_A11Y_ACTION_COLLAPSE         ((int32_t)5)

/* Action log actor segment filter discriminants */
#define BROWSER_APP_ACTION_LOG_SEGMENT_ALL             ((uint32_t)0)
#define BROWSER_APP_ACTION_LOG_SEGMENT_HUMAN           ((uint32_t)1)
#define BROWSER_APP_ACTION_LOG_SEGMENT_AI_AGENT        ((uint32_t)2)
#define BROWSER_APP_ACTION_LOG_SEGMENT_NON_AGENTIC_LLM ((uint32_t)3)

/* Action log serialization format discriminants */
#define BROWSER_APP_ACTION_LOG_FORMAT_JSON   ((uint32_t)0)
#define BROWSER_APP_ACTION_LOG_FORMAT_NDJSON ((uint32_t)1)

/* Action log import mode discriminants */
#define BROWSER_APP_ACTION_LOG_IMPORT_APPEND  ((uint32_t)0)
#define BROWSER_APP_ACTION_LOG_IMPORT_REPLACE ((uint32_t)1)

/* Update release channel discriminants */
#define BROWSER_APP_UPDATE_CHANNEL_STABLE     ((uint32_t)0)
#define BROWSER_APP_UPDATE_CHANNEL_PRERELEASE ((uint32_t)1)

/* Explicit integer status codes */
#define BROWSER_APP_FFI_OK                     ((int32_t)0)
#define BROWSER_APP_FFI_ERR_NULL_POINTER       ((int32_t)1)
#define BROWSER_APP_FFI_ERR_INVALID_ARGUMENT   ((int32_t)2)
#define BROWSER_APP_FFI_ERR_INVALID_UTF8       ((int32_t)3)
#define BROWSER_APP_FFI_ERR_NAVIGATION_BLOCKED ((int32_t)4)
#define BROWSER_APP_FFI_ERR_TAB_NOT_FOUND      ((int32_t)5)
#define BROWSER_APP_FFI_ERR_SERIALIZATION      ((int32_t)6)
#define BROWSER_APP_FFI_ERR_INTERNAL           ((int32_t)7)
#define BROWSER_APP_FFI_ERR_NAVIGATION_FAILED  ((int32_t)8)
#define BROWSER_APP_FFI_ERR_POLICY_DENIED      ((int32_t)9)
#define BROWSER_APP_FFI_ERR_FEATURE_DISABLED   ((int32_t)10)
#define BROWSER_APP_FFI_ERR_UNSUPPORTED        ((int32_t)11)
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
 * Creates a new BrowserAppHandle backed by a persistent profile directory
 * (config.toml, tabs.redb, audit.redb, profile.redb), or an in-memory instance
 * when profile_dir_utf8 is NULL.
 *
 * Fail-closed status codes:
 * - BROWSER_APP_FFI_ERR_NULL_POINTER if out_handle is NULL.
 * - BROWSER_APP_FFI_ERR_INVALID_ARGUMENT if host_target/execution_mode is
 *   invalid or profile_dir_utf8 is empty, whitespace-only, contains control or
 *   bidi characters or ".." traversal, or points to a symlink/non-directory.
 * - BROWSER_APP_FFI_ERR_INVALID_UTF8 if profile_dir_utf8 is not valid UTF-8.
 * - BROWSER_APP_FFI_ERR_FEATURE_DISABLED if a non-null valid profile_dir_utf8
 *   is passed in a build compiled without the `persistence` Cargo feature.
 * - BROWSER_APP_FFI_OK on success; caller must release *out_handle with
 *   browser_app_destroy().
 */
int32_t browser_app_create_with_profile(
    uint32_t host_target,
    uint32_t execution_mode,
    uint32_t viewport_width,
    uint32_t viewport_height,
    float scale_factor,
    const char *profile_dir_utf8,
    BrowserAppHandle **out_handle
);

/**
 * Destroys a BrowserAppHandle allocated by browser_app_create().
 */
int32_t browser_app_destroy(BrowserAppHandle *handle);

/**
 * Explicitly opts a BrowserAppHandle into experimental Pure-Rust TLS
 * (rustls-rustcrypto) on non-production builds compiled with the `net` feature.
 *
 * Fail-closed under ADR 0005:
 * - Returns BROWSER_APP_FFI_ERR_NULL_POINTER if handle is NULL.
 * - Returns BROWSER_APP_FFI_ERR_INVALID_ARGUMENT if
 *   explicit_non_production_opt_in is neither 0 nor 1.
 * - Returns BROWSER_APP_FFI_ERR_POLICY_DENIED if
 *   explicit_non_production_opt_in is 0 or if this binary was built for the
 *   production release channel (records a denied AuditRecord and keeps
 *   PureRustOfflineDefault active).
 * - Returns BROWSER_APP_FFI_ERR_FEATURE_DISABLED if the `net` feature is not
 *   compiled into this binary (records a denied AuditRecord).
 * - Returns BROWSER_APP_FFI_OK on success (attaches PureRustHttpFetcher,
 *   activates PureRustRustCryptoExperimental, and records an allowed
 *   AuditRecord).
 */
int32_t browser_app_enable_experimental_tls(
    BrowserAppHandle *handle,
    uint32_t explicit_non_production_opt_in
);

/**
 * Hot-swaps the execution mode (BROWSER_APP_MODE_HEADLESS or
 * BROWSER_APP_MODE_GUI) without losing open tabs or session state.
 */
int32_t browser_app_hot_swap_mode(
    BrowserAppHandle *handle,
    uint32_t execution_mode
);

/**
 * Enables or disables the live Pure-Rust Ad & Tracker Blocker (enabled == 1
 * or 0) and persists the updated privacy setting when a profile directory is
 * attached.
 *
 * Fail-closed status codes:
 * - BROWSER_APP_FFI_ERR_NULL_POINTER if handle is NULL.
 * - BROWSER_APP_FFI_ERR_INVALID_ARGUMENT if enabled is neither 0 nor 1, or if
 *   enabled == 1 in a build compiled without the `adblock` Cargo feature
 *   (records the existing audit denial and keeps adblock_enabled false).
 * - BROWSER_APP_FFI_ERR_INTERNAL if persisting config.toml fails.
 * - BROWSER_APP_FFI_OK on success.
 */
int32_t browser_app_set_adblock_enabled(
    BrowserAppHandle *handle,
    uint32_t enabled
);

/**
 * Updates the live Global Privacy Control (Sec-GPC: 1 /
 * navigator.globalPrivacyControl) and Do Not Track (DNT: 1 /
 * navigator.doNotTrack) privacy signals in place without rebuilding the HTTP
 * fetcher or losing cookie/TLS state, and persists config.toml when a profile
 * directory is attached.
 *
 * Fail-closed status codes:
 * - BROWSER_APP_FFI_ERR_NULL_POINTER if handle is NULL.
 * - BROWSER_APP_FFI_ERR_INVALID_ARGUMENT if global_privacy_control or
 *   send_do_not_track is neither 0 nor 1.
 * - BROWSER_APP_FFI_ERR_INTERNAL if persisting config.toml fails.
 * - BROWSER_APP_FFI_OK on success.
 */
int32_t browser_app_set_privacy_signals(
    BrowserAppHandle *handle,
    uint32_t global_privacy_control,
    uint32_t send_do_not_track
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
 * Updates logical viewport dimensions, device pixel ratio, safe-area insets
 * (top, right, bottom, left), and orientation (Portrait/Landscape), and writes
 * the computed responsive layout geometry JSON into *out_layout_json.
 *
 * The caller must free *out_layout_json with browser_app_string_free().
 */
int32_t browser_app_update_viewport_geometry_json(
    BrowserAppHandle *handle,
    uint32_t width,
    uint32_t height,
    float device_pixel_ratio,
    uint32_t safe_top,
    uint32_t safe_right,
    uint32_t safe_bottom,
    uint32_t safe_left,
    uint32_t orientation,
    char **out_layout_json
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
 * Navigates an existing tab to a NUL-terminated UTF-8 URL after fail-closed
 * null, UTF-8, and navigation/SSRF policy validation.
 */
int32_t browser_app_navigate_tab(
    BrowserAppHandle *handle,
    uint64_t tab_id,
    const char *url_utf8
);

/**
 * Switches the active tab to tab_id across the tab manager, orchestrator, and
 * UI shell.
 */
int32_t browser_app_switch_tab(
    BrowserAppHandle *handle,
    uint64_t tab_id
);

/**
 * Closes an existing tab by its numeric tab_id.
 */
int32_t browser_app_close_tab(
    BrowserAppHandle *handle,
    uint64_t tab_id
);

/**
 * Queries the current number of open tabs and writes it into *out_count.
 */
int32_t browser_app_tab_count(
    const BrowserAppHandle *handle,
    uint64_t *out_count
);

/**
 * Submits raw omnibox/address-bar UTF-8 input on the active tab, normalizing
 * bare domains/hosts to HTTPS while preserving explicit schemes (e.g.,
 * about:blank) and enforcing NavigationPolicy SSRF/scheme validation.
 */
int32_t browser_app_submit_omnibox_url(
    BrowserAppHandle *handle,
    const char *raw_url_utf8
);

/**
 * Navigates the active tab one step backward in its per-tab history stack.
 */
int32_t browser_app_go_back(BrowserAppHandle *handle);

/**
 * Navigates the active tab one step forward in its per-tab history stack.
 */
int32_t browser_app_go_forward(BrowserAppHandle *handle);

/**
 * Reloads the currently active tab.
 */
int32_t browser_app_reload_active_tab(BrowserAppHandle *handle);

/**
 * Serializes the active tab metadata, navigation flags (can_go_back,
 * can_go_forward, is_loading), total tab count, and open tab list as a
 * NUL-terminated UTF-8 JSON string into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_active_tab_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Dispatches a touch tap gesture at logical viewport coordinates (x, y) with
 * finiteness and viewport-bounds validation, writing the JSON outcome into
 * *out_outcome_json.
 *
 * The caller must free *out_outcome_json with browser_app_string_free().
 */
int32_t browser_app_dispatch_touch_tap(
    BrowserAppHandle *handle,
    float x,
    float y,
    uint32_t finger_id,
    char **out_outcome_json
);

/**
 * Dispatches UTF-8 text commit and/or trailing character deletions
 * (backspace_count) to the currently focused editable webpage ViewportNode,
 * writing the JSON outcome into *out_outcome_json.
 *
 * text_utf8 may be NULL for pure Backspace edits. Invalid UTF-8 returns
 * BROWSER_APP_FFI_ERR_INVALID_UTF8. The caller must free *out_outcome_json
 * with browser_app_string_free().
 */
int32_t browser_app_dispatch_viewport_text_input(
    BrowserAppHandle *handle,
    const char *text_utf8,
    uint32_t backspace_count,
    char **out_outcome_json
);

/**
 * Dispatches a directional touch swipe/scroll gesture with discriminant and
 * finiteness validation, writing the JSON outcome into *out_outcome_json.
 *
 * The caller must free *out_outcome_json with browser_app_string_free().
 */
int32_t browser_app_dispatch_touch_swipe(
    BrowserAppHandle *handle,
    uint32_t direction,
    float distance_px,
    char **out_outcome_json
);

/**
 * Dispatches a pointer click event at logical viewport coordinates (x, y) with
 * finiteness, bounds, and button validation, writing the JSON outcome into
 * *out_outcome_json.
 *
 * The caller must free *out_outcome_json with browser_app_string_free().
 */
int32_t browser_app_dispatch_pointer_click(
    BrowserAppHandle *handle,
    float x,
    float y,
    uint32_t button,
    char **out_outcome_json
);

/**
 * Dismisses an active modal safety overlay or open phone slide-over tab drawer
 * (backdrop dismissal / Escape equivalent), writing the JSON outcome into
 * *out_outcome_json.
 *
 * The caller must free *out_outcome_json with browser_app_string_free().
 */
int32_t browser_app_dismiss_overlay(
    BrowserAppHandle *handle,
    char **out_outcome_json
);

/**
 * Queries the current handoff control mode (BROWSER_APP_HANDOFF_*) and writes
 * it into *out_mode.
 */
int32_t browser_app_handoff_mode(
    const BrowserAppHandle *handle,
    uint32_t *out_mode
);

/**
 * Serializes the full handoff control state (mode, status badge, emergency-stop
 * flag, and token-emission status) as a UTF-8 JSON string into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_handoff_state_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Triggers an instant Emergency Stop ("Stop Agent / Take Control"), halting
 * autonomous agent token emissions under Zero-Token Sleep.
 */
int32_t browser_app_emergency_stop(BrowserAppHandle *handle);

/**
 * Submits a granular human safety/pre-authorization decision
 * (BROWSER_APP_PREAUTH_*) for a target origin and action kind, writing the JSON
 * result into *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_submit_preauth_decision(
    BrowserAppHandle *handle,
    const char *origin_utf8,
    const char *action_kind_utf8,
    uint32_t decision,
    uint32_t allow_times_count,
    uint32_t max_risk_level,
    const char *rationale_utf8,
    char **out_result_json
);

/**
 * Submits a granular human safety/pre-authorization decision
 * (BROWSER_APP_PREAUTH_*) paired with an optional bidirectional Human -> Agent
 * UTF-8 message (human_message_utf8, NULL to omit; capped at 1,000 Unicode
 * scalar values after bidi/zero-width/control sanitization).
 *
 * Writes the JSON result into *out_result_json. The caller must free
 * *out_result_json with browser_app_string_free().
 */
int32_t browser_app_submit_preauth_decision_with_message(
    BrowserAppHandle *handle,
    const char *origin_utf8,
    const char *action_kind_utf8,
    uint32_t decision,
    uint32_t allow_times_count,
    uint32_t max_risk_level,
    const char *rationale_utf8,
    const char *human_message_utf8,
    char **out_result_json
);

/**
 * Queries the active tab's TabContextMode
 * (BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED default ON vs
 * BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED) and writes it into *out_mode.
 */
int32_t browser_app_active_tab_context_mode(
    const BrowserAppHandle *handle,
    uint32_t *out_mode
);

/**
 * Serializes a redacted, metadata-only TabContextInspection summary for the
 * currently active tab as a UTF-8 JSON string into *out_json (safe for mobile
 * UI display; never exposes raw secrets).
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_tab_context_summary_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Sets the TabContextMode for tab_id under UserDirect provenance.
 * Switching to BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED requires a non-null,
 * non-empty UTF-8 risk_ack_utf8 string; switching to
 * BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED accepts NULL for risk_ack_utf8.
 */
int32_t browser_app_set_tab_context_mode(
    BrowserAppHandle *handle,
    uint64_t tab_id,
    uint32_t mode,
    const char *risk_ack_utf8
);

/**
 * Selectively copies a single Human -> Agent item (BROWSER_APP_SELECTIVE_COPY_*)
 * into tab_id's isolated agent context under UserDirect provenance and writes
 * the redacted SelectiveCopyRecord JSON into *out_record_json.
 *
 * The caller must free *out_record_json with browser_app_string_free().
 */
int32_t browser_app_selective_copy_to_agent(
    BrowserAppHandle *handle,
    uint64_t tab_id,
    uint32_t item_kind,
    const char *field1_utf8,
    const char *field2_utf8,
    const char *field3_utf8,
    char **out_record_json
);

/**
 * Sets the active tab's AgentTranslationOverride
 * (BROWSER_APP_TRANSLATION_OVERRIDE_*). When mode is
 * BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED, bcp47_lang_utf8 must be a
 * non-null, valid RFC 5646 BCP-47 language tag.
 */
int32_t browser_app_set_agent_translation_override(
    BrowserAppHandle *handle,
    uint32_t mode,
    const char *bcp47_lang_utf8
);

/**
 * Queries the active tab's AgentTranslationOverride, writing the mode
 * discriminant into *out_mode and a structured JSON snapshot into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_get_agent_translation_override_json(
    const BrowserAppHandle *handle,
    uint32_t *out_mode,
    char **out_json
);

/**
 * Serializes the current AccessibilitySnapshot (chrome landmarks, tab tree,
 * URL bar, handoff switch, safety prompt, live announcements, and mounted
 * semantic viewport nodes) as a UTF-8 JSON string into *out_json for Android
 * TalkBack and iOS VoiceOver hosts.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_accessibility_snapshot_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Dispatches an assistive-technology action (BROWSER_APP_A11Y_ACTION_*) against
 * target_node_id in BrowserApp for Android TalkBack and iOS VoiceOver hosts.
 *
 * Fail-closed validation:
 * - Returns BROWSER_APP_FFI_ERR_NULL_POINTER if handle or out_outcome_json is
 *   NULL, or if action == BROWSER_APP_A11Y_ACTION_SET_VALUE and value_utf8 is
 *   NULL.
 * - Returns BROWSER_APP_FFI_ERR_INVALID_ARGUMENT if action is not a valid
 *   BROWSER_APP_A11Y_ACTION_* discriminant.
 * - Returns BROWSER_APP_FFI_ERR_INVALID_UTF8 if value_utf8 is non-NULL and
 *   contains invalid UTF-8 bytes.
 *
 * For non-SetValue actions, value_utf8 may be NULL. For SetValue, an empty
 * NUL-terminated string ("") is accepted to clear an editable control.
 *
 * On success, writes a heap-allocated NUL-terminated UTF-8 JSON outcome
 * payload (containing outcome, focus_target, latest_announcement, and
 * snapshot_revision) into *out_outcome_json. The caller owns the returned
 * string and must free it with browser_app_string_free().
 */
int32_t browser_app_dispatch_accessibility_action(
    BrowserAppHandle *handle,
    uint64_t target_node_id,
    int32_t action,
    const char *value_utf8,
    char **out_outcome_json
);

/**
 * Synchronizes WCAG 2.2 user media preferences (prefers-color-scheme,
 * prefers-contrast, and prefers-reduced-motion) into the live web engine and
 * accessibility model. Rejects null handles with BROWSER_APP_FFI_ERR_NULL_POINTER
 * and out-of-range discriminants fail-closed with
 * BROWSER_APP_FFI_ERR_INVALID_ARGUMENT.
 */
int32_t browser_app_set_media_preferences(
    BrowserAppHandle *handle,
    uint32_t color_scheme,
    uint32_t contrast,
    uint32_t reduced_motion
);

/**
 * Synchronizes the host OS accessibility font-scale factor (e.g. Android
 * Configuration.fontScale) into the live web engine and accessibility model.
 * Rejects null handles with BROWSER_APP_FFI_ERR_NULL_POINTER and non-finite or
 * non-positive values fail-closed with BROWSER_APP_FFI_ERR_INVALID_ARGUMENT.
 * Positive finite values are clamped to [0.5, 3.0] and bump the accessibility
 * snapshot revision.
 */
int32_t browser_app_set_font_scale(
    BrowserAppHandle *handle,
    float font_scale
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
 * Serializes a coalesced UI chrome snapshot (tab_count, active_tab,
 * can_go_back, can_go_forward, is_loading, handoff, a11y_revision,
 * a11y_unchanged, plus optional tabs and accessibility payloads) as a
 * NUL-terminated UTF-8 JSON string into *out_json.
 *
 * Includes "tabs" only when include_tabs != 0. Builds and serializes
 * "accessibility" only when include_a11y != 0 and either
 * last_a11y_revision == 0 or the current revision differs from
 * last_a11y_revision.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_ui_snapshot_json(
    const BrowserAppHandle *handle,
    uint32_t include_tabs,
    uint32_t include_a11y,
    uint64_t last_a11y_revision,
    char **out_json
);

/**
 * Inspects arbitrary file bytes using FileMetadataInspector, updates the UI
 * metadata inspector state (including extension-mismatch spoofing warnings and
 * AccessibilitySnapshot), records redacted audit/action-log entries, and writes
 * the FileMetadataReport UTF-8 JSON string into *out_json.
 *
 * file_name_utf8 and source_label_utf8 may be NULL. The caller must free
 * *out_json with browser_app_string_free().
 */
int32_t browser_app_inspect_file_metadata_json(
    BrowserAppHandle *handle,
    const uint8_t *data_ptr,
    size_t data_len,
    const char *file_name_utf8,
    const char *source_label_utf8,
    char **out_json
);

/**
 * Applies post-capture screenshot/video edits (zoom/crop, resize, video FPS
 * retiming) and universal format export from a UTF-8 JSON request (referencing
 * capture_id or payload_base64), writing the structured UTF-8 JSON result
 * (including edited base64 payload or mobile fail-closed/desktop fallback
 * diagnostic + attached FileMetadataReport) into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_edit_captured_media_json(
    BrowserAppHandle *handle,
    const char *request_json_utf8,
    char **out_json
);

/**
 * Rasterizes the active tab's viewport into tightly packed RGBA8 pixels
 * (4 * out_width * out_height bytes). On success, writes a heap-allocated
 * buffer pointer into *out_rgba_ptr, its byte length into *out_rgba_len, and
 * pixel dimensions into *out_width / *out_height. The caller must free
 * *out_rgba_ptr with browser_app_bytes_free().
 */
int32_t browser_app_render_viewport_rgba(
    BrowserAppHandle *handle,
    uint32_t width,
    uint32_t height,
    uint8_t **out_rgba_ptr,
    size_t *out_rgba_len,
    uint32_t *out_width,
    uint32_t *out_height
);

/**
 * Frees a heap-allocated byte buffer returned by
 * browser_app_render_viewport_rgba().
 */
int32_t browser_app_bytes_free(uint8_t *ptr, size_t len);

/**
 * Scrolls the active tab's rendered viewport by (delta_x, delta_y) in logical
 * CSS pixels (positive delta_y scrolls down), clamped to document bounds.
 * out_scroll_x and out_scroll_y are optional (may be NULL).
 */
int32_t browser_app_scroll_viewport(
    BrowserAppHandle *handle,
    float delta_x,
    float delta_y,
    float *out_scroll_x,
    float *out_scroll_y
);

/**
 * Sets the active tab's viewport zoom factor clamped to [0.5, 4.0].
 * Rejects null handle with BROWSER_APP_FFI_ERR_NULL_POINTER and non-finite or
 * non-positive zoom_factor with BROWSER_APP_FFI_ERR_INVALID_ARGUMENT.
 * out_zoom_factor is optional (may be NULL) and receives the applied clamped
 * zoom factor on success.
 */
int32_t browser_app_set_viewport_zoom(
    BrowserAppHandle *handle,
    float zoom_factor,
    float *out_zoom_factor
);

/**
 * Serializes the currently pending pre-authorization prompt details (if any)
 * as a NUL-terminated UTF-8 JSON string into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_pending_preauth_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Serializes all active pre-authorization grants as a NUL-terminated UTF-8
 * JSON string into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_list_preauth_grants_json(
    const BrowserAppHandle *handle,
    char **out_json
);

/**
 * Revokes an existing pre-authorization grant by grant_id_utf8 and any bound
 * cookies. out_revoked is optional (may be NULL) and receives 1 if a matching
 * grant existed or 0 otherwise.
 */
int32_t browser_app_revoke_preauth_grant(
    BrowserAppHandle *handle,
    const char *grant_id_utf8,
    uint32_t *out_revoked
);

/**
 * Synchronizes checkpoints for the active tab and serializes the Live AI
 * Inspector snapshot (pause state, handoff state, activity stream, checkpoints,
 * and chat policy) as a UTF-8 JSON string into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_ai_inspector_snapshot_json(
    BrowserAppHandle *handle,
    char **out_json
);

/**
 * Pauses autonomous agent execution with a mandatory non-empty UTF-8 reason
 * and writes the JSON outcome into *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_ai_inspector_pause(
    BrowserAppHandle *handle,
    const char *reason_utf8,
    char **out_result_json
);

/**
 * Resumes paused autonomous agent execution and writes the JSON outcome into
 * *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_ai_inspector_resume(
    BrowserAppHandle *handle,
    char **out_result_json
);

/**
 * Injects a human steering directive into the Live AI Inspector with a
 * mandatory non-empty UTF-8 directive string, writing the JSON outcome into
 * *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_ai_inspector_inject_directive(
    BrowserAppHandle *handle,
    const char *directive_utf8,
    char **out_result_json
);

/**
 * Rolls back N (>= 1) recorded agent steps on the active tab with a mandatory
 * non-empty human reason_utf8, failing closed with
 * BROWSER_APP_FFI_ERR_INVALID_ARGUMENT if steps == 0 or reason_utf8 is blank.
 *
 * Writes the RollbackReceipt JSON into *out_result_json. The caller must free
 * *out_result_json with browser_app_string_free().
 */
int32_t browser_app_rollback_agent_steps(
    BrowserAppHandle *handle,
    uint32_t steps,
    const char *reason_utf8,
    char **out_result_json
);

/**
 * Restores the active tab to a specific checkpoint_id with a mandatory
 * non-empty human reason_utf8, writing the RollbackReceipt JSON into
 * *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_restore_checkpoint(
    BrowserAppHandle *handle,
    uint64_t checkpoint_id,
    const char *reason_utf8,
    char **out_result_json
);

/**
 * Queries the segmented Action Log store filtered by segment_filter
 * (BROWSER_APP_ACTION_LOG_SEGMENT_*) and optional search_utf8 (NULL to omit),
 * writing entries and automated error-analysis JSON into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_action_log_query_json(
    const BrowserAppHandle *handle,
    uint32_t segment_filter,
    const char *search_utf8,
    char **out_json
);

/**
 * Deletes specific action log entries by their 64-bit entry IDs. out_removed
 * is optional (may be NULL) and receives the number of removed entries.
 */
int32_t browser_app_action_log_delete_ids(
    BrowserAppHandle *handle,
    const uint64_t *ids_ptr,
    size_t ids_len,
    uint64_t *out_removed
);

/**
 * Clears all user-facing action log entries (preserving the non-pausable
 * compliance audit sink). out_removed is optional (may be NULL).
 */
int32_t browser_app_action_log_clear_all(
    BrowserAppHandle *handle,
    uint64_t *out_removed
);

/**
 * Exports filtered action log entries in JSON or NDJSON format
 * (BROWSER_APP_ACTION_LOG_FORMAT_*) into *out_payload.
 *
 * The caller must free *out_payload with browser_app_string_free().
 */
int32_t browser_app_action_log_export(
    const BrowserAppHandle *handle,
    uint32_t format,
    uint32_t segment_filter,
    char **out_payload
);

/**
 * Imports action log entries from a JSON or NDJSON UTF-8 payload using
 * import_mode (BROWSER_APP_ACTION_LOG_IMPORT_*), writing the ImportReport JSON
 * into *out_report_json.
 *
 * The caller must free *out_report_json with browser_app_string_free().
 */
int32_t browser_app_action_log_import(
    BrowserAppHandle *handle,
    uint32_t format,
    uint32_t import_mode,
    const char *payload_utf8,
    char **out_report_json
);

/**
 * Serializes the browsing drawers (bookmarks, history, downloads, active tab
 * bookmark state, and adblock privacy status) optionally filtered by
 * search_utf8 (NULL to omit) as a UTF-8 JSON string into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_browsing_drawers_json(
    const BrowserAppHandle *handle,
    const char *search_utf8,
    char **out_json
);

/**
 * Toggles the bookmark state for the currently active tab's URL in optional
 * folder_utf8 (NULL for root folder), writing the JSON result into
 * *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_toggle_bookmark(
    BrowserAppHandle *handle,
    const char *folder_utf8,
    char **out_result_json
);

/**
 * Removes a bookmark by bookmark_id. out_removed is optional (may be NULL) and
 * receives 1 if a bookmark was removed or 0 otherwise.
 */
int32_t browser_app_remove_bookmark(
    BrowserAppHandle *handle,
    uint64_t bookmark_id,
    uint32_t *out_removed
);

/**
 * Removes a browsing history entry by history_id. out_removed is optional (may
 * be NULL) and receives 1 if an entry was removed or 0 otherwise.
 */
int32_t browser_app_remove_history_entry(
    BrowserAppHandle *handle,
    uint64_t history_id,
    uint32_t *out_removed
);

/**
 * Clears all browsing history entries. out_removed is optional (may be NULL)
 * and receives the number of cleared entries.
 */
int32_t browser_app_clear_history(
    BrowserAppHandle *handle,
    uint64_t *out_removed
);

/**
 * Cancels an active tracked download by download_id and writes the updated
 * DownloadItem JSON into *out_result_json.
 *
 * The caller must free *out_result_json with browser_app_string_free().
 */
int32_t browser_app_cancel_download(
    BrowserAppHandle *handle,
    uint64_t download_id,
    char **out_result_json
);

/**
 * Removes a tracked download by download_id. out_removed is optional (may be
 * NULL) and receives 1 if a download was removed or 0 otherwise.
 */
int32_t browser_app_remove_download(
    BrowserAppHandle *handle,
    uint64_t download_id,
    uint32_t *out_removed
);

/**
 * Checks for a cryptographically signed update manifest (update-manifest.json
 * + update-manifest.json.sig) against UpdateKeyRing::default_pinned() and
 * writes the structured JSON outcome into *out_json.
 *
 * Returns BROWSER_APP_FFI_ERR_UNSUPPORTED when built without the `updater`
 * Cargo feature. The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_check_update_json(
    const BrowserAppHandle *handle,
    uint32_t channel,
    const char *current_version_utf8,
    char **out_json
);

/**
 * Downloads a verified update APK over strict HTTPS into dest_path_utf8,
 * streaming-verifies its exact byte length and SHA-256 digest before
 * committing, and deletes any staged bytes on mismatch or error.
 *
 * Returns BROWSER_APP_FFI_ERR_UNSUPPORTED when built without the `updater`
 * Cargo feature. The caller must free *out_result_json with
 * browser_app_string_free().
 */
int32_t browser_app_download_verified_update_apk(
    const BrowserAppHandle *handle,
    const char *artifact_url_utf8,
    const char *expected_sha256_utf8,
    uint64_t expected_size_bytes,
    const char *dest_path_utf8,
    char **out_result_json
);

/**
 * Executes a bounded Pure-Rust Find-in-Page text search against the active tab,
 * scrolls the viewport to the first match when present, and writes the JSON
 * result into *out_json.
 *
 * case_sensitive must be 0 (case-insensitive) or 1 (case-sensitive).
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_find_in_page_json(
    BrowserAppHandle *handle,
    const char *query_utf8,
    uint32_t case_sensitive,
    char **out_json
);

/**
 * Steps forward (forward == 1) or backward (forward == 0) through the active
 * tab's Find-in-Page matches with wrap-around, scrolls the viewport to the
 * active match, and writes the updated JSON state into *out_json.
 *
 * The caller must free *out_json with browser_app_string_free().
 */
int32_t browser_app_find_in_page_step_json(
    BrowserAppHandle *handle,
    uint32_t forward,
    char **out_json
);

/**
 * Closes the active Find-in-Page session and clears cached matches.
 */
int32_t browser_app_find_in_page_close(BrowserAppHandle *handle);

/**
 * Frees a heap-allocated UTF-8 JSON C string returned by any browser_app_* FFI
 * function.
 */
int32_t browser_app_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* BROWSER_APP_FFI_H */
