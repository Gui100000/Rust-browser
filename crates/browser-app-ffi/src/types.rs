//! Shared C-ABI constants, status codes, opaque handle state, and panic-boundary helpers.

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};

use browser_app::{
    AgentError, AppHostTarget, BrowserApp, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion,
};
use browser_core::{
    ActionActorSegment, ActionLogFileFormat, ActionRiskLevel, ControlMode, CoreError,
    ExecutionMode, HandoffState, ImportMode, TabContextMode, TabId,
};
use browser_ui::safety_prompt::PreAuthDecisionCommand;
use browser_ui::{PointerButton, SwipeDirection};

/// Host target constant for [`AppHostTarget::Desktop`].
pub const BROWSER_APP_HOST_DESKTOP: u32 = 0;
/// Host target constant for [`AppHostTarget::Android`].
pub const BROWSER_APP_HOST_ANDROID: u32 = 1;
/// Host target constant for [`AppHostTarget::Ios`].
pub const BROWSER_APP_HOST_IOS: u32 = 2;

/// Execution mode constant for [`ExecutionMode::Headless`].
pub const BROWSER_APP_MODE_HEADLESS: u32 = 0;
/// Execution mode constant for [`ExecutionMode::Gui`].
pub const BROWSER_APP_MODE_GUI: u32 = 1;

/// Viewport orientation constant for Portrait (`height >= width`).
pub const BROWSER_APP_ORIENTATION_PORTRAIT: u32 = 0;
/// Viewport orientation constant for Landscape (`width >= height`).
pub const BROWSER_APP_ORIENTATION_LANDSCAPE: u32 = 1;

/// Touch swipe direction constant for [`SwipeDirection::Left`].
pub const BROWSER_APP_SWIPE_LEFT: u32 = 0;
/// Touch swipe direction constant for [`SwipeDirection::Right`].
pub const BROWSER_APP_SWIPE_RIGHT: u32 = 1;
/// Touch swipe direction constant for [`SwipeDirection::Up`].
pub const BROWSER_APP_SWIPE_UP: u32 = 2;
/// Touch swipe direction constant for [`SwipeDirection::Down`].
pub const BROWSER_APP_SWIPE_DOWN: u32 = 3;

/// Pointer button constant for [`PointerButton::Primary`].
pub const BROWSER_APP_POINTER_PRIMARY: u32 = 0;
/// Pointer button constant for [`PointerButton::Secondary`].
pub const BROWSER_APP_POINTER_SECONDARY: u32 = 1;
/// Pointer button constant for [`PointerButton::Middle`].
pub const BROWSER_APP_POINTER_MIDDLE: u32 = 2;

/// Handoff mode constant for active Human control ([`ControlMode::HumanGui`]).
pub const BROWSER_APP_HANDOFF_HUMAN: u32 = 0;
/// Handoff mode constant for active AI Agent control ([`ControlMode::AutonomousAgent`] or
/// [`ControlMode::HeadlessGrounding`]).
pub const BROWSER_APP_HANDOFF_AI_AGENT: u32 = 1;
/// Handoff mode constant for active Collaborative control ([`ControlMode::Collaborative`]).
pub const BROWSER_APP_HANDOFF_COLLABORATIVE: u32 = 2;
/// Handoff mode constant for Zero-Token Sleep ([`HandoffState::WaitingForHuman`]).
pub const BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN: u32 = 3;

/// Pre-authorization decision constant for denying an action (`Deny`).
pub const BROWSER_APP_PREAUTH_DENY: u32 = 0;
/// Pre-authorization decision constant for [`browser_core::GrantDuration::AllowOnce`].
pub const BROWSER_APP_PREAUTH_ALLOW_ONCE: u32 = 1;
/// Pre-authorization decision constant for [`browser_core::GrantDuration::AllowTimes`].
pub const BROWSER_APP_PREAUTH_ALLOW_TIMES: u32 = 2;
/// Pre-authorization decision constant for [`browser_core::GrantDuration::AllowForSession`].
pub const BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION: u32 = 3;
/// Pre-authorization decision constant for [`browser_core::GrantDuration::AllowPermanently`].
pub const BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY: u32 = 4;

/// Maximum risk tier constant for [`ActionRiskLevel::Low`].
pub const BROWSER_APP_RISK_LOW: u32 = 0;
/// Maximum risk tier constant for [`ActionRiskLevel::Medium`].
pub const BROWSER_APP_RISK_MEDIUM: u32 = 1;
/// Maximum risk tier constant for [`ActionRiskLevel::High`].
pub const BROWSER_APP_RISK_HIGH: u32 = 2;
/// Maximum risk tier constant for [`ActionRiskLevel::Critical`].
pub const BROWSER_APP_RISK_CRITICAL: u32 = 3;

/// Preferred color scheme constant for no explicit preference (defaults to
/// [`PreferredColorScheme::Light`]).
pub const BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE: u32 = 0;
/// Preferred color scheme constant for [`PreferredColorScheme::Light`].
pub const BROWSER_APP_COLOR_SCHEME_LIGHT: u32 = 1;
/// Preferred color scheme constant for [`PreferredColorScheme::Dark`].
pub const BROWSER_APP_COLOR_SCHEME_DARK: u32 = 2;

/// Preferred contrast constant for [`PreferredContrast::NoPreference`].
pub const BROWSER_APP_CONTRAST_NO_PREFERENCE: u32 = 0;
/// Preferred contrast constant for [`PreferredContrast::More`].
pub const BROWSER_APP_CONTRAST_MORE: u32 = 1;
/// Preferred contrast constant for [`PreferredContrast::Less`].
pub const BROWSER_APP_CONTRAST_LESS: u32 = 2;

/// Preferred reduced motion constant for [`PreferredReducedMotion::NoPreference`].
pub const BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE: u32 = 0;
/// Preferred reduced motion constant for [`PreferredReducedMotion::Reduce`].
pub const BROWSER_APP_REDUCED_MOTION_REDUCE: u32 = 1;

/// Per-tab context mode constant for [`TabContextMode::DualIsolated`] (default ON).
pub const BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED: u32 = 0;
/// Per-tab context mode constant for [`TabContextMode::UnifiedShared`] (explicit human opt-in).
pub const BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED: u32 = 1;

/// Selective Human -> Agent copy kind constant for [`browser_core::SelectiveCopyItem::Setting`].
pub const BROWSER_APP_SELECTIVE_COPY_SETTING: u32 = 0;
/// Selective Human -> Agent copy kind constant for
/// [`browser_core::SelectiveCopyItem::CookiePartitionEntry`].
pub const BROWSER_APP_SELECTIVE_COPY_COOKIE: u32 = 1;
/// Selective Human -> Agent copy kind constant for
/// [`browser_core::SelectiveCopyItem::OAuthHandleRef`].
pub const BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE: u32 = 2;
/// Selective Human -> Agent copy kind constant for
/// [`browser_core::SelectiveCopyItem::StorageEntry`].
pub const BROWSER_APP_SELECTIVE_COPY_STORAGE: u32 = 3;

/// Agent translation override mode constant for default fail-closed English (`"en"`).
pub const BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH: u32 = 0;
/// Agent translation override mode constant for explicit user-requested original source language.
pub const BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE: u32 = 1;
/// Agent translation override mode constant for explicit user-requested BCP-47 target language.
pub const BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED: u32 = 2;

/// Assistive accessibility action constant for moving focus to the target node.
pub const BROWSER_APP_A11Y_ACTION_FOCUS: i32 = 0;
/// Assistive accessibility action constant for activating/clicking the target node.
pub const BROWSER_APP_A11Y_ACTION_CLICK: i32 = 1;
/// Assistive accessibility action constant for scrolling the target node into view.
pub const BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW: i32 = 2;
/// Assistive accessibility action constant for setting the text value of an editable control.
pub const BROWSER_APP_A11Y_ACTION_SET_VALUE: i32 = 3;
/// Assistive accessibility action constant for expanding a collapsible control or tree node.
pub const BROWSER_APP_A11Y_ACTION_EXPAND: i32 = 4;
/// Assistive accessibility action constant for collapsing an expandable control or tree node.
pub const BROWSER_APP_A11Y_ACTION_COLLAPSE: i32 = 5;

/// Action log segment filter constant for all actor segments.
pub const BROWSER_APP_ACTION_LOG_SEGMENT_ALL: u32 = 0;
/// Action log segment filter constant for [`ActionActorSegment::Human`].
pub const BROWSER_APP_ACTION_LOG_SEGMENT_HUMAN: u32 = 1;
/// Action log segment filter constant for [`ActionActorSegment::AiAgent`].
pub const BROWSER_APP_ACTION_LOG_SEGMENT_AI_AGENT: u32 = 2;
/// Action log segment filter constant for [`ActionActorSegment::NonAgenticLlm`].
pub const BROWSER_APP_ACTION_LOG_SEGMENT_NON_AGENTIC_LLM: u32 = 3;

/// Action log serialization format constant for [`ActionLogFileFormat::Json`].
pub const BROWSER_APP_ACTION_LOG_FORMAT_JSON: u32 = 0;
/// Action log serialization format constant for [`ActionLogFileFormat::Ndjson`].
pub const BROWSER_APP_ACTION_LOG_FORMAT_NDJSON: u32 = 1;

/// Action log import mode constant for [`ImportMode::Append`].
pub const BROWSER_APP_ACTION_LOG_IMPORT_APPEND: u32 = 0;
/// Action log import mode constant for [`ImportMode::Replace`].
pub const BROWSER_APP_ACTION_LOG_IMPORT_REPLACE: u32 = 1;

/// Decoded C-ABI assistive accessibility action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FfiAccessibilityAction {
    /// Move focus to the target node.
    Focus,
    /// Activate or click the target node.
    Click,
    /// Scroll the target node into the visible viewport.
    ScrollIntoView,
    /// Replace the text value of an editable control.
    SetValue(String),
    /// Expand a collapsible control or tab tree node.
    Expand,
    /// Collapse an expandable control or tab tree node.
    Collapse,
}

/// Explicit integer status codes returned by all `browser_app_*` C-ABI functions.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiStatus {
    /// Operation completed successfully.
    Ok = 0,
    /// A required pointer argument was null.
    NullPointer = 1,
    /// An integer enum discriminant or scalar parameter was out of range.
    InvalidArgument = 2,
    /// A C string argument was not valid UTF-8.
    InvalidUtf8 = 3,
    /// Navigation or tab creation was rejected by [`browser_core::NavigationPolicy`].
    NavigationBlocked = 4,
    /// The requested tab ID does not exist in the active session.
    TabNotFound = 5,
    /// Serializing a JSON payload or constructing a NUL-terminated C string failed.
    SerializationError = 6,
    /// A core domain operation returned another error.
    InternalError = 7,
    /// Navigation failed due to a non-policy transport, DNS, TLS, or rendering error (`about:error` loaded).
    NavigationFailed = 8,
    /// Operation was denied by runtime security or ADR 0005 TLS policy.
    PolicyDenied = 9,
    /// Required Cargo feature (such as `net`) is not compiled into this binary.
    FeatureDisabled = 10,
    /// A Rust panic was caught at the FFI boundary.
    Panic = 255,
}

/// Per-tab agent translation override state stored on [`BrowserAppHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum FfiAgentTranslationOverride {
    /// Default fail-closed policy: AI agents receive exact English (`"en"`).
    #[default]
    DefaultEnglish,
    /// Explicit user request: allow the AI agent to view the page's original source language.
    OriginalLanguage,
    /// Explicit user request: translate for the AI agent into a validated canonical BCP-47 tag.
    UserRequestedLanguage(String),
}

/// Opaque handle owning a heap-allocated [`BrowserApp`] instance across the C-ABI boundary.
///
/// Native host shells must treat this type as opaque and manage its lifetime exclusively
/// through [`browser_app_create`](crate::browser_app_create) and
/// [`browser_app_destroy`](crate::browser_app_destroy).
pub struct BrowserAppHandle {
    pub(crate) app: BrowserApp,
    pub(crate) tab_translation_overrides: BTreeMap<TabId, FfiAgentTranslationOverride>,
    pub(crate) orientation: u32,
    pub(crate) accessibility_snapshot_revision: u64,
}

impl BrowserAppHandle {
    /// Monotonically increments the accessibility snapshot revision counter whenever an FFI
    /// operation mutates tabs, navigation, handoff, overlays, media preferences, viewport
    /// geometry, or accessibility state.
    pub(crate) fn bump_accessibility_revision(&mut self) -> u64 {
        self.accessibility_snapshot_revision =
            self.accessibility_snapshot_revision.saturating_add(1);
        self.accessibility_snapshot_revision
    }

    /// Loads deterministic HTML into the active tab's web engine and refreshes viewport
    /// accessibility bounds (Rust-only integration-test helper; not exported over the C ABI).
    #[doc(hidden)]
    pub fn load_html_for_testing(&mut self, url: &str, html: &str) {
        self.app.web_engine_mut().load_html(url, html);
        self.app.sync_viewport_accessibility();
        self.bump_accessibility_revision();
    }

    /// Injects a deterministic [`browser_app::HttpFetcher`] for offline-safe integration tests
    /// under `--all-features` (Rust-only integration-test helper; not exported over the C ABI).
    #[doc(hidden)]
    pub fn with_http_fetcher_for_testing(
        &mut self,
        fetcher: std::sync::Arc<dyn browser_app::HttpFetcher>,
    ) {
        self.app.with_http_fetcher(fetcher);
    }

    /// Overrides the ADR 0005 [`browser_app::TlsBuildChannel`] for integration tests
    /// (Rust-only integration-test helper; not exported over the C ABI).
    #[doc(hidden)]
    pub fn set_tls_build_channel_for_testing(&mut self, channel: browser_app::TlsBuildChannel) {
        self.app.set_tls_build_channel(channel);
    }
}

pub(crate) fn decode_host_target(raw: u32) -> Result<AppHostTarget, FfiStatus> {
    match raw {
        BROWSER_APP_HOST_DESKTOP => Ok(AppHostTarget::Desktop),
        BROWSER_APP_HOST_ANDROID => Ok(AppHostTarget::Android),
        BROWSER_APP_HOST_IOS => Ok(AppHostTarget::Ios),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_execution_mode(raw: u32) -> Result<ExecutionMode, FfiStatus> {
    match raw {
        BROWSER_APP_MODE_HEADLESS => Ok(ExecutionMode::Headless),
        BROWSER_APP_MODE_GUI => Ok(ExecutionMode::Gui),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_orientation(raw: u32) -> Result<&'static str, FfiStatus> {
    match raw {
        BROWSER_APP_ORIENTATION_PORTRAIT => Ok("portrait"),
        BROWSER_APP_ORIENTATION_LANDSCAPE => Ok("landscape"),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_swipe_direction(raw: u32) -> Result<SwipeDirection, FfiStatus> {
    match raw {
        BROWSER_APP_SWIPE_LEFT => Ok(SwipeDirection::Left),
        BROWSER_APP_SWIPE_RIGHT => Ok(SwipeDirection::Right),
        BROWSER_APP_SWIPE_UP => Ok(SwipeDirection::Up),
        BROWSER_APP_SWIPE_DOWN => Ok(SwipeDirection::Down),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_pointer_button(raw: u32) -> Result<PointerButton, FfiStatus> {
    match raw {
        BROWSER_APP_POINTER_PRIMARY => Ok(PointerButton::Primary),
        BROWSER_APP_POINTER_SECONDARY => Ok(PointerButton::Secondary),
        BROWSER_APP_POINTER_MIDDLE => Ok(PointerButton::Middle),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_risk_level(raw: u32) -> Result<ActionRiskLevel, FfiStatus> {
    match raw {
        BROWSER_APP_RISK_LOW => Ok(ActionRiskLevel::Low),
        BROWSER_APP_RISK_MEDIUM => Ok(ActionRiskLevel::Medium),
        BROWSER_APP_RISK_HIGH => Ok(ActionRiskLevel::High),
        BROWSER_APP_RISK_CRITICAL => Ok(ActionRiskLevel::Critical),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_color_scheme(raw: u32) -> Result<PreferredColorScheme, FfiStatus> {
    match raw {
        BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE => Ok(PreferredColorScheme::default()),
        BROWSER_APP_COLOR_SCHEME_LIGHT => Ok(PreferredColorScheme::Light),
        BROWSER_APP_COLOR_SCHEME_DARK => Ok(PreferredColorScheme::Dark),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_contrast(raw: u32) -> Result<PreferredContrast, FfiStatus> {
    match raw {
        BROWSER_APP_CONTRAST_NO_PREFERENCE => Ok(PreferredContrast::NoPreference),
        BROWSER_APP_CONTRAST_MORE => Ok(PreferredContrast::More),
        BROWSER_APP_CONTRAST_LESS => Ok(PreferredContrast::Less),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_reduced_motion(raw: u32) -> Result<PreferredReducedMotion, FfiStatus> {
    match raw {
        BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE => Ok(PreferredReducedMotion::NoPreference),
        BROWSER_APP_REDUCED_MOTION_REDUCE => Ok(PreferredReducedMotion::Reduce),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_accessibility_action(
    raw: i32,
    value: Option<String>,
) -> Result<(FfiAccessibilityAction, &'static str), FfiStatus> {
    match raw {
        BROWSER_APP_A11Y_ACTION_FOCUS => Ok((FfiAccessibilityAction::Focus, "focus")),
        BROWSER_APP_A11Y_ACTION_CLICK => Ok((FfiAccessibilityAction::Click, "click")),
        BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW => {
            Ok((FfiAccessibilityAction::ScrollIntoView, "scroll_into_view"))
        }
        BROWSER_APP_A11Y_ACTION_SET_VALUE => {
            let text = value.ok_or(FfiStatus::NullPointer)?;
            Ok((FfiAccessibilityAction::SetValue(text), "set_value"))
        }
        BROWSER_APP_A11Y_ACTION_EXPAND => Ok((FfiAccessibilityAction::Expand, "expand")),
        BROWSER_APP_A11Y_ACTION_COLLAPSE => Ok((FfiAccessibilityAction::Collapse, "collapse")),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_tab_context_mode(raw: u32) -> Result<TabContextMode, FfiStatus> {
    match raw {
        BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED => Ok(TabContextMode::DualIsolated),
        BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED => Ok(TabContextMode::UnifiedShared),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) const fn encode_tab_context_mode(mode: TabContextMode) -> u32 {
    match mode {
        TabContextMode::DualIsolated => BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED,
        TabContextMode::UnifiedShared => BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
    }
}

pub(crate) fn decode_preauth_decision_command(
    decision: u32,
    allow_times_count: u32,
) -> Result<(PreAuthDecisionCommand, &'static str), FfiStatus> {
    match decision {
        BROWSER_APP_PREAUTH_DENY => Ok((PreAuthDecisionCommand::Deny, "deny")),
        BROWSER_APP_PREAUTH_ALLOW_ONCE => Ok((PreAuthDecisionCommand::AllowOnce, "allow_once")),
        BROWSER_APP_PREAUTH_ALLOW_TIMES => {
            if allow_times_count == 0 {
                return Err(FfiStatus::InvalidArgument);
            }
            Ok((
                PreAuthDecisionCommand::AllowTimes(allow_times_count),
                "allow_times",
            ))
        }
        BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION => {
            Ok((PreAuthDecisionCommand::AllowForSession, "allow_for_session"))
        }
        BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY => Ok((
            PreAuthDecisionCommand::AllowPermanently,
            "allow_permanently",
        )),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn encode_handoff_mode(state: HandoffState) -> (u32, &'static str) {
    match state {
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        } => (BROWSER_APP_HANDOFF_HUMAN, "human"),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent | ControlMode::HeadlessGrounding,
        } => (BROWSER_APP_HANDOFF_AI_AGENT, "ai_agent"),
        HandoffState::Active {
            mode: ControlMode::Collaborative,
        } => (BROWSER_APP_HANDOFF_COLLABORATIVE, "collaborative"),
        HandoffState::WaitingForHuman { .. } => {
            (BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, "waiting_for_human")
        }
    }
}

pub(crate) fn decode_action_log_segment(raw: u32) -> Result<Option<ActionActorSegment>, FfiStatus> {
    match raw {
        BROWSER_APP_ACTION_LOG_SEGMENT_ALL => Ok(None),
        BROWSER_APP_ACTION_LOG_SEGMENT_HUMAN => Ok(Some(ActionActorSegment::Human)),
        BROWSER_APP_ACTION_LOG_SEGMENT_AI_AGENT => Ok(Some(ActionActorSegment::AiAgent)),
        BROWSER_APP_ACTION_LOG_SEGMENT_NON_AGENTIC_LLM => {
            Ok(Some(ActionActorSegment::NonAgenticLlm))
        }
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_action_log_format(raw: u32) -> Result<ActionLogFileFormat, FfiStatus> {
    match raw {
        BROWSER_APP_ACTION_LOG_FORMAT_JSON => Ok(ActionLogFileFormat::Json),
        BROWSER_APP_ACTION_LOG_FORMAT_NDJSON => Ok(ActionLogFileFormat::Ndjson),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn decode_action_log_import_mode(raw: u32) -> Result<ImportMode, FfiStatus> {
    match raw {
        BROWSER_APP_ACTION_LOG_IMPORT_APPEND => Ok(ImportMode::Append),
        BROWSER_APP_ACTION_LOG_IMPORT_REPLACE => Ok(ImportMode::Replace),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn map_core_error(err: &CoreError) -> FfiStatus {
    match err {
        CoreError::NavigationBlocked(_) => FfiStatus::NavigationBlocked,
        CoreError::NavigationFailed(_) => FfiStatus::NavigationFailed,
        CoreError::TabNotFound(_) => FfiStatus::TabNotFound,
        CoreError::ConfigError(_) => FfiStatus::InvalidArgument,
        _ => FfiStatus::InternalError,
    }
}

pub(crate) fn map_agent_error(err: &AgentError) -> FfiStatus {
    match err {
        AgentError::Core(core_err) => map_core_error(core_err),
        AgentError::TaintDenied(_) => FfiStatus::PolicyDenied,
        AgentError::Rollback(_) => FfiStatus::InvalidArgument,
        _ => FfiStatus::InternalError,
    }
}

pub(crate) fn run_ffi_boundary<F>(f: F) -> i32
where
    F: FnOnce() -> FfiStatus,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status as i32,
        Err(_) => FfiStatus::Panic as i32,
    }
}
