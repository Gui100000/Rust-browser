//! Sans-I/O Chrome DevTools Protocol (CDP) command preparation and post-I/O
//! navigation commit governance shared by sync and async orchestrators.

mod commit;
mod dom_runtime_input;
mod page_target;
mod prepare;

use browser_core::{ControlMode, TabId, ValidatedUrl};

/// CDP protocol version advertised by `Browser.getVersion` and `/json/version`.
pub const CDP_PROTOCOL_VERSION: &str = "1.3";

/// Validated pre-I/O state for a governed CDP command.
pub(crate) enum PreparedCdpCommand {
    /// `Page.navigate` targeting a validated URL.
    Navigate {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.reload` targeting the tab's validated current URL.
    Reload {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.navigateToHistoryEntry` targeting a validated historical URL.
    NavigateToHistoryEntry {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.enable`/`Page.disable`, `DOM.enable`/`DOM.disable`, `Runtime.enable`/`Runtime.disable`.
    DomainToggle { command_id: u64 },
    /// `Page.captureScreenshot` capturing a PNG viewport screenshot.
    CaptureScreenshot { command_id: u64, include_som: bool },
    /// `DOM.getDocument` returning the tab's semantic document representation.
    GetDocument { command_id: u64, depth: Option<i64> },
    /// `DOM.querySelector` or `DOM.querySelectorAll` over the tab's semantic graph.
    QuerySelector {
        command_id: u64,
        node_id: u64,
        selector: String,
        all: bool,
    },
    /// `Runtime.evaluate` evaluating a JavaScript expression.
    RuntimeEvaluate { command_id: u64, expression: String },
    /// `Runtime.callFunctionOn` evaluating a validated JS function declaration with arguments.
    RuntimeCallFunctionOn { command_id: u64, expression: String },
    /// `Runtime.getProperties` inspecting object/node properties.
    RuntimeGetProperties { command_id: u64, object_id: String },
    /// `Input.dispatchMouseEvent` dispatching a governed mouse event.
    InputDispatchMouseEvent {
        command_id: u64,
        event_type: String,
        x: f64,
        y: f64,
    },
    /// `Input.dispatchKeyEvent` dispatching a governed keyboard event.
    InputDispatchKeyEvent {
        command_id: u64,
        event_type: String,
        key: Option<String>,
    },
    /// `Input.insertText` inserting governed text into the active target.
    InputInsertText { command_id: u64, text: String },
    /// `Target.getTargets` enumerating registered browser tabs.
    GetTargets { command_id: u64 },
    /// `Target.createTarget` creating a new browser tab targeting a validated URL.
    CreateTarget {
        command_id: u64,
        validated_url: ValidatedUrl,
    },
    /// `Target.closeTarget` closing a registered browser tab.
    CloseTarget { command_id: u64, target_tab: TabId },
    /// `Target.activateTarget` switching the active browser tab.
    ActivateTarget { command_id: u64, target_tab: TabId },
    /// `Target.setDiscoverTargets` toggling target lifecycle notifications.
    SetDiscoverTargets { command_id: u64, discover: bool },
    /// `Browser.getVersion` returning browser and CDP protocol version metadata.
    BrowserGetVersion { command_id: u64 },
}
