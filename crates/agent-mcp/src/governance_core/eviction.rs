//! Shared post-rejection engine and tab document-state eviction helpers.
//!
//! Whenever a navigation fails with [`AgentError::RightsOptOutBlocked`] after the engine
//! has already loaded the remote document (for example due to `X-Robots-Tag: noai`,
//! `TDM-Reservation: 1`, `<meta name="tdm-reservation" content="1">`, or post-redirect
//! origin rights), these helpers reset the live engine to `about:blank` and clear any
//! stale per-tab document state so follow-up read calls cannot observe blocked content.

use web_engine::{AsyncWebEngineBackend, WebEngineBackend};

use crate::async_orchestrator::AsyncTabSession;
use crate::protocol::AgentError;

use super::TabGovernanceState;

/// Resets a synchronous [`WebEngineBackend`] to `about:blank` and clears stale tab document
/// state when `error` is [`AgentError::RightsOptOutBlocked`].
pub(crate) fn evict_sync_engine_if_rights_blocked<E: WebEngineBackend>(
    engine: &mut E,
    tab_state: Option<&mut TabGovernanceState>,
    error: &AgentError,
) {
    if !matches!(error, AgentError::RightsOptOutBlocked { .. }) {
        return;
    }
    engine.set_outbound_disclosure_header(None);
    let _ = engine.navigate("about:blank");
    if let Some(gov) = tab_state {
        gov.clear_document_state_to_blank();
    }
}

/// Resets an asynchronous tab session's [`AsyncWebEngineBackend`] to `about:blank` and clears
/// stale tab document state when `error` is [`AgentError::RightsOptOutBlocked`], holding zero
/// orchestrator or tab locks across `.await`.
pub(crate) async fn evict_async_session_if_rights_blocked<E: AsyncWebEngineBackend>(
    session: &AsyncTabSession<E>,
    error: &AgentError,
) {
    if !matches!(error, AgentError::RightsOptOutBlocked { .. }) {
        return;
    }
    let engine = session.engine();
    engine.set_outbound_disclosure_header(None).await;
    let _ = engine.navigate("about:blank").await;
    session.clear_document_state_to_blank();
}
