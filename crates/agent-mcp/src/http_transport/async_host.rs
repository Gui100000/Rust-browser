//! Zero-dependency [`OrchestratorHost`] adapter for [`AsyncSharedStateOrchestrator`].
//!
//! Bridges loopback Streamable-HTTP MCP and CDP worker threads onto per-tab isolated async
//! orchestrator futures using a small, safe (`#![forbid(unsafe_code)]`) `std::thread::park`
//! [`block_on`] driver so `crates/agent-mcp/Cargo.toml` requires zero external async runtime
//! dependencies.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use browser_core::{HandoffState, TabId};
use web_engine::WebEngineFactory;

use crate::async_orchestrator::AsyncSharedStateOrchestrator;
use crate::governance_core::{SubscriptionEventNotifier, TabTargetSnapshot};
use crate::handoff_gate::HandoffWaitGate;
use crate::http_transport::OrchestratorHost;
use crate::protocol::{
    AgentError, AsyncCdpBridge, CdpCommand, CdpResponse, JsonRpcRequest, JsonRpcResponse,
    McpJsonRpcDispatcher, SubscriptionEvent, SubscriptionFilter,
};

struct ThreadParkWaker {
    thread: Thread,
}

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

/// Polls `future` to completion on the current OS thread using [`thread::park`] /
/// [`Thread::unpark`] with zero external async runtime dependencies and zero `unsafe` code.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadParkWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    let mut future = Box::pin(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

/// Object-safe [`OrchestratorHost`] adapter wrapping an `Arc<AsyncSharedStateOrchestrator<F>>`.
///
/// Each incoming HTTP MCP or CDP connection thread drives its own per-tab async future via
/// `std::thread::park`, enabling concurrent operations on separate tabs without serializing behind
/// a single global orchestrator or engine mutex.
pub struct AsyncOrchestratorHost<F: WebEngineFactory + Send + Sync + 'static> {
    orchestrator: Arc<AsyncSharedStateOrchestrator<F>>,
}

impl<F: WebEngineFactory + Send + Sync + 'static> Clone for AsyncOrchestratorHost<F> {
    fn clone(&self) -> Self {
        Self {
            orchestrator: Arc::clone(&self.orchestrator),
        }
    }
}

impl<F: WebEngineFactory + Send + Sync + 'static> AsyncOrchestratorHost<F> {
    /// Wraps an `Arc<AsyncSharedStateOrchestrator<F>>` for live loopback HTTP MCP and CDP
    /// serving.
    #[must_use]
    pub const fn new(orchestrator: Arc<AsyncSharedStateOrchestrator<F>>) -> Self {
        Self { orchestrator }
    }

    /// Returns a shared reference to the underlying [`AsyncSharedStateOrchestrator`].
    #[must_use]
    pub const fn orchestrator(&self) -> &Arc<AsyncSharedStateOrchestrator<F>> {
        &self.orchestrator
    }

    fn is_paused_for_filter(&self, filter: &SubscriptionFilter) -> bool {
        if let Some(tab_id) = filter.tab_id {
            self.orchestrator
                .tab_handoff_state(tab_id)
                .is_ok_and(|state| matches!(state, HandoffState::WaitingForHuman { .. }))
        } else {
            self.orchestrator.tab_count() > 0 && !self.orchestrator.can_emit_any_agent_updates()
        }
    }
}

impl<F: WebEngineFactory + Send + Sync + 'static> OrchestratorHost for AsyncOrchestratorHost<F> {
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        Some(block_on(
            dispatcher.handle_raw_json_async(&self.orchestrator, raw_body),
        ))
    }

    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        Some(block_on(
            dispatcher.handle_parsed_request_async(&self.orchestrator, req),
        ))
    }

    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        if self.is_paused_for_filter(filter) {
            Some((true, Vec::new()))
        } else {
            Some((false, self.orchestrator.drain_subscription_events(filter)))
        }
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        if self.is_paused_for_filter(filter) {
            Some((true, Vec::new()))
        } else {
            Some((
                false,
                self.orchestrator
                    .read_subscription_events_since(cursor, filter),
            ))
        }
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        let target = tab_id.or_else(|| self.orchestrator.active_tab_id())?;
        self.orchestrator.tab_handoff_gate(target).ok()
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        Some(self.orchestrator.subscription_event_notifier())
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        Some(self.orchestrator.tab_targets_snapshot())
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        Some(block_on(AsyncCdpBridge::send_command(
            self.orchestrator.as_ref(),
            command,
        )))
    }
}
