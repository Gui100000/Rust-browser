//! Bounded off-main-thread navigation worker queue, request/outcome envelopes, and cancellable
//! fetch execution.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};

use browser_core::TabId;
use browser_ui::WgpuHostProxy;
use web_engine::net::FetchCancellation;
use web_engine::{
    ContentBlocker, EngineError, EngineNavigationPolicy, HttpFetcher, PreparedDocument,
    PureRustWebEngine, SubresourceBudget,
};

pub(super) const DEFAULT_NAV_WORKER_COUNT: usize = 4;
pub(super) const MIN_NAV_WORKER_COUNT: usize = 2;
pub(super) const MAX_NAV_WORKER_COUNT: usize = 8;
pub(super) const DEFAULT_NAV_QUEUE_CAPACITY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackgroundNavigationKind {
    NavigateToUrl,
    NavigateBack,
    NavigateForward,
    ReloadPage,
    SelectTab,
}

impl BackgroundNavigationKind {
    pub(super) const fn action_kind(self) -> &'static str {
        match self {
            Self::SelectTab => "desktop.select_tab",
            Self::NavigateToUrl | Self::NavigateBack | Self::NavigateForward | Self::ReloadPage => {
                "desktop.browser_control"
            }
        }
    }
}

pub(super) struct BackgroundFetchRequest {
    pub(super) tab_id: TabId,
    pub(super) request_id: u64,
    pub(super) selection_generation: u64,
    pub(super) kind: BackgroundNavigationKind,
    pub(super) requested_url: String,
    pub(super) fetcher: Arc<dyn HttpFetcher>,
    pub(super) navigation_policy: EngineNavigationPolicy,
    pub(super) content_blocker: Option<Arc<dyn ContentBlocker>>,
    pub(super) subresource_budget: SubresourceBudget,
    pub(super) cancellation: FetchCancellation,
    pub(super) wakeup_proxy: Option<WgpuHostProxy>,
}

pub(super) enum BackgroundFetchOutcome {
    Completed(Box<PreparedDocument>),
    Cancelled,
    Failed(EngineError),
}

pub(super) struct BackgroundFetchResult {
    pub(super) tab_id: TabId,
    pub(super) request_id: u64,
    pub(super) selection_generation: u64,
    pub(super) kind: BackgroundNavigationKind,
    pub(super) requested_url: String,
    pub(super) outcome: BackgroundFetchOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BackgroundEnqueueError {
    QueueFull,
    NoWorkersAvailable,
    ShuttingDown,
}

impl fmt::Display for BackgroundEnqueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull => write!(
                f,
                "background navigation queue is saturated; please wait or select Reload"
            ),
            Self::NoWorkersAvailable => {
                write!(f, "background navigation worker pool is unavailable")
            }
            Self::ShuttingDown => write!(f, "background navigation coordinator is shutting down"),
        }
    }
}

struct NavigationQueueState {
    pending: VecDeque<BackgroundFetchRequest>,
    capacity: usize,
    closed: bool,
}

pub(super) struct SharedNavigationQueue {
    state: Mutex<NavigationQueueState>,
    cv: Condvar,
}

impl SharedNavigationQueue {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(NavigationQueueState {
                pending: VecDeque::with_capacity(capacity.max(1)),
                capacity: capacity.max(1),
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    pub(super) fn try_push(
        &self,
        req: BackgroundFetchRequest,
    ) -> Result<(), BackgroundEnqueueError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return Err(BackgroundEnqueueError::ShuttingDown);
        }
        if guard.pending.len() >= guard.capacity {
            guard
                .pending
                .retain(|queued| !queued.cancellation.is_cancelled());
        }
        if guard.pending.len() >= guard.capacity {
            return Err(BackgroundEnqueueError::QueueFull);
        }
        guard.pending.push_back(req);
        self.cv.notify_one();
        Ok(())
    }

    fn pop_next(&self) -> Option<BackgroundFetchRequest> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if guard.closed {
                return None;
            }
            if let Some(req) = guard.pending.pop_front() {
                return Some(req);
            }
            guard = self.cv.wait(guard).unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(super) fn close_and_drain(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.closed = true;
        let drained = guard.pending.len();
        for req in guard.pending.drain(..) {
            req.cancellation.cancel();
        }
        self.cv.notify_all();
        drained
    }

    #[cfg(test)]
    pub(super) fn pending_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .len()
    }
}

fn execute_background_fetch(
    req: BackgroundFetchRequest,
    result_tx: &mpsc::Sender<BackgroundFetchResult>,
) {
    let outcome = if req.cancellation.is_cancelled() {
        BackgroundFetchOutcome::Cancelled
    } else {
        match PureRustWebEngine::fetch_prepared_document_cancellable(
            req.fetcher.as_ref(),
            &req.navigation_policy,
            req.content_blocker.as_deref(),
            &req.requested_url,
            &req.cancellation,
            req.subresource_budget,
        ) {
            Ok(prepared) if !req.cancellation.is_cancelled() => {
                BackgroundFetchOutcome::Completed(Box::new(prepared))
            }
            Ok(_) => BackgroundFetchOutcome::Cancelled,
            Err(_) if req.cancellation.is_cancelled() => BackgroundFetchOutcome::Cancelled,
            Err(err) => BackgroundFetchOutcome::Failed(err),
        }
    };
    let _ = result_tx.send(BackgroundFetchResult {
        tab_id: req.tab_id,
        request_id: req.request_id,
        selection_generation: req.selection_generation,
        kind: req.kind,
        requested_url: req.requested_url,
        outcome,
    });
    if let Some(proxy) = req.wakeup_proxy {
        let _ = proxy.request_app_wakeup();
    }
}

pub(super) fn run_background_navigation_worker(
    queue: Arc<SharedNavigationQueue>,
    result_tx: mpsc::Sender<BackgroundFetchResult>,
) {
    while let Some(req) = queue.pop_next() {
        execute_background_fetch(req, &result_tx);
    }
}
