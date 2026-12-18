//! Off-main-thread desktop navigation worker pool, cooperative cancellation, and split-phase
//! desktop control/viewport link dispatchers for [`BrowserApp`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread;

use browser_core::{CoreError, ExecutionMode, TabId, TabManager, TabState, redact_sensitive_text};
use browser_ui::{BrowserControlCommand, HeadlessUiShell, WgpuHostProxy};
use web_engine::net::FetchCancellation;
use web_engine::{
    ContentBlocker, EngineError, EngineNavigationPolicy, FetchedPageMetadata,
    FetchedSubresourceBundle, HttpFetcher, PureRustWebEngine, SubresourceBudget,
};

use crate::BrowserApp;
use crate::accessibility_bridge::ViewportActivationOutcome;
use crate::browsing::normalize_omnibox_url;
use crate::desktop_host::{
    record_desktop_core_error, record_redacted_desktop_error, send_active_page_frame,
    sync_shell_from_app,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackgroundNavigationKind {
    NavigateToUrl,
    NavigateBack,
    NavigateForward,
    ReloadPage,
    SelectTab,
}

impl BackgroundNavigationKind {
    const fn action_kind(self) -> &'static str {
        match self {
            Self::SelectTab => "desktop.select_tab",
            Self::NavigateToUrl | Self::NavigateBack | Self::NavigateForward | Self::ReloadPage => {
                "desktop.browser_control"
            }
        }
    }
}

struct BackgroundFetchRequest {
    tab_id: TabId,
    request_id: u64,
    selection_generation: u64,
    kind: BackgroundNavigationKind,
    requested_url: String,
    fetcher: Arc<dyn HttpFetcher>,
    navigation_policy: EngineNavigationPolicy,
    content_blocker: Option<Arc<dyn ContentBlocker>>,
    subresource_budget: SubresourceBudget,
    cancellation: FetchCancellation,
    wakeup_proxy: Option<WgpuHostProxy>,
}

struct CompletedBackgroundFetch {
    html: String,
    metadata: FetchedPageMetadata,
    subresources: FetchedSubresourceBundle,
}

enum BackgroundFetchOutcome {
    Completed(Box<CompletedBackgroundFetch>),
    Cancelled,
    Failed(EngineError),
}

struct BackgroundFetchResult {
    tab_id: TabId,
    request_id: u64,
    selection_generation: u64,
    kind: BackgroundNavigationKind,
    requested_url: String,
    outcome: BackgroundFetchOutcome,
}

struct ActiveTabRequest {
    request_id: u64,
    selection_generation: u64,
    kind: BackgroundNavigationKind,
    cancellation: FetchCancellation,
}

fn execute_background_fetch(
    req: BackgroundFetchRequest,
    result_tx: &mpsc::Sender<BackgroundFetchResult>,
) {
    let outcome = if req.cancellation.is_cancelled() {
        BackgroundFetchOutcome::Cancelled
    } else {
        match PureRustWebEngine::fetch_remote_document_with_subresources_cancellable(
            req.fetcher.as_ref(),
            &req.navigation_policy,
            req.content_blocker.as_deref(),
            &req.requested_url,
            &req.cancellation,
            req.subresource_budget,
        ) {
            Ok((html, metadata, subresources)) if !req.cancellation.is_cancelled() => {
                BackgroundFetchOutcome::Completed(Box::new(CompletedBackgroundFetch {
                    html,
                    metadata,
                    subresources,
                }))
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

const DEFAULT_NAV_WORKER_COUNT: usize = 4;
const MIN_NAV_WORKER_COUNT: usize = 2;
const MAX_NAV_WORKER_COUNT: usize = 8;
const DEFAULT_NAV_QUEUE_CAPACITY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackgroundEnqueueError {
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

struct SharedNavigationQueue {
    state: Mutex<NavigationQueueState>,
    cv: Condvar,
}

impl SharedNavigationQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(NavigationQueueState {
                pending: VecDeque::with_capacity(capacity.max(1)),
                capacity: capacity.max(1),
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn try_push(&self, req: BackgroundFetchRequest) -> Result<(), BackgroundEnqueueError> {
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

    fn close_and_drain(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.closed = true;
        let drained = guard.pending.len();
        for req in guard.pending.drain(..) {
            req.cancellation.cancel();
        }
        self.cv.notify_all();
        drained
    }
}

fn run_background_navigation_worker(
    queue: Arc<SharedNavigationQueue>,
    result_tx: mpsc::Sender<BackgroundFetchResult>,
) {
    while let Some(req) = queue.pop_next() {
        execute_background_fetch(req, &result_tx);
    }
}

/// Offloads desktop HTTP/HTTPS navigations onto a fixed bounded `std::thread` worker pool with
/// per-tab monotonic request IDs, cooperative [`FetchCancellation`], and [`WgpuHostProxy`]
/// wakeups.
pub struct BackgroundNavigationCoordinator {
    queue: Arc<SharedNavigationQueue>,
    result_rx: mpsc::Receiver<BackgroundFetchResult>,
    workers: Vec<thread::JoinHandle<()>>,
    next_request_id: u64,
    selection_generation: u64,
    in_flight: BTreeMap<TabId, ActiveTabRequest>,
}

impl Default for BackgroundNavigationCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl BackgroundNavigationCoordinator {
    /// Creates a new [`BackgroundNavigationCoordinator`] with the default bounded `std::thread`
    /// worker pool (4 workers, clamped to `2..=8`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_pool_config(DEFAULT_NAV_WORKER_COUNT, DEFAULT_NAV_QUEUE_CAPACITY)
    }

    /// Creates a new [`BackgroundNavigationCoordinator`] with a custom worker count (clamped to
    /// `2..=8`) and bounded pending queue capacity (clamped to `>= 1`).
    #[must_use]
    pub fn with_pool_config(worker_count: usize, queue_capacity: usize) -> Self {
        let clamped_workers = worker_count.clamp(MIN_NAV_WORKER_COUNT, MAX_NAV_WORKER_COUNT);
        let queue = Arc::new(SharedNavigationQueue::new(queue_capacity));
        let (result_tx, result_rx) = mpsc::channel();
        let mut workers = Vec::with_capacity(clamped_workers);
        for idx in 0..clamped_workers {
            let worker_queue = Arc::clone(&queue);
            let worker_tx = result_tx.clone();
            match thread::Builder::new()
                .name(format!("rust-browser-nav-worker-{idx}"))
                .spawn(move || run_background_navigation_worker(worker_queue, worker_tx))
            {
                Ok(handle) => workers.push(handle),
                Err(err) => {
                    eprintln!(
                        "Rust-browser background navigation worker-{idx} spawn failed: {err}"
                    );
                }
            }
        }
        Self {
            queue,
            result_rx,
            workers,
            next_request_id: 1,
            selection_generation: 0,
            in_flight: BTreeMap::new(),
        }
    }

    /// Returns the number of live worker threads owned by this coordinator.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Cancels any active background navigation for `tab_id`, returning `true` if a request was
    /// in flight.
    pub fn cancel_tab(&mut self, tab_id: TabId) -> bool {
        if let Some(active) = self.in_flight.remove(&tab_id) {
            active.cancellation.cancel();
            true
        } else {
            false
        }
    }

    /// Cancels all active background navigations across every tab and returns the number cancelled.
    pub fn cancel_all(&mut self) -> usize {
        let active = std::mem::take(&mut self.in_flight);
        let count = active.len();
        for (_, req) in active {
            req.cancellation.cancel();
        }
        count
    }

    /// Returns `true` when `tab_id` currently has an active background navigation in flight.
    #[must_use]
    pub fn has_in_flight(&self, tab_id: TabId) -> bool {
        self.in_flight.contains_key(&tab_id)
    }

    /// Returns `true` when any tab currently has an active background navigation in flight.
    #[must_use]
    pub fn has_any_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
    }

    fn cancel_all_returning_tabs(&mut self) -> Vec<TabId> {
        let active = std::mem::take(&mut self.in_flight);
        let mut cancelled = Vec::with_capacity(active.len());
        for (tab_id, req) in active {
            req.cancellation.cancel();
            cancelled.push(tab_id);
        }
        cancelled
    }

    fn advance_selection_generation(&mut self) -> u64 {
        self.selection_generation = self.selection_generation.wrapping_add(1);
        self.selection_generation
    }

    pub(crate) fn has_pending_select_tab(&self) -> bool {
        self.in_flight
            .values()
            .any(|req| req.kind == BackgroundNavigationKind::SelectTab)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue(
        &mut self,
        tab_id: TabId,
        kind: BackgroundNavigationKind,
        requested_url: String,
        fetcher: Arc<dyn HttpFetcher>,
        navigation_policy: EngineNavigationPolicy,
        content_blocker: Option<Arc<dyn ContentBlocker>>,
        subresource_budget: SubresourceBudget,
        wakeup_proxy: Option<WgpuHostProxy>,
    ) -> Result<Vec<TabId>, BackgroundEnqueueError> {
        if self.workers.is_empty() {
            return Err(BackgroundEnqueueError::NoWorkersAvailable);
        }
        let next_selection_generation = if kind == BackgroundNavigationKind::SelectTab {
            self.selection_generation.wrapping_add(1)
        } else {
            self.selection_generation
        };
        let request_id = self.next_request_id;
        let cancellation = FetchCancellation::new();
        let req = BackgroundFetchRequest {
            tab_id,
            request_id,
            selection_generation: next_selection_generation,
            kind,
            requested_url,
            fetcher,
            navigation_policy,
            content_blocker,
            subresource_budget,
            cancellation: cancellation.clone(),
            wakeup_proxy,
        };
        self.queue.try_push(req)?;
        let cancelled_tabs = self.cancel_all_returning_tabs();
        self.next_request_id = self.next_request_id.wrapping_add(1);
        self.selection_generation = next_selection_generation;
        self.in_flight.insert(
            tab_id,
            ActiveTabRequest {
                request_id,
                selection_generation: next_selection_generation,
                kind,
                cancellation,
            },
        );
        Ok(cancelled_tabs)
    }

    /// Drains all completed background navigation results on the main thread, discarding stale
    /// request IDs, committing HTML into [`PureRustWebEngine`], refreshing viewport accessibility
    /// and RGBA8 frames via [`crate::desktop_host::send_active_page_frame`], and recording
    /// redacted errors.
    ///
    /// Returns the number of non-stale results applied.
    pub fn drain_results(
        &mut self,
        app: &mut BrowserApp,
        live_shell: &mut HeadlessUiShell,
        host_proxy: Option<&WgpuHostProxy>,
    ) -> usize {
        let mut applied = 0usize;
        let mut needs_shell_sync = false;
        let mut needs_viewport_frame_refresh = false;
        let mut errors: Vec<String> = Vec::new();

        while let Ok(result) = self.result_rx.try_recv() {
            let is_current = self.in_flight.get(&result.tab_id).is_some_and(|active| {
                active.request_id == result.request_id
                    && active.selection_generation == result.selection_generation
            });
            if !is_current {
                if !self.in_flight.contains_key(&result.tab_id)
                    && app
                        .tabs()
                        .get_tab(result.tab_id)
                        .is_some_and(|tab| tab.state == TabState::Loading)
                {
                    app.clear_tab_loading(result.tab_id);
                    needs_shell_sync = true;
                }
                continue;
            }
            let _ = self.in_flight.remove(&result.tab_id);
            if app.tabs().get_tab(result.tab_id).is_none() {
                continue;
            }

            let generation_matches = result.selection_generation == self.selection_generation;
            let active_tab_matches = result.kind == BackgroundNavigationKind::SelectTab
                || app.tabs().active_tab().map(|tab| tab.id) == Some(result.tab_id);
            if !generation_matches || !active_tab_matches {
                app.clear_tab_loading(result.tab_id);
                needs_shell_sync = true;
                continue;
            }

            applied += 1;
            match result.outcome {
                BackgroundFetchOutcome::Cancelled => {
                    app.clear_tab_loading(result.tab_id);
                }
                BackgroundFetchOutcome::Failed(engine_err) => {
                    let is_active_tab =
                        app.tabs().active_tab().map(|tab| tab.id) == Some(result.tab_id);
                    let core_err = app.apply_background_navigation_error(
                        result.tab_id,
                        &result.requested_url,
                        &engine_err,
                    );
                    if is_active_tab && matches!(core_err, CoreError::NavigationFailed(_)) {
                        needs_viewport_frame_refresh = true;
                    }
                    errors.push(record_desktop_core_error(
                        app,
                        result.kind.action_kind(),
                        &core_err,
                    ));
                }
                BackgroundFetchOutcome::Completed(completed) => {
                    let CompletedBackgroundFetch {
                        html,
                        metadata,
                        subresources,
                    } = *completed;
                    match app.commit_background_page(
                        result.tab_id,
                        &result.requested_url,
                        &html,
                        metadata,
                        subresources,
                    ) {
                        Ok(final_url) => {
                            let finish_res = match result.kind {
                                BackgroundNavigationKind::NavigateToUrl => {
                                    app.finish_background_navigate_to_url(result.tab_id, &final_url)
                                }
                                BackgroundNavigationKind::NavigateBack => app
                                    .finish_background_go_back(
                                        result.tab_id,
                                        &result.requested_url,
                                        &final_url,
                                    ),
                                BackgroundNavigationKind::NavigateForward => app
                                    .finish_background_go_forward(
                                        result.tab_id,
                                        &result.requested_url,
                                        &final_url,
                                    ),
                                BackgroundNavigationKind::ReloadPage => {
                                    app.finish_background_reload(result.tab_id, &final_url);
                                    Ok(())
                                }
                                BackgroundNavigationKind::SelectTab => app
                                    .finish_background_select_tab(
                                        result.tab_id,
                                        &result.requested_url,
                                        &final_url,
                                    ),
                            };
                            if let Err(err) = finish_res {
                                errors.push(record_desktop_core_error(
                                    app,
                                    result.kind.action_kind(),
                                    &err,
                                ));
                            } else {
                                needs_viewport_frame_refresh = true;
                            }
                        }
                        Err(err) => {
                            let is_active_tab =
                                app.tabs().active_tab().map(|tab| tab.id) == Some(result.tab_id);
                            if is_active_tab && matches!(err, CoreError::NavigationFailed(_)) {
                                needs_viewport_frame_refresh = true;
                            }
                            errors.push(record_desktop_core_error(
                                app,
                                result.kind.action_kind(),
                                &err,
                            ));
                        }
                    }
                }
            }
        }

        if applied > 0
            && let Some(proxy) = host_proxy
            && needs_viewport_frame_refresh
            && app.status_summary().execution_mode == ExecutionMode::Gui
            && let Err(err) = send_active_page_frame(app, proxy)
        {
            errors.push(record_redacted_desktop_error(
                app,
                "desktop.viewport_frame",
                &err.to_string(),
            ));
        }
        if applied > 0 || needs_shell_sync {
            sync_shell_from_app(app, live_shell);
            if self.has_pending_select_tab() {
                let mut nav = live_shell.navigation_state();
                nav.is_loading = true;
                live_shell.set_navigation_state(nav);
            }
            if let Some(last_error) = errors.last() {
                live_shell.announce_polite_status(last_error.clone());
            }
        }

        applied
    }
}

impl Drop for BackgroundNavigationCoordinator {
    fn drop(&mut self) {
        let _ = self.cancel_all();
        let _ = self.queue.close_and_drain();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

pub(crate) fn cancel_all_in_flight_tabs(
    app: &mut BrowserApp,
    coordinator: &mut BackgroundNavigationCoordinator,
) {
    for cancelled_id in coordinator.cancel_all_returning_tabs() {
        app.clear_tab_loading(cancelled_id);
    }
}

/// Attempts to offload a validated remote HTTP/HTTPS navigation onto `coordinator`.
///
/// Returns `Ok(true)` if the navigation was queued asynchronously, `Ok(false)` if it should run
/// synchronously (e.g., `about:blank`, `file://`, or no `HttpFetcher` attached), or `Err(err)` if
/// policy/adblock pre-checks rejected the target URL.
pub(crate) fn try_dispatch_background_navigation(
    app: &mut BrowserApp,
    coordinator: &mut BackgroundNavigationCoordinator,
    tab_id: TabId,
    kind: BackgroundNavigationKind,
    url: &str,
    host_proxy: Option<&WgpuHostProxy>,
) -> Result<bool, CoreError> {
    if !app.can_offload_network_url(url) {
        if kind != BackgroundNavigationKind::SelectTab {
            cancel_all_in_flight_tabs(app, coordinator);
        }
        return Ok(false);
    }
    let validated_url = app
        .web_engine()
        .check_remote_document_url(url)
        .map_err(|err| {
            let redacted = redact_sensitive_text(&err.to_string());
            if err.is_policy_block() {
                CoreError::NavigationBlocked(redacted)
            } else {
                CoreError::NavigationFailed(redacted)
            }
        })?;
    let Some(fetcher) = app.http_fetcher() else {
        return Ok(false);
    };
    let navigation_policy = app.web_engine().navigation_policy().clone();
    let content_blocker = app.web_engine().active_content_blocker();
    let subresource_budget = app.web_engine().subresource_budget();
    match coordinator.enqueue(
        tab_id,
        kind,
        validated_url,
        fetcher,
        navigation_policy,
        content_blocker,
        subresource_budget,
        host_proxy.cloned(),
    ) {
        Ok(cancelled_tabs) => {
            for cancelled_id in cancelled_tabs {
                if cancelled_id != tab_id {
                    app.clear_tab_loading(cancelled_id);
                }
            }
            app.begin_tab_loading(tab_id);
            Ok(true)
        }
        Err(err) => Err(CoreError::NavigationFailed(err.to_string())),
    }
}

fn sync_tabs_and_record_nav_error(
    app: &mut BrowserApp,
    action_kind: &str,
    err: &CoreError,
    errors: &mut Vec<String>,
) {
    let tabs = app.tabs().list_tabs();
    app.ui_mut().sync_tabs(&tabs);
    app.sync_active_tab_navigation_state();
    errors.push(record_desktop_core_error(app, action_kind, err));
}

pub(crate) fn handle_desktop_browser_control_with_coordinator(
    app: &mut BrowserApp,
    command: BrowserControlCommand,
    host_proxy: Option<&WgpuHostProxy>,
    coordinator: &mut BackgroundNavigationCoordinator,
    needs_viewport_frame_refresh: &mut bool,
    errors: &mut Vec<String>,
) -> bool {
    match command {
        BrowserControlCommand::NavigateToUrl { url } => {
            let normalized = normalize_omnibox_url(&url);
            let validated = match app.config().navigation.validate_url(&normalized) {
                Ok(v) => v.into_inner(),
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    return true;
                }
            };
            let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                return false;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::NavigateToUrl,
                &validated,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::NavigateBack => {
            let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                return false;
            };
            let Some(snapshot) = app.tabs().tab_history_snapshot(active_id) else {
                return false;
            };
            if !snapshot.can_go_back || snapshot.current_index == 0 {
                return true;
            }
            let Some(target_url) = snapshot
                .entries
                .get(snapshot.current_index - 1)
                .map(|entry| entry.url.clone())
            else {
                return true;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::NavigateBack,
                &target_url,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::NavigateForward => {
            let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                return false;
            };
            let Some(snapshot) = app.tabs().tab_history_snapshot(active_id) else {
                return false;
            };
            if !snapshot.can_go_forward {
                return true;
            }
            let Some(target_url) = snapshot
                .entries
                .get(snapshot.current_index + 1)
                .map(|entry| entry.url.clone())
            else {
                return true;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::NavigateForward,
                &target_url,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::ReloadPage => {
            let Some((active_id, url)) =
                app.tabs().active_tab().map(|tab| (tab.id, tab.url.clone()))
            else {
                return true;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::ReloadPage,
                &url,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::StopLoading => {
            let _ = coordinator.cancel_all();
            app.clear_all_tabs_loading();
            if let Err(err) = app.stop_loading_active_tab() {
                errors.push(record_desktop_core_error(
                    app,
                    "desktop.browser_control",
                    &err,
                ));
            }
            true
        }
        BrowserControlCommand::NewTab => {
            cancel_all_in_flight_tabs(app, coordinator);
            coordinator.advance_selection_generation();
            false
        }
        BrowserControlCommand::CloseTab(raw_id) => {
            let target_id = TabId(raw_id);
            let closing_active = app.tabs().active_tab().map(|tab| tab.id) == Some(target_id);
            if closing_active {
                cancel_all_in_flight_tabs(app, coordinator);
            } else if coordinator.cancel_tab(target_id) {
                app.clear_tab_loading(target_id);
            }
            match app.close_tab_deferring_network_sync(target_id) {
                Ok(Some((fallback_id, fallback_url))) => {
                    coordinator.advance_selection_generation();
                    match try_dispatch_background_navigation(
                        app,
                        coordinator,
                        fallback_id,
                        BackgroundNavigationKind::SelectTab,
                        &fallback_url,
                        host_proxy,
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            app.sync_closed_tab_fallback_locally(fallback_id, &fallback_url);
                            *needs_viewport_frame_refresh = true;
                        }
                        Err(err) => {
                            sync_tabs_and_record_nav_error(
                                app,
                                "desktop.browser_control",
                                &err,
                                errors,
                            );
                        }
                    }
                }
                Ok(None) => {
                    if closing_active {
                        coordinator.advance_selection_generation();
                        *needs_viewport_frame_refresh = true;
                    }
                }
                Err(err) => {
                    errors.push(record_desktop_core_error(
                        app,
                        "desktop.browser_control",
                        &err,
                    ));
                }
            }
            true
        }
        _ => false,
    }
}

pub(crate) fn dispatch_select_tab(
    app: &mut BrowserApp,
    tab_id: TabId,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    errors: &mut Vec<String>,
) -> bool {
    let mut pending_sync_coord = None;
    if let Some(coord) = nav_coordinator {
        let Some(url) = app.tabs().get_tab(tab_id).map(|tab| tab.url.clone()) else {
            errors.push(record_desktop_core_error(
                app,
                "desktop.select_tab",
                &CoreError::TabNotFound(tab_id),
            ));
            return false;
        };
        match try_dispatch_background_navigation(
            app,
            coord,
            tab_id,
            BackgroundNavigationKind::SelectTab,
            &url,
            host_proxy,
        ) {
            Ok(true) => return false,
            Ok(false) => {
                pending_sync_coord = Some(coord);
            }
            Err(err) => {
                sync_tabs_and_record_nav_error(app, "desktop.select_tab", &err, errors);
                return false;
            }
        }
    }
    if let Err(err) = app.activate_tab(tab_id) {
        let should_repaint = matches!(err, CoreError::NavigationFailed(_));
        if should_repaint && let Some(coord) = pending_sync_coord {
            cancel_all_in_flight_tabs(app, coord);
            coord.advance_selection_generation();
        }
        errors.push(record_desktop_core_error(app, "desktop.select_tab", &err));
        should_repaint
    } else {
        if let Some(coord) = pending_sync_coord {
            cancel_all_in_flight_tabs(app, coord);
            coord.advance_selection_generation();
        }
        true
    }
}

/// Dispatches the result of a split-phase viewport node activation or accessibility action on the
/// desktop GUI thread, offloading validated `http://`/`https://` link targets onto `coordinator`
/// while keeping local DOM updates and `about:` links synchronous.
pub(crate) fn dispatch_viewport_activation_with_coordinator(
    app: &mut BrowserApp,
    outcome: ViewportActivationOutcome,
    host_proxy: Option<&WgpuHostProxy>,
    coordinator: &mut BackgroundNavigationCoordinator,
    errors: &mut Vec<String>,
) -> bool {
    match outcome {
        ViewportActivationOutcome::NoOp => false,
        ViewportActivationOutcome::LocalUpdate => true,
        ViewportActivationOutcome::PendingLinkNavigation { url } => {
            let validated = match app.config().navigation.validate_url(&url) {
                Ok(v) => v.into_inner(),
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.viewport_link", &err, errors);
                    return false;
                }
            };
            if let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) {
                match try_dispatch_background_navigation(
                    app,
                    coordinator,
                    active_id,
                    BackgroundNavigationKind::NavigateToUrl,
                    &validated,
                    host_proxy,
                ) {
                    Ok(true) => return false,
                    Ok(false) => {}
                    Err(err) => {
                        sync_tabs_and_record_nav_error(app, "desktop.viewport_link", &err, errors);
                        return false;
                    }
                }
            }
            match app.navigate_active_tab(&validated) {
                Ok(_) => {
                    app.sync_viewport_accessibility();
                    true
                }
                Err(err) => {
                    let should_repaint = matches!(err, CoreError::NavigationFailed(_));
                    sync_tabs_and_record_nav_error(app, "desktop.viewport_link", &err, errors);
                    should_repaint
                }
            }
        }
    }
}

#[cfg(test)]
impl SharedNavigationQueue {
    fn pending_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .len()
    }
}

#[cfg(test)]
impl BackgroundNavigationCoordinator {
    pub(crate) fn with_zero_workers_for_test(queue_capacity: usize) -> Self {
        let (_result_tx, result_rx) = mpsc::channel();
        Self {
            queue: Arc::new(SharedNavigationQueue::new(queue_capacity)),
            result_rx,
            workers: Vec::new(),
            next_request_id: 1,
            selection_generation: 0,
            in_flight: BTreeMap::new(),
        }
    }

    pub(crate) fn queued_len(&self) -> usize {
        self.queue.pending_len()
    }
}
