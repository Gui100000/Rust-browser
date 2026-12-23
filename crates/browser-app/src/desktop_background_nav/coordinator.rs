//! Bounded desktop navigation coordinator managing worker threads, monotonic per-tab request IDs,
//! cooperative cancellation, and main-thread result commits.

use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::thread;

use browser_core::{CoreError, ExecutionMode, TabId, TabManager, TabState};
use browser_ui::{HeadlessUiShell, WgpuHostProxy};
#[cfg(doc)]
use web_engine::PureRustWebEngine;
use web_engine::net::FetchCancellation;
use web_engine::{ContentBlocker, EngineNavigationPolicy, HttpFetcher, SubresourceBudget};

use crate::BrowserApp;
use crate::desktop_host::{
    record_desktop_core_error, record_redacted_desktop_error, send_active_page_frame,
    sync_shell_from_app,
};

use super::worker_pool::{
    BackgroundEnqueueError, BackgroundFetchOutcome, BackgroundFetchRequest, BackgroundFetchResult,
    BackgroundNavigationKind, DEFAULT_NAV_QUEUE_CAPACITY, DEFAULT_NAV_WORKER_COUNT,
    MAX_NAV_WORKER_COUNT, MIN_NAV_WORKER_COUNT, SharedNavigationQueue,
    run_background_navigation_worker,
};

struct ActiveTabRequest {
    request_id: u64,
    selection_generation: u64,
    kind: BackgroundNavigationKind,
    cancellation: FetchCancellation,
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

    pub(super) fn cancel_all_returning_tabs(&mut self) -> Vec<TabId> {
        let active = std::mem::take(&mut self.in_flight);
        let mut cancelled = Vec::with_capacity(active.len());
        for (tab_id, req) in active {
            req.cancellation.cancel();
            cancelled.push(tab_id);
        }
        cancelled
    }

    pub(super) fn advance_selection_generation(&mut self) -> u64 {
        self.selection_generation = self.selection_generation.wrapping_add(1);
        self.selection_generation
    }

    pub(crate) fn has_pending_select_tab(&self) -> bool {
        self.in_flight
            .values()
            .any(|req| req.kind == BackgroundNavigationKind::SelectTab)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn enqueue(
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
                BackgroundFetchOutcome::Completed(prepared) => {
                    match app.commit_background_page(
                        result.tab_id,
                        &result.requested_url,
                        *prepared,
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
                live_shell.announce_error_status(last_error.clone());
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
