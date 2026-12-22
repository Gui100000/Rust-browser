//! Strictly single-slot latest-wins off-thread scroll rasterization worker, pooled RGBA frame
//! presentation helpers, and scroll-delta coalescing for [`crate::desktop_host`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use browser_core::ViewportSize;
use browser_ui::{FrameSurfaceUpdate, UiHost, UiHostError, UiShell, WgpuEguiUiHost, WgpuHostProxy};
use web_engine::{CpuSoftwareRenderer, LayoutViewport, SemanticGraph, WebEngineBackend};

use crate::BrowserApp;

static NEXT_VIEWPORT_FRAME_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Allocates a strictly monotonically increasing desktop viewport frame sequence number.
pub(crate) fn next_viewport_frame_sequence() -> u64 {
    NEXT_VIEWPORT_FRAME_SEQUENCE.fetch_add(1, Ordering::Relaxed)
}

/// Rasterizes the active page in [`BrowserApp::web_engine`] into the caller-supplied `rgba_buffer`
/// (reusing its allocation across steady-size frames) and presents it directly onto `host` via
/// [`UiHost::present_frame`].
///
/// # Errors
/// Returns [`UiHostError`] if `host` is detached or shut down.
pub fn present_active_page_frame_with_buffer(
    app: &BrowserApp,
    host: &mut WgpuEguiUiHost,
    rgba_buffer: &mut Vec<u8>,
) -> Result<(), UiHostError> {
    let seq = next_viewport_frame_sequence();
    #[cfg(all(
        feature = "gpu-vello",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    if matches!(
        crate::desktop_host_gpu::try_present_active_page_gpu(app, host, seq),
        Ok(true)
    ) {
        return Ok(());
    }
    let viewport = app.ui().layout().viewport;
    let (width, height) = app
        .web_engine()
        .render_viewport_rgba_into(false, rgba_buffer);
    let update =
        FrameSurfaceUpdate::cpu_rgba(viewport, width, height, rgba_buffer, Vec::new(), Some(seq));
    host.present_frame(&update)
}

/// Rasterizes the active page in [`BrowserApp::web_engine`] to tightly packed RGBA8 pixels and
/// presents it directly onto `host` via [`UiHost::present_frame`].
///
/// # Errors
/// Returns [`UiHostError`] if `host` is detached or shut down.
pub fn present_active_page_frame(
    app: &BrowserApp,
    host: &mut WgpuEguiUiHost,
) -> Result<(), UiHostError> {
    let mut rgba_buffer = Vec::new();
    present_active_page_frame_with_buffer(app, host, &mut rgba_buffer)
}

/// Rasterizes the active page in [`BrowserApp::web_engine`] to tightly packed RGBA8 pixels and
/// forwards it through `proxy` so the main-thread desktop event loop uploads it via
/// [`UiHost::present_frame`].
///
/// # Errors
/// Returns [`UiHostError`] if `proxy` has shut down or payload sizing fails.
pub fn send_active_page_frame(app: &BrowserApp, proxy: &WgpuHostProxy) -> Result<(), UiHostError> {
    send_active_page_frame_returning_sequence(app, proxy).map(|_| ())
}

pub(crate) fn send_active_page_frame_returning_sequence(
    app: &BrowserApp,
    proxy: &WgpuHostProxy,
) -> Result<u64, UiHostError> {
    let viewport = app.ui().layout().viewport;
    let seq = next_viewport_frame_sequence();
    #[cfg(all(
        feature = "gpu-vello",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    {
        let engine = app.web_engine();
        let layout_viewport = engine.viewport_metrics();
        let (scroll_x, scroll_y) = engine.scroll_offset();
        let viewport_zoom = engine.viewport_zoom();
        let graph = engine
            .semantic_graph_ref()
            .cloned()
            .unwrap_or_else(|| engine.extract_semantic_graph());
        let payload = crate::desktop_host_gpu::build_gpu_viewport_frame_payload(
            viewport,
            layout_viewport,
            graph,
            scroll_x,
            scroll_y,
            viewport_zoom,
            seq,
        );
        proxy.present_gpu_viewport_frame(payload)?;
        Ok(seq)
    }
    #[cfg(not(all(
        feature = "gpu-vello",
        not(any(target_os = "android", target_os = "ios"))
    )))]
    {
        let (width, height, rgba) = app.web_engine().render_viewport_rgba(false);
        proxy.present_cpu_rgba_frame(viewport, width, height, rgba, Some(seq))?;
        Ok(seq)
    }
}

/// Sends a synchronous viewport frame through `proxy` and supersedes any older pending/in-flight
/// job on `scroll_worker`, logging a plain-language diagnostic on failure.
pub(crate) fn send_sync_viewport_frame_or_log(
    app: &BrowserApp,
    proxy: &WgpuHostProxy,
    scroll_worker: Option<&ScrollRasterWorker>,
    label: &str,
) {
    match send_active_page_frame_returning_sequence(app, proxy) {
        Ok(seq) => {
            if let Some(worker) = scroll_worker {
                worker.record_sync_frame_sequence(seq);
            }
        }
        Err(err) => {
            eprintln!("Rust-browser {label} viewport frame skipped: {err}");
        }
    }
}

/// Dispatches either a synchronous viewport frame refresh (superseding older scroll jobs) or an
/// off-thread single-slot latest-wins scroll raster job when in GUI mode.
pub(crate) fn dispatch_viewport_frame_refresh(
    app: &mut BrowserApp,
    proxy: &WgpuHostProxy,
    needs_sync_refresh: bool,
    needs_scroll_raster: bool,
    scroll_worker: Option<&mut ScrollRasterWorker>,
    errors: &mut Vec<String>,
) {
    if app.status_summary().execution_mode != browser_core::ExecutionMode::Gui {
        return;
    }
    if needs_sync_refresh {
        match send_active_page_frame_returning_sequence(app, proxy) {
            Ok(seq) => {
                if let Some(worker) = scroll_worker {
                    worker.record_sync_frame_sequence(seq);
                }
            }
            Err(err) => {
                errors.push(crate::desktop_host_sync::record_redacted_desktop_error(
                    app,
                    "desktop.viewport_frame",
                    &err.to_string(),
                ));
            }
        }
    } else if needs_scroll_raster {
        let result = if let Some(worker) = scroll_worker {
            worker.submit_active_page(app, proxy).map(|_| ())
        } else {
            send_active_page_frame(app, proxy)
        };
        if let Err(err) = result {
            errors.push(crate::desktop_host_sync::record_redacted_desktop_error(
                app,
                "desktop.viewport_frame",
                &err.to_string(),
            ));
        }
    }
}

/// Applies a coalesced `(delta_x, delta_y)` wheel/trackpad scroll delta to `app.web_engine()`,
/// updating projected viewport accessibility at most once when the clamped scroll offset changed.
pub(crate) fn apply_coalesced_scroll(app: &mut BrowserApp, delta_x: f32, delta_y: f32) -> bool {
    let before = app.web_engine().scroll_offset();
    let after = app
        .orchestrator_mut()
        .engine_mut()
        .scroll_by(-delta_x, -delta_y);
    if after != before {
        app.sync_viewport_accessibility();
        true
    } else {
        false
    }
}

/// Diagnostic counters exposed by [`ScrollRasterWorker::stats`] for verifying single-slot
/// latest-wins coalescing and stale-frame dropping.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScrollRasterStats {
    /// Total scroll raster jobs submitted to the worker.
    pub submitted: u64,
    /// Queued jobs replaced in the single slot before rasterization began.
    pub superseded: u64,
    /// Jobs rasterized and forwarded to [`WgpuHostProxy::present_cpu_rgba_frame`].
    pub completed: u64,
    /// Jobs dropped after rasterization because a newer frame sequence superseded them.
    pub dropped_stale: u64,
}

struct ScrollRasterJob {
    viewport: ViewportSize,
    layout_viewport: LayoutViewport,
    graph: SemanticGraph,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
    proxy: WgpuHostProxy,
    frame_sequence: u64,
}

struct RasterSlotState {
    latest: Option<ScrollRasterJob>,
    in_flight: bool,
    closed: bool,
    stats: ScrollRasterStats,
}

struct SharedRasterSlot {
    state: Mutex<RasterSlotState>,
    work_cv: Condvar,
    idle_cv: Condvar,
    latest_sequence: AtomicU64,
}

impl SharedRasterSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(RasterSlotState {
                latest: None,
                in_flight: false,
                closed: false,
                stats: ScrollRasterStats::default(),
            }),
            work_cv: Condvar::new(),
            idle_cv: Condvar::new(),
            latest_sequence: AtomicU64::new(0),
        }
    }

    fn bump_latest_sequence(&self, seq: u64) {
        self.latest_sequence.fetch_max(seq, Ordering::AcqRel);
    }

    fn submit(&self, job: ScrollRasterJob) {
        self.bump_latest_sequence(job.frame_sequence);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return;
        }
        guard.stats.submitted = guard.stats.submitted.saturating_add(1);
        if guard.latest.replace(job).is_some() {
            guard.stats.superseded = guard.stats.superseded.saturating_add(1);
        }
        self.work_cv.notify_one();
    }

    fn record_sync_frame_sequence(&self, seq: u64) {
        self.bump_latest_sequence(seq);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard
            .latest
            .as_ref()
            .is_some_and(|pending| pending.frame_sequence < seq)
        {
            guard.latest = None;
            guard.stats.superseded = guard.stats.superseded.saturating_add(1);
        }
    }

    fn run_worker_loop(self: Arc<Self>) {
        let renderer = CpuSoftwareRenderer::new();
        let mut rgba_pool: Vec<u8> = Vec::new();

        loop {
            let job = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if let Some(next_job) = guard.latest.take() {
                        guard.in_flight = true;
                        break Some(next_job);
                    }
                    if guard.closed {
                        break None;
                    }
                    guard = self
                        .work_cv
                        .wait(guard)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };

            let Some(job) = job else {
                break;
            };

            let latest_before = self.latest_sequence.load(Ordering::Acquire);
            let mut presented = false;
            let mut dropped_stale = false;

            if job.frame_sequence < latest_before {
                dropped_stale = true;
            } else {
                #[cfg(all(
                    feature = "gpu-vello",
                    not(any(target_os = "android", target_os = "ios"))
                ))]
                {
                    let _ = (&renderer, &mut rgba_pool);
                    let payload = crate::desktop_host_gpu::build_gpu_viewport_frame_payload(
                        job.viewport,
                        job.layout_viewport,
                        job.graph,
                        job.scroll_x,
                        job.scroll_y,
                        job.viewport_zoom,
                        job.frame_sequence,
                    );
                    let latest_after = self.latest_sequence.load(Ordering::Acquire);
                    if job.frame_sequence < latest_after {
                        dropped_stale = true;
                    } else if job.proxy.present_gpu_viewport_frame(payload).is_ok() {
                        presented = true;
                    }
                }
                #[cfg(not(all(
                    feature = "gpu-vello",
                    not(any(target_os = "android", target_os = "ios"))
                )))]
                {
                    let (width, height, _) = renderer.rasterize_rgba_into_with_scroll(
                        &job.graph,
                        None,
                        job.layout_viewport,
                        job.scroll_x,
                        job.scroll_y,
                        job.viewport_zoom,
                        &mut rgba_pool,
                    );
                    let latest_after = self.latest_sequence.load(Ordering::Acquire);
                    if job.frame_sequence < latest_after {
                        dropped_stale = true;
                    } else {
                        let frame_bytes = rgba_pool.clone();
                        if job
                            .proxy
                            .present_cpu_rgba_frame(
                                job.viewport,
                                width,
                                height,
                                frame_bytes,
                                Some(job.frame_sequence),
                            )
                            .is_ok()
                        {
                            presented = true;
                        }
                    }
                }
            }

            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_flight = false;
            if presented {
                guard.stats.completed = guard.stats.completed.saturating_add(1);
            } else if dropped_stale {
                guard.stats.dropped_stale = guard.stats.dropped_stale.saturating_add(1);
            }
            if guard.latest.is_none() {
                self.idle_cv.notify_all();
            }
        }
    }
}

/// Strictly single-slot latest-wins off-thread scroll rasterizer for the desktop GUI host.
///
/// Coalesces rapid scroll requests without unbounded queueing or thread spawning, reuses an
/// internal RGBA8 pixel buffer across renders, and drops stale frames whenever a newer scroll or
/// synchronous viewport frame sequence supersedes them.
pub struct ScrollRasterWorker {
    slot: Arc<SharedRasterSlot>,
    worker: Option<JoinHandle<()>>,
}

impl Default for ScrollRasterWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl ScrollRasterWorker {
    /// Creates a new [`ScrollRasterWorker`] without eagerly spawning an OS thread until the first
    /// scroll rasterization request arrives.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slot: Arc::new(SharedRasterSlot::new()),
            worker: None,
        }
    }

    fn ensure_worker_started(&mut self) -> bool {
        if self.worker.is_some() {
            return true;
        }
        let slot = Arc::clone(&self.slot);
        match thread::Builder::new()
            .name("rust-browser-scroll-raster".to_owned())
            .spawn(move || slot.run_worker_loop())
        {
            Ok(handle) => {
                self.worker = Some(handle);
                true
            }
            Err(_) => false,
        }
    }

    /// Snapshots the active page's semantic graph, scroll offset, zoom, and viewport metrics, then
    /// submits a single-slot latest-wins rasterization job off the `winit` UI thread.
    ///
    /// Returns the monotonically allocated frame sequence number on success, or falls back to
    /// synchronous presentation if thread spawning fails.
    pub fn submit_active_page(
        &mut self,
        app: &BrowserApp,
        proxy: &WgpuHostProxy,
    ) -> Result<u64, UiHostError> {
        if !self.ensure_worker_started() {
            let seq = send_active_page_frame_returning_sequence(app, proxy)?;
            self.record_sync_frame_sequence(seq);
            return Ok(seq);
        }

        let engine = app.web_engine();
        let viewport = app.ui().layout().viewport;
        let layout_viewport = engine.viewport_metrics();
        let (scroll_x, scroll_y) = engine.scroll_offset();
        let viewport_zoom = engine.viewport_zoom();
        let graph = engine
            .semantic_graph_ref()
            .cloned()
            .unwrap_or_else(|| engine.extract_semantic_graph());
        let frame_sequence = next_viewport_frame_sequence();

        self.slot.submit(ScrollRasterJob {
            viewport,
            layout_viewport,
            graph,
            scroll_x,
            scroll_y,
            viewport_zoom,
            proxy: proxy.clone(),
            frame_sequence,
        });
        Ok(frame_sequence)
    }

    /// Records a synchronous viewport frame sequence so any older queued or in-flight scroll job
    /// is superseded and dropped instead of flickering stale pixels over the newer frame.
    pub fn record_sync_frame_sequence(&self, seq: u64) {
        self.slot.record_sync_frame_sequence(seq);
    }

    /// Returns a snapshot of worker submission, superseding, completion, and stale-drop counters.
    #[must_use]
    pub fn stats(&self) -> ScrollRasterStats {
        let guard = self
            .slot
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.stats
    }

    /// Blocks until the single slot is empty and any in-flight rasterization finishes.
    #[cfg(test)]
    pub(crate) fn flush_for_test(&self) {
        let mut guard = self
            .slot
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while guard.latest.is_some() || guard.in_flight {
            guard = self
                .slot
                .idle_cv
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl Drop for ScrollRasterWorker {
    fn drop(&mut self) {
        {
            let mut guard = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.closed = true;
            guard.latest = None;
            self.slot.work_cv.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}
