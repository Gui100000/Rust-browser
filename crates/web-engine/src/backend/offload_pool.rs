//! Bounded `std`-only blocking offload worker pool and unpoisoned mutex helpers for
//! [`super::SyncToAsyncEngine`] and [`super::AsyncMockWebEngine`].

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::task::{Context, Poll, Waker};
use std::thread;

/// Acquires a [`Mutex`] guard, recovering cleanly from poisoned locks without panicking.
pub(super) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Attempts a non-blocking [`Mutex`] lock, recovering from poison and returning `None` on contention.
pub(super) fn try_lock_unpoisoned<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Pluggable executor hook for offloading blocking engine operations (network HTTP fetches,
/// local file reads, or JavaScript worker waits) off an async executor thread.
pub trait BlockingSpawner: Send + Sync {
    /// Schedules `job` to execute on a blocking worker thread.
    fn spawn_blocking(&self, job: Box<dyn FnOnce() + Send + 'static>);
}

type BlockingJob = Box<dyn FnOnce() + Send + 'static>;

struct PoolState {
    queue: VecDeque<BlockingJob>,
    idle_workers: usize,
    active_workers: usize,
    closed: bool,
}

struct PoolInner {
    state: Mutex<PoolState>,
    condvar: Condvar,
    max_workers: usize,
}

impl PoolInner {
    fn worker_loop(inner: Arc<Self>) {
        loop {
            let job = {
                let mut guard = lock_unpoisoned(&inner.state);
                loop {
                    if let Some(job) = guard.queue.pop_front() {
                        break Some(job);
                    }
                    if guard.closed {
                        guard.active_workers = guard.active_workers.saturating_sub(1);
                        break None;
                    }
                    guard.idle_workers = guard.idle_workers.saturating_add(1);
                    guard = inner
                        .condvar
                        .wait(guard)
                        .unwrap_or_else(PoisonError::into_inner);
                    guard.idle_workers = guard.idle_workers.saturating_sub(1);
                }
            };

            let Some(job) = job else {
                break;
            };
            let _ = catch_unwind(AssertUnwindSafe(job));
        }
    }
}

/// Bounded, `std`-only worker thread pool that offloads blocking operations off async executor
/// threads and notifies waiting futures via [`Waker`].
///
/// Worker threads are spawned lazily up to `max_workers` and shut down cleanly when the pool is
/// dropped.
pub struct BlockingOffloadPool {
    inner: Arc<PoolInner>,
}

impl fmt::Debug for BlockingOffloadPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock_unpoisoned(&self.inner.state);
        f.debug_struct("BlockingOffloadPool")
            .field("max_workers", &self.inner.max_workers)
            .field("active_workers", &state.active_workers)
            .field("queued_jobs", &state.queue.len())
            .finish()
    }
}

impl BlockingOffloadPool {
    /// Creates a new [`BlockingOffloadPool`] bounded to at most `max_workers` (clamped to `>= 1`)
    /// lazily spawned OS worker threads.
    #[must_use]
    pub fn new(max_workers: usize) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                state: Mutex::new(PoolState {
                    queue: VecDeque::new(),
                    idle_workers: 0,
                    active_workers: 0,
                    closed: false,
                }),
                condvar: Condvar::new(),
                max_workers: max_workers.max(1),
            }),
        }
    }

    /// Creates a [`BlockingOffloadPool`] sized for the host's available parallelism (clamped to
    /// `2..=16`, defaulting to `4` if unavailable).
    #[must_use]
    pub fn with_default_concurrency() -> Self {
        let workers = thread::available_parallelism()
            .map(|n| n.get().clamp(2, 16))
            .unwrap_or(4);
        Self::new(workers)
    }

    /// Returns the configured upper bound on concurrent worker threads.
    #[must_use]
    pub fn max_workers(&self) -> usize {
        self.inner.max_workers
    }
}

impl Default for BlockingOffloadPool {
    fn default() -> Self {
        Self::with_default_concurrency()
    }
}

impl Drop for BlockingOffloadPool {
    fn drop(&mut self) {
        let mut guard = lock_unpoisoned(&self.inner.state);
        guard.closed = true;
        self.inner.condvar.notify_all();
    }
}

impl BlockingSpawner for BlockingOffloadPool {
    fn spawn_blocking(&self, job: BlockingJob) {
        let mut should_spawn = false;
        {
            let mut guard = lock_unpoisoned(&self.inner.state);
            guard.queue.push_back(job);
            if guard.idle_workers > 0 {
                self.inner.condvar.notify_one();
                return;
            }
            if guard.active_workers < self.inner.max_workers {
                guard.active_workers = guard.active_workers.saturating_add(1);
                should_spawn = true;
            }
        }

        if should_spawn {
            let inner = Arc::clone(&self.inner);
            let spawned = thread::Builder::new()
                .name("web-engine-offload".to_owned())
                .spawn(move || PoolInner::worker_loop(inner));
            if spawned.is_err() {
                let fallback_job = {
                    let mut guard = lock_unpoisoned(&self.inner.state);
                    guard.active_workers = guard.active_workers.saturating_sub(1);
                    if guard.active_workers == 0 {
                        guard.queue.pop_front()
                    } else {
                        None
                    }
                };
                if let Some(inline_job) = fallback_job {
                    let _ = catch_unwind(AssertUnwindSafe(inline_job));
                }
            }
        }
    }
}

/// Returns the shared process-wide bounded [`BlockingOffloadPool`] used by default by
/// [`super::SyncToAsyncEngine`].
#[must_use]
pub fn default_blocking_pool() -> Arc<BlockingOffloadPool> {
    static DEFAULT_POOL: OnceLock<Arc<BlockingOffloadPool>> = OnceLock::new();
    Arc::clone(
        DEFAULT_POOL.get_or_init(|| Arc::new(BlockingOffloadPool::with_default_concurrency())),
    )
}

struct OffloadState<T> {
    result: Option<T>,
    waker: Option<Waker>,
}

type OffloadWork<T> = Box<dyn FnOnce() -> T + Send + 'static>;
type PendingOffload<T> = (Arc<dyn BlockingSpawner>, OffloadWork<T>);

pub(super) struct OffloadFuture<T: Send + 'static> {
    state: Arc<Mutex<OffloadState<T>>>,
    pending_job: Option<PendingOffload<T>>,
}

impl<T: Send + 'static> OffloadFuture<T> {
    pub(super) fn new(
        spawner: Arc<dyn BlockingSpawner>,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(OffloadState {
                result: None,
                waker: None,
            })),
            pending_job: Some((spawner, Box::new(job))),
        }
    }
}

impl<T: Send + 'static> Future for OffloadFuture<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        {
            let mut guard = lock_unpoisoned(&self.state);
            if let Some(output) = guard.result.take() {
                return Poll::Ready(output);
            }
            guard.waker = Some(cx.waker().clone());
        }

        if let Some((spawner, job)) = self.pending_job.take() {
            let state = Arc::clone(&self.state);
            spawner.spawn_blocking(Box::new(move || {
                let output = job();
                let waker = {
                    let mut guard = lock_unpoisoned(&state);
                    guard.result = Some(output);
                    guard.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }));
        }

        Poll::Pending
    }
}
