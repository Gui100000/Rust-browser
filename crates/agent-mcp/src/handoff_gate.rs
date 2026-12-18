//! Runtime-agnostic, cancellation-safe, zero-polling [`HandoffWaitGate`] and [`BoxFuture`] alias.
//!
//! Provides a Pure-Rust `std::future::Future` suspension primitive backed solely by
//! `std::sync::Mutex` and `std::task::Waker` so per-tab Zero-Token Sleep (`WaitingForHuman`)
//! waiters park with zero polling loops and zero external async runtime dependencies.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// Boxed `Send` future alias keeping async protocol traits object-safe with zero external
/// runtime dependencies (matching `media-describer`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outcome emitted when a [`HandoffWaitFuture`] resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandoffGateEvent {
    /// Human handoff completed (or the gate was already open/active).
    Resumed,
    /// The tab associated with this gate was closed before handoff resumed.
    TabClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateState {
    Open,
    Suspended,
    Closed,
}

#[derive(Debug)]
struct GateInner {
    state: GateState,
    /// Monotonically incremented each time the gate wakes waiters on resume or close,
    /// preventing lost wakeups if the gate is re-suspended before a woken future is re-polled.
    epoch: u64,
    /// Monotonically increasing waiter slot key.
    next_waiter_id: u64,
    /// Active pending waiter slots keyed by waiter ID for O(log N) cancellation cleanup.
    waiters: BTreeMap<u64, Waker>,
}

/// Runtime-agnostic, cancellation-safe, zero-polling gate for per-tab `WaitingForHuman` pauses.
///
/// Internally wraps an `Arc<std::sync::Mutex<...>>` that is only ever locked around in-memory
/// state transitions and `Waker` slot registration—never across `.await` points and never while
/// invoking [`Waker::wake`].
///
/// # Examples
///
/// ```rust
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use agent_mcp::{HandoffGateEvent, HandoffWaitGate};
///
/// let gate = HandoffWaitGate::new();
/// gate.suspend();
///
/// let mut wait_fut = gate.wait_until_resumed();
/// let mut cx = Context::from_waker(Waker::noop());
/// assert_eq!(Pin::new(&mut wait_fut).poll(&mut cx), Poll::Pending);
/// assert_eq!(gate.active_waiter_count(), 1);
///
/// gate.notify_resumed();
/// assert_eq!(
///     Pin::new(&mut wait_fut).poll(&mut cx),
///     Poll::Ready(HandoffGateEvent::Resumed)
/// );
/// assert_eq!(gate.active_waiter_count(), 0);
/// ```
#[derive(Debug, Clone)]
pub struct HandoffWaitGate {
    inner: Arc<Mutex<GateInner>>,
    condvar: Arc<Condvar>,
}

impl Default for HandoffWaitGate {
    fn default() -> Self {
        Self::new()
    }
}

impl HandoffWaitGate {
    /// Creates a new [`HandoffWaitGate`] in the open/active state.
    #[must_use]
    pub fn new() -> Self {
        Self::with_state(GateState::Open)
    }

    /// Creates a new [`HandoffWaitGate`] initially suspended (`WaitingForHuman`).
    #[must_use]
    pub fn new_suspended() -> Self {
        Self::with_state(GateState::Suspended)
    }

    fn with_state(state: GateState) -> Self {
        Self {
            inner: Arc::new(Mutex::new(GateInner {
                state,
                epoch: 0,
                next_waiter_id: 1,
                waiters: BTreeMap::new(),
            })),
            condvar: Arc::new(Condvar::new()),
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, GateInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Transitions the gate into the suspended state (`WaitingForHuman` / Zero-Token Sleep).
    ///
    /// Has no effect if the gate has already been permanently closed via [`Self::notify_closed`].
    pub fn suspend(&self) {
        let mut inner = self.lock_inner();
        if inner.state != GateState::Closed {
            inner.state = GateState::Suspended;
        }
    }

    /// Transitions the gate back to the open/active state and wakes every registered waiter
    /// exactly once with [`HandoffGateEvent::Resumed`].
    ///
    /// Has no effect if the gate has already been permanently closed via [`Self::notify_closed`].
    pub fn notify_resumed(&self) {
        let wakers = {
            let mut inner = self.lock_inner();
            if inner.state == GateState::Closed {
                return;
            }
            if inner.state == GateState::Suspended {
                inner.epoch = inner.epoch.wrapping_add(1);
            }
            inner.state = GateState::Open;
            std::mem::take(&mut inner.waiters)
                .into_values()
                .collect::<Vec<_>>()
        };

        for waker in wakers {
            waker.wake();
        }
        self.condvar.notify_all();
    }

    /// Permanently closes the gate for a torn-down tab and wakes every registered waiter
    /// exactly once with [`HandoffGateEvent::TabClosed`].
    pub fn notify_closed(&self) {
        let wakers = {
            let mut inner = self.lock_inner();
            if inner.state != GateState::Closed {
                inner.state = GateState::Closed;
                inner.epoch = inner.epoch.wrapping_add(1);
            }
            std::mem::take(&mut inner.waiters)
                .into_values()
                .collect::<Vec<_>>()
        };

        for waker in wakers {
            waker.wake();
        }
        self.condvar.notify_all();
    }

    /// Returns `true` if the gate is currently suspended in `WaitingForHuman`.
    #[must_use]
    pub fn is_suspended(&self) -> bool {
        self.lock_inner().state == GateState::Suspended
    }

    /// Returns `true` if the gate has been permanently closed via [`Self::notify_closed`].
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock_inner().state == GateState::Closed
    }

    /// Returns the number of currently registered pending waiters for leak verification and
    /// observability.
    #[must_use]
    pub fn active_waiter_count(&self) -> usize {
        self.lock_inner().waiters.len()
    }

    /// Creates a cancellation-safe [`HandoffWaitFuture`] that resolves immediately with
    /// [`HandoffGateEvent::Resumed`] if the gate is open, resolves immediately with
    /// [`HandoffGateEvent::TabClosed`] if closed, or parks with zero polling until
    /// [`Self::notify_resumed`] or [`Self::notify_closed`] is called.
    #[must_use]
    pub fn wait_until_resumed(&self) -> HandoffWaitFuture {
        HandoffWaitFuture {
            inner: Arc::clone(&self.inner),
            waiter_id: None,
            suspended_epoch: None,
            resolved: None,
        }
    }

    /// Synchronously parks the calling thread on a [`Condvar`] until the gate resumes, closes,
    /// or `timeout` elapses — with zero polling loops and zero orchestrator locks held.
    ///
    /// Returns `Some(HandoffGateEvent::Resumed)` or `Some(HandoffGateEvent::TabClosed)` when the
    /// gate is no longer suspended, or `None` if `timeout` elapsed while still suspended.
    #[must_use]
    pub fn wait_until_resumed_sync_timeout(&self, timeout: Duration) -> Option<HandoffGateEvent> {
        let guard = self.lock_inner();
        match guard.state {
            GateState::Open => return Some(HandoffGateEvent::Resumed),
            GateState::Closed => return Some(HandoffGateEvent::TabClosed),
            GateState::Suspended => {}
        }
        let observed_epoch = guard.epoch;
        let (guard, _) = self
            .condvar
            .wait_timeout_while(guard, timeout, |st| {
                st.state == GateState::Suspended && st.epoch == observed_epoch
            })
            .unwrap_or_else(PoisonError::into_inner);
        match guard.state {
            GateState::Open => Some(HandoffGateEvent::Resumed),
            GateState::Closed => Some(HandoffGateEvent::TabClosed),
            GateState::Suspended if guard.epoch != observed_epoch => {
                Some(HandoffGateEvent::Resumed)
            }
            GateState::Suspended => None,
        }
    }
}

/// Cancellation-safe [`Future`] returned by [`HandoffWaitGate::wait_until_resumed`].
///
/// Dropping this future before completion immediately removes its registered [`Waker`] slot
/// from the gate, guaranteeing zero stale `Waker` leaks.
#[derive(Debug)]
pub struct HandoffWaitFuture {
    inner: Arc<Mutex<GateInner>>,
    waiter_id: Option<u64>,
    suspended_epoch: Option<u64>,
    resolved: Option<HandoffGateEvent>,
}

impl Future for HandoffWaitFuture {
    type Output = HandoffGateEvent;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(event) = this.resolved {
            return Poll::Ready(event);
        }

        let mut inner = this.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match inner.state {
            GateState::Closed => {
                if let Some(id) = this.waiter_id.take() {
                    inner.waiters.remove(&id);
                }
                this.resolved = Some(HandoffGateEvent::TabClosed);
                Poll::Ready(HandoffGateEvent::TabClosed)
            }
            GateState::Open => {
                if let Some(id) = this.waiter_id.take() {
                    inner.waiters.remove(&id);
                }
                this.resolved = Some(HandoffGateEvent::Resumed);
                Poll::Ready(HandoffGateEvent::Resumed)
            }
            GateState::Suspended => {
                if let Some(observed_epoch) = this.suspended_epoch {
                    if inner.epoch != observed_epoch {
                        if let Some(id) = this.waiter_id.take() {
                            inner.waiters.remove(&id);
                        }
                        this.resolved = Some(HandoffGateEvent::Resumed);
                        return Poll::Ready(HandoffGateEvent::Resumed);
                    }
                } else {
                    this.suspended_epoch = Some(inner.epoch);
                }

                let waker = cx.waker().clone();
                if let Some(id) = this.waiter_id {
                    inner.waiters.insert(id, waker);
                } else {
                    let id = inner.next_waiter_id;
                    inner.next_waiter_id = inner.next_waiter_id.wrapping_add(1);
                    inner.waiters.insert(id, waker);
                    this.waiter_id = Some(id);
                }
                Poll::Pending
            }
        }
    }
}

impl Drop for HandoffWaitFuture {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.waiters.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    struct CountingWake {
        wakes: AtomicUsize,
    }

    impl CountingWake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }
    }

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn open_gate_resolves_immediately_without_registering_waiter() {
        let gate = HandoffWaitGate::new();
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut fut = gate.wait_until_resumed();
        assert_eq!(
            Pin::new(&mut fut).poll(&mut cx),
            Poll::Ready(HandoffGateEvent::Resumed)
        );
        assert_eq!(gate.active_waiter_count(), 0);
        assert_eq!(counter.count(), 0);
    }

    #[test]
    fn suspended_gate_wakes_exactly_once_on_resume() {
        let gate = HandoffWaitGate::new_suspended();
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut fut = gate.wait_until_resumed();
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        assert_eq!(gate.active_waiter_count(), 1);
        assert_eq!(counter.count(), 0);

        // Re-polling while still suspended updates the waker in place without leaking slots.
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        assert_eq!(gate.active_waiter_count(), 1);
        assert_eq!(counter.count(), 0);

        gate.notify_resumed();
        assert_eq!(counter.count(), 1);
        assert_eq!(gate.active_waiter_count(), 0);

        // Calling notify_resumed again emits zero additional wakeups.
        gate.notify_resumed();
        assert_eq!(counter.count(), 1);

        assert_eq!(
            Pin::new(&mut fut).poll(&mut cx),
            Poll::Ready(HandoffGateEvent::Resumed)
        );
        assert_eq!(gate.active_waiter_count(), 0);
    }

    #[test]
    fn resuspending_after_notify_does_not_lose_prior_resume_event() {
        let gate = HandoffWaitGate::new_suspended();
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut fut = gate.wait_until_resumed();
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);

        gate.notify_resumed();
        assert_eq!(counter.count(), 1);

        // Gate is re-suspended before `fut` gets a chance to be polled again.
        gate.suspend();
        assert!(gate.is_suspended());

        // `fut` must still observe the resume event from its epoch.
        assert_eq!(
            Pin::new(&mut fut).poll(&mut cx),
            Poll::Ready(HandoffGateEvent::Resumed)
        );
        assert_eq!(gate.active_waiter_count(), 0);
    }

    #[test]
    fn closed_gate_wakes_waiters_with_tab_closed_and_stays_closed() {
        let gate = HandoffWaitGate::new_suspended();
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut fut = gate.wait_until_resumed();
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        assert_eq!(gate.active_waiter_count(), 1);

        gate.notify_closed();
        assert!(gate.is_closed());
        assert_eq!(counter.count(), 1);
        assert_eq!(gate.active_waiter_count(), 0);
        assert_eq!(
            Pin::new(&mut fut).poll(&mut cx),
            Poll::Ready(HandoffGateEvent::TabClosed)
        );

        // Subsequent suspend/notify_resumed calls cannot reopen a closed gate.
        gate.suspend();
        gate.notify_resumed();
        assert!(gate.is_closed());
        let mut late_fut = gate.wait_until_resumed();
        assert_eq!(
            Pin::new(&mut late_fut).poll(&mut cx),
            Poll::Ready(HandoffGateEvent::TabClosed)
        );
    }

    #[test]
    fn dropping_1000_pending_waiters_leaks_zero_waker_slots() {
        let gate = HandoffWaitGate::new_suspended();
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        {
            let mut futures = Vec::with_capacity(1_000);
            for _ in 0..1_000 {
                let mut fut = gate.wait_until_resumed();
                assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                futures.push(fut);
            }
            assert_eq!(gate.active_waiter_count(), 1_000);
        }

        assert_eq!(gate.active_waiter_count(), 0);
        assert_eq!(counter.count(), 0);
    }
}
