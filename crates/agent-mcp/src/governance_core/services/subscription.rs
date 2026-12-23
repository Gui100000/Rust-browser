use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use browser_core::TabId;

use crate::protocol::{SubscriptionEvent, SubscriptionFilter};

use super::super::MAX_SUBSCRIPTION_EVENTS;

/// Sequenced entry stored in the bounded subscription event ring buffer.
#[derive(Debug, Clone)]
pub(crate) struct SequencedSubscriptionEvent {
    pub seq: u64,
    pub event: SubscriptionEvent,
}

/// Bounded sequence-numbered subscription event log supporting non-destructive per-session
/// cursors so concurrent SSE clients never steal events from each other.
#[derive(Debug)]
pub(crate) struct SubscriptionEventLog {
    next_seq: u64,
    entries: VecDeque<SequencedSubscriptionEvent>,
    default_consumed: BTreeSet<u64>,
}

impl Default for SubscriptionEventLog {
    fn default() -> Self {
        Self {
            next_seq: 1,
            entries: VecDeque::new(),
            default_consumed: BTreeSet::new(),
        }
    }
}

impl SubscriptionEventLog {
    pub(super) fn enqueue(&mut self, event: SubscriptionEvent) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.entries.len() >= MAX_SUBSCRIPTION_EVENTS
            && let Some(evicted) = self.entries.pop_front()
        {
            self.default_consumed.remove(&evicted.seq);
        }
        self.entries
            .push_back(SequencedSubscriptionEvent { seq, event });
        seq
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.default_consumed.clear();
    }

    pub(super) fn clear_for_tab(&mut self, tab_id: TabId) {
        self.entries.retain(|entry| {
            let keep = entry.event.tab_id() != tab_id;
            if !keep {
                self.default_consumed.remove(&entry.seq);
            }
            keep
        });
    }

    pub(super) fn drain_default_with<F>(
        &mut self,
        filter: &SubscriptionFilter,
        mut can_emit_for_tab: F,
    ) -> Vec<SubscriptionEvent>
    where
        F: FnMut(TabId) -> bool,
    {
        let mut matched = Vec::new();
        for entry in &self.entries {
            if self.default_consumed.contains(&entry.seq) {
                continue;
            }
            if can_emit_for_tab(entry.event.tab_id()) && filter.matches(&entry.event) {
                self.default_consumed.insert(entry.seq);
                matched.push(entry.event.clone());
            }
        }
        matched
    }

    pub(super) fn read_since<F>(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
        mut can_emit_for_tab: F,
    ) -> Vec<SubscriptionEvent>
    where
        F: FnMut(TabId) -> bool,
    {
        let mut matched = Vec::new();
        let mut max_advanced = *cursor;
        let mut blocked_by_sleep = false;
        for entry in &self.entries {
            if entry.seq <= *cursor {
                continue;
            }
            if !can_emit_for_tab(entry.event.tab_id()) {
                blocked_by_sleep = true;
                continue;
            }
            if filter.matches(&entry.event) {
                matched.push(entry.event.clone());
            }
            if !blocked_by_sleep {
                max_advanced = entry.seq;
            }
        }
        *cursor = max_advanced;
        matched
    }
}

#[derive(Debug)]
struct NotifierState {
    generation: u64,
    next_waiter_id: u64,
    waiters: BTreeMap<u64, Waker>,
}

impl Default for NotifierState {
    fn default() -> Self {
        Self {
            generation: 0,
            next_waiter_id: 1,
            waiters: BTreeMap::new(),
        }
    }
}

/// Event-driven wakeup notifier for subscription event log updates, supporting both synchronous
/// (`Condvar`) and asynchronous (`Waker`) waiters with zero fixed-interval polling.
#[derive(Debug, Default)]
pub struct SubscriptionEventNotifier {
    state: Mutex<NotifierState>,
    condvar: Condvar,
}

impl SubscriptionEventNotifier {
    /// Creates a new [`SubscriptionEventNotifier`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current monotonic notification generation counter.
    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    /// Returns the number of currently registered pending async waiters for leak verification and
    /// observability.
    #[must_use]
    pub fn active_waiter_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiters
            .len()
    }

    /// Advances the notification generation and wakes all parked sync and async waiters.
    pub fn notify_all(&self) {
        let wakers: Vec<Waker> = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.generation = state.generation.wrapping_add(1);
            std::mem::take(&mut state.waiters).into_values().collect()
        };
        for waker in wakers {
            waker.wake();
        }
        self.condvar.notify_all();
    }

    /// Blocks the current thread until the generation advances beyond `since_generation` or
    /// `timeout` elapses, returning the observed generation.
    #[must_use]
    pub fn wait_sync_timeout(&self, since_generation: u64, timeout: Duration) -> u64 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.generation != since_generation {
            return guard.generation;
        }
        let (guard, _) = self
            .condvar
            .wait_timeout_while(guard, timeout, |st| st.generation == since_generation)
            .unwrap_or_else(PoisonError::into_inner);
        guard.generation
    }

    /// Returns a cancellation-safe future that parks until the generation advances beyond
    /// `since_generation`.
    #[must_use]
    pub fn wait_async(&self, since_generation: u64) -> SubscriptionEventWaitFuture<'_> {
        SubscriptionEventWaitFuture {
            notifier: self,
            since_generation,
            waiter_id: None,
        }
    }
}

/// Cancellation-safe future returned by [`SubscriptionEventNotifier::wait_async`].
///
/// Dropping this future before completion immediately removes its registered [`Waker`] slot
/// from the notifier, preventing stale waker leaks across cancelled `select!` waits.
pub struct SubscriptionEventWaitFuture<'a> {
    notifier: &'a SubscriptionEventNotifier,
    since_generation: u64,
    waiter_id: Option<u64>,
}

impl Future for SubscriptionEventWaitFuture<'_> {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this
            .notifier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.generation != this.since_generation {
            if let Some(id) = this.waiter_id.take() {
                state.waiters.remove(&id);
            }
            return Poll::Ready(state.generation);
        }
        let waker = cx.waker().clone();
        if let Some(id) = this.waiter_id {
            state.waiters.insert(id, waker);
        } else {
            let id = state.next_waiter_id;
            state.next_waiter_id = state.next_waiter_id.wrapping_add(1);
            state.waiters.insert(id, waker);
            this.waiter_id = Some(id);
        }
        Poll::Pending
    }
}

impl Drop for SubscriptionEventWaitFuture<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let mut state = self
                .notifier
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.waiters.remove(&id);
        }
    }
}
