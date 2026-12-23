//! Bounded Pure-Rust background group-commit writer for [`super::RedbAuditSink`].
//!
//! Coalesces routine `Allowed` (and non-critical `Error`) audit records into batched
//! `redb::WriteTransaction` commits (`Durability::Immediate`) while enforcing synchronous
//! flush barriers for security-critical events, reads/exports/clears, fallible `try_record`
//! calls, and `Drop` shutdown.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use redb::{Database, ReadableTableMetadata};

use crate::audit::{AUDIT_RECORD_SCHEMA_VERSION, AuditEventKind, AuditOutcome, AuditRecord};
use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_AUDIT_ROWS;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;
use crate::persistence::audit_store::{
    AUDIT_META_TABLE, AUDIT_RECORDS_TABLE, NEXT_SEQUENCE_KEY, build_truncated_fallback_record,
};

/// Maximum number of queued audit records committed in a single `redb::WriteTransaction`.
pub(super) const MAX_BATCH_SIZE: usize = 64;

/// Maximum number of pending audit records staged in memory before callers apply backpressure.
pub(super) const MAX_QUEUE_CAPACITY: usize = 512;

/// Coalescing window before the background writer flushes a partial routine batch.
pub(super) const FLUSH_INTERVAL: Duration = Duration::from_millis(15);

/// Returns `true` when `record` represents a security-critical compliance event that must
/// be durably flushed to `redb` before [`crate::AuditSink::record`] returns.
#[must_use]
pub(super) fn is_security_critical(record: &AuditRecord) -> bool {
    matches!(
        record.outcome,
        AuditOutcome::Denied { .. } | AuditOutcome::HumanApprovalRequired | AuditOutcome::Approved
    ) || matches!(
        record.event,
        AuditEventKind::HookBlock
            | AuditEventKind::CircuitBreakerTrip
            | AuditEventKind::EmergencyStop
            | AuditEventKind::HandoffTriggered
            | AuditEventKind::HandoffResolved
            | AuditEventKind::SensitiveAction
            | AuditEventKind::DataErased
    )
}

struct QueuedAuditRecord {
    ticket: u64,
    sequence: u64,
    encoded_json: String,
}

struct QueueState {
    queue: VecDeque<QueuedAuditRecord>,
    next_sequence: u64,
    next_ticket: u64,
    enqueued_ticket: u64,
    committed_ticket: u64,
    flush_target_ticket: u64,
    flushing: bool,
    exclusive_op: bool,
    shutdown: bool,
}

struct BatcherShared {
    state: Mutex<QueueState>,
    work_cv: Condvar,
    not_full_cv: Condvar,
    flushed_cv: Condvar,
    db: Arc<Mutex<Database>>,
    dropped_record_count: Arc<AtomicU64>,
    committed_batches: AtomicU64,
}

struct ExclusiveOpGuard<'a> {
    shared: &'a BatcherShared,
    next_sequence: Option<u64>,
}

impl Drop for ExclusiveOpGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(updated) = self.next_sequence {
            state.next_sequence = updated;
        }
        state.exclusive_op = false;
        self.shared.not_full_cv.notify_all();
        self.shared.work_cv.notify_one();
    }
}

/// Bounded background group-commit writer owned by [`super::RedbAuditSink`].
pub(super) struct AuditBatcher {
    shared: Arc<BatcherShared>,
    worker: Option<JoinHandle<()>>,
}

impl AuditBatcher {
    /// Spawns the dedicated Pure-Rust background flusher thread seeded with `initial_next_sequence`.
    pub(super) fn spawn(
        db: Arc<Mutex<Database>>,
        initial_next_sequence: u64,
        dropped_record_count: Arc<AtomicU64>,
    ) -> Result<Self, CoreError> {
        let shared = Arc::new(BatcherShared {
            state: Mutex::new(QueueState {
                queue: VecDeque::with_capacity(MAX_BATCH_SIZE),
                next_sequence: initial_next_sequence,
                next_ticket: 1,
                enqueued_ticket: 0,
                committed_ticket: 0,
                flush_target_ticket: 0,
                flushing: false,
                exclusive_op: false,
                shutdown: false,
            }),
            work_cv: Condvar::new(),
            not_full_cv: Condvar::new(),
            flushed_cv: Condvar::new(),
            db,
            dropped_record_count,
            committed_batches: AtomicU64::new(0),
        });

        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("redb-audit-writer".to_owned())
            .spawn(move || run_worker_loop(&worker_shared))
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to spawn redb audit writer thread: {err}"))
            })?;

        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    /// Stages a pre-redacted [`AuditRecord`] for batched commit, applying bounded backpressure
    /// and enforcing a synchronous flush barrier when `critical` is `true`.
    pub(super) fn enqueue(&self, mut redacted: AuditRecord, critical: bool) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        while (state.queue.len() >= MAX_QUEUE_CAPACITY || state.exclusive_op) && !state.shutdown {
            if state.queue.len() >= MAX_QUEUE_CAPACITY {
                state.flush_target_ticket = state.flush_target_ticket.max(state.enqueued_ticket);
                self.shared.work_cv.notify_one();
            }
            state = self
                .shared
                .not_full_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }

        if state.shutdown {
            return;
        }

        let seq = state.next_sequence;
        let Some(encoded_json) = encode_with_fallback(&mut redacted, seq) else {
            self.shared
                .dropped_record_count
                .fetch_add(1, Ordering::Relaxed);
            return;
        };

        let ticket = state.next_ticket;
        state.next_ticket = ticket.saturating_add(1);
        state.next_sequence = seq.saturating_add(1);
        state.enqueued_ticket = ticket;

        state.queue.push_back(QueuedAuditRecord {
            ticket,
            sequence: seq,
            encoded_json,
        });

        if critical {
            state.flush_target_ticket = state.flush_target_ticket.max(ticket);
            self.shared.work_cv.notify_one();
            while state.committed_ticket < ticket && !state.shutdown {
                state = self
                    .shared
                    .flushed_cv
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        } else {
            self.shared.work_cv.notify_one();
        }
    }

    /// Blocks until every audit record enqueued prior to this call has been durably committed.
    pub(super) fn flush(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let target = state.enqueued_ticket;
        if state.committed_ticket >= target {
            return;
        }
        state.flush_target_ticket = state.flush_target_ticket.max(target);
        self.shared.work_cv.notify_one();
        while state.committed_ticket < target && !state.shutdown {
            state = self
                .shared
                .flushed_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Flushes all pending queued records, pauses new enqueueing, and executes `op` with
    /// exclusive access to the underlying `redb::Database` and synchronized `next_sequence`.
    pub(super) fn with_exclusive_db<T>(&self, op: impl FnOnce(&Database, &mut u64) -> T) -> T {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        while state.exclusive_op && !state.shutdown {
            state = self
                .shared
                .not_full_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }

        state.exclusive_op = true;
        let mut guard = ExclusiveOpGuard {
            shared: &self.shared,
            next_sequence: None,
        };

        while (!state.queue.is_empty() || state.flushing) && !state.shutdown {
            state.flush_target_ticket = state.flush_target_ticket.max(state.enqueued_ticket);
            self.shared.work_cv.notify_one();
            state = self
                .shared
                .flushed_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }

        let mut next_seq = state.next_sequence;
        drop(state);

        let result = {
            let db = self
                .shared
                .db
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            op(&db, &mut next_seq)
        };

        guard.next_sequence = Some(next_seq);
        drop(guard);
        result
    }

    /// Signals shutdown, drains all remaining queued records in a final durable transaction,
    /// and joins the background writer thread cleanly.
    pub(super) fn shutdown(&mut self) {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.shutdown = true;
            state.flush_target_ticket = state.flush_target_ticket.max(state.enqueued_ticket);
            self.shared.work_cv.notify_one();
            self.shared.not_full_cv.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }

    #[cfg(test)]
    pub(super) fn committed_batch_count(&self) -> u64 {
        self.shared.committed_batches.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn pending_count(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .len()
    }
}

impl Drop for AuditBatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn encode_with_fallback(redacted: &mut AuditRecord, seq: u64) -> Option<String> {
    redacted.schema_version = AUDIT_RECORD_SCHEMA_VERSION;
    redacted.sequence = seq;
    match serde_json::to_string(redacted) {
        Ok(encoded) if encoded.len() <= MAX_PERSISTED_JSON_BYTES => Some(encoded),
        Ok(_) => {
            let mut fallback = build_truncated_fallback_record(redacted);
            fallback.schema_version = AUDIT_RECORD_SCHEMA_VERSION;
            fallback.sequence = seq;
            match serde_json::to_string(&fallback) {
                Ok(encoded) if encoded.len() <= MAX_PERSISTED_JSON_BYTES => Some(encoded),
                _ => None,
            }
        }
        Err(_) => None,
    }
}

fn run_worker_loop(shared: &BatcherShared) {
    let mut batch: Vec<QueuedAuditRecord> = Vec::with_capacity(MAX_BATCH_SIZE);

    loop {
        batch.clear();
        {
            let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            while state.queue.is_empty() && !state.shutdown {
                state = shared
                    .work_cv
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }

            if state.queue.is_empty() && state.shutdown {
                shared.flushed_cv.notify_all();
                break;
            }

            // Coalesce routine records up to MAX_BATCH_SIZE or FLUSH_INTERVAL unless a flush
            // barrier, exclusive operation, or shutdown requires immediate commit.
            let is_urgent = |s: &QueueState| {
                s.queue.len() >= MAX_BATCH_SIZE
                    || s.flush_target_ticket > s.committed_ticket
                    || s.shutdown
                    || s.exclusive_op
            };

            if !is_urgent(&state) {
                let deadline = Instant::now() + FLUSH_INTERVAL;
                while !is_urgent(&state) {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let (next_state, timeout_res) = shared
                        .work_cv
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(PoisonError::into_inner);
                    state = next_state;
                    if timeout_res.timed_out() {
                        break;
                    }
                }
            }

            let drain_count = state.queue.len().min(MAX_BATCH_SIZE);
            for _ in 0..drain_count {
                if let Some(item) = state.queue.pop_front() {
                    batch.push(item);
                }
            }

            if batch.is_empty() {
                continue;
            }

            state.flushing = true;
            shared.not_full_cv.notify_all();
        }

        let last_ticket = batch.last().map_or(0, |item| item.ticket);
        if commit_batch(&shared.db, &batch).is_ok() {
            shared.committed_batches.fetch_add(1, Ordering::Relaxed);
        } else {
            shared
                .dropped_record_count
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
        }

        {
            let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if last_ticket > state.committed_ticket {
                state.committed_ticket = last_ticket;
            }
            state.flushing = false;
            shared.flushed_cv.notify_all();
        }
    }
}

fn commit_batch(db: &Mutex<Database>, batch: &[QueuedAuditRecord]) -> Result<(), CoreError> {
    let Some(last_item) = batch.last() else {
        return Ok(());
    };

    let db = db.lock().unwrap_or_else(PoisonError::into_inner);
    let write_txn = db.begin_write().map_err(|err| {
        CoreError::ConfigError(format!("failed to begin audit batch write: {err}"))
    })?;
    {
        let mut records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open audit records table: {err}"))
        })?;

        for item in batch {
            records_table
                .insert(item.sequence, item.encoded_json.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to insert audit record: {err}"))
                })?;
        }

        // Enforce bounded FIFO ring buffer once per committed batch transaction.
        let max_rows_u64 = u64::try_from(MAX_PERSISTED_AUDIT_ROWS).unwrap_or(u64::MAX);
        let mut row_count = records_table.len().map_err(|err| {
            CoreError::ConfigError(format!("failed to count audit records: {err}"))
        })?;
        while row_count > max_rows_u64 {
            let popped = records_table.pop_first().map_err(|err| {
                CoreError::ConfigError(format!("failed to evict oldest audit record: {err}"))
            })?;
            if popped.is_none() {
                break;
            }
            row_count = row_count.saturating_sub(1);
        }

        let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open audit meta table: {err}"))
        })?;
        meta_table
            .insert(NEXT_SEQUENCE_KEY, last_item.sequence.saturating_add(1))
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to increment audit sequence: {err}"))
            })?;
    }

    write_txn
        .commit()
        .map_err(|err| CoreError::ConfigError(format!("failed to commit audit batch: {err}")))
}
