//! Synchronous [`AuditSink`] trait and bounded FIFO [`InMemoryAuditSink`] ring buffer.

use std::collections::VecDeque;
use std::sync::Mutex;

use super::record::AuditRecord;
use crate::error::CoreError;

/// Default maximum number of records retained by [`InMemoryAuditSink`].
pub const DEFAULT_AUDIT_SINK_CAPACITY: usize = 1024;

/// Synchronous compliance audit sink interface decoupled from pausable agent hooks.
pub trait AuditSink: Send + Sync {
    /// Appends an [`AuditRecord`] to the sink.
    fn record(&self, record: AuditRecord);

    /// Returns a point-in-time snapshot of retained [`AuditRecord`] entries in sequence order.
    fn snapshot(&self) -> Vec<AuditRecord>;
}

#[derive(Debug)]
struct InMemoryAuditState {
    records: VecDeque<AuditRecord>,
    max_records: usize,
    next_sequence: u64,
}

/// Thread-safe, bounded ring-buffer [`AuditSink`] suitable for all Desktop and Mobile targets.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
///     TrustLevel,
/// };
///
/// let sink = InMemoryAuditSink::with_capacity(2);
/// sink.record(AuditRecord::new(
///     ActorIdentity::Human,
///     TrustLevel::UserDirect,
///     AuditEventKind::Navigation,
///     AuditOutcome::Allowed,
///     "navigated to example.org",
/// ));
///
/// assert_eq!(sink.len(), 1);
/// let jsonl = sink.export_jsonl().expect("JSONL export succeeds");
/// assert!(jsonl.contains("\"event\":\"navigation\""));
/// ```
#[derive(Debug)]
pub struct InMemoryAuditSink {
    state: Mutex<InMemoryAuditState>,
}

impl Default for InMemoryAuditSink {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAuditSink {
    /// Creates a new [`InMemoryAuditSink`] with [`DEFAULT_AUDIT_SINK_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_AUDIT_SINK_CAPACITY)
    }

    /// Creates a new [`InMemoryAuditSink`] bounded to at most `max_records` entries.
    ///
    /// When full, inserting a new record evicts the oldest entry (FIFO ring buffer).
    #[must_use]
    pub fn with_capacity(max_records: usize) -> Self {
        Self {
            state: Mutex::new(InMemoryAuditState {
                records: VecDeque::with_capacity(max_records.min(DEFAULT_AUDIT_SINK_CAPACITY)),
                max_records,
                next_sequence: 1,
            }),
        }
    }

    /// Returns the maximum number of records this ring buffer retains.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_records
    }

    /// Returns the number of records currently retained in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .records
            .len()
    }

    /// Returns `true` when no audit records are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all retained records without resetting the monotonic sequence counter.
    pub fn clear(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.records.clear();
    }

    /// Exports all retained records as newline-delimited JSON (JSONL).
    ///
    /// # Errors
    /// Returns [`CoreError`] if serialization fails (infallible for valid in-memory records).
    pub fn export_jsonl(&self) -> Result<String, CoreError> {
        let records = self.snapshot();
        let lines: Vec<String> = records.iter().map(AuditRecord::to_json_line).collect();
        Ok(lines.join("\n"))
    }
}

impl AuditSink for InMemoryAuditSink {
    fn record(&self, mut record: AuditRecord) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if record.sequence == 0 {
            record.sequence = guard.next_sequence;
            guard.next_sequence = guard.next_sequence.saturating_add(1);
        } else {
            guard.next_sequence = guard.next_sequence.max(record.sequence.saturating_add(1));
        }

        if guard.max_records == 0 {
            return;
        }

        let safe_record = record.redacted();
        if guard.records.len() == guard.max_records {
            guard.records.pop_front();
        }
        guard.records.push_back(safe_record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.records.iter().cloned().collect()
    }
}
