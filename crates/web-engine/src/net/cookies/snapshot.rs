//! Bounded, redacted snapshot and restoration support for [`CookieJar`].

use std::fmt;
use std::sync::PoisonError;

use serde::{Deserialize, Serialize};

use super::partition::{CookiePartitionKey, StoredCookie, normalize_partition_id};
use super::{CookieBucketKey, CookieJar, JarEntry};

/// Single cookie entry captured inside a [`CookieJarSnapshot`].
///
/// [`fmt::Debug`] redacts cookie values and partition identifiers via [`StoredCookie`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieJarSnapshotEntry {
    /// Partition key scoping this cookie entry.
    pub partition: CookiePartitionKey,
    /// Registrable domain bucket key.
    pub registrable_domain: String,
    /// Stored cookie record (value redacted in [`fmt::Debug`]).
    pub cookie: StoredCookie,
}

impl fmt::Debug for CookieJarSnapshotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieJarSnapshotEntry")
            .field("partition", &self.partition)
            .field("registrable_domain", &self.registrable_domain)
            .field("cookie", &self.cookie)
            .finish()
    }
}

/// Bounded, serializable snapshot of a [`CookieJar`] for deterministic rollback and restore.
///
/// [`fmt::Debug`] emits only counts and redacted cookie metadata; raw cookie values are never
/// printed.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CookieJarSnapshot {
    /// Captured cookie entries ordered deterministically by insertion sequence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<CookieJarSnapshotEntry>,
}

impl CookieJarSnapshot {
    /// Returns the number of cookies captured in this snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when this snapshot contains zero cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Truncates this snapshot to at most `max_cookies` entries.
    #[must_use]
    pub fn into_bounded(mut self, max_cookies: usize) -> Self {
        if self.entries.len() > max_cookies {
            self.entries.truncate(max_cookies);
        }
        self
    }

    /// Estimates the heap memory footprint of this snapshot in bytes.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| {
                entry.partition.partition_id.len()
                    + entry
                        .partition
                        .top_level_site
                        .as_ref()
                        .map_or(0, String::len)
                    + entry.registrable_domain.len()
                    + entry.cookie.name.len()
                    + entry.cookie.value.len()
                    + entry.cookie.domain.len()
                    + entry.cookie.path.len()
                    + 64
            })
            .sum()
    }
}

impl fmt::Debug for CookieJarSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cookie_names: Vec<&str> = self
            .entries
            .iter()
            .map(|entry| entry.cookie.name.as_str())
            .collect();
        f.debug_struct("CookieJarSnapshot")
            .field("cookie_count", &self.entries.len())
            .field("cookie_names", &cookie_names)
            .finish()
    }
}

impl CookieJar {
    /// Captures a deterministic snapshot of all cookies currently stored in this jar.
    #[must_use]
    pub fn snapshot(&self) -> CookieJarSnapshot {
        self.snapshot_bounded(self.max_cookies)
    }

    /// Captures a deterministic snapshot of up to `max_cookies` stored in this jar, ordered by
    /// insertion sequence.
    #[must_use]
    pub fn snapshot_bounded(&self, max_cookies: usize) -> CookieJarSnapshot {
        if max_cookies == 0 {
            return CookieJarSnapshot::default();
        }
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut sequenced: Vec<(u64, CookieJarSnapshotEntry)> = Vec::new();
        for (bucket_key, entries) in &guard.buckets {
            for entry in entries {
                sequenced.push((
                    entry.seq,
                    CookieJarSnapshotEntry {
                        partition: bucket_key.partition.clone(),
                        registrable_domain: bucket_key.registrable_domain.clone(),
                        cookie: entry.cookie.clone(),
                    },
                ));
            }
        }
        sequenced.sort_by_key(|(seq, _)| *seq);
        let limit = max_cookies.min(self.max_cookies);
        let entries = sequenced
            .into_iter()
            .take(limit)
            .map(|(_, entry)| entry)
            .collect();
        CookieJarSnapshot { entries }
    }

    /// Replaces the jar contents with the entries recorded in `snapshot`, preserving partition
    /// isolation and enforcing this jar's capacity limits.
    pub fn restore_snapshot(&self, snapshot: &CookieJarSnapshot) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.buckets.clear();
        guard.partition_counts.clear();
        guard.total_cookies = 0;
        guard.next_seq = 0;

        for item in &snapshot.entries {
            if guard.total_cookies >= self.max_cookies {
                break;
            }
            let pid = normalize_partition_id(item.partition.partition_id.clone());
            let partition_limit = self.effective_partition_limit(&pid);
            if guard.partition_count(&pid) >= partition_limit {
                continue;
            }
            let bucket_key = CookieBucketKey {
                partition: CookiePartitionKey {
                    partition_id: pid.clone(),
                    top_level_site: item.partition.top_level_site.clone(),
                },
                registrable_domain: item.registrable_domain.clone(),
            };
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.wrapping_add(1);
            guard.buckets.entry(bucket_key).or_default().push(JarEntry {
                seq,
                cookie: item.cookie.clone(),
            });
            guard.increment_partition_count(&pid);
        }
    }
}
