//! Bounded per-origin TTL cache for `robots.txt` metadata lookups.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Default TTL for positive (`200 OK`) `robots.txt` cache entries (5 minutes).
pub(crate) const DEFAULT_ROBOTS_POSITIVE_TTL: Duration = Duration::from_secs(300);

/// Default TTL for negative (non-200, e.g. `404`) `robots.txt` cache entries (60 seconds).
pub(crate) const DEFAULT_ROBOTS_NEGATIVE_TTL: Duration = Duration::from_secs(60);

/// Default maximum number of distinct origin `robots.txt` entries retained in memory.
pub(crate) const DEFAULT_ROBOTS_CACHE_MAX_ENTRIES: usize = 256;

/// Maximum byte size of a single cached `robots.txt` body (`512 KiB`, aligned with RFC 9309).
const MAX_CACHED_ROBOTS_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
struct RobotsCacheEntry {
    value: Option<String>,
    expires_at: Instant,
    seq: u64,
}

/// Bounded per-origin TTL cache keyed by canonical origin `robots.txt` URL.
///
/// Stores both positive (`200 OK`) `robots.txt` text and negative (non-200) lookup outcomes with
/// separate TTLs, enforcing a strict entry cap via deterministic oldest-entry eviction.
#[derive(Debug)]
pub(crate) struct RobotsTxtCache {
    entries: HashMap<String, RobotsCacheEntry>,
    positive_ttl: Duration,
    negative_ttl: Duration,
    max_entries: usize,
    next_seq: u64,
}

impl Default for RobotsTxtCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RobotsTxtCache {
    /// Creates a new [`RobotsTxtCache`] with default TTLs and entry cap.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::with_config(
            DEFAULT_ROBOTS_POSITIVE_TTL,
            DEFAULT_ROBOTS_NEGATIVE_TTL,
            DEFAULT_ROBOTS_CACHE_MAX_ENTRIES,
        )
    }

    /// Creates a new [`RobotsTxtCache`] with explicit positive TTL, negative TTL, and max entries.
    #[must_use]
    pub(crate) fn with_config(
        positive_ttl: Duration,
        negative_ttl: Duration,
        max_entries: usize,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            positive_ttl,
            negative_ttl,
            max_entries,
            next_seq: 0,
        }
    }

    /// Looks up a fresh cached entry for `origin_robots_url` at the current time.
    ///
    /// Returns `Some(Some(body))` for a positive hit, `Some(None)` for a negative hit, or `None`
    /// on cache miss / expiry.
    pub(crate) fn get(&mut self, origin_robots_url: &str) -> Option<Option<String>> {
        self.get_at(origin_robots_url, Instant::now())
    }

    /// Looks up a fresh cached entry for `origin_robots_url` at explicit timestamp `now`.
    pub(crate) fn get_at(
        &mut self,
        origin_robots_url: &str,
        now: Instant,
    ) -> Option<Option<String>> {
        let is_expired = self
            .entries
            .get(origin_robots_url)
            .is_some_and(|entry| now >= entry.expires_at);
        if is_expired {
            self.entries.remove(origin_robots_url);
            return None;
        }
        self.entries
            .get(origin_robots_url)
            .map(|entry| entry.value.clone())
    }

    /// Inserts a positive (`Some(text)`) or negative (`None`) `robots.txt` result at the current
    /// time, pruning expired entries and deterministically evicting the oldest entry if full.
    pub(crate) fn insert(&mut self, origin_robots_url: String, value: Option<String>) {
        self.insert_at(origin_robots_url, value, Instant::now());
    }

    /// Inserts a positive (`Some(text)`) or negative (`None`) `robots.txt` result at timestamp
    /// `now`.
    pub(crate) fn insert_at(
        &mut self,
        origin_robots_url: String,
        value: Option<String>,
        now: Instant,
    ) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(ref text) = value
            && text.len() > MAX_CACHED_ROBOTS_BODY_BYTES
        {
            return;
        }

        let ttl = if value.is_some() {
            self.positive_ttl
        } else {
            self.negative_ttl
        };
        if ttl.is_zero() {
            self.entries.remove(&origin_robots_url);
            return;
        }
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };

        // Prune expired entries before checking capacity.
        self.entries.retain(|_, entry| now < entry.expires_at);

        if !self.entries.contains_key(&origin_robots_url)
            && self.entries.len() >= self.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            origin_robots_url,
            RobotsCacheEntry {
                value,
                expires_at,
                seq,
            },
        );
    }

    /// Returns the current number of entries stored in the cache.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Process-local shared bounded `robots.txt` TTL cache used by the static
/// [`crate::PureRustWebEngine::fetch_remote_document_cancellable`] entrypoint.
pub(crate) fn shared_robots_txt_cache() -> &'static Mutex<RobotsTxtCache> {
    static CACHE: OnceLock<Mutex<RobotsTxtCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(RobotsTxtCache::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_and_negative_ttl_expiry_behave_deterministically() {
        let mut cache =
            RobotsTxtCache::with_config(Duration::from_secs(60), Duration::from_secs(10), 8);
        let t0 = Instant::now();

        cache.insert_at(
            "https://pos.example/robots.txt".to_owned(),
            Some("User-agent: *\nDisallow: /admin\n".to_owned()),
            t0,
        );
        cache.insert_at("https://neg.example/robots.txt".to_owned(), None, t0);

        // Fresh hits before either TTL expires.
        assert_eq!(
            cache.get_at(
                "https://pos.example/robots.txt",
                t0 + Duration::from_secs(5)
            ),
            Some(Some("User-agent: *\nDisallow: /admin\n".to_owned()))
        );
        assert_eq!(
            cache.get_at(
                "https://neg.example/robots.txt",
                t0 + Duration::from_secs(5)
            ),
            Some(None)
        );

        // After negative TTL (10s), negative entry expires while positive entry stays warm.
        assert_eq!(
            cache.get_at(
                "https://neg.example/robots.txt",
                t0 + Duration::from_secs(10)
            ),
            None
        );
        assert_eq!(
            cache.get_at(
                "https://pos.example/robots.txt",
                t0 + Duration::from_secs(30)
            ),
            Some(Some("User-agent: *\nDisallow: /admin\n".to_owned()))
        );

        // After positive TTL (60s), positive entry expires too.
        assert_eq!(
            cache.get_at(
                "https://pos.example/robots.txt",
                t0 + Duration::from_secs(60)
            ),
            None
        );
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn max_entries_evicts_oldest_entry_deterministically() {
        let mut cache =
            RobotsTxtCache::with_config(Duration::from_secs(300), Duration::from_secs(60), 2);
        let t0 = Instant::now();

        cache.insert_at(
            "https://a.example/robots.txt".to_owned(),
            Some("a".to_owned()),
            t0,
        );
        cache.insert_at(
            "https://b.example/robots.txt".to_owned(),
            Some("b".to_owned()),
            t0,
        );
        cache.insert_at(
            "https://c.example/robots.txt".to_owned(),
            Some("c".to_owned()),
            t0,
        );

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get_at("https://a.example/robots.txt", t0), None);
        assert_eq!(
            cache.get_at("https://b.example/robots.txt", t0),
            Some(Some("b".to_owned()))
        );
        assert_eq!(
            cache.get_at("https://c.example/robots.txt", t0),
            Some(Some("c".to_owned()))
        );
    }
}
