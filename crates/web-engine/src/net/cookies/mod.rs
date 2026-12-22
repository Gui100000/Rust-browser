//! Pure-Rust in-memory RFC 6265bis HTTP Cookie Jar with CHIPS partitioning (`crates/web-engine`).
//!
//! Enforces `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Partitioned` (CHIPS), `Max-Age`,
//! and `Expires` attributes with strict per-partition and global capacity limits, zero external
//! dependencies, redacted `Debug` formatting, and `#![forbid(unsafe_code)]`.

mod matching;
mod parser;
mod partition;
mod snapshot;

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
pub(crate) use self::matching::COMMON_MULTI_LABEL_PUBLIC_SUFFIXES;
use self::matching::{domain_matches_normalized, request_path_only, scopes_overlap};
pub(crate) use self::matching::{registrable_domain_key, site_registrable_domain};
use self::parser::parse_set_cookie;
pub(crate) use self::partition::canonical_top_level_site;
pub use self::partition::{
    CookiePartitionKey, DEFAULT_COOKIE_PARTITION_ID, SameSite, StoredCookie,
};
use self::partition::{NormalizedRequest, normalize_partition_id, schemeful_site_for_url};
pub use self::snapshot::{CookieJarSnapshot, CookieJarSnapshotEntry};
use super::HttpMethod;
use super::url_util::{HttpScheme, ParsedHttpUrl};

/// Default maximum number of cookies retained in a [`CookieJar`] (`1,024`).
pub const DEFAULT_MAX_COOKIES: usize = 1_024;

/// Default maximum number of cookies retained per `partition_id` (`256`).
pub const DEFAULT_MAX_COOKIES_PER_PARTITION: usize = 256;

/// Default maximum byte length of a single `Set-Cookie` header value (`4,096` bytes per RFC 6265 §6.1).
pub const DEFAULT_MAX_COOKIE_BYTES: usize = 4_096;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CookieBucketKey {
    partition: CookiePartitionKey,
    registrable_domain: String,
}

struct JarEntry {
    seq: u64,
    cookie: StoredCookie,
}

#[derive(Default)]
struct CookieJarInner {
    buckets: BTreeMap<CookieBucketKey, Vec<JarEntry>>,
    partition_counts: BTreeMap<String, usize>,
    total_cookies: usize,
    next_seq: u64,
}

impl CookieJarInner {
    fn increment_partition_count(&mut self, partition_id: &str) {
        *self
            .partition_counts
            .entry(partition_id.to_owned())
            .or_insert(0) += 1;
        self.total_cookies += 1;
    }

    fn decrement_partition_count(&mut self, partition_id: &str, removed: usize) {
        if removed == 0 {
            return;
        }
        self.total_cookies = self.total_cookies.saturating_sub(removed);
        let mut remove_key = false;
        if let Some(count) = self.partition_counts.get_mut(partition_id) {
            *count = count.saturating_sub(removed);
            remove_key = *count == 0;
        }
        if remove_key {
            self.partition_counts.remove(partition_id);
        }
    }

    fn partition_count(&self, partition_id: &str) -> usize {
        self.partition_counts
            .get(partition_id)
            .copied()
            .unwrap_or(0)
    }

    fn purge_expired_in_bucket(&mut self, bucket_key: &CookieBucketKey, now_epoch_secs: i64) {
        let mut removed = 0usize;
        let mut should_remove = false;
        if let Some(entries) = self.buckets.get_mut(bucket_key) {
            let before = entries.len();
            entries.retain(|entry| !entry.cookie.is_expired(now_epoch_secs));
            removed = before - entries.len();
            should_remove = entries.is_empty();
        }
        if removed > 0 {
            self.decrement_partition_count(&bucket_key.partition.partition_id, removed);
        }
        if should_remove {
            self.buckets.remove(bucket_key);
        }
    }

    fn purge_expired_in_partition(&mut self, partition_id: &str, now_epoch_secs: i64) {
        let mut removed_total = 0usize;
        self.buckets.retain(|key, entries| {
            if key.partition.partition_id != partition_id {
                return true;
            }
            let before = entries.len();
            entries.retain(|entry| !entry.cookie.is_expired(now_epoch_secs));
            removed_total += before - entries.len();
            !entries.is_empty()
        });
        if removed_total > 0 {
            self.decrement_partition_count(partition_id, removed_total);
        }
    }

    fn purge_expired_all(&mut self, now_epoch_secs: i64) {
        let mut removed_by_partition: Vec<(String, usize)> = Vec::new();
        self.buckets.retain(|key, entries| {
            let before = entries.len();
            entries.retain(|entry| !entry.cookie.is_expired(now_epoch_secs));
            let removed = before - entries.len();
            if removed > 0 {
                removed_by_partition.push((key.partition.partition_id.clone(), removed));
            }
            !entries.is_empty()
        });
        for (pid, removed) in removed_by_partition {
            self.decrement_partition_count(&pid, removed);
        }
    }

    fn remove_entry_at(&mut self, target_key: &CookieBucketKey, idx: usize) {
        let mut should_remove_bucket = false;
        if let Some(entries) = self.buckets.get_mut(target_key) {
            entries.remove(idx);
            should_remove_bucket = entries.is_empty();
        }
        self.decrement_partition_count(&target_key.partition.partition_id, 1);
        if should_remove_bucket {
            self.buckets.remove(target_key);
        }
    }

    /// Evicts one cookie strictly within `partition_id` in deterministic FIFO order (`seq`),
    /// preferring non-`Secure` cookies first. Returns `false` if no evictable cookie exists.
    fn evict_one_in_partition(&mut self, partition_id: &str, allow_evict_secure: bool) -> bool {
        let mut oldest_non_secure: Option<(&CookieBucketKey, usize, u64)> = None;
        let mut oldest_secure: Option<(&CookieBucketKey, usize, u64)> = None;

        for (bucket_key, entries) in &self.buckets {
            if bucket_key.partition.partition_id != partition_id {
                continue;
            }
            for (idx, entry) in entries.iter().enumerate() {
                if !entry.cookie.secure {
                    if oldest_non_secure.is_none_or(|(_, _, best_seq)| entry.seq < best_seq) {
                        oldest_non_secure = Some((bucket_key, idx, entry.seq));
                    }
                } else if allow_evict_secure
                    && oldest_secure.is_none_or(|(_, _, best_seq)| entry.seq < best_seq)
                {
                    oldest_secure = Some((bucket_key, idx, entry.seq));
                }
            }
        }

        let Some((target_key, idx, _)) = oldest_non_secure.or(oldest_secure) else {
            return false;
        };
        let owned_key = target_key.clone();
        self.remove_entry_at(&owned_key, idx);
        true
    }

    /// Evicts one cookie globally on behalf of `requesting_partition_id`:
    /// 1. Oldest non-`Secure` cookie in `requesting_partition_id`.
    /// 2. Oldest non-`Secure` cookie in any other partition.
    /// 3. If `allow_evict_secure` is `true`, oldest `Secure` cookie in `requesting_partition_id`.
    ///
    /// Never evicts a `Secure` cookie belonging to a different partition.
    fn evict_one_global(
        &mut self,
        requesting_partition_id: &str,
        allow_evict_secure: bool,
    ) -> bool {
        let mut same_non_secure: Option<(&CookieBucketKey, usize, u64)> = None;
        let mut other_non_secure: Option<(&CookieBucketKey, usize, u64)> = None;
        let mut same_secure: Option<(&CookieBucketKey, usize, u64)> = None;

        for (bucket_key, entries) in &self.buckets {
            let is_same = bucket_key.partition.partition_id == requesting_partition_id;
            for (idx, entry) in entries.iter().enumerate() {
                if !entry.cookie.secure {
                    let slot = if is_same {
                        &mut same_non_secure
                    } else {
                        &mut other_non_secure
                    };
                    if slot.is_none_or(|(_, _, best_seq)| entry.seq < best_seq) {
                        *slot = Some((bucket_key, idx, entry.seq));
                    }
                } else if is_same
                    && allow_evict_secure
                    && same_secure.is_none_or(|(_, _, best_seq)| entry.seq < best_seq)
                {
                    same_secure = Some((bucket_key, idx, entry.seq));
                }
            }
        }

        let Some((target_key, idx, _)) = same_non_secure.or(other_non_secure).or(same_secure)
        else {
            return false;
        };
        let owned_key = target_key.clone();
        self.remove_entry_at(&owned_key, idx);
        true
    }

    fn insert_cookie_bounded(
        &mut self,
        bucket_key: CookieBucketKey,
        cookie: StoredCookie,
        now_epoch_secs: i64,
        allow_evict_secure: bool,
        max_cookies: usize,
        max_cookies_per_partition: usize,
    ) -> bool {
        if cookie.is_expired(now_epoch_secs) || max_cookies == 0 || max_cookies_per_partition == 0 {
            return false;
        }
        let pid = bucket_key.partition.partition_id.clone();

        if self.partition_count(&pid) >= max_cookies_per_partition {
            self.purge_expired_in_partition(&pid, now_epoch_secs);
        }
        if self.partition_count(&pid) >= max_cookies_per_partition
            && !self.evict_one_in_partition(&pid, allow_evict_secure)
        {
            return false;
        }

        if self.total_cookies >= max_cookies {
            self.purge_expired_all(now_epoch_secs);
        }
        if self.total_cookies >= max_cookies && !self.evict_one_global(&pid, allow_evict_secure) {
            return false;
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.buckets
            .entry(bucket_key)
            .or_default()
            .push(JarEntry { seq, cookie });
        self.increment_partition_count(&pid);
        true
    }
}

/// Thread-safe, bounded, 100% Pure-Rust in-memory RFC 6265bis HTTP [`CookieJar`] with partition
/// isolation and CHIPS (`Partitioned`) support.
///
/// Can be shared via `Arc<CookieJar>` and attached to [`super::PureRustHttpFetcher::with_cookie_jar`].
pub struct CookieJar {
    inner: Mutex<CookieJarInner>,
    max_cookies: usize,
    max_cookies_per_partition: Option<usize>,
    max_cookie_bytes: usize,
}

impl fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieJar")
            .field("total_cookies", &self.len())
            .field("max_cookies", &self.max_cookies)
            .field(
                "max_cookies_per_partition",
                &self
                    .max_cookies_per_partition
                    .unwrap_or(DEFAULT_MAX_COOKIES_PER_PARTITION),
            )
            .field("max_cookie_bytes", &self.max_cookie_bytes)
            .finish()
    }
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieJar {
    /// Creates an empty [`CookieJar`] with default bounds (`1,024` global cookies, `256` per
    /// named partition, `4,096` bytes each).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CookieJarInner::default()),
            max_cookies: DEFAULT_MAX_COOKIES,
            max_cookies_per_partition: None,
            max_cookie_bytes: DEFAULT_MAX_COOKIE_BYTES,
        }
    }

    /// Configures the global maximum number of cookies stored in the jar.
    #[must_use]
    pub const fn with_max_cookies(mut self, max_cookies: usize) -> Self {
        self.max_cookies = max_cookies;
        self
    }

    /// Configures the maximum number of cookies stored per `partition_id`.
    #[must_use]
    pub const fn with_max_cookies_per_partition(
        mut self,
        max_cookies_per_partition: usize,
    ) -> Self {
        self.max_cookies_per_partition = Some(max_cookies_per_partition);
        self
    }

    fn effective_partition_limit(&self, partition_id: &str) -> usize {
        if let Some(explicit) = self.max_cookies_per_partition {
            return explicit;
        }
        if partition_id == DEFAULT_COOKIE_PARTITION_ID {
            self.max_cookies
        } else {
            DEFAULT_MAX_COOKIES_PER_PARTITION.min(self.max_cookies)
        }
    }

    /// Returns the number of currently stored cookies across all partitions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.total_cookies).unwrap_or(0)
    }

    /// Returns the number of currently stored cookies belonging to `partition_id`.
    #[must_use]
    pub fn partition_len(&self, partition_id: &str) -> usize {
        let pid = normalize_partition_id(partition_id.to_owned());
        self.inner
            .lock()
            .map(|g| g.partition_count(&pid))
            .unwrap_or(0)
    }

    /// Returns `true` when the jar contains no cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all cookies from the jar across all partitions.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.buckets.clear();
            guard.partition_counts.clear();
            guard.total_cookies = 0;
        }
    }

    /// Removes all cookies belonging to `partition_id` (both unpartitioned and CHIPS top-level-site
    /// entries) and returns the number of removed cookies.
    pub fn clear_partition(&self, partition_id: &str) -> usize {
        let pid = normalize_partition_id(partition_id.to_owned());
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        let mut removed = 0usize;
        guard.buckets.retain(|key, entries| {
            if key.partition.partition_id == pid {
                removed += entries.len();
                false
            } else {
                true
            }
        });
        if removed > 0 {
            guard.decrement_partition_count(&pid, removed);
        }
        removed
    }

    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.inner.lock().map(|g| g.buckets.len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn bucket_len(&self, bucket_key: &str) -> usize {
        let key = CookieBucketKey {
            partition: CookiePartitionKey::default(),
            registrable_domain: bucket_key.to_owned(),
        };
        self.inner
            .lock()
            .map(|g| g.buckets.get(&key).map_or(0, Vec::len))
            .unwrap_or(0)
    }

    /// Parses and stores one or more `Set-Cookie` response header values scoped to `request_url`
    /// in the default partition.
    ///
    /// Malformed headers, invalid domains, IP-literal domain attributes, `SameSite=None` without
    /// `Secure`, or `Partitioned` without `Secure` are silently ignored per RFC 6265bis rules.
    pub fn store_from_response(&self, request_url: &str, set_cookie_headers: &[&str]) {
        self.store_from_response_in_partition(
            request_url,
            set_cookie_headers,
            &CookiePartitionKey::default(),
        );
    }

    /// Parses and stores one or more `Set-Cookie` response header values scoped to `request_url`
    /// inside `partition`.
    pub fn store_from_response_in_partition(
        &self,
        request_url: &str,
        set_cookie_headers: &[&str],
        partition: &CookiePartitionKey,
    ) {
        let Ok(parsed) = ParsedHttpUrl::parse(request_url) else {
            return;
        };
        let now = current_epoch_secs();
        self.store_set_cookies_for_url_in_partition(
            &parsed,
            set_cookie_headers.iter().copied(),
            now,
            partition,
        );
    }

    /// Computes the HTTP `Cookie` request header value for `request_url` in the default partition,
    /// enforcing `Domain`, `Path`, `Secure`, `SameSite`, and expiration.
    #[must_use]
    pub fn cookie_header_for_request(
        &self,
        request_url: &str,
        method: HttpMethod,
        is_cross_site: bool,
    ) -> Option<String> {
        self.cookie_header_for_partition(
            request_url,
            method,
            is_cross_site,
            &CookiePartitionKey::default(),
        )
    }

    /// Computes the HTTP `Cookie` request header value for `request_url` scoped to `partition`.
    #[must_use]
    pub fn cookie_header_for_partition(
        &self,
        request_url: &str,
        method: HttpMethod,
        is_cross_site: bool,
        partition: &CookiePartitionKey,
    ) -> Option<String> {
        let parsed = ParsedHttpUrl::parse(request_url).ok()?;
        self.cookie_header_for_parsed_url_in_partition(
            &parsed,
            method,
            is_cross_site,
            current_epoch_secs(),
            partition,
        )
    }

    /// Returns all matching non-expired cookies for `request_url` in the default partition.
    ///
    /// Pass `include_http_only = false` for non-HTTP script contexts (`document.cookie`) so
    /// `HttpOnly` cookies are strictly hidden.
    #[must_use]
    pub fn cookies_for_url(&self, request_url: &str, include_http_only: bool) -> Vec<StoredCookie> {
        self.cookies_for_url_in_partition(
            request_url,
            include_http_only,
            &CookiePartitionKey::default(),
        )
    }

    /// Returns all matching non-expired cookies for `request_url` scoped to `partition`.
    #[must_use]
    pub fn cookies_for_url_in_partition(
        &self,
        request_url: &str,
        include_http_only: bool,
        partition: &CookiePartitionKey,
    ) -> Vec<StoredCookie> {
        let Ok(parsed) = ParsedHttpUrl::parse(request_url) else {
            return Vec::new();
        };
        let now = current_epoch_secs();
        let host_lower = parsed.host.to_ascii_lowercase();
        let host_is_ip = host_lower.parse::<IpAddr>().is_ok();
        let domain_key = registrable_domain_key(&host_lower, host_is_ip).to_owned();
        let req = NormalizedRequest {
            scheme: parsed.scheme,
            host_lower: &host_lower,
            host_is_ip,
            path: request_path_only(&parsed.request_target),
            method: HttpMethod::Get,
            is_cross_site: false,
            now_epoch_secs: now,
        };

        let lookup_keys = lookup_bucket_keys(&parsed, partition, domain_key);
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };

        let mut matched: Vec<StoredCookie> = Vec::new();
        for key in &lookup_keys {
            guard.purge_expired_in_bucket(key, now);
            if let Some(entries) = guard.buckets.get(key) {
                for entry in entries {
                    if (include_http_only || !entry.cookie.http_only)
                        && entry.cookie.matches_request(&req)
                    {
                        matched.push(entry.cookie.clone());
                    }
                }
            }
        }
        matched.sort_by_key(|a| std::cmp::Reverse(a.path.len()));
        matched
    }

    /// Explicitly copies non-expired cookies matching `(domain, name)` from `from_partition_id`
    /// into `to_partition_id`, returning the number of copied cookies.
    ///
    /// Preserves all cookie attributes (`Secure`, `HttpOnly`, `SameSite`, `Partitioned`,
    /// `top_level_site`, `path`, expiration) and enforces target partition & global bounds.
    pub fn copy_cookie_between_partitions(
        &self,
        from_partition_id: &str,
        to_partition_id: &str,
        domain: &str,
        name: &str,
    ) -> usize {
        let from_pid = normalize_partition_id(from_partition_id.to_owned());
        let to_pid = normalize_partition_id(to_partition_id.to_owned());
        let target_domain = domain.trim().trim_start_matches('.').to_ascii_lowercase();
        let target_name = name.trim();
        if from_pid == to_pid || target_domain.is_empty() || target_name.is_empty() {
            return 0;
        }
        let target_is_ip = target_domain.parse::<IpAddr>().is_ok();
        let now = current_epoch_secs();

        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        guard.purge_expired_in_partition(&from_pid, now);

        let mut to_copy: Vec<(String, StoredCookie)> = Vec::new();
        for (bucket_key, entries) in &guard.buckets {
            if bucket_key.partition.partition_id != from_pid {
                continue;
            }
            for entry in entries {
                if entry.cookie.name == target_name
                    && (entry.cookie.domain == target_domain
                        || domain_matches_normalized(
                            &target_domain,
                            target_is_ip,
                            &entry.cookie.domain,
                            entry.cookie.host_only,
                        ))
                {
                    let mut cloned = entry.cookie.clone();
                    cloned.partition_key.partition_id = to_pid.clone();
                    to_copy.push((bucket_key.registrable_domain.clone(), cloned));
                }
            }
        }

        let mut copied = 0usize;
        for (registrable_domain, cookie) in to_copy {
            let dest_bucket = CookieBucketKey {
                partition: cookie.partition_key.clone(),
                registrable_domain,
            };
            let mut removed = 0usize;
            let mut remove_empty = false;
            if let Some(entries) = guard.buckets.get_mut(&dest_bucket) {
                let before = entries.len();
                entries.retain(|entry| {
                    !(entry.cookie.name == cookie.name
                        && entry.cookie.domain == cookie.domain
                        && entry.cookie.path == cookie.path)
                });
                removed = before - entries.len();
                remove_empty = entries.is_empty();
            }
            if removed > 0 {
                guard.decrement_partition_count(&to_pid, removed);
            }
            if remove_empty {
                guard.buckets.remove(&dest_bucket);
            }
            let allow_evict_secure = cookie.secure;
            let partition_limit =
                self.effective_partition_limit(&dest_bucket.partition.partition_id);
            if guard.insert_cookie_bounded(
                dest_bucket,
                cookie,
                now,
                allow_evict_secure,
                self.max_cookies,
                partition_limit,
            ) {
                copied += 1;
            }
        }
        copied
    }

    /// Parses and validates a batch of `Set-Cookie` headers outside the jar lock, then acquires
    /// the lock once to apply all valid cookies in header order within the default partition.
    #[cfg(test)]
    pub(crate) fn store_set_cookies_for_url<'a, I>(
        &self,
        url: &ParsedHttpUrl,
        raw_headers: I,
        now_epoch_secs: i64,
    ) where
        I: IntoIterator<Item = &'a str>,
    {
        self.store_set_cookies_for_url_in_partition(
            url,
            raw_headers,
            now_epoch_secs,
            &CookiePartitionKey::default(),
        );
    }

    /// Parses and validates a batch of `Set-Cookie` headers outside the jar lock, then acquires
    /// the lock once to apply all valid cookies in header order within `partition`.
    pub(crate) fn store_set_cookies_for_url_in_partition<'a, I>(
        &self,
        url: &ParsedHttpUrl,
        raw_headers: I,
        now_epoch_secs: i64,
        partition: &CookiePartitionKey,
    ) where
        I: IntoIterator<Item = &'a str>,
    {
        let host_lower = url.host.to_ascii_lowercase();
        let host_is_ip = host_lower.parse::<IpAddr>().is_ok();
        let base_partition_id = normalize_partition_id(partition.partition_id.clone());
        let normalized_top_site = partition
            .top_level_site
            .as_deref()
            .and_then(canonical_top_level_site);
        let mut parsed_cookies = Vec::new();

        for raw_header in raw_headers {
            if raw_header.len() > self.max_cookie_bytes {
                continue;
            }
            let placeholder_key = CookiePartitionKey {
                partition_id: base_partition_id.clone(),
                top_level_site: None,
            };
            if let Some(mut cookie) = parse_set_cookie(
                url,
                &host_lower,
                host_is_ip,
                raw_header,
                now_epoch_secs,
                placeholder_key,
            ) {
                cookie.partition_key.top_level_site = if cookie.partitioned {
                    Some(
                        normalized_top_site
                            .clone()
                            .unwrap_or_else(|| schemeful_site_for_url(url)),
                    )
                } else {
                    None
                };
                parsed_cookies.push(cookie);
            }
        }

        if parsed_cookies.is_empty() {
            return;
        }

        let domain_key = registrable_domain_key(&host_lower, host_is_ip).to_owned();
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        let is_https = url.scheme == HttpScheme::Https;
        for cookie in parsed_cookies {
            let bucket_key = CookieBucketKey {
                partition: cookie.partition_key.clone(),
                registrable_domain: domain_key.clone(),
            };
            guard.purge_expired_in_bucket(&bucket_key, now_epoch_secs);

            // RFC 6265bis §5.7: non-HTTPS responses must not overwrite, expire, or shadow an
            // existing `Secure` cookie with the same name and overlapping domain/path scope.
            if !is_https
                && guard.buckets.get(&bucket_key).is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry.cookie.secure
                            && entry.cookie.name == cookie.name
                            && scopes_overlap(&entry.cookie, &cookie, host_is_ip)
                    })
                })
            {
                continue;
            }

            // Replace existing cookie with identical (name, domain, path) per RFC 6265 §5.3.
            let mut removed = 0usize;
            let mut remove_empty_bucket = false;
            if let Some(entries) = guard.buckets.get_mut(&bucket_key) {
                let before = entries.len();
                entries.retain(|entry| {
                    !(entry.cookie.name == cookie.name
                        && entry.cookie.domain == cookie.domain
                        && entry.cookie.path == cookie.path)
                });
                removed = before - entries.len();
                remove_empty_bucket = entries.is_empty();
            }
            if removed > 0 {
                guard.decrement_partition_count(&bucket_key.partition.partition_id, removed);
            }
            if remove_empty_bucket {
                guard.buckets.remove(&bucket_key);
            }

            // If the new cookie is already expired (e.g. Max-Age=0), removal is complete.
            if cookie.is_expired(now_epoch_secs) {
                continue;
            }

            let partition_limit =
                self.effective_partition_limit(&bucket_key.partition.partition_id);
            let _ = guard.insert_cookie_bounded(
                bucket_key,
                cookie,
                now_epoch_secs,
                is_https,
                self.max_cookies,
                partition_limit,
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn cookie_header_for_parsed_url(
        &self,
        url: &ParsedHttpUrl,
        method: HttpMethod,
        is_cross_site: bool,
        now_epoch_secs: i64,
    ) -> Option<String> {
        self.cookie_header_for_parsed_url_in_partition(
            url,
            method,
            is_cross_site,
            now_epoch_secs,
            &CookiePartitionKey::default(),
        )
    }

    pub(crate) fn cookie_header_for_parsed_url_in_partition(
        &self,
        url: &ParsedHttpUrl,
        method: HttpMethod,
        is_cross_site: bool,
        now_epoch_secs: i64,
        partition: &CookiePartitionKey,
    ) -> Option<String> {
        let host_lower = url.host.to_ascii_lowercase();
        let host_is_ip = host_lower.parse::<IpAddr>().is_ok();
        let domain_key = registrable_domain_key(&host_lower, host_is_ip).to_owned();
        let req = NormalizedRequest {
            scheme: url.scheme,
            host_lower: &host_lower,
            host_is_ip,
            path: request_path_only(&url.request_target),
            method,
            is_cross_site,
            now_epoch_secs,
        };

        let lookup_keys = lookup_bucket_keys(url, partition, domain_key);
        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };

        let mut matched: Vec<StoredCookie> = Vec::new();
        for key in &lookup_keys {
            guard.purge_expired_in_bucket(key, now_epoch_secs);
            if let Some(entries) = guard.buckets.get(key) {
                for entry in entries {
                    if entry.cookie.matches_request(&req) {
                        matched.push(entry.cookie.clone());
                    }
                }
            }
        }

        if matched.is_empty() {
            return None;
        }

        // RFC 6265 §5.4: longer paths are listed first.
        matched.sort_by_key(|a| std::cmp::Reverse(a.path.len()));

        let mut header = String::new();
        for (idx, cookie) in matched.iter().enumerate() {
            if idx > 0 {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(&cookie.value);
        }
        Some(header)
    }
}

fn lookup_bucket_keys(
    url: &ParsedHttpUrl,
    partition: &CookiePartitionKey,
    registrable_domain: String,
) -> [CookieBucketKey; 2] {
    let pid = normalize_partition_id(partition.partition_id.clone());
    let top_site = partition
        .top_level_site
        .as_deref()
        .and_then(canonical_top_level_site)
        .unwrap_or_else(|| schemeful_site_for_url(url));
    [
        CookieBucketKey {
            partition: CookiePartitionKey {
                partition_id: pid.clone(),
                top_level_site: None,
            },
            registrable_domain: registrable_domain.clone(),
        },
        CookieBucketKey {
            partition: CookiePartitionKey {
                partition_id: pid,
                top_level_site: Some(top_site),
            },
            registrable_domain,
        },
    ]
}

pub(crate) fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
