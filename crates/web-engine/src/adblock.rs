//! Modular content-blocking / adblock abstraction.
//!
//! `adblock` (`MPL-2.0`) is strictly isolated behind the optional `adblock` Cargo feature
//! so core builds remain 100% MIT/Apache-2.0 while still supporting EasyList/EasyPrivacy
//! filtering when enabled.

use serde::{Deserialize, Serialize};

/// Result of checking a network request against a [`ContentBlocker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDecision {
    pub blocked: bool,
    pub matched_filter: Option<String>,
    pub exception: Option<String>,
}

impl BlockDecision {
    /// Returns an allow decision.
    #[must_use]
    pub const fn allow() -> Self {
        Self {
            blocked: false,
            matched_filter: None,
            exception: None,
        }
    }

    /// Returns a fail-closed block decision with an explanatory reason.
    #[must_use]
    pub fn block(reason: impl Into<String>) -> Self {
        Self {
            blocked: true,
            matched_filter: Some(reason.into()),
            exception: None,
        }
    }
}

/// Modular content-blocking trait for network requests.
pub trait ContentBlocker: Send + Sync {
    /// Checks whether `request_url` initiated by `source_url` of `request_type` should be blocked.
    fn check_request(
        &self,
        request_url: &str,
        source_url: &str,
        request_type: &str,
    ) -> BlockDecision;
}

/// Default no-op blocker used when adblocking is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopContentBlocker;

impl ContentBlocker for NoopContentBlocker {
    fn check_request(
        &self,
        _request_url: &str,
        _source_url: &str,
        _request_type: &str,
    ) -> BlockDecision {
        BlockDecision::allow()
    }
}

/// Pure-Rust EasyList/EasyPrivacy blocker backed by `adblock` (`MPL-2.0`, optional feature).
#[cfg(feature = "adblock")]
pub struct AdblockContentBlocker {
    engine: std::sync::Mutex<adblock::Engine>,
}

#[cfg(feature = "adblock")]
impl AdblockContentBlocker {
    /// Builds an [`AdblockContentBlocker`] from raw EasyList/ABP filter list text.
    #[must_use]
    pub fn from_filter_list(rules: &str) -> Self {
        let engine = adblock::Engine::new_with_list_text(rules);
        Self {
            engine: std::sync::Mutex::new(engine),
        }
    }
}

#[cfg(feature = "adblock")]
impl ContentBlocker for AdblockContentBlocker {
    fn check_request(
        &self,
        request_url: &str,
        source_url: &str,
        request_type: &str,
    ) -> BlockDecision {
        let Ok(request) =
            adblock::request::Request::new(request_url, source_url, request_type, "GET")
        else {
            return BlockDecision::block("fail-closed: invalid request URL");
        };
        let Ok(engine) = self.engine.lock() else {
            return BlockDecision::block("fail-closed: content blocker lock poisoned");
        };
        let result = engine.check_network_request(&request);
        BlockDecision {
            blocked: result.should_block(),
            matched_filter: result.filter.map(|f| format!("{f:?}")),
            exception: result.exception.map(|e| format!("{e:?}")),
        }
    }
}

#[cfg(all(test, feature = "adblock"))]
mod tests {
    use super::*;

    #[test]
    fn adblock_engine_blocks_matching_tracker_requests() {
        let blocker = AdblockContentBlocker::from_filter_list("||ads.example.com^\n||tracker.test/pixel.js\n");
        let blocked = blocker.check_request(
            "https://ads.example.com/banner.js",
            "https://news.example.org/article",
            "script",
        );
        assert!(blocked.blocked);

        let allowed = blocker.check_request(
            "https://news.example.org/app.js",
            "https://news.example.org/article",
            "script",
        );
        assert!(!allowed.blocked);
    }

    #[test]
    fn adblock_engine_fails_closed_on_malformed_request_urls() {
        let blocker = AdblockContentBlocker::from_filter_list("||ads.example.com^\n");
        for malformed in ["", "not-a-valid-url", "://missing-scheme", "http://"] {
            let decision = blocker.check_request(
                malformed,
                "https://news.example.org/article",
                "document",
            );
            assert!(
                decision.blocked,
                "expected malformed URL '{malformed}' to fail closed as blocked"
            );
            assert!(decision.matched_filter.is_some());
        }
    }
}
