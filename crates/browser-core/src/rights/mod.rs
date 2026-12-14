//! Pure-Rust web rights, crawler opt-out, and Text and Data Mining (TDM) reservation policy.
//!
//! Implements zero-FFI, `--no-default-features`-compatible parsing and evaluation for:
//! - RFC 9309 `robots.txt` (`User-agent`, `Allow`, `Disallow`, `*`/`$` wildcards, longest-match
//!   precedence with `Allow` tie-breaking).
//! - W3C `/.well-known/tdmrep.json` (`location`, `tdm-reservation`, `tdm-policy`).
//! - HTTP response headers (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`).
//! - HTML `<head>` metadata (`<meta name="robots">`, `<meta name="tdm-reservation">`,
//!   `<meta name="tdm-policy">`, `<meta name="copyright">`, `<link rel="license">`).
//!
//! Interactive human browsing ([`crate::handoff::ControlMode::HumanGui`]) is never blocked by crawler or TDM
//! opt-outs, whereas automated browsing and LLM grounding modes fail closed whenever an opt-out
//! applies or origin rights cannot be fetched/parsed.

mod evaluator;
mod policy;

#[cfg(test)]
mod tests;

pub use self::evaluator::{
    DEFAULT_RIGHTS_CACHE_MAX_ENTRIES, DEFAULT_RIGHTS_CACHE_TTL, DEFAULT_RIGHTS_USER_AGENT,
    OfflineRightsFetcher, RightsOriginFetcher, RightsPolicyEvaluator, split_http_origin_and_path,
};
pub use self::policy::{
    OriginRightsBundle, RightsDecision, RightsMetadata, RobotsGroup, RobotsRule, RobotsRuleKind,
    RobotsTxt, TdmRep, TdmRepRule, wildcard_path_matches,
};
