//! Pure-Rust web rights policy data models and parsers.
//!
//! Splits document-level rights metadata, RFC 9309 `robots.txt` evaluation,
//! W3C `/.well-known/tdmrep.json` parsing, wildcard path matching, and core
//! policy outcome types into focused submodules.

mod matching;
mod metadata;
mod robots;
mod tdm;
mod types;

pub use self::matching::wildcard_path_matches;
pub use self::metadata::RightsMetadata;
pub use self::robots::{RobotsGroup, RobotsRule, RobotsRuleKind, RobotsTxt};
pub use self::tdm::{TdmRep, TdmRepRule};
pub use self::types::{OriginRightsBundle, RightsDecision};
