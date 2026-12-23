//! Pure-Rust `SKILL.md` YAML-frontmatter parser and in-memory skill registry.
//!
//! Operates purely on UTF-8 strings without desktop filesystem assumptions so
//! workflows are identically portable across Desktop, Android, and iOS targets.

mod manifest;
mod parser;
mod registry;

#[cfg(test)]
mod tests;

pub use self::manifest::{SkillAudienceProfile, SkillManifest};
pub use self::parser::{parse_skill_markdown, parse_skill_markdown_with_trust};
pub use self::registry::{InMemorySkillRegistry, SkillRegistry};
