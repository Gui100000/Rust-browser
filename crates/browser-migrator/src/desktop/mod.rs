//! Feature-gated desktop local browser profile discovery, validation, and scraping.
//!
//! This module is compiled only when the `desktop-profiles` Cargo feature is enabled.

mod authorization;
mod path_policy;
mod scraper;

#[cfg(test)]
mod tests;

pub use self::authorization::{
    DesktopBrowserKind, DesktopProfileLocation, ProfileScrapeAuthorization, SensitiveProfileBuffer,
    validate_scrape_authorization,
};
pub use self::path_policy::{allowed_profile_roots, validate_profile_path};
pub use self::scraper::{
    DesktopProfileScraper, LocalDesktopProfileScraper, StubDesktopProfileScraper,
    read_profile_sqlite_snapshot,
};
