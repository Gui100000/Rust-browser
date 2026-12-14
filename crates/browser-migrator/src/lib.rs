//! Bidirectional browser migration interfaces with explicit platform-gated features.
//!
//! - [`portable`]: Always available on Desktop, Tablet, and Phone (Android/iOS) without
//!   desktop filesystem or OS keyring assumptions.
//! - `desktop`: Enabled only when the `desktop-profiles` Cargo feature is active.

/// Feature-gated desktop local browser profile discovery, validation, and scraping.
#[cfg(feature = "desktop-profiles")]
pub mod desktop;
/// Cross-platform portable JSON migration bundles and validation boundaries.
pub mod portable;

/// Indicates whether desktop local profile scraping is compiled into this build.
pub const DESKTOP_PROFILES_ENABLED: bool = cfg!(feature = "desktop-profiles");

pub use portable::{
    ENCRYPTED_BUNDLE_VERSION, EncryptedPortableBundle, ExportSelection, JsonPortableMigrator,
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
    PortableMigrationBundle, PortableMigrator, PortableSettings,
};

#[cfg(feature = "desktop-profiles")]
pub use desktop::{
    DesktopBrowserKind, DesktopProfileLocation, DesktopProfileScraper, ProfileScrapeAuthorization,
    SensitiveProfileBuffer, StubDesktopProfileScraper, allowed_profile_roots,
    validate_profile_path, validate_scrape_authorization,
};
