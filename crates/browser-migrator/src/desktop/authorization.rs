use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::portable::MigrationError;

/// Supported desktop browsers for local profile scraping (Linux, Windows, macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopBrowserKind {
    /// Google Chrome desktop browser.
    Chrome,
    /// Open-source Chromium desktop browser.
    Chromium,
    /// Mozilla Firefox desktop browser.
    Firefox,
    /// Microsoft Edge desktop browser.
    Edge,
    /// Brave desktop browser.
    Brave,
    /// Apple Safari desktop browser.
    Safari,
    /// The Browser Company's Arc desktop browser.
    Arc,
}

impl fmt::Display for DesktopBrowserKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Chrome => "Chrome",
            Self::Chromium => "Chromium",
            Self::Firefox => "Firefox",
            Self::Edge => "Edge",
            Self::Brave => "Brave",
            Self::Safari => "Safari",
            Self::Arc => "Arc",
        };
        f.write_str(name)
    }
}

/// Discovered desktop browser profile directory descriptor.
///
/// Implements a redacted [`fmt::Debug`] representation so local filesystem
/// profile paths and profile names are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopProfileLocation {
    /// Browser vendor/family that owns this profile.
    pub browser: DesktopBrowserKind,
    /// Local display or directory name of the browser profile.
    pub profile_name: String,
    /// Local filesystem path to the profile directory.
    pub profile_path: String,
}

impl fmt::Debug for DesktopProfileLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopProfileLocation")
            .field("browser", &self.browser)
            .field("profile_name", &"[REDACTED]")
            .field("profile_path", &"[REDACTED]")
            .finish()
    }
}

/// Non-forgeable user consent token authorizing local desktop profile (and
/// optionally OS keyring) scraping for a specific [`DesktopBrowserKind`].
///
/// This type intentionally does not implement [`Default`] or
/// `serde::Deserialize` and keeps all fields private so untrusted JSON or
/// configuration payloads cannot forge user consent.
#[derive(Debug, PartialEq, Eq)]
pub struct ProfileScrapeAuthorization {
    browser: DesktopBrowserKind,
    allow_keyring_access: bool,
    revoked: bool,
    consent_reason: String,
}

impl ProfileScrapeAuthorization {
    /// Creates a new authorization token representing explicit user consent.
    ///
    /// Returns [`MigrationError::Unauthorized`] if `consent_reason` is empty or
    /// whitespace-only.
    pub fn grant_explicit_user_consent(
        browser: DesktopBrowserKind,
        allow_keyring_access: bool,
        consent_reason: impl Into<String>,
    ) -> Result<Self, MigrationError> {
        let reason = consent_reason.into();
        if reason.trim().is_empty() {
            return Err(MigrationError::Unauthorized(
                "explicit user consent reason must not be empty".to_owned(),
            ));
        }

        Ok(Self {
            browser,
            allow_keyring_access,
            revoked: false,
            consent_reason: reason,
        })
    }

    /// Returns the browser kind this authorization applies to.
    pub fn browser(&self) -> DesktopBrowserKind {
        self.browser
    }

    /// Returns whether the user explicitly authorized OS keyring access.
    pub fn allows_keyring_access(&self) -> bool {
        self.allow_keyring_access
    }

    /// Returns whether this authorization token is currently active (not revoked).
    pub fn is_active(&self) -> bool {
        !self.revoked
    }

    /// Revokes this authorization token so subsequent scrape attempts fail.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Validates that this token is active and matches the requested browser.
    pub fn validate_for(&self, browser: DesktopBrowserKind) -> Result<(), MigrationError> {
        if self.revoked {
            return Err(MigrationError::Unauthorized(
                "profile scrape authorization has been revoked".to_owned(),
            ));
        }
        if self.browser != browser {
            return Err(MigrationError::Unauthorized(format!(
                "authorization granted for {} cannot be used to scrape {}",
                self.browser, browser
            )));
        }
        Ok(())
    }
}

/// Sensitive desktop profile or OS keyring buffer automatically wiped from
/// memory on drop via [`ZeroizeOnDrop`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SensitiveProfileBuffer {
    bytes: Vec<u8>,
}

impl SensitiveProfileBuffer {
    /// Wraps sensitive bytes in a buffer that is zeroized when dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Returns a read-only view of the buffered bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of buffered bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the buffer contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Immediately wipes and clears the buffered bytes.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for SensitiveProfileBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensitiveProfileBuffer")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Validates that a desktop profile scrape request carries an active,
/// browser-matching [`ProfileScrapeAuthorization`] token.
pub fn validate_scrape_authorization(
    location: &DesktopProfileLocation,
    authorization: Option<&ProfileScrapeAuthorization>,
) -> Result<(), MigrationError> {
    let token = authorization.ok_or_else(|| {
        MigrationError::Unauthorized(
            "explicit user authorization is required to scrape desktop profiles".to_owned(),
        )
    })?;
    token.validate_for(location.browser)
}
