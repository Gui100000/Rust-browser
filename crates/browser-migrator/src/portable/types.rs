use std::fmt;

use browser_core::BrowserConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned during portable or desktop browser migration.
#[derive(Debug, Error)]
pub enum MigrationError {
    /// Failed to serialize or deserialize a portable migration bundle as JSON.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// The decoded migration bundle uses an unsupported schema version.
    #[error("unsupported bundle version: {0}")]
    UnsupportedVersion(u32),

    /// A requested desktop browser profile could not be located on disk.
    #[error("desktop profile not found: {0}")]
    ProfileNotFound(String),

    /// A migration bundle failed security or schema validation rules.
    #[error("validation error: {0}")]
    Validation(String),

    /// Desktop profile scraping was attempted without valid explicit user consent.
    #[error("unauthorized desktop profile access: {0}")]
    Unauthorized(String),

    /// A desktop profile path failed traversal, tilde, root-containment, or symlink checks.
    #[error("invalid desktop profile path: {0}")]
    InvalidProfilePath(String),

    /// An encoded portable migration bundle exceeded [`super::MAX_PORTABLE_BUNDLE_BYTES`].
    #[error(
        "portable migration bundle exceeds maximum size of {max_bytes} bytes (got {actual_bytes} bytes)"
    )]
    PayloadTooLarge {
        /// Actual byte length of the rejected payload.
        actual_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
    },

    /// Failed to encrypt or decrypt an [`EncryptedPortableBundle`] (e.g., empty passphrase,
    /// malformed envelope, unsupported KDF/cipher parameters, or authentication tag failure).
    #[error("decryption error: {0}")]
    Decryption(String),

    /// An input file or database uses an unsupported binary format, encoding, or schema feature.
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
}

/// Cross-platform portable bookmark record.
///
/// Implements a redacted [`fmt::Debug`] representation so bookmark titles,
/// URLs, and folder names are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableBookmark {
    /// Human-readable title of the bookmark.
    pub title: String,
    /// Destination URL of the bookmark.
    pub url: String,
    /// Optional bookmark folder or collection name.
    pub folder: Option<String>,
}

impl fmt::Debug for PortableBookmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableBookmark")
            .field("title", &"[REDACTED]")
            .field("url", &"[REDACTED]")
            .field("folder", &self.folder.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Cross-platform portable browsing history record.
///
/// Implements a redacted [`fmt::Debug`] representation so visited URLs and
/// page titles are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableHistoryEntry {
    /// Visited page URL.
    pub url: String,
    /// Recorded page title.
    pub title: String,
    /// Number of recorded visits to this URL.
    pub visit_count: u64,
}

impl fmt::Debug for PortableHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableHistoryEntry")
            .field("url", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("visit_count", &self.visit_count)
            .finish()
    }
}

/// Cross-platform portable settings snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortableSettings {
    /// Serialized browser configuration snapshot.
    pub config: BrowserConfig,
}

/// Self-contained portable migration bundle safe for Desktop, Android, and iOS.
///
/// Implements a redacted [`fmt::Debug`] representation that exposes only the
/// schema version and item counts so bookmark URLs, history entries, and
/// settings URLs are never leaked into debug logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PortableMigrationBundle {
    /// Schema format version (currently `1`).
    pub schema_version: u32,
    /// Portable bookmark entries included in the bundle.
    pub bookmarks: Vec<PortableBookmark>,
    /// Portable browsing history entries included in the bundle.
    pub history: Vec<PortableHistoryEntry>,
    /// Portable browser configuration snapshot.
    pub settings: PortableSettings,
}

impl fmt::Debug for PortableMigrationBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableMigrationBundle")
            .field("schema_version", &self.schema_version)
            .field("bookmarks_count", &self.bookmarks.len())
            .field("history_count", &self.history.len())
            .finish_non_exhaustive()
    }
}

impl Default for PortableMigrationBundle {
    fn default() -> Self {
        Self {
            schema_version: 1,
            bookmarks: Vec::new(),
            history: Vec::new(),
            settings: PortableSettings {
                config: BrowserConfig::default(),
            },
        }
    }
}

/// Category filter controlling which data domains are included in an encrypted portable export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSelection {
    /// Include bookmarks in the exported bundle.
    pub include_bookmarks: bool,
    /// Include browsing history in the exported bundle.
    pub include_history: bool,
    /// Include browser settings in the exported bundle (otherwise reset to safe defaults).
    pub include_settings: bool,
}

impl Default for ExportSelection {
    fn default() -> Self {
        Self {
            include_bookmarks: true,
            include_history: true,
            include_settings: true,
        }
    }
}

impl ExportSelection {
    /// Returns a filtered copy of `bundle` containing only the categories selected by `self`.
    #[must_use]
    pub fn apply(&self, bundle: &PortableMigrationBundle) -> PortableMigrationBundle {
        PortableMigrationBundle {
            schema_version: bundle.schema_version,
            bookmarks: if self.include_bookmarks {
                bundle.bookmarks.clone()
            } else {
                Vec::new()
            },
            history: if self.include_history {
                bundle.history.clone()
            } else {
                Vec::new()
            },
            settings: if self.include_settings {
                bundle.settings.clone()
            } else {
                PortableSettings {
                    config: BrowserConfig::default(),
                }
            },
        }
    }
}

/// Versioned JSON envelope for an Argon2id + XChaCha20Poly1305 encrypted portable bundle.
///
/// Implements a redacted [`fmt::Debug`] representation so salt, nonce, and ciphertext
/// payloads are never leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPortableBundle {
    /// Envelope format version (currently [`super::ENCRYPTED_BUNDLE_VERSION`]).
    pub version: u32,
    /// Key derivation algorithm identifier (`"argon2id"`).
    pub kdf: String,
    /// Argon2id memory cost in KiB.
    pub kdf_memory_kib: u32,
    /// Argon2id time cost (iterations).
    pub kdf_iterations: u32,
    /// Argon2id parallelism degree (lanes).
    pub kdf_parallelism: u32,
    /// AEAD cipher identifier (`"xchacha20poly1305"`).
    pub cipher: String,
    /// Standard Base64-encoded 16-byte random salt for Argon2id.
    pub salt_b64: String,
    /// Standard Base64-encoded 24-byte random nonce for XChaCha20Poly1305.
    pub nonce_b64: String,
    /// Standard Base64-encoded XChaCha20Poly1305 ciphertext (including 16-byte authentication tag).
    pub ciphertext_b64: String,
}

impl fmt::Debug for EncryptedPortableBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedPortableBundle")
            .field("version", &self.version)
            .field("kdf", &self.kdf)
            .field("kdf_memory_kib", &self.kdf_memory_kib)
            .field("kdf_iterations", &self.kdf_iterations)
            .field("kdf_parallelism", &self.kdf_parallelism)
            .field("cipher", &self.cipher)
            .field("salt_b64", &"[REDACTED]")
            .field("nonce_b64", &"[REDACTED]")
            .field("ciphertext_b64", &"[REDACTED]")
            .finish()
    }
}
