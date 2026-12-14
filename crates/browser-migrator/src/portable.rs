use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use browser_core::{BrowserConfig, config::validate_safe_url};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use getrandom::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum accepted byte length for an encoded portable migration bundle (10 MiB).
pub const MAX_PORTABLE_BUNDLE_BYTES: usize = 10 * 1024 * 1024;

/// Format version for [`EncryptedPortableBundle`] envelopes.
pub const ENCRYPTED_BUNDLE_VERSION: u32 = 1;

const KDF_ALGORITHM_ID: &str = "argon2id";
const CIPHER_ALGORITHM_ID: &str = "xchacha20poly1305";
const ENCRYPTED_BUNDLE_SALT_LEN: usize = 16;
const ENCRYPTED_BUNDLE_NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;
const DERIVED_KEY_LEN: usize = 32;

// OWASP-aligned Argon2id defaults and import DoS bounds.
const DEFAULT_KDF_MEMORY_KIB: u32 = Params::DEFAULT_M_COST;
const DEFAULT_KDF_ITERATIONS: u32 = Params::DEFAULT_T_COST;
const DEFAULT_KDF_PARALLELISM: u32 = Params::DEFAULT_P_COST;
const MIN_KDF_MEMORY_KIB: u32 = 8;
const MAX_KDF_MEMORY_KIB: u32 = 262_144;
const MIN_KDF_ITERATIONS: u32 = 1;
const MAX_KDF_ITERATIONS: u32 = 16;
const MIN_KDF_PARALLELISM: u32 = 1;
const MAX_KDF_PARALLELISM: u32 = 16;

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

    /// An encoded portable migration bundle exceeded [`MAX_PORTABLE_BUNDLE_BYTES`].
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
    /// Envelope format version (currently [`ENCRYPTED_BUNDLE_VERSION`]).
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

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKey([u8; DERIVED_KEY_LEN]);

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizingString(String);

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizingBytes(Vec<u8>);

fn build_envelope_aad(
    version: u32,
    kdf: &str,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    cipher: &str,
) -> String {
    format!(
        "rust-browser-portable-v{version}:{kdf}:{kdf_memory_kib}:{kdf_iterations}:{kdf_parallelism}:{cipher}"
    )
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<DerivedKey, MigrationError> {
    if passphrase.is_empty() {
        return Err(MigrationError::Decryption(
            "passphrase must not be empty".to_owned(),
        ));
    }

    let params = Params::new(memory_kib, iterations, parallelism, Some(DERIVED_KEY_LEN))
        .map_err(|_| MigrationError::Decryption("invalid Argon2id KDF parameters".to_owned()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = DerivedKey([0u8; DERIVED_KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key.0)
        .map_err(|_| MigrationError::Decryption("Argon2id key derivation failed".to_owned()))?;
    Ok(key)
}

fn encrypt_plaintext_json(
    plaintext_json: ZeroizingString,
    passphrase: &str,
) -> Result<String, MigrationError> {
    if passphrase.is_empty() {
        return Err(MigrationError::Decryption(
            "passphrase must not be empty".to_owned(),
        ));
    }
    if plaintext_json.0.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: plaintext_json.0.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let mut salt = [0u8; ENCRYPTED_BUNDLE_SALT_LEN];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| MigrationError::Decryption("OS random number generator failed".to_owned()))?;

    let mut nonce_bytes = [0u8; ENCRYPTED_BUNDLE_NONCE_LEN];
    SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|_| MigrationError::Decryption("OS random number generator failed".to_owned()))?;

    let key = derive_key(
        passphrase,
        &salt,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_envelope_aad(
        ENCRYPTED_BUNDLE_VERSION,
        KDF_ALGORITHM_ID,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
        CIPHER_ALGORITHM_ID,
    );

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext_json.0.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| MigrationError::Decryption("authenticated encryption failed".to_owned()))?;

    let envelope = EncryptedPortableBundle {
        version: ENCRYPTED_BUNDLE_VERSION,
        kdf: KDF_ALGORITHM_ID.to_owned(),
        kdf_memory_kib: DEFAULT_KDF_MEMORY_KIB,
        kdf_iterations: DEFAULT_KDF_ITERATIONS,
        kdf_parallelism: DEFAULT_KDF_PARALLELISM,
        cipher: CIPHER_ALGORITHM_ID.to_owned(),
        salt_b64: BASE64_STANDARD.encode(salt),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
    };

    let encoded = serde_json::to_string_pretty(&envelope)?;
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(encoded)
}

fn decrypt_envelope_to_json(
    encoded: &str,
    passphrase: &str,
) -> Result<ZeroizingBytes, MigrationError> {
    if passphrase.is_empty() {
        return Err(MigrationError::Decryption(
            "passphrase must not be empty".to_owned(),
        ));
    }
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let envelope: EncryptedPortableBundle = serde_json::from_str(encoded).map_err(|_| {
        MigrationError::Decryption("malformed encrypted portable bundle envelope".to_owned())
    })?;

    if envelope.version != ENCRYPTED_BUNDLE_VERSION {
        return Err(MigrationError::Decryption(format!(
            "unsupported encrypted bundle version: {}",
            envelope.version
        )));
    }
    if envelope.kdf != KDF_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            "unsupported KDF algorithm in encrypted bundle".to_owned(),
        ));
    }
    if envelope.cipher != CIPHER_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            "unsupported cipher algorithm in encrypted bundle".to_owned(),
        ));
    }
    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&envelope.kdf_memory_kib)
        || !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&envelope.kdf_iterations)
        || !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&envelope.kdf_parallelism)
    {
        return Err(MigrationError::Decryption(
            "encrypted bundle KDF parameters are outside allowed safety bounds".to_owned(),
        ));
    }

    let salt = BASE64_STANDARD
        .decode(&envelope.salt_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 salt in envelope".to_owned()))?;
    if salt.len() != ENCRYPTED_BUNDLE_SALT_LEN {
        return Err(MigrationError::Decryption(
            "unexpected salt length in encrypted bundle".to_owned(),
        ));
    }

    let nonce_vec = BASE64_STANDARD
        .decode(&envelope.nonce_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 nonce in envelope".to_owned()))?;
    let nonce_bytes: [u8; ENCRYPTED_BUNDLE_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        MigrationError::Decryption("unexpected nonce length in encrypted bundle".to_owned())
    })?;

    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| {
            MigrationError::Decryption("invalid Base64 ciphertext in envelope".to_owned())
        })?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(MigrationError::Decryption(
            "ciphertext is shorter than required authentication tag".to_owned(),
        ));
    }
    if ciphertext.len().saturating_sub(AEAD_TAG_LEN) > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: ciphertext.len().saturating_sub(AEAD_TAG_LEN),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let key = derive_key(
        passphrase,
        &salt,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_envelope_aad(
        envelope.version,
        &envelope.kdf,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
        &envelope.cipher,
    );

    let plaintext = ZeroizingBytes(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                MigrationError::Decryption(
                    "authentication failed: wrong passphrase or tampered ciphertext".to_owned(),
                )
            })?,
    );

    if plaintext.0.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: plaintext.0.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    Ok(plaintext)
}

/// Cross-platform portable import/export trait requiring zero desktop FS or OS keyring APIs.
pub trait PortableMigrator: Send + Sync {
    /// Serializes `bundle` into a portable string representation.
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError>;
    /// Parses and validates an encoded portable migration bundle.
    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError>;

    /// Filters `bundle` according to `selection` and encrypts it with `passphrase`
    /// into a versioned [`EncryptedPortableBundle`] JSON envelope.
    fn export_encrypted_bundle(
        &self,
        bundle: &PortableMigrationBundle,
        passphrase: &str,
        selection: ExportSelection,
    ) -> Result<String, MigrationError> {
        if passphrase.is_empty() {
            return Err(MigrationError::Decryption(
                "passphrase must not be empty".to_owned(),
            ));
        }
        let filtered = selection.apply(bundle);
        let plaintext_json = ZeroizingString(self.export_bundle(&filtered)?);
        encrypt_plaintext_json(plaintext_json, passphrase)
    }

    /// Decrypts and validates a versioned [`EncryptedPortableBundle`] JSON envelope
    /// using `passphrase`.
    fn import_encrypted_bundle(
        &self,
        encoded: &str,
        passphrase: &str,
    ) -> Result<PortableMigrationBundle, MigrationError> {
        let plaintext = decrypt_envelope_to_json(encoded, passphrase)?;
        let plaintext_str = std::str::from_utf8(&plaintext.0).map_err(|_| {
            MigrationError::Decryption("decrypted payload is not valid UTF-8".to_owned())
        })?;
        self.import_bundle(plaintext_str)
    }
}

/// Pure-Rust JSON implementation of [`PortableMigrator`].
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     JsonPortableMigrator, PortableBookmark, PortableMigrationBundle, PortableMigrator,
/// };
///
/// let migrator = JsonPortableMigrator;
/// let mut bundle = PortableMigrationBundle::default();
/// bundle.bookmarks.push(PortableBookmark {
///     title: "Rust".to_owned(),
///     url: "https://www.rust-lang.org".to_owned(),
///     folder: Some("Dev".to_owned()),
/// });
///
/// let encoded = migrator.export_bundle(&bundle).expect("export should succeed");
/// let decoded = migrator.import_bundle(&encoded).expect("import should succeed");
/// assert_eq!(decoded, bundle);
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonPortableMigrator;

impl PortableMigrator for JsonPortableMigrator {
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError> {
        Ok(serde_json::to_string_pretty(bundle)?)
    }

    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError> {
        if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: encoded.len(),
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }

        let bundle: PortableMigrationBundle = serde_json::from_str(encoded)?;
        if bundle.schema_version != 1 {
            return Err(MigrationError::UnsupportedVersion(bundle.schema_version));
        }

        bundle
            .settings
            .config
            .validate()
            .map_err(|err| MigrationError::Validation(err.to_string()))?;

        if !bundle.settings.config.privacy.strict_taint_firewall {
            return Err(MigrationError::Validation(
                "migration bundle cannot disable strict_taint_firewall".to_owned(),
            ));
        }

        if !bundle.settings.config.agent.zero_token_sleep_enabled {
            return Err(MigrationError::Validation(
                "migration bundle cannot disable zero_token_sleep_enabled".to_owned(),
            ));
        }

        for (index, bookmark) in bundle.bookmarks.iter().enumerate() {
            validate_safe_url(&bookmark.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed bookmark URL at index {index}: {err}"
                ))
            })?;
        }

        for (index, entry) in bundle.history.iter().enumerate() {
            validate_safe_url(&entry.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed history URL at index {index}: {err}"
                ))
            })?;
        }

        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_bundle_round_trips_without_desktop_assumptions() {
        let migrator = JsonPortableMigrator;
        let mut bundle = PortableMigrationBundle::default();
        bundle.bookmarks.push(PortableBookmark {
            title: "Rust".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Dev".to_owned()),
        });
        bundle.history.push(PortableHistoryEntry {
            url: "https://docs.rs".to_owned(),
            title: "Docs.rs".to_owned(),
            visit_count: 5,
        });

        let encoded = migrator
            .export_bundle(&bundle)
            .expect("portable export should succeed");
        let decoded = migrator
            .import_bundle(&encoded)
            .expect("portable import should succeed");
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn import_bundle_rejects_security_downgrades_and_unbounded_circuit_breaker() {
        let migrator = JsonPortableMigrator;

        let mut no_taint = PortableMigrationBundle::default();
        no_taint.settings.config.privacy.strict_taint_firewall = false;
        let encoded = migrator.export_bundle(&no_taint).expect("export");
        assert!(matches!(
            migrator.import_bundle(&encoded),
            Err(MigrationError::Validation(_))
        ));

        let mut no_sleep = PortableMigrationBundle::default();
        no_sleep.settings.config.agent.zero_token_sleep_enabled = false;
        let encoded = migrator.export_bundle(&no_sleep).expect("export");
        assert!(matches!(
            migrator.import_bundle(&encoded),
            Err(MigrationError::Validation(_))
        ));

        for bad_repeats in [0, u32::MAX] {
            let mut bad_cb = PortableMigrationBundle::default();
            bad_cb.settings.config.agent.circuit_breaker_max_repeats = bad_repeats;
            let encoded = migrator.export_bundle(&bad_cb).expect("export");
            assert!(matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ));
        }
    }

    #[test]
    fn import_bundle_rejects_unsafe_homepage_bookmark_and_history_urls() {
        let migrator = JsonPortableMigrator;
        let unsafe_urls = [
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "  file:///etc/passwd  ",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "http://localhost:8080/",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://[::1]/",
        ];

        for bad_url in unsafe_urls {
            let mut bad_homepage = PortableMigrationBundle::default();
            bad_homepage.settings.config.default_homepage = bad_url.to_owned();
            let encoded = migrator.export_bundle(&bad_homepage).expect("export");
            assert!(
                matches!(
                    migrator.import_bundle(&encoded),
                    Err(MigrationError::Validation(_))
                ),
                "expected homepage '{bad_url}' to be rejected"
            );

            let mut bad_bookmark = PortableMigrationBundle::default();
            bad_bookmark.bookmarks.push(PortableBookmark {
                title: "Bad".to_owned(),
                url: bad_url.to_owned(),
                folder: None,
            });
            let encoded = migrator.export_bundle(&bad_bookmark).expect("export");
            assert!(
                matches!(
                    migrator.import_bundle(&encoded),
                    Err(MigrationError::Validation(_))
                ),
                "expected bookmark '{bad_url}' to be rejected"
            );

            let mut bad_history = PortableMigrationBundle::default();
            bad_history.history.push(PortableHistoryEntry {
                url: bad_url.to_owned(),
                title: "Bad".to_owned(),
                visit_count: 1,
            });
            let encoded = migrator.export_bundle(&bad_history).expect("export");
            assert!(
                matches!(
                    migrator.import_bundle(&encoded),
                    Err(MigrationError::Validation(_))
                ),
                "expected history '{bad_url}' to be rejected"
            );
        }
    }

    #[test]
    fn import_bundle_rejects_oversized_payload_before_deserialization() {
        let migrator = JsonPortableMigrator;
        let oversized = " ".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
        assert!(matches!(
            migrator.import_bundle(&oversized),
            Err(MigrationError::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            }) if actual_bytes == MAX_PORTABLE_BUNDLE_BYTES + 1
                && max_bytes == MAX_PORTABLE_BUNDLE_BYTES
        ));
    }

    #[test]
    fn import_bundle_rejects_unsupported_version_and_malformed_json() {
        let migrator = JsonPortableMigrator;

        for bad_version in [0, 2, u32::MAX] {
            let bundle = PortableMigrationBundle {
                schema_version: bad_version,
                ..PortableMigrationBundle::default()
            };
            let encoded = migrator.export_bundle(&bundle).expect("export");
            assert!(matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::UnsupportedVersion(version)) if version == bad_version
            ));
        }

        let err = migrator
            .import_bundle("{not valid json")
            .expect_err("malformed JSON must fail");
        assert!(matches!(err, MigrationError::Serialization(_)));
    }

    #[test]
    fn serialization_error_preserves_serde_json_error_source() {
        use std::error::Error;

        let migrator = JsonPortableMigrator;
        let err = migrator
            .import_bundle("{invalid json")
            .expect_err("invalid JSON should return MigrationError::Serialization");

        assert!(matches!(err, MigrationError::Serialization(_)));
        let source = err
            .source()
            .expect("MigrationError::Serialization must expose underlying error source");
        assert!(source.downcast_ref::<serde_json::Error>().is_some());
    }

    #[test]
    fn portable_types_redact_sensitive_fields_in_debug_output() {
        let bookmark = PortableBookmark {
            title: "Secret Banking Portal".to_owned(),
            url: "https://bank.example.org/account?token=secret123".to_owned(),
            folder: Some("Private Finance".to_owned()),
        };
        let bookmark_debug = format!("{bookmark:?}");
        assert!(bookmark_debug.contains("PortableBookmark"));
        assert!(!bookmark_debug.contains("Secret Banking Portal"));
        assert!(!bookmark_debug.contains("bank.example.org"));
        assert!(!bookmark_debug.contains("secret123"));
        assert!(!bookmark_debug.contains("Private Finance"));

        let history = PortableHistoryEntry {
            url: "https://medical.example.org/records/42".to_owned(),
            title: "Confidential Lab Results".to_owned(),
            visit_count: 7,
        };
        let history_debug = format!("{history:?}");
        assert!(history_debug.contains("PortableHistoryEntry"));
        assert!(history_debug.contains("7"));
        assert!(!history_debug.contains("medical.example.org"));
        assert!(!history_debug.contains("Confidential Lab Results"));

        let mut bundle = PortableMigrationBundle::default();
        bundle.settings.config.default_homepage = "https://private-home.example.org".to_owned();
        bundle.bookmarks.push(bookmark);
        bundle.history.push(history);
        let bundle_debug = format!("{bundle:?}");
        assert!(bundle_debug.contains("PortableMigrationBundle"));
        assert!(bundle_debug.contains("bookmarks_count: 1"));
        assert!(bundle_debug.contains("history_count: 1"));
        assert!(!bundle_debug.contains("bank.example.org"));
        assert!(!bundle_debug.contains("medical.example.org"));
        assert!(!bundle_debug.contains("private-home.example.org"));
    }

    #[test]
    fn import_bundle_redacts_disallowed_bookmark_and_history_urls_with_index() {
        let migrator = JsonPortableMigrator;

        let mut bad_bookmark = PortableMigrationBundle::default();
        bad_bookmark.bookmarks.push(PortableBookmark {
            title: "Safe".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: None,
        });
        bad_bookmark.bookmarks.push(PortableBookmark {
            title: "Secret Credential URL".to_owned(),
            url: "https://alice:supersecret@example.org/private?token=leak123".to_owned(),
            folder: None,
        });
        let encoded = migrator.export_bundle(&bad_bookmark).expect("export");
        let err = migrator
            .import_bundle(&encoded)
            .expect_err("bookmark with userinfo must be rejected");
        let msg = err.to_string();
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(
            msg.contains("index 1"),
            "error should include zero-based index 1: {msg}"
        );
        assert!(
            !msg.contains("alice")
                && !msg.contains("supersecret")
                && !msg.contains("leak123")
                && !msg.contains("example.org"),
            "validation error must not leak raw bookmark URL or credentials: {msg}"
        );

        let mut bad_history = PortableMigrationBundle::default();
        bad_history.history.push(PortableHistoryEntry {
            url: "http://169.254.169.254/latest/meta-data/iam/security-credentials/".to_owned(),
            title: "Metadata".to_owned(),
            visit_count: 1,
        });
        let encoded = migrator.export_bundle(&bad_history).expect("export");
        let err = migrator
            .import_bundle(&encoded)
            .expect_err("metadata history URL must be rejected");
        let msg = err.to_string();
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(
            msg.contains("index 0"),
            "error should include zero-based index 0: {msg}"
        );
        assert!(
            !msg.contains("169.254.169.254") && !msg.contains("security-credentials"),
            "validation error must not leak raw history URL: {msg}"
        );
    }

    #[test]
    fn encrypted_bundle_round_trips_and_hides_plaintext_fields() {
        let migrator = JsonPortableMigrator;
        let mut bundle = PortableMigrationBundle::default();
        bundle.settings.config.default_homepage = "https://www.rust-lang.org".to_owned();
        bundle.bookmarks.push(PortableBookmark {
            title: "Secret Banking Portal".to_owned(),
            url: "https://bank.example.org/account".to_owned(),
            folder: Some("Finance".to_owned()),
        });
        bundle.history.push(PortableHistoryEntry {
            url: "https://docs.rs/chacha20poly1305".to_owned(),
            title: "XChaCha20Poly1305 Docs".to_owned(),
            visit_count: 3,
        });

        let passphrase = "correct-horse-battery-staple";
        let encoded = migrator
            .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
            .expect("encrypted export should succeed");

        // Ciphertext envelope must not leak plaintext URLs, titles, or passphrase.
        assert!(!encoded.contains("bank.example.org"));
        assert!(!encoded.contains("Secret Banking Portal"));
        assert!(!encoded.contains("docs.rs"));
        assert!(!encoded.contains(passphrase));

        // Envelope debug output must redact salt, nonce, and ciphertext.
        let envelope: EncryptedPortableBundle =
            serde_json::from_str(&encoded).expect("envelope should be valid JSON");
        assert_eq!(envelope.version, ENCRYPTED_BUNDLE_VERSION);
        assert_eq!(envelope.kdf, "argon2id");
        assert_eq!(envelope.cipher, "xchacha20poly1305");
        let envelope_debug = format!("{envelope:?}");
        assert!(envelope_debug.contains("EncryptedPortableBundle"));
        assert!(!envelope_debug.contains(&envelope.salt_b64));
        assert!(!envelope_debug.contains(&envelope.nonce_b64));
        assert!(!envelope_debug.contains(&envelope.ciphertext_b64));

        // Round-trip decryption restores the exact bundle.
        let decoded = migrator
            .import_encrypted_bundle(&encoded, passphrase)
            .expect("encrypted import should succeed");
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn encrypted_bundle_rejects_empty_passphrase_wrong_passphrase_and_tampering() {
        let migrator = JsonPortableMigrator;
        let bundle = PortableMigrationBundle::default();

        // Empty passphrase rejected on export and import before KDF.
        assert!(matches!(
            migrator.export_encrypted_bundle(&bundle, "", ExportSelection::default()),
            Err(MigrationError::Decryption(_))
        ));
        assert!(matches!(
            migrator.import_encrypted_bundle("{}", ""),
            Err(MigrationError::Decryption(_))
        ));

        let passphrase = "strong-test-passphrase";
        let encoded = migrator
            .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
            .expect("encrypted export should succeed");

        // Wrong passphrase fails Poly1305 authentication.
        let err = migrator
            .import_encrypted_bundle(&encoded, "wrong-passphrase")
            .expect_err("wrong passphrase must fail decryption");
        assert!(matches!(err, MigrationError::Decryption(_)));
        assert!(!err.to_string().contains("wrong-passphrase"));

        // Tampered ciphertext byte fails authentication.
        let mut tampered_ct: EncryptedPortableBundle =
            serde_json::from_str(&encoded).expect("parse envelope");
        let mut ct_bytes = BASE64_STANDARD
            .decode(&tampered_ct.ciphertext_b64)
            .expect("decode ciphertext");
        ct_bytes[0] ^= 0xff;
        tampered_ct.ciphertext_b64 = BASE64_STANDARD.encode(ct_bytes);
        let tampered_ct_json = serde_json::to_string(&tampered_ct).expect("serialize");
        assert!(matches!(
            migrator.import_encrypted_bundle(&tampered_ct_json, passphrase),
            Err(MigrationError::Decryption(_))
        ));

        // Tampered KDF parameter (AAD mismatch) fails authentication.
        let mut tampered_aad: EncryptedPortableBundle =
            serde_json::from_str(&encoded).expect("parse envelope");
        tampered_aad.kdf_iterations = tampered_aad.kdf_iterations.saturating_add(1);
        let tampered_aad_json = serde_json::to_string(&tampered_aad).expect("serialize");
        assert!(matches!(
            migrator.import_encrypted_bundle(&tampered_aad_json, passphrase),
            Err(MigrationError::Decryption(_))
        ));

        // Excessive KDF memory cost is rejected before running Argon2id.
        let mut dos_envelope: EncryptedPortableBundle =
            serde_json::from_str(&encoded).expect("parse envelope");
        dos_envelope.kdf_memory_kib = u32::MAX;
        let dos_json = serde_json::to_string(&dos_envelope).expect("serialize");
        assert!(matches!(
            migrator.import_encrypted_bundle(&dos_json, passphrase),
            Err(MigrationError::Decryption(_))
        ));

        // Oversized ciphertext envelope is rejected before JSON parsing.
        let oversized = "x".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
        assert!(matches!(
            migrator.import_encrypted_bundle(&oversized, passphrase),
            Err(MigrationError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn encrypted_export_applies_category_selection_filters() {
        let migrator = JsonPortableMigrator;
        let mut bundle = PortableMigrationBundle::default();
        bundle.settings.config.default_homepage = "https://custom.example.org".to_owned();
        bundle.bookmarks.push(PortableBookmark {
            title: "Rust".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Dev".to_owned()),
        });
        bundle.history.push(PortableHistoryEntry {
            url: "https://crates.io".to_owned(),
            title: "crates.io".to_owned(),
            visit_count: 9,
        });

        let passphrase = "filter-test-passphrase";

        // Bookmarks only: history cleared and settings reset to safe defaults.
        let bookmarks_only = ExportSelection {
            include_bookmarks: true,
            include_history: false,
            include_settings: false,
        };
        let encoded = migrator
            .export_encrypted_bundle(&bundle, passphrase, bookmarks_only)
            .expect("bookmarks-only export");
        let decoded = migrator
            .import_encrypted_bundle(&encoded, passphrase)
            .expect("bookmarks-only import");
        assert_eq!(decoded.bookmarks, bundle.bookmarks);
        assert!(decoded.history.is_empty());
        assert_eq!(decoded.settings.config, BrowserConfig::default());

        // History + settings only: bookmarks cleared, custom settings preserved.
        let history_and_settings = ExportSelection {
            include_bookmarks: false,
            include_history: true,
            include_settings: true,
        };
        let encoded = migrator
            .export_encrypted_bundle(&bundle, passphrase, history_and_settings)
            .expect("history+settings export");
        let decoded = migrator
            .import_encrypted_bundle(&encoded, passphrase)
            .expect("history+settings import");
        assert!(decoded.bookmarks.is_empty());
        assert_eq!(decoded.history, bundle.history);
        assert_eq!(
            decoded.settings.config.default_homepage,
            "https://custom.example.org"
        );
    }
}
