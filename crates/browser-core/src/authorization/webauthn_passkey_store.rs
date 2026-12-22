//! Hardened encrypted storage backend and key material for [`super::PasskeyWebAuthnProvider`].
//!
//! Compiled strictly behind `#[cfg(feature = "webauthn")]`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use passkey::crypto::CoseKey;
use passkey::crypto::coset::CborSerializable;
use passkey::types::ctap2::{Ctap2Error, StatusCode};
use passkey::types::webauthn::PublicKeyCredentialDescriptor;
use passkey::types::{Bytes, CredentialExtensions, Passkey, StoredHmacSecret};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::webauthn::WebAuthnError;
use crate::error::CoreError;
use crate::vault::{ApiKeyVault, SecretApiKey, VaultKeyHandle};

/// Current supported schema version for encrypted `redb` passkey databases (`passkeys.redb`).
pub(super) const PASSKEY_STORE_SCHEMA_VERSION: u32 = 1;

const PASSKEY_STORE_LABEL: &str = "redb passkey store";
const PASSKEY_META_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("passkey_store_meta");
const PASSKEY_SCHEMA_VERSION_KEY: &str = "schema_version";
const PASSKEY_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("webauthn_passkeys_v1");

const ENVELOPE_VERSION_V1: u8 = 1;
const XNONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const AAD_PREFIX: &[u8] = b"rust-browser-webauthn-passkey-v1:";
const MASTER_KEY_KDF_DOMAIN: &[u8] = b"rust-browser:webauthn-passkey-storage-key:v1:";

/// Zeroizing 32-byte AEAD key material with redacted [`fmt::Debug`] output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct PasskeyKeyMaterial([u8; KEY_LEN]);

impl fmt::Debug for PasskeyKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyKeyMaterial([REDACTED])")
    }
}

impl PasskeyKeyMaterial {
    pub(super) fn generate_random() -> Result<Self, WebAuthnError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Failed to gather cryptographic randomness for passkey storage.".to_owned(),
        })?;
        Ok(Self(bytes))
    }

    /// Deterministically derives a domain-separated 32-byte passkey storage key from a
    /// caller-provided or platform-keystore-backed master secret.
    pub(super) fn derive_from_master_material(
        master_material: &[u8],
    ) -> Result<Self, WebAuthnError> {
        if master_material.is_empty() || master_material.iter().all(u8::is_ascii_whitespace) {
            return Err(WebAuthnError::ProviderFailure {
                reason: "Passkey storage master key must not be empty.".to_owned(),
            });
        }
        let mut hasher = Sha256::new();
        hasher.update(MASTER_KEY_KDF_DOMAIN);
        let len_u64 =
            u64::try_from(master_material.len()).map_err(|_| WebAuthnError::ProviderFailure {
                reason: "Passkey storage master key length is unsupported.".to_owned(),
            })?;
        hasher.update(len_u64.to_be_bytes());
        hasher.update(master_material);
        let mut digest = hasher.finalize();
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&digest);
        digest.zeroize();
        Ok(Self(key))
    }

    pub(super) fn from_vault_or_create(
        vault: &dyn ApiKeyVault,
        handle: &VaultKeyHandle,
    ) -> Result<Self, WebAuthnError> {
        match vault.get_key(handle) {
            Ok(Some(existing)) => decode_key_from_secret(&existing),
            Ok(None) => {
                let fresh = Self::generate_random()?;
                let mut encoded = BASE64_STANDARD.encode(fresh.0);
                let secret = SecretApiKey::new(encoded.clone()).map_err(|_| {
                    encoded.zeroize();
                    WebAuthnError::ProviderFailure {
                        reason: "Failed to wrap passkey storage key for the credential vault."
                            .to_owned(),
                    }
                })?;
                encoded.zeroize();
                vault
                    .store_key(handle, secret)
                    .map_err(|_| WebAuthnError::ProviderFailure {
                        reason:
                            "Failed to persist the passkey storage key in the credential vault."
                                .to_owned(),
                    })?;
                Ok(fresh)
            }
            Err(_) => Err(WebAuthnError::ProviderFailure {
                reason: "Failed to read the passkey storage key from the credential vault."
                    .to_owned(),
            }),
        }
    }

    fn seal(&self, credential_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let mut nonce_bytes = [0u8; XNONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Failed to generate an encryption nonce for passkey storage.".to_owned(),
        })?;
        let nonce = XNonce::from(nonce_bytes);
        let aad = build_aad(credential_id);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| WebAuthnError::ProviderFailure {
                reason: "Failed to encrypt passkey record.".to_owned(),
            })?;

        let mut envelope = Vec::with_capacity(1 + XNONCE_LEN + ciphertext.len());
        envelope.push(ENVELOPE_VERSION_V1);
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok(envelope)
    }

    fn unseal(&self, credential_id: &[u8], envelope: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
        if envelope.len() <= 1 + XNONCE_LEN || envelope[0] != ENVELOPE_VERSION_V1 {
            return Err(WebAuthnError::ProviderFailure {
                reason: "Stored passkey envelope is corrupted or uses an unsupported format."
                    .to_owned(),
            });
        }
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let nonce = XNonce::try_from(&envelope[1..=XNONCE_LEN]).map_err(|_| {
            WebAuthnError::ProviderFailure {
                reason: "Stored passkey nonce has an invalid length.".to_owned(),
            }
        })?;
        let aad = build_aad(credential_id);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &envelope[1 + XNONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| WebAuthnError::ProviderFailure {
                reason: "Failed to decrypt stored passkey record.".to_owned(),
            })
    }
}

fn build_aad(credential_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + credential_id.len());
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(credential_id);
    aad
}

fn decode_key_from_secret(secret: &SecretApiKey) -> Result<PasskeyKeyMaterial, WebAuthnError> {
    let mut decoded = BASE64_STANDARD
        .decode(secret.expose_secret().as_bytes())
        .map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Stored passkey encryption key is not valid base64.".to_owned(),
        })?;
    if decoded.len() != KEY_LEN {
        decoded.zeroize();
        return Err(WebAuthnError::ProviderFailure {
            reason: "Stored passkey encryption key has an invalid byte length.".to_owned(),
        });
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(PasskeyKeyMaterial(key))
}

#[derive(Serialize, Deserialize)]
struct StoredHmacSecretDto {
    cred_with_uv: Vec<u8>,
    cred_without_uv: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct StoredPasskeyRecord {
    cose_key_cbor: Vec<u8>,
    credential_id: Vec<u8>,
    rp_id: String,
    user_handle: Option<Vec<u8>>,
    username: Option<String>,
    user_display_name: Option<String>,
    counter: Option<u32>,
    hmac_secret: Option<StoredHmacSecretDto>,
}

impl Drop for StoredPasskeyRecord {
    fn drop(&mut self) {
        self.cose_key_cbor.zeroize();
        self.credential_id.zeroize();
        if let Some(ref mut handle) = self.user_handle {
            handle.zeroize();
        }
        if let Some(ref mut hmac) = self.hmac_secret {
            hmac.cred_with_uv.zeroize();
            if let Some(ref mut without_uv) = hmac.cred_without_uv {
                without_uv.zeroize();
            }
        }
    }
}

impl StoredPasskeyRecord {
    fn from_passkey(passkey: &Passkey) -> Result<Self, StatusCode> {
        let cose_key_cbor = passkey
            .key
            .clone()
            .to_vec()
            .map_err(|_| StatusCode::from(Ctap2Error::InvalidCredential))?;
        let hmac_secret = passkey
            .extensions
            .hmac_secret
            .as_ref()
            .map(|h| StoredHmacSecretDto {
                cred_with_uv: h.cred_with_uv.clone(),
                cred_without_uv: h.cred_without_uv.clone(),
            });
        Ok(Self {
            cose_key_cbor,
            credential_id: passkey.credential_id.to_vec(),
            rp_id: passkey.rp_id.clone(),
            user_handle: passkey.user_handle.as_ref().map(|b| b.to_vec()),
            username: passkey.username.clone(),
            user_display_name: passkey.user_display_name.clone(),
            counter: passkey.counter,
            hmac_secret,
        })
    }

    fn into_passkey(self) -> Result<Passkey, StatusCode> {
        let key = CoseKey::from_slice(&self.cose_key_cbor)
            .map_err(|_| StatusCode::from(Ctap2Error::InvalidCredential))?;
        let hmac_secret = self.hmac_secret.as_ref().map(|h| StoredHmacSecret {
            cred_with_uv: h.cred_with_uv.clone(),
            cred_without_uv: h.cred_without_uv.clone(),
        });
        Ok(Passkey {
            key,
            credential_id: Bytes::from(self.credential_id.clone()),
            rp_id: self.rp_id.clone(),
            user_handle: self.user_handle.clone().map(Bytes::from),
            username: self.username.clone(),
            user_display_name: self.user_display_name.clone(),
            counter: self.counter,
            extensions: CredentialExtensions { hmac_secret },
        })
    }
}

fn read_passkey_schema_version(read_txn: &redb::ReadTransaction) -> Result<Option<u32>, CoreError> {
    let has_legacy_table = match read_txn.open_table(PASSKEY_TABLE) {
        Ok(_) => true,
        Err(redb::TableError::TableDoesNotExist(_)) => false,
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect passkey table: {err}"
            )));
        }
    };

    match read_txn.open_table(PASSKEY_META_TABLE) {
        Ok(table) => match table.get(PASSKEY_SCHEMA_VERSION_KEY).map_err(|err| {
            CoreError::ConfigError(format!("failed to read passkey schema_version: {err}"))
        })? {
            Some(raw_ver) => {
                let parsed = u32::try_from(raw_ver.value()).map_err(|_| {
                    CoreError::ConfigError(format!(
                        "passkey store schema_version {} exceeds u32 range",
                        raw_ver.value()
                    ))
                })?;
                Ok(Some(parsed))
            }
            None if has_legacy_table => Ok(Some(0)),
            None => Ok(None),
        },
        Err(redb::TableError::TableDoesNotExist(_)) => {
            if has_legacy_table {
                Ok(Some(0))
            } else {
                Ok(None)
            }
        }
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to open passkey meta table: {err}"
        ))),
    }
}

fn migrate_passkey_step(write_txn: &WriteTransaction, from_version: u32) -> Result<(), CoreError> {
    match from_version {
        0 => {
            let _table = write_txn.open_table(PASSKEY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to open passkey table during v0 -> v1 migration: {err}"
                ))
            })?;
            Ok(())
        }
        other => Err(CoreError::ConfigError(format!(
            "unsupported passkey store migration step from schema_version {other}"
        ))),
    }
}

fn write_passkey_schema_version(
    write_txn: &WriteTransaction,
    version: u32,
) -> Result<(), CoreError> {
    let mut meta = write_txn.open_table(PASSKEY_META_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open passkey meta table: {err}"))
    })?;
    meta.insert(PASSKEY_SCHEMA_VERSION_KEY, u64::from(version))
        .map_err(|err| {
            CoreError::ConfigError(format!("failed to write passkey schema_version: {err}"))
        })?;
    Ok(())
}

#[cfg(feature = "persistence")]
fn open_hardened_passkey_db(path: &Path) -> Result<(Database, Option<u32>), CoreError> {
    crate::persistence::open_and_migrate_redb_store(
        path,
        PASSKEY_STORE_LABEL,
        PASSKEY_STORE_SCHEMA_VERSION,
        read_passkey_schema_version,
        migrate_passkey_step,
        write_passkey_schema_version,
    )
}

#[cfg(not(feature = "persistence"))]
fn open_hardened_passkey_db(path: &Path) -> Result<(Database, Option<u32>), CoreError> {
    use std::fs::OpenOptions;
    use std::io::{self, ErrorKind};
    use std::path::PathBuf;

    use crate::config_store::{
        MAX_RETAINED_SCHEMA_BACKUPS, backup_path_for, prune_old_versioned_backups,
        versioned_backup_path_for,
    };
    use crate::secure_fs;

    struct ProbeCleanup(PathBuf);
    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    crate::path_guard::validate_output_file_path(path, PASSKEY_STORE_LABEL)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    secure_fs::recover_prev_sibling_if_missing(path)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.len() == 0 => {
            return Err(CoreError::ConfigError(
                "passkey store file is empty or truncated".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect passkey store path: {err}"
            )));
        }
    }

    let open_rw = |target: &Path| -> Result<Database, CoreError> {
        let file = secure_fs::open_private_read_write_file(target, PASSKEY_STORE_LABEL)
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
        let backend = redb::backends::FileBackend::new(file);
        redb::Builder::new()
            .create_with_backend(backend)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to open {PASSKEY_STORE_LABEL}: {err}"))
            })
    };

    let detected_version = if path.exists() {
        match redb::ReadOnlyDatabase::open(path) {
            Ok(ro_db) => {
                let version = {
                    let read_txn = ro_db.begin_read().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to begin {PASSKEY_STORE_LABEL} read: {err}"
                        ))
                    })?;
                    read_passkey_schema_version(&read_txn)?
                };
                let _ = ro_db.close();
                version
            }
            Err(redb::DatabaseError::RepairAborted) => {
                let (probe_path, probe_file) =
                    secure_fs::create_exclusive_sibling_temp_file(path, "repair-probe")
                        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
                let _cleanup = ProbeCleanup(probe_path.clone());
                {
                    let mut probe_file = probe_file;
                    let mut open_src = OpenOptions::new();
                    open_src.read(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt as _;
                        let nofollow = crate::path_guard::unix_o_nofollow_flag();
                        if nofollow != 0 {
                            open_src.custom_flags(nofollow);
                        }
                    }
                    let mut src = open_src.open(path).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to open {PASSKEY_STORE_LABEL} '{}' for isolated repair probe: {err}",
                            path.display()
                        ))
                    })?;
                    let src_meta = src.metadata().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to inspect {PASSKEY_STORE_LABEL} '{}' for isolated repair probe: {err}",
                            path.display()
                        ))
                    })?;
                    if !src_meta.is_file() {
                        return Err(CoreError::ConfigError(format!(
                            "{PASSKEY_STORE_LABEL} '{}' must be a regular file",
                            path.display()
                        )));
                    }
                    let copied = io::copy(&mut src, &mut probe_file).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to copy {PASSKEY_STORE_LABEL} '{}' into isolated repair probe: {err}",
                            path.display()
                        ))
                    })?;
                    if copied != src_meta.len() {
                        return Err(CoreError::ConfigError(format!(
                            "isolated repair probe copy size mismatch for {PASSKEY_STORE_LABEL} '{}'",
                            path.display()
                        )));
                    }
                }
                let probe_db = open_rw(&probe_path)?;
                let version = {
                    let read_txn = probe_db.begin_read().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to begin {PASSKEY_STORE_LABEL} read during isolated repair probe: {err}"
                        ))
                    })?;
                    read_passkey_schema_version(&read_txn)?
                };
                drop(probe_db);
                version
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to inspect {PASSKEY_STORE_LABEL}: {err}"
                )));
            }
        }
    } else {
        None
    };

    if let Some(current_version) = detected_version
        && current_version > PASSKEY_STORE_SCHEMA_VERSION
    {
        let backup = backup_path_for(path);
        return Err(CoreError::ConfigError(format!(
            "unsupported future {PASSKEY_STORE_LABEL} schema_version {current_version} (maximum supported is {PASSKEY_STORE_SCHEMA_VERSION}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
            path.display(),
            backup.display()
        )));
    }

    let pre_upgrade_backup = if let Some(current_version) = detected_version
        && current_version < PASSKEY_STORE_SCHEMA_VERSION
    {
        let backup = versioned_backup_path_for(path, current_version);
        secure_fs::create_atomic_backup(path, &backup)
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
        let _ = prune_old_versioned_backups(path, MAX_RETAINED_SCHEMA_BACKUPS, Some(&backup));
        Some(backup)
    } else {
        None
    };

    let db = open_rw(path)?;
    secure_fs::harden_file_permissions(path, PASSKEY_STORE_LABEL)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    if let Some(current_version) = detected_version
        && current_version < PASSKEY_STORE_SCHEMA_VERSION
    {
        let backup_display = pre_upgrade_backup
            .as_ref()
            .map_or_else(|| backup_path_for(path), Clone::clone);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to begin {PASSKEY_STORE_LABEL} migration transaction: {err}; pre-upgrade backup preserved at '{}'",
                backup_display.display()
            ))
        })?;
        let mut version = current_version;
        while version < PASSKEY_STORE_SCHEMA_VERSION {
            migrate_passkey_step(&write_txn, version)?;
            version += 1;
            write_passkey_schema_version(&write_txn, version)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to commit {PASSKEY_STORE_LABEL} migration to schema_version {PASSKEY_STORE_SCHEMA_VERSION}: {err}; pre-upgrade backup preserved at '{}'",
                backup_display.display()
            ))
        })?;
    }

    Ok((db, detected_version))
}

enum PasskeyStorageBackend {
    Redb(Database),
    EphemeralMemory(BTreeMap<Vec<u8>, Vec<u8>>),
}

pub(super) struct EncryptedPasskeyStore {
    key: PasskeyKeyMaterial,
    backend: PasskeyStorageBackend,
}

impl fmt::Debug for EncryptedPasskeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.backend {
            PasskeyStorageBackend::Redb(_) => "redb",
            PasskeyStorageBackend::EphemeralMemory(_) => "ephemeral_memory",
        };
        f.debug_struct("EncryptedPasskeyStore")
            .field("mode", &mode)
            .field("key", &self.key)
            .finish()
    }
}

impl EncryptedPasskeyStore {
    pub(super) fn ephemeral() -> Result<Self, WebAuthnError> {
        Ok(Self {
            key: PasskeyKeyMaterial::generate_random()?,
            backend: PasskeyStorageBackend::EphemeralMemory(BTreeMap::new()),
        })
    }

    pub(super) fn open_redb(path: &Path, key: PasskeyKeyMaterial) -> Result<Self, WebAuthnError> {
        let (db, detected_version) =
            open_hardened_passkey_db(path).map_err(|err| WebAuthnError::ProviderFailure {
                reason: format!("Failed to open passkey database: {err}"),
            })?;

        if detected_version.is_none() {
            let write_txn = db
                .begin_write()
                .map_err(|err| WebAuthnError::ProviderFailure {
                    reason: format!("Failed to initialize passkey database transaction: {err}"),
                })?;
            {
                let _table = write_txn.open_table(PASSKEY_TABLE).map_err(|err| {
                    WebAuthnError::ProviderFailure {
                        reason: format!("Failed to initialize passkey table: {err}"),
                    }
                })?;
                write_passkey_schema_version(&write_txn, PASSKEY_STORE_SCHEMA_VERSION).map_err(
                    |err| WebAuthnError::ProviderFailure {
                        reason: format!("Failed to initialize passkey schema version: {err}"),
                    },
                )?;
            }
            write_txn
                .commit()
                .map_err(|err| WebAuthnError::ProviderFailure {
                    reason: format!("Failed to commit passkey table initialization: {err}"),
                })?;
        }

        Ok(Self {
            key,
            backend: PasskeyStorageBackend::Redb(db),
        })
    }

    pub(super) const fn is_persistent(&self) -> bool {
        matches!(self.backend, PasskeyStorageBackend::Redb(_))
    }

    pub(super) fn encrypt_passkey(&self, cred: &Passkey) -> Result<Vec<u8>, StatusCode> {
        let record = StoredPasskeyRecord::from_passkey(cred)?;
        let mut plaintext = serde_json::to_vec(&record)
            .map_err(|_| StatusCode::from(Ctap2Error::InvalidCredential))?;
        let sealed = self
            .key
            .seal(cred.credential_id.as_ref(), &plaintext)
            .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull));
        plaintext.zeroize();
        sealed
    }

    fn decrypt_passkey(
        &self,
        credential_id: &[u8],
        envelope: &[u8],
    ) -> Result<Passkey, StatusCode> {
        let mut plaintext = self
            .key
            .unseal(credential_id, envelope)
            .map_err(|_| StatusCode::from(Ctap2Error::InvalidCredential))?;
        let parsed: Result<StoredPasskeyRecord, _> = serde_json::from_slice(&plaintext);
        plaintext.zeroize();
        let record = parsed.map_err(|_| StatusCode::from(Ctap2Error::InvalidCredential))?;
        record.into_passkey()
    }

    pub(super) fn put_encrypted(
        &mut self,
        credential_id: &[u8],
        envelope: Vec<u8>,
    ) -> Result<(), StatusCode> {
        match &mut self.backend {
            PasskeyStorageBackend::EphemeralMemory(map) => {
                map.insert(credential_id.to_vec(), envelope);
                Ok(())
            }
            PasskeyStorageBackend::Redb(db) => {
                let write_txn = db
                    .begin_write()
                    .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull))?;
                {
                    let mut table = write_txn
                        .open_table(PASSKEY_TABLE)
                        .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull))?;
                    table
                        .insert(credential_id, envelope.as_slice())
                        .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull))?;
                }
                write_txn
                    .commit()
                    .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull))?;
                Ok(())
            }
        }
    }

    pub(super) fn load_all_matching(
        &self,
        ids: Option<&[PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        user_handle: Option<&[u8]>,
    ) -> Result<Vec<Passkey>, StatusCode> {
        let raw_entries: Vec<(Vec<u8>, Vec<u8>)> = match &self.backend {
            PasskeyStorageBackend::EphemeralMemory(map) => match ids {
                Some(allow) if !allow.is_empty() => allow
                    .iter()
                    .filter_map(|desc| {
                        let id_slice: &[u8] = &desc.id;
                        map.get(id_slice).map(|env| (desc.id.to_vec(), env.clone()))
                    })
                    .collect(),
                _ => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            },
            PasskeyStorageBackend::Redb(db) => {
                let read_txn = db
                    .begin_read()
                    .map_err(|_| StatusCode::from(Ctap2Error::NoCredentials))?;
                let table = read_txn
                    .open_table(PASSKEY_TABLE)
                    .map_err(|_| StatusCode::from(Ctap2Error::NoCredentials))?;
                let mut entries = Vec::new();
                match ids {
                    Some(allow) if !allow.is_empty() => {
                        for desc in allow {
                            let id_slice: &[u8] = &desc.id;
                            if let Ok(Some(val)) = table.get(id_slice) {
                                entries.push((desc.id.to_vec(), val.value().to_vec()));
                            }
                        }
                    }
                    _ => {
                        let iter = table
                            .iter()
                            .map_err(|_| StatusCode::from(Ctap2Error::NoCredentials))?;
                        for (k, v) in iter.flatten() {
                            entries.push((k.value().to_vec(), v.value().to_vec()));
                        }
                    }
                }
                entries
            }
        };

        let mut matched = Vec::new();
        for (cred_id, envelope) in raw_entries {
            if let Ok(passkey) = self.decrypt_passkey(&cred_id, &envelope) {
                let rp_matches = passkey.rp_id == rp_id;
                let user_matches = user_handle.is_none_or(|expected| {
                    passkey
                        .user_handle
                        .as_ref()
                        .is_some_and(|actual| **actual == expected)
                });
                if rp_matches && user_matches {
                    matched.push(passkey);
                }
            }
        }

        if matched.is_empty() {
            Err(Ctap2Error::NoCredentials.into())
        } else {
            Ok(matched)
        }
    }
}
