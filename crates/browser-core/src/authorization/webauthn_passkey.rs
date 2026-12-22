//! Opt-in Pure-Rust WebAuthn / Passkeys provider backed by `passkey` 0.6.0 (`rust-crypto`).
//!
//! Compiled strictly behind `#[cfg(feature = "webauthn")]`.
//!
//! Stores passkey credentials encrypted at rest with `XChaCha20Poly1305` inside a `redb`
//! database (or an ephemeral encrypted in-memory store), with the 32-byte storage encryption key
//! wrapped via an [`ApiKeyVault`] (such as [`crate::OsKeyringVault`] when `desktop-keyring` is
//! enabled) or an ephemeral [`ZeroizeOnDrop`] key when keyring storage is absent.
//!
//! Every [`WebAuthnProvider::create_credential`] and [`WebAuthnProvider::get_assertion`] call
//! invokes [`enforce_webauthn_taint_policy`] (`ActionSensitivity::CredentialAccess`) FIRST before
//! touching storage or the `passkey` authenticator.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use passkey::authenticator::{
    Authenticator, CredentialStore, DiscoverabilitySupport, StoreInfo, UiHint, UserCheck,
    UserValidationMethod,
};
use passkey::client::{Client, DefaultClientData, WebauthnError as PasskeyClientError};
use passkey::crypto::coset::CborSerializable;
use passkey::crypto::rust_crypto::RustCryptoBackend;
use passkey::crypto::{CoseKey, iana};
use passkey::types::ctap2::make_credential::{
    Options as MakeCredentialOptions, PublicKeyCredentialRpEntity as CtapRpEntity,
    PublicKeyCredentialUserEntity as CtapUserEntity,
};
use passkey::types::ctap2::{Aaguid, Ctap2Error, StatusCode};
use passkey::types::webauthn::{
    AuthenticatorSelectionCriteria, CredentialCreationOptions, CredentialRequestOptions,
    PublicKeyCredentialCreationOptions, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialRequestOptions, PublicKeyCredentialRpEntity,
    PublicKeyCredentialType, PublicKeyCredentialUserEntity, ResidentKeyRequirement,
    UserVerificationRequirement,
};
use passkey::types::{Bytes, CredentialExtensions, Passkey, StoredHmacSecret};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::webauthn::{
    WebAuthnAssertionRequest, WebAuthnAssertionResponse, WebAuthnCreationRequest,
    WebAuthnCreationResponse, WebAuthnError, WebAuthnProvider, WebAuthnUserVerification,
    enforce_webauthn_taint_policy,
};
use crate::taint::{DefaultTaintFirewall, TaintFirewall, TrustLevel};
use crate::vault::{ApiKeyVault, SecretApiKey, VaultKeyHandle};

/// Default [`VaultKeyHandle`] used to wrap the passkey storage encryption key in an
/// [`ApiKeyVault`] or desktop OS keyring.
pub const PASSKEY_STORAGE_KEY_HANDLE: &str = "webauthn/passkey-storage-key";

const PASSKEY_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("webauthn_passkeys_v1");
const ENVELOPE_VERSION_V1: u8 = 1;
const XNONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const AAD_PREFIX: &[u8] = b"rust-browser-webauthn-passkey-v1:";

/// Fixed Pure-Rust browser AAGUID for software passkey attestation metadata.
const BROWSER_SOFTWARE_AAGUID: [u8; 16] = [
    0x72, 0x75, 0x73, 0x74, 0x62, 0x72, 0x6f, 0x77, 0x73, 0x65, 0x72, 0x70, 0x61, 0x73, 0x73, 0x01,
];

/// Zeroizing 32-byte AEAD key material with redacted [`fmt::Debug`] output.
#[derive(Zeroize, ZeroizeOnDrop)]
struct PasskeyKeyMaterial([u8; KEY_LEN]);

impl fmt::Debug for PasskeyKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyKeyMaterial([REDACTED])")
    }
}

impl PasskeyKeyMaterial {
    fn generate_random() -> Result<Self, WebAuthnError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Failed to gather cryptographic randomness for passkey storage.".to_owned(),
        })?;
        Ok(Self(bytes))
    }

    fn from_vault_or_create(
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

enum PasskeyStorageBackend {
    Redb(Database),
    EphemeralMemory(BTreeMap<Vec<u8>, Vec<u8>>),
}

struct EncryptedPasskeyStore {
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
    fn ephemeral() -> Result<Self, WebAuthnError> {
        Ok(Self {
            key: PasskeyKeyMaterial::generate_random()?,
            backend: PasskeyStorageBackend::EphemeralMemory(BTreeMap::new()),
        })
    }

    fn open_redb(path: &Path, key: PasskeyKeyMaterial) -> Result<Self, WebAuthnError> {
        let db = Database::create(path).map_err(|err| WebAuthnError::ProviderFailure {
            reason: format!("Failed to open passkey database: {err}"),
        })?;
        // Ensure the encrypted passkey table exists immediately.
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
        }
        write_txn
            .commit()
            .map_err(|err| WebAuthnError::ProviderFailure {
                reason: format!("Failed to commit passkey table initialization: {err}"),
            })?;
        Ok(Self {
            key,
            backend: PasskeyStorageBackend::Redb(db),
        })
    }

    fn encrypt_passkey(&self, cred: &Passkey) -> Result<Vec<u8>, StatusCode> {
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

    fn put_encrypted(&mut self, credential_id: &[u8], envelope: Vec<u8>) -> Result<(), StatusCode> {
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

    fn load_all_matching(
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

#[derive(Clone, Debug)]
struct SharedEncryptedPasskeyStore {
    inner: Arc<Mutex<EncryptedPasskeyStore>>,
}

impl CredentialStore for SharedEncryptedPasskeyStore {
    type PasskeyItem = Passkey;

    fn find_credentials<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        ids: Option<&'life1 [PublicKeyCredentialDescriptor]>,
        rp_id: &'life2 str,
        user_handle: Option<&'life3 [u8]>,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<Self::PasskeyItem>, StatusCode>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        let result = self
            .inner
            .lock()
            .map_err(|_| StatusCode::from(Ctap2Error::NoCredentials))
            .and_then(|guard| guard.load_all_matching(ids, rp_id, user_handle));
        Box::pin(async move { result })
    }

    fn save_credential<'life0, 'async_trait>(
        &'life0 mut self,
        cred: Passkey,
        _user: CtapUserEntity,
        _rp: CtapRpEntity,
        _options: MakeCredentialOptions,
    ) -> Pin<Box<dyn Future<Output = Result<(), StatusCode>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let result = self
            .inner
            .lock()
            .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull))
            .and_then(|mut guard| {
                let envelope = guard.encrypt_passkey(&cred)?;
                guard.put_encrypted(cred.credential_id.as_ref(), envelope)
            });
        Box::pin(async move { result })
    }

    fn update_credential<'life0, 'life1, 'async_trait>(
        &'life0 mut self,
        cred: &'life1 Self::PasskeyItem,
    ) -> Pin<Box<dyn Future<Output = Result<(), StatusCode>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let result = self
            .inner
            .lock()
            .map_err(|_| StatusCode::from(Ctap2Error::KeyStoreFull))
            .and_then(|mut guard| {
                let envelope = guard.encrypt_passkey(cred)?;
                guard.put_encrypted(cred.credential_id.as_ref(), envelope)
            });
        Box::pin(async move { result })
    }

    fn get_info<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = StoreInfo> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            StoreInfo {
                discoverability: DiscoverabilitySupport::Full,
            }
        })
    }
}

/// Host user validation adapter invoked only AFTER [`enforce_webauthn_taint_policy`] succeeds.
#[derive(Debug, Clone, Copy, Default)]
struct HostUserValidation;

impl UserValidationMethod for HostUserValidation {
    type PasskeyItem = Passkey;

    fn check_user<'a, 'life0, 'async_trait>(
        &'life0 self,
        _hint: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        verification: bool,
    ) -> Pin<Box<dyn Future<Output = Result<UserCheck, Ctap2Error>> + Send + 'async_trait>>
    where
        'a: 'async_trait,
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(UserCheck {
                presence: presence || true,
                verification,
            })
        })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(true)
    }
}

fn map_user_verification(uv: WebAuthnUserVerification) -> UserVerificationRequirement {
    match uv {
        WebAuthnUserVerification::Required => UserVerificationRequirement::Required,
        WebAuthnUserVerification::Preferred => UserVerificationRequirement::Preferred,
        WebAuthnUserVerification::Discouraged => UserVerificationRequirement::Discouraged,
    }
}

fn map_client_error(err: &PasskeyClientError) -> WebAuthnError {
    match err {
        PasskeyClientError::CredentialNotFound => WebAuthnError::ProviderFailure {
            reason: "No matching passkey was found for this site.".to_owned(),
        },
        PasskeyClientError::OriginRpMissmatch
        | PasskeyClientError::InvalidRpId
        | PasskeyClientError::OriginMissingDomain
        | PasskeyClientError::UnprotectedOrigin
        | PasskeyClientError::InsecureLocalhostNotAllowed => WebAuthnError::InvalidRequest {
            reason: "The requested Relying Party ID does not match the active HTTPS origin."
                .to_owned(),
        },
        PasskeyClientError::CredentialIdTooLong
        | PasskeyClientError::SyntaxError
        | PasskeyClientError::ValidationError { .. } => WebAuthnError::InvalidRequest {
            reason: "The passkey request parameters failed WebAuthn validation.".to_owned(),
        },
        PasskeyClientError::NotSupportedError => WebAuthnError::Unsupported {
            reason: "This passkey operation is not supported by the Pure-Rust authenticator."
                .to_owned(),
        },
        _ => WebAuthnError::ProviderFailure {
            reason: "The Pure-Rust passkey authenticator could not complete the request."
                .to_owned(),
        },
    }
}

/// Opt-in Pure-Rust [`WebAuthnProvider`] powered by `passkey` 0.6.0 (`rust-crypto`).
///
/// Encrypts stored passkey credentials with `XChaCha20Poly1305` in `redb` (or ephemeral memory)
/// and enforces [`enforce_webauthn_taint_policy`] (`ActionSensitivity::CredentialAccess`) before
/// every registration or assertion ceremony.
pub struct PasskeyWebAuthnProvider<F: TaintFirewall = DefaultTaintFirewall> {
    firewall: F,
    store: SharedEncryptedPasskeyStore,
    keyring_backed: bool,
}

impl<F: TaintFirewall> fmt::Debug for PasskeyWebAuthnProvider<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyWebAuthnProvider")
            .field("available", &true)
            .field("keyring_backed", &self.keyring_backed)
            .finish()
    }
}

impl PasskeyWebAuthnProvider<DefaultTaintFirewall> {
    /// Creates an ephemeral in-memory [`PasskeyWebAuthnProvider`] encrypted with a fresh
    /// zeroizing random key.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if OS cryptographic randomness is unavailable.
    pub fn new_ephemeral() -> Result<Self, WebAuthnError> {
        Self::with_firewall_ephemeral(DefaultTaintFirewall::default())
    }

    /// Opens or creates an encrypted `redb` passkey store at `path` whose encryption key is
    /// wrapped inside `vault` under [`PASSKEY_STORAGE_KEY_HANDLE`].
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the vault or `redb` database cannot be opened.
    pub fn open_redb_with_vault(
        path: impl AsRef<Path>,
        vault: &dyn ApiKeyVault,
    ) -> Result<Self, WebAuthnError> {
        Self::with_firewall_redb_vault(DefaultTaintFirewall::default(), path, vault)
    }

    /// Opens or creates an encrypted `redb` passkey store at `path`.
    ///
    /// When the `desktop-keyring` feature is enabled and a desktop OS keyring daemon is reachable,
    /// the storage encryption key is persisted in `OsKeyringVault`. Otherwise, it falls
    /// back cleanly to an ephemeral zeroizing key.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the `redb` database cannot be opened.
    pub fn open_redb_or_ephemeral(path: impl AsRef<Path>) -> Result<Self, WebAuthnError> {
        Self::with_firewall_redb_or_ephemeral(DefaultTaintFirewall::default(), path)
    }
}

impl<F: TaintFirewall> PasskeyWebAuthnProvider<F> {
    /// Creates an ephemeral in-memory [`PasskeyWebAuthnProvider`] with a custom [`TaintFirewall`].
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if OS cryptographic randomness is unavailable.
    pub fn with_firewall_ephemeral(firewall: F) -> Result<Self, WebAuthnError> {
        let store = EncryptedPasskeyStore::ephemeral()?;
        Ok(Self::from_store(firewall, store, false))
    }

    /// Opens or creates an encrypted `redb` passkey store with a custom [`TaintFirewall`] and
    /// [`ApiKeyVault`] key wrapper.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the vault or `redb` database cannot be opened.
    pub fn with_firewall_redb_vault(
        firewall: F,
        path: impl AsRef<Path>,
        vault: &dyn ApiKeyVault,
    ) -> Result<Self, WebAuthnError> {
        let handle = VaultKeyHandle::new(PASSKEY_STORAGE_KEY_HANDLE).map_err(|_| {
            WebAuthnError::ProviderFailure {
                reason: "Invalid internal passkey storage key handle.".to_owned(),
            }
        })?;
        let key = PasskeyKeyMaterial::from_vault_or_create(vault, &handle)?;
        let store = EncryptedPasskeyStore::open_redb(path.as_ref(), key)?;
        Ok(Self::from_store(firewall, store, true))
    }

    /// Opens or creates an encrypted `redb` passkey store with a custom [`TaintFirewall`],
    /// attempting the desktop OS keyring when compiled with `desktop-keyring` and falling back to
    /// an ephemeral zeroizing key if unavailable.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the `redb` database cannot be opened.
    pub fn with_firewall_redb_or_ephemeral(
        firewall: F,
        path: impl AsRef<Path>,
    ) -> Result<Self, WebAuthnError> {
        #[cfg(feature = "desktop-keyring")]
        let (key, keyring_backed) = {
            let from_keyring = crate::OsKeyringVault::new(crate::DEFAULT_KEYRING_SERVICE)
                .ok()
                .and_then(|keyring| {
                    let handle = VaultKeyHandle::new(PASSKEY_STORAGE_KEY_HANDLE).ok()?;
                    PasskeyKeyMaterial::from_vault_or_create(&keyring, &handle).ok()
                });
            match from_keyring {
                Some(key) => (key, true),
                None => (PasskeyKeyMaterial::generate_random()?, false),
            }
        };
        #[cfg(not(feature = "desktop-keyring"))]
        let (key, keyring_backed) = (PasskeyKeyMaterial::generate_random()?, false);

        let store = EncryptedPasskeyStore::open_redb(path.as_ref(), key)?;
        Ok(Self::from_store(firewall, store, keyring_backed))
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub const fn firewall(&self) -> &F {
        &self.firewall
    }

    /// Returns `true` when the passkey storage encryption key is wrapped by an [`ApiKeyVault`] or
    /// desktop OS keyring rather than an ephemeral in-memory key.
    #[must_use]
    pub const fn is_keyring_backed(&self) -> bool {
        self.keyring_backed
    }

    fn from_store(firewall: F, store: EncryptedPasskeyStore, keyring_backed: bool) -> Self {
        Self {
            firewall,
            store: SharedEncryptedPasskeyStore {
                inner: Arc::new(Mutex::new(store)),
            },
            keyring_backed,
        }
    }
}

impl<F: TaintFirewall> WebAuthnProvider for PasskeyWebAuthnProvider<F> {
    fn is_available(&self) -> bool {
        true
    }

    fn create_credential(
        &self,
        trust: TrustLevel,
        request: &WebAuthnCreationRequest,
    ) -> Result<WebAuthnCreationResponse, WebAuthnError> {
        // Security guardrail: enforce taint policy FIRST before any storage or authenticator work.
        enforce_webauthn_taint_policy(&self.firewall, trust)?;

        let origin = Url::parse(request.origin()).map_err(|_| WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin is not a valid HTTPS URL.".to_owned(),
        })?;

        let creation_options = CredentialCreationOptions {
            public_key: PublicKeyCredentialCreationOptions {
                rp: PublicKeyCredentialRpEntity {
                    id: Some(request.rp_id().to_owned()),
                    name: request.rp_id().to_owned(),
                },
                user: PublicKeyCredentialUserEntity {
                    id: Bytes::from(request.user_handle().to_vec()),
                    name: request.user_name().to_owned(),
                    display_name: request.user_display_name().to_owned(),
                },
                challenge: Bytes::from(request.challenge().to_vec()),
                pub_key_cred_params: vec![
                    PublicKeyCredentialParameters {
                        ty: PublicKeyCredentialType::PublicKey,
                        alg: iana::Algorithm::ES256,
                    },
                    PublicKeyCredentialParameters {
                        ty: PublicKeyCredentialType::PublicKey,
                        alg: iana::Algorithm::EdDSA,
                    },
                ],
                timeout: None,
                exclude_credentials: None,
                authenticator_selection: Some(AuthenticatorSelectionCriteria {
                    authenticator_attachment: None,
                    resident_key: Some(ResidentKeyRequirement::Preferred),
                    require_resident_key: false,
                    user_verification: map_user_verification(request.user_verification()),
                }),
                hints: None,
                attestation: Default::default(),
                attestation_formats: None,
                extensions: None,
            },
        };

        let mut client = Client::new(Authenticator::new(
            Aaguid::from(BROWSER_SOFTWARE_AAGUID),
            self.store.clone(),
            HostUserValidation,
            RustCryptoBackend,
        ));

        let created = futures_lite::future::block_on(client.register(
            &origin,
            creation_options,
            DefaultClientData,
        ))
        .map_err(|err| map_client_error(&err))?;

        WebAuthnCreationResponse::new(
            created.raw_id.to_vec(),
            created.response.client_data_json.to_vec(),
            created.response.attestation_object.to_vec(),
        )
    }

    fn get_assertion(
        &self,
        trust: TrustLevel,
        request: &WebAuthnAssertionRequest,
    ) -> Result<WebAuthnAssertionResponse, WebAuthnError> {
        // Security guardrail: enforce taint policy FIRST before any storage or authenticator work.
        enforce_webauthn_taint_policy(&self.firewall, trust)?;

        let origin = Url::parse(request.origin()).map_err(|_| WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin is not a valid HTTPS URL.".to_owned(),
        })?;

        let allow_credentials = if request.allow_credential_ids().is_empty() {
            None
        } else {
            Some(
                request
                    .allow_credential_ids()
                    .iter()
                    .map(|id| PublicKeyCredentialDescriptor {
                        ty: PublicKeyCredentialType::PublicKey,
                        id: Bytes::from(id.clone()),
                        transports: None,
                    })
                    .collect(),
            )
        };

        let request_options = CredentialRequestOptions {
            public_key: PublicKeyCredentialRequestOptions {
                challenge: Bytes::from(request.challenge().to_vec()),
                timeout: None,
                rp_id: Some(request.rp_id().to_owned()),
                allow_credentials,
                user_verification: map_user_verification(request.user_verification()),
                hints: None,
                attestation: Default::default(),
                attestation_formats: None,
                extensions: None,
            },
        };

        let mut client = Client::new(Authenticator::new(
            Aaguid::from(BROWSER_SOFTWARE_AAGUID),
            self.store.clone(),
            HostUserValidation,
            RustCryptoBackend,
        ));

        let asserted = futures_lite::future::block_on(client.authenticate(
            &origin,
            request_options,
            DefaultClientData,
        ))
        .map_err(|err| map_client_error(&err))?;

        WebAuthnAssertionResponse::new(
            asserted.raw_id.to_vec(),
            asserted.response.client_data_json.to_vec(),
            asserted.response.authenticator_data.to_vec(),
            asserted.response.signature.to_vec(),
            asserted.response.user_handle.map(|h| h.to_vec()),
        )
    }
}
