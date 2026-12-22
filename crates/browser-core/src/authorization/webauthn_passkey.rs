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

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use passkey::authenticator::{
    Authenticator, CredentialStore, DiscoverabilitySupport, StoreInfo, UiHint, UserCheck,
    UserValidationMethod,
};
use passkey::client::{Client, DefaultClientData, WebauthnError as PasskeyClientError};
use passkey::crypto::iana;
use passkey::crypto::rust_crypto::RustCryptoBackend;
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
use passkey::types::{Bytes, Passkey};
use url::Url;

use super::webauthn::{
    WebAuthnAssertionRequest, WebAuthnAssertionResponse, WebAuthnCreationRequest,
    WebAuthnCreationResponse, WebAuthnError, WebAuthnProvider, WebAuthnUserVerification,
    enforce_webauthn_taint_policy,
};
use super::webauthn_passkey_store::{
    EncryptedPasskeyStore, PASSKEY_STORE_SCHEMA_VERSION, PasskeyKeyMaterial,
};
use crate::taint::{DefaultTaintFirewall, TaintFirewall, TrustLevel};
use crate::vault::{ApiKeyVault, VaultKeyHandle};

/// Default [`VaultKeyHandle`] used to wrap the passkey storage encryption key in an
/// [`ApiKeyVault`] or desktop OS keyring.
pub const PASSKEY_STORAGE_KEY_HANDLE: &str = "webauthn/passkey-storage-key";

/// Fixed Pure-Rust browser AAGUID for software passkey attestation metadata.
const BROWSER_SOFTWARE_AAGUID: [u8; 16] = [
    0x72, 0x75, 0x73, 0x74, 0x62, 0x72, 0x6f, 0x77, 0x73, 0x65, 0x72, 0x70, 0x61, 0x73, 0x73, 0x01,
];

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
    persistent: bool,
}

impl<F: TaintFirewall> fmt::Debug for PasskeyWebAuthnProvider<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyWebAuthnProvider")
            .field("available", &true)
            .field("keyring_backed", &self.keyring_backed)
            .field("persistent", &self.persistent)
            .finish()
    }
}

impl PasskeyWebAuthnProvider<DefaultTaintFirewall> {
    /// Current supported schema version for encrypted `redb` passkey databases (`passkeys.redb`).
    pub const SCHEMA_VERSION: u32 = PASSKEY_STORE_SCHEMA_VERSION;

    /// Creates an ephemeral in-memory [`PasskeyWebAuthnProvider`] encrypted with a fresh
    /// zeroizing random key.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if OS cryptographic randomness is unavailable.
    pub fn new_ephemeral() -> Result<Self, WebAuthnError> {
        Self::with_firewall_ephemeral(DefaultTaintFirewall::default())
    }

    /// Opens or creates a hardened encrypted `redb` passkey store at `path` whose encryption key
    /// is wrapped inside `vault` under [`PASSKEY_STORAGE_KEY_HANDLE`].
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the vault or `redb` database cannot be opened,
    /// fails path/symlink/permission hardening, or declares an unsupported future schema version.
    pub fn open_redb_with_vault(
        path: impl AsRef<Path>,
        vault: &dyn ApiKeyVault,
    ) -> Result<Self, WebAuthnError> {
        Self::with_firewall_redb_vault(DefaultTaintFirewall::default(), path, vault)
    }

    /// Opens or creates a hardened encrypted `redb` passkey store at `path` using a
    /// domain-separated storage key derived from `master_material` (for example, an Android
    /// Keystore / platform-keystore-backed or explicit profile vault master key).
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if `master_material` is empty, or if the `redb`
    /// database cannot be opened, fails path/symlink/permission hardening, or declares an
    /// unsupported future schema version.
    pub fn open_redb_with_master_key(
        path: impl AsRef<Path>,
        master_material: &[u8],
    ) -> Result<Self, WebAuthnError> {
        Self::with_firewall_redb_master_key(DefaultTaintFirewall::default(), path, master_material)
    }

    /// Opens or creates a hardened encrypted `redb` passkey store at `path` when a persistent
    /// desktop OS keyring is available, or falls back cleanly to an in-memory ephemeral store.
    ///
    /// Never opens or encrypts an on-disk `passkeys.redb` file with an unrecoverable per-launch
    /// random ephemeral key.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the `redb` database cannot be opened or if OS
    /// cryptographic randomness is unavailable for the ephemeral fallback.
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

    /// Opens or creates a hardened encrypted `redb` passkey store with a custom [`TaintFirewall`]
    /// and [`ApiKeyVault`] key wrapper.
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

    /// Opens or creates a hardened encrypted `redb` passkey store with a custom [`TaintFirewall`]
    /// and a domain-separated storage key derived from `master_material`.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if `master_material` is empty or the `redb`
    /// database cannot be opened.
    pub fn with_firewall_redb_master_key(
        firewall: F,
        path: impl AsRef<Path>,
        master_material: &[u8],
    ) -> Result<Self, WebAuthnError> {
        let key = PasskeyKeyMaterial::derive_from_master_material(master_material)?;
        let store = EncryptedPasskeyStore::open_redb(path.as_ref(), key)?;
        Ok(Self::from_store(firewall, store, false))
    }

    /// Opens or creates a hardened encrypted `redb` passkey store with a custom [`TaintFirewall`]
    /// when `desktop-keyring` is compiled and reachable; otherwise falls back cleanly to an
    /// in-memory ephemeral store without touching `path` on disk.
    ///
    /// # Errors
    /// Returns [`WebAuthnError::ProviderFailure`] if the `redb` database cannot be opened or if OS
    /// cryptographic randomness is unavailable for the ephemeral fallback.
    pub fn with_firewall_redb_or_ephemeral(
        firewall: F,
        path: impl AsRef<Path>,
    ) -> Result<Self, WebAuthnError> {
        #[cfg(feature = "desktop-keyring")]
        {
            let from_keyring = crate::OsKeyringVault::new(crate::DEFAULT_KEYRING_SERVICE)
                .ok()
                .and_then(|keyring| {
                    let handle = VaultKeyHandle::new(PASSKEY_STORAGE_KEY_HANDLE).ok()?;
                    PasskeyKeyMaterial::from_vault_or_create(&keyring, &handle).ok()
                });
            if let Some(key) = from_keyring {
                let store = EncryptedPasskeyStore::open_redb(path.as_ref(), key)?;
                return Ok(Self::from_store(firewall, store, true));
            }
        }
        #[cfg(not(feature = "desktop-keyring"))]
        let _ = path;

        // Never open or encrypt a persistent on-disk `passkeys.redb` file with an unrecoverable
        // per-launch random ephemeral key; fall back cleanly to an in-memory ephemeral store.
        let store = EncryptedPasskeyStore::ephemeral()?;
        Ok(Self::from_store(firewall, store, false))
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub const fn firewall(&self) -> &F {
        &self.firewall
    }

    /// Returns `true` when the passkey storage encryption key is wrapped by an [`ApiKeyVault`] or
    /// desktop OS keyring rather than an explicit master key or ephemeral in-memory key.
    #[must_use]
    pub const fn is_keyring_backed(&self) -> bool {
        self.keyring_backed
    }

    /// Returns `true` when passkeys are persisted in an encrypted on-disk `redb` database rather
    /// than an ephemeral in-memory store.
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        self.persistent
    }

    fn from_store(firewall: F, store: EncryptedPasskeyStore, keyring_backed: bool) -> Self {
        let persistent = store.is_persistent();
        Self {
            firewall,
            store: SharedEncryptedPasskeyStore {
                inner: Arc::new(Mutex::new(store)),
            },
            keyring_backed,
            persistent,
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
