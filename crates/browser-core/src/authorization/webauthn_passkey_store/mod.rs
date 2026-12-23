//! Hardened encrypted storage backend and key material for [`super::PasskeyWebAuthnProvider`].
//!
//! Compiled strictly behind `#[cfg(feature = "webauthn")]`.

mod codec;
mod key_material;
mod redb_opener;
mod store;

pub(super) use self::key_material::PasskeyKeyMaterial;
pub(super) use self::redb_opener::PASSKEY_STORE_SCHEMA_VERSION;
pub(super) use self::store::EncryptedPasskeyStore;
