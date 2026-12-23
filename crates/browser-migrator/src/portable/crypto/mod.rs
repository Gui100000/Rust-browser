//! Cryptographic primitives for encrypted portable bundles and `profile.redb` vault records.
//!
//! Uses `Argon2id` key derivation, `getrandom::SysRng` CSPRNG salts/nonces,
//! `XChaCha20Poly1305` authenticated encryption with domain-separated AAD, and
//! `ZeroizeOnDrop` secret buffers.

mod bundle;
mod envelope;
mod kdf;
mod vault;
mod vault_records;

pub(super) use self::bundle::{decrypt_envelope_to_json, encrypt_plaintext_json};
pub(super) use self::kdf::ZeroizingString;
pub use self::kdf::{ZeroizingVaultPayload, generate_vault_master_secret_hex};
pub use self::vault::{seal_vault_payload, unseal_vault_payload};
pub use self::vault_records::{
    seal_authorized_cookie_record, seal_oauth_client_record, unseal_authorized_cookie_record,
    unseal_oauth_client_record,
};
