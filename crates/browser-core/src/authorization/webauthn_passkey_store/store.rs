//! Encrypted passkey storage backend supporting persistent `redb` and ephemeral in-memory modes.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use passkey::types::Passkey;
use passkey::types::ctap2::{Ctap2Error, StatusCode};
use passkey::types::webauthn::PublicKeyCredentialDescriptor;
use redb::{Database, ReadableDatabase, ReadableTable};
use zeroize::Zeroize as _;

use super::codec::StoredPasskeyRecord;
use super::key_material::PasskeyKeyMaterial;
use super::redb_opener::{
    PASSKEY_STORE_SCHEMA_VERSION, PASSKEY_TABLE, open_hardened_passkey_db,
    write_passkey_schema_version,
};
use crate::authorization::webauthn::WebAuthnError;

enum PasskeyStorageBackend {
    Redb(Database),
    EphemeralMemory(BTreeMap<Vec<u8>, Vec<u8>>),
}

pub(in crate::authorization) struct EncryptedPasskeyStore {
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
    pub(in crate::authorization) fn ephemeral() -> Result<Self, WebAuthnError> {
        Ok(Self {
            key: PasskeyKeyMaterial::generate_random()?,
            backend: PasskeyStorageBackend::EphemeralMemory(BTreeMap::new()),
        })
    }

    pub(in crate::authorization) fn open_redb(
        path: &Path,
        key: PasskeyKeyMaterial,
    ) -> Result<Self, WebAuthnError> {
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

    pub(in crate::authorization) const fn is_persistent(&self) -> bool {
        matches!(self.backend, PasskeyStorageBackend::Redb(_))
    }

    pub(in crate::authorization) fn encrypt_passkey(
        &self,
        cred: &Passkey,
    ) -> Result<Vec<u8>, StatusCode> {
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

    pub(in crate::authorization) fn put_encrypted(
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

    pub(in crate::authorization) fn load_all_matching(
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
