//! Encrypted OAuth / cookie vault table (`profile_oauth_vault`) persistence operations for
//! `RedbProfileStore`.

use std::collections::BTreeMap;
use std::sync::PoisonError;

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;

use super::super::{
    MAX_PERSISTED_OAUTH_VAULT_ROWS, OAUTH_VAULT_TABLE, RedbProfileStore, read_str_table_pairs,
};
use super::validate_non_empty_key;

/// Fail-closed structural guard ensuring `profile_oauth_vault` only accepts AEAD-encrypted
/// envelopes (`argon2id` + `xchacha20poly1305`) and never raw plaintext secrets.
fn validate_encrypted_vault_envelope(envelope_json: &str) -> Result<(), CoreError> {
    if envelope_json.len() > MAX_PERSISTED_JSON_BYTES {
        return Err(CoreError::ConfigError(format!(
            "encrypted OAuth vault envelope exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(envelope_json).map_err(|err| {
        CoreError::ConfigError(format!(
            "encrypted OAuth vault envelope must be valid JSON: {err}"
        ))
    })?;
    let kdf = parsed.get("kdf").and_then(serde_json::Value::as_str);
    let cipher = parsed.get("cipher").and_then(serde_json::Value::as_str);
    let nonce_b64 = parsed.get("nonce_b64").and_then(serde_json::Value::as_str);
    let ciphertext_b64 = parsed
        .get("ciphertext_b64")
        .and_then(serde_json::Value::as_str);
    if kdf != Some("argon2id")
        || cipher != Some("xchacha20poly1305")
        || nonce_b64.is_none_or(str::is_empty)
        || ciphertext_b64.is_none_or(str::is_empty)
    {
        return Err(CoreError::ConfigError(
            "refusing to persist non-encrypted OAuth vault payload: expected argon2id + xchacha20poly1305 envelope"
                .to_owned(),
        ));
    }
    Ok(())
}

impl RedbProfileStore {
    /// Persists an AEAD-encrypted OAuth client or authorized cookie envelope under `record_key`
    /// (`"oauth:<provider_id>"` or `"cookie:<cookie_id>"`).
    ///
    /// Fails closed if `envelope_json` is not a valid `argon2id` + `xchacha20poly1305` envelope.
    pub fn put_encrypted_oauth_record(
        &self,
        record_key: &str,
        envelope_json: &str,
    ) -> Result<(), CoreError> {
        validate_non_empty_key(record_key, "OAuth vault")?;
        validate_encrypted_vault_envelope(envelope_json)?;

        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin OAuth vault write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(OAUTH_VAULT_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open OAuth vault table: {err}"))
            })?;
            let already_exists = table
                .get(record_key)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to check OAuth vault key: {err}"))
                })?
                .is_some();
            if !already_exists {
                let len = table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count OAuth vault rows: {err}"))
                })?;
                if len >= MAX_PERSISTED_OAUTH_VAULT_ROWS as u64 {
                    return Err(CoreError::ConfigError(format!(
                        "encrypted OAuth vault reached capacity ({MAX_PERSISTED_OAUTH_VAULT_ROWS} records)"
                    )));
                }
            }
            table.insert(record_key, envelope_json).map_err(|err| {
                CoreError::ConfigError(format!("failed to write encrypted OAuth record: {err}"))
            })?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit OAuth vault write: {err}"))
        })?;
        Ok(())
    }

    /// Removes an encrypted OAuth client or cookie record by `record_key`.
    pub fn remove_encrypted_oauth_record(&self, record_key: &str) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin OAuth vault delete: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(OAUTH_VAULT_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open OAuth vault table: {err}"))
            })?;
            table
                .remove(record_key)
                .map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to remove encrypted OAuth record: {err}"
                    ))
                })?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit OAuth vault delete: {err}"))
        })?;
        Ok(removed)
    }

    /// Lists all encrypted AEAD envelopes stored in `profile_oauth_vault`.
    pub fn list_encrypted_oauth_records(&self) -> Result<BTreeMap<String, String>, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin OAuth vault read: {err}"))
        })?;
        let pairs = read_str_table_pairs(
            &read_txn,
            OAUTH_VAULT_TABLE,
            MAX_PERSISTED_OAUTH_VAULT_ROWS,
            "encrypted OAuth vault entry",
        )?;
        Ok(pairs.into_iter().collect())
    }
}
