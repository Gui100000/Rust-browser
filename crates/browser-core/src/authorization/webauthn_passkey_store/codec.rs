//! Zeroizing serialization DTOs for encrypted passkey records.

use passkey::crypto::CoseKey;
use passkey::crypto::coset::CborSerializable;
use passkey::types::ctap2::{Ctap2Error, StatusCode};
use passkey::types::{Bytes, CredentialExtensions, Passkey, StoredHmacSecret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
struct StoredHmacSecretDto {
    cred_with_uv: Vec<u8>,
    cred_without_uv: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct StoredPasskeyRecord {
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
    pub(super) fn from_passkey(passkey: &Passkey) -> Result<Self, StatusCode> {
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

    pub(super) fn into_passkey(self) -> Result<Passkey, StatusCode> {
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
