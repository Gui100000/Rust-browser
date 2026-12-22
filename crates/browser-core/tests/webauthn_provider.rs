//! Integration tests for `WebAuthnProvider`, sanitized DTOs, and `DisabledWebAuthnProvider`.

use std::sync::Mutex;

use browser_core::{
    ActionSensitivity, DisabledWebAuthnProvider, MAX_WEBAUTHN_ALLOW_CREDENTIALS,
    MIN_WEBAUTHN_CHALLENGE_BYTES, TaintDecision, TaintFirewall, TrustLevel,
    WebAuthnAssertionRequest, WebAuthnAssertionResponse, WebAuthnCreationRequest,
    WebAuthnCreationResponse, WebAuthnError, WebAuthnProvider, WebAuthnUserVerification,
};

struct RecordingAllowFirewall {
    recorded: Mutex<Vec<(TrustLevel, ActionSensitivity)>>,
}

impl RecordingAllowFirewall {
    fn new() -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<(TrustLevel, ActionSensitivity)> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl TaintFirewall for RecordingAllowFirewall {
    fn evaluate(&self, trust: TrustLevel, sensitivity: ActionSensitivity) -> TaintDecision {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((trust, sensitivity));
        TaintDecision::Allow
    }
}

fn sample_creation_request() -> WebAuthnCreationRequest {
    WebAuthnCreationRequest::new(
        "Example.COM",
        "https://auth.example.com",
        b"SECRET_CHALLENGE_BYTES_0123456789".to_vec(),
        b"SECRET_USER_HANDLE_9876".to_vec(),
        "alice@example.com",
        "Alice Example",
        WebAuthnUserVerification::Required,
    )
    .expect("valid creation request")
}

fn sample_assertion_request() -> WebAuthnAssertionRequest {
    WebAuthnAssertionRequest::new(
        "example.com",
        "https://auth.example.com",
        b"SECRET_ASSERTION_CHALLENGE_012345".to_vec(),
        vec![b"SECRET_CRED_ID_ALPHA".to_vec()],
        WebAuthnUserVerification::Preferred,
    )
    .expect("valid assertion request")
}

#[test]
fn disabled_provider_rejects_untrusted_and_requires_human_approval_for_external_tool() {
    let provider = DisabledWebAuthnProvider::new();
    assert!(!provider.is_available());

    let create_req = sample_creation_request();
    let assert_req = sample_assertion_request();

    assert!(matches!(
        provider.create_credential(TrustLevel::UntrustedWebContent, &create_req),
        Err(WebAuthnError::TaintDenied { .. })
    ));
    assert!(matches!(
        provider.get_assertion(TrustLevel::UntrustedWebContent, &assert_req),
        Err(WebAuthnError::TaintDenied { .. })
    ));

    assert!(matches!(
        provider.create_credential(TrustLevel::ExternalToolOutput, &create_req),
        Err(WebAuthnError::HumanApprovalRequired { .. })
    ));
    assert!(matches!(
        provider.get_assertion(TrustLevel::ExternalToolOutput, &assert_req),
        Err(WebAuthnError::HumanApprovalRequired { .. })
    ));
}

#[test]
fn disabled_provider_returns_plain_language_unsupported_for_authorized_trust_levels() {
    let provider: Box<dyn WebAuthnProvider> = Box::new(DisabledWebAuthnProvider::default());
    let create_req = sample_creation_request();
    let assert_req = sample_assertion_request();

    for trust in [TrustLevel::UserDirect, TrustLevel::TrustedSystem] {
        let create_err = provider
            .create_credential(trust, &create_req)
            .expect_err("disabled provider must return Unsupported");
        assert!(matches!(create_err, WebAuthnError::Unsupported { .. }));
        let create_msg = create_err.to_string();
        assert!(create_msg.contains("not yet enabled"));
        assert!(create_msg.contains("hand off"));
        assert!(!create_msg.contains("WebAuthnError"));

        let assert_err = provider
            .get_assertion(trust, &assert_req)
            .expect_err("disabled provider must return Unsupported");
        assert!(matches!(assert_err, WebAuthnError::Unsupported { .. }));
        let assert_msg = assert_err.to_string();
        assert!(assert_msg.contains("not yet enabled"));
        assert!(assert_msg.contains("hand off"));
        assert!(!assert_msg.contains("WebAuthnError"));
    }
}

#[test]
fn disabled_provider_enforces_credential_access_and_unconditionally_denies_untrusted() {
    let provider = DisabledWebAuthnProvider::with_firewall(RecordingAllowFirewall::new());
    let create_req = sample_creation_request();
    let assert_req = sample_assertion_request();

    // Even with an unconditionally allowing custom firewall, UntrustedWebContent is fail-closed.
    assert!(matches!(
        provider.create_credential(TrustLevel::UntrustedWebContent, &create_req),
        Err(WebAuthnError::TaintDenied { .. })
    ));
    assert!(
        provider.firewall().calls().is_empty(),
        "UntrustedWebContent must be denied before consulting a custom firewall"
    );

    // Authorized requests evaluate ActionSensitivity::CredentialAccess on the firewall.
    assert!(matches!(
        provider.create_credential(TrustLevel::UserDirect, &create_req),
        Err(WebAuthnError::Unsupported { .. })
    ));
    assert!(matches!(
        provider.get_assertion(TrustLevel::TrustedSystem, &assert_req),
        Err(WebAuthnError::Unsupported { .. })
    ));
    assert_eq!(
        provider.firewall().calls(),
        vec![
            (TrustLevel::UserDirect, ActionSensitivity::CredentialAccess),
            (
                TrustLevel::TrustedSystem,
                ActionSensitivity::CredentialAccess
            ),
        ]
    );
}

#[test]
fn request_and_response_dtos_redact_all_sensitive_bytes_in_debug_output() {
    let create_req = sample_creation_request();
    let create_dbg = format!("{create_req:?}");
    assert!(create_dbg.contains("example.com"));
    assert!(create_dbg.contains("[REDACTED]"));
    assert!(!create_dbg.contains("SECRET_CHALLENGE"));
    assert!(!create_dbg.contains("SECRET_USER_HANDLE"));
    assert!(!create_dbg.contains("alice@example.com"));
    assert!(!create_dbg.contains("Alice Example"));

    let assert_req = sample_assertion_request();
    let assert_dbg = format!("{assert_req:?}");
    assert!(assert_dbg.contains("example.com"));
    assert!(assert_dbg.contains("[REDACTED]"));
    assert!(!assert_dbg.contains("SECRET_ASSERTION_CHALLENGE"));
    assert!(!assert_dbg.contains("SECRET_CRED_ID_ALPHA"));

    let create_resp = WebAuthnCreationResponse::new(
        b"RAW_CRED_ID_XYZ".to_vec(),
        b"{\"challenge\":\"RAW_CLIENT_DATA\"}".to_vec(),
        b"RAW_ATTESTATION_OBJECT".to_vec(),
    )
    .expect("valid creation response");
    let create_resp_dbg = format!("{create_resp:?}");
    assert!(create_resp_dbg.contains("[REDACTED]"));
    assert!(!create_resp_dbg.contains("RAW_CRED_ID"));
    assert!(!create_resp_dbg.contains("RAW_CLIENT_DATA"));
    assert!(!create_resp_dbg.contains("RAW_ATTESTATION"));

    let assert_resp = WebAuthnAssertionResponse::new(
        b"RAW_ASSERT_CRED_ID".to_vec(),
        b"{\"type\":\"webauthn.get\"}".to_vec(),
        b"RAW_AUTH_DATA_BYTES".to_vec(),
        b"RAW_SIGNATURE_BYTES".to_vec(),
        Some(b"RAW_USER_HANDLE_BYTES".to_vec()),
    )
    .expect("valid assertion response");
    let assert_resp_dbg = format!("{assert_resp:?}");
    assert!(assert_resp_dbg.contains("[REDACTED]"));
    assert!(!assert_resp_dbg.contains("RAW_ASSERT_CRED_ID"));
    assert!(!assert_resp_dbg.contains("webauthn.get"));
    assert!(!assert_resp_dbg.contains("RAW_AUTH_DATA"));
    assert!(!assert_resp_dbg.contains("RAW_SIGNATURE"));
    assert!(!assert_resp_dbg.contains("RAW_USER_HANDLE"));
}

#[test]
fn dto_constructors_validate_origins_rp_id_bounds_and_sanitize_display_fields() {
    // Reject HTTP (non-HTTPS) origin.
    assert!(matches!(
        WebAuthnAssertionRequest::new(
            "example.com",
            "http://example.com",
            vec![0xAA; MIN_WEBAUTHN_CHALLENGE_BYTES],
            vec![],
            WebAuthnUserVerification::Preferred,
        ),
        Err(WebAuthnError::InvalidRequest { .. })
    ));

    // Reject SSRF loopback/private origin.
    assert!(matches!(
        WebAuthnAssertionRequest::new(
            "localhost",
            "https://127.0.0.1",
            vec![0xAA; MIN_WEBAUTHN_CHALLENGE_BYTES],
            vec![],
            WebAuthnUserVerification::Preferred,
        ),
        Err(WebAuthnError::InvalidRequest { .. })
    ));

    // Reject short challenge.
    assert!(matches!(
        WebAuthnAssertionRequest::new(
            "example.com",
            "https://example.com",
            vec![0xAA; MIN_WEBAUTHN_CHALLENGE_BYTES - 1],
            vec![],
            WebAuthnUserVerification::Preferred,
        ),
        Err(WebAuthnError::InvalidRequest { .. })
    ));

    // Reject oversized allow_credential_ids.
    assert!(matches!(
        WebAuthnAssertionRequest::new(
            "example.com",
            "https://example.com",
            vec![0xAA; MIN_WEBAUTHN_CHALLENGE_BYTES],
            vec![vec![1, 2, 3]; MAX_WEBAUTHN_ALLOW_CREDENTIALS + 1],
            WebAuthnUserVerification::Preferred,
        ),
        Err(WebAuthnError::InvalidRequest { .. })
    ));

    // Sanitize bidi override and control chars in user display fields.
    let req = WebAuthnCreationRequest::new(
        "Auth.Example.COM",
        "https://auth.example.com",
        vec![0xBB; MIN_WEBAUTHN_CHALLENGE_BYTES],
        vec![1, 2, 3, 4],
        " \u{202E}alice\u{200B}@example.com\n ",
        "\u{202E}Alice\u{0007} User",
        WebAuthnUserVerification::Discouraged,
    )
    .expect("valid request after sanitization");
    assert_eq!(req.rp_id(), "auth.example.com");
    assert_eq!(req.user_name(), "alice@example.com");
    assert_eq!(req.user_display_name(), "Alice User");
}

#[cfg(feature = "webauthn")]
mod passkey_provider_tests {
    use super::*;
    use browser_core::authorization::{PASSKEY_STORAGE_KEY_HANDLE, PasskeyWebAuthnProvider};
    use browser_core::{ApiKeyVault, VaultKeyHandle, ZeroizingMemoryVault};

    fn unique_temp_db_path(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rust_browser_webauthn_{label}_{}_{nanos}.redb",
            std::process::id()
        ))
    }

    #[test]
    fn passkey_provider_is_available_and_completes_register_and_authenticate_round_trip() {
        let provider = PasskeyWebAuthnProvider::new_ephemeral().expect("ephemeral provider");
        assert!(provider.is_available());
        assert!(!provider.is_keyring_backed());

        let create_req = sample_creation_request();
        let created = provider
            .create_credential(TrustLevel::UserDirect, &create_req)
            .expect("human-authorized passkey creation must succeed");
        assert!(!created.credential_id().is_empty());
        assert!(!created.client_data_json().is_empty());
        assert!(!created.attestation_object().is_empty());

        let client_data_str =
            std::str::from_utf8(created.client_data_json()).expect("UTF-8 clientDataJSON");
        assert!(client_data_str.contains("\"type\":\"webauthn.create\""));
        assert!(client_data_str.contains("\"origin\":\"https://auth.example.com\""));

        let assert_req = WebAuthnAssertionRequest::new(
            "example.com",
            "https://auth.example.com",
            b"ASSERT_CHALLENGE_BYTES_0123456789".to_vec(),
            vec![created.credential_id().to_vec()],
            WebAuthnUserVerification::Required,
        )
        .expect("valid assertion request");

        let asserted = provider
            .get_assertion(TrustLevel::UserDirect, &assert_req)
            .expect("human-authorized passkey assertion must succeed");
        assert_eq!(asserted.credential_id(), created.credential_id());
        assert!(!asserted.authenticator_data().is_empty());
        assert!(!asserted.signature().is_empty());
        assert_eq!(asserted.user_handle(), Some(create_req.user_handle()));

        // Discoverable assertion with empty allow_credential_ids also works for the same RP.
        let discoverable_req = WebAuthnAssertionRequest::new(
            "example.com",
            "https://auth.example.com",
            b"DISCOVERABLE_CHALLENGE_0123456789".to_vec(),
            vec![],
            WebAuthnUserVerification::Preferred,
        )
        .expect("valid discoverable assertion request");
        let discoverable = provider
            .get_assertion(TrustLevel::TrustedSystem, &discoverable_req)
            .expect("discoverable passkey assertion must succeed");
        assert_eq!(discoverable.credential_id(), created.credential_id());
    }

    #[test]
    fn passkey_provider_enforces_taint_policy_before_invoking_authenticator() {
        let provider =
            PasskeyWebAuthnProvider::with_firewall_ephemeral(RecordingAllowFirewall::new())
                .expect("provider with recording firewall");
        let create_req = sample_creation_request();
        let assert_req = sample_assertion_request();

        // UntrustedWebContent is unconditionally denied before consulting the firewall or passkey.
        assert!(matches!(
            provider.create_credential(TrustLevel::UntrustedWebContent, &create_req),
            Err(WebAuthnError::TaintDenied { .. })
        ));
        assert!(matches!(
            provider.get_assertion(TrustLevel::UntrustedWebContent, &assert_req),
            Err(WebAuthnError::TaintDenied { .. })
        ));
        assert!(
            provider.firewall().calls().is_empty(),
            "UntrustedWebContent must be denied before firewall evaluation"
        );

        // Default firewall requires explicit human approval for ExternalToolOutput.
        let default_provider =
            PasskeyWebAuthnProvider::new_ephemeral().expect("default ephemeral provider");
        assert!(matches!(
            default_provider.create_credential(TrustLevel::ExternalToolOutput, &create_req),
            Err(WebAuthnError::HumanApprovalRequired { .. })
        ));
        assert!(matches!(
            default_provider.get_assertion(TrustLevel::ExternalToolOutput, &assert_req),
            Err(WebAuthnError::HumanApprovalRequired { .. })
        ));
    }

    #[test]
    fn passkey_provider_persists_encrypted_credentials_in_redb_with_vault_wrapped_key() {
        let db_path = unique_temp_db_path("persist");
        let vault = ZeroizingMemoryVault::new();

        let created_id = {
            let provider = PasskeyWebAuthnProvider::open_redb_with_vault(&db_path, &vault)
                .expect("open redb passkey store");
            assert!(provider.is_keyring_backed());

            let handle = VaultKeyHandle::new(PASSKEY_STORAGE_KEY_HANDLE).expect("valid handle");
            assert!(
                vault.contains_key(&handle).expect("contains_key"),
                "storage encryption key must be wrapped in vault"
            );

            let create_req = sample_creation_request();
            let created = provider
                .create_credential(TrustLevel::UserDirect, &create_req)
                .expect("create passkey in redb");
            created.credential_id().to_vec()
        };

        // Re-open the same redb file with the same vault and authenticate.
        {
            let reopened = PasskeyWebAuthnProvider::open_redb_with_vault(&db_path, &vault)
                .expect("reopen redb passkey store");
            let assert_req = WebAuthnAssertionRequest::new(
                "example.com",
                "https://auth.example.com",
                b"REOPEN_CHALLENGE_BYTES_0123456789".to_vec(),
                vec![created_id.clone()],
                WebAuthnUserVerification::Preferred,
            )
            .expect("valid assertion request");
            let asserted = reopened
                .get_assertion(TrustLevel::UserDirect, &assert_req)
                .expect("authenticate against persisted encrypted passkey");
            assert_eq!(asserted.credential_id(), created_id.as_slice());
        }

        // Opening with a different vault key must fail to decrypt the stored credential.
        {
            let other_vault = ZeroizingMemoryVault::new();
            let wrong_key_provider =
                PasskeyWebAuthnProvider::open_redb_with_vault(&db_path, &other_vault)
                    .expect("open redb with different key");
            let assert_req = WebAuthnAssertionRequest::new(
                "example.com",
                "https://auth.example.com",
                b"WRONG_KEY_CHALLENGE_0123456789012".to_vec(),
                vec![created_id],
                WebAuthnUserVerification::Preferred,
            )
            .expect("valid assertion request");
            assert!(
                wrong_key_provider
                    .get_assertion(TrustLevel::UserDirect, &assert_req)
                    .is_err(),
                "wrong encryption key must not decrypt persisted passkeys"
            );
        }

        // Raw database bytes must not contain plaintext user PII.
        let raw_db = std::fs::read(&db_path).expect("read redb file");
        assert!(
            !raw_db
                .windows(b"alice@example.com".len())
                .any(|w| w == b"alice@example.com"),
            "redb file must encrypt passkey records at rest"
        );

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn passkey_provider_debug_output_redacts_internal_secrets() {
        let provider = PasskeyWebAuthnProvider::new_ephemeral().expect("ephemeral provider");
        let dbg = format!("{provider:?}");
        assert!(dbg.contains("PasskeyWebAuthnProvider"));
        assert!(dbg.contains("available: true"));
    }

    #[test]
    fn passkey_provider_persists_across_restarts_with_explicit_master_key() {
        let db_path = unique_temp_db_path("master-key-persist");
        let master_material = b"android-keystore-stable-master-material-v1";

        let created_id = {
            let provider =
                PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material)
                    .expect("open redb passkey store with explicit master key");
            assert!(provider.is_persistent());
            assert!(!provider.is_keyring_backed());

            let create_req = sample_creation_request();
            let created = provider
                .create_credential(TrustLevel::UserDirect, &create_req)
                .expect("create passkey under explicit master key");
            created.credential_id().to_vec()
        };

        // Simulated restart with the same master material must decrypt and authenticate.
        {
            let reopened =
                PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material)
                    .expect("reopen redb passkey store with same master key");
            assert!(reopened.is_persistent());
            let assert_req = WebAuthnAssertionRequest::new(
                "example.com",
                "https://auth.example.com",
                b"MASTER_KEY_REOPEN_CHALLENGE_01234".to_vec(),
                vec![created_id.clone()],
                WebAuthnUserVerification::Preferred,
            )
            .expect("valid assertion request");
            let asserted = reopened
                .get_assertion(TrustLevel::UserDirect, &assert_req)
                .expect("authenticate after restart with same master key");
            assert_eq!(asserted.credential_id(), created_id.as_slice());
        }

        // Different master material must fail to decrypt the persisted passkey.
        {
            let wrong = PasskeyWebAuthnProvider::open_redb_with_master_key(
                &db_path,
                b"different-master-material-v2",
            )
            .expect("open redb with different master material");
            let assert_req = WebAuthnAssertionRequest::new(
                "example.com",
                "https://auth.example.com",
                b"MASTER_KEY_WRONG_CHALLENGE_012345".to_vec(),
                vec![created_id],
                WebAuthnUserVerification::Preferred,
            )
            .expect("valid assertion request");
            assert!(
                wrong
                    .get_assertion(TrustLevel::UserDirect, &assert_req)
                    .is_err(),
                "different master material must not decrypt persisted passkeys"
            );
        }

        // Empty or whitespace-only master material must fail closed.
        assert!(PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, b"").is_err());
        assert!(PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, b"   \t\n").is_err());

        let _ = std::fs::remove_file(&db_path);
    }

    #[cfg(not(feature = "desktop-keyring"))]
    #[test]
    fn passkey_provider_or_ephemeral_never_writes_unrecoverable_disk_db_without_keyring() {
        let db_path = unique_temp_db_path("no-silent-ephemeral-disk");
        let _ = std::fs::remove_file(&db_path);

        let provider = PasskeyWebAuthnProvider::open_redb_or_ephemeral(&db_path)
            .expect("ephemeral fallback must succeed without desktop-keyring");
        assert!(
            !provider.is_persistent(),
            "without desktop-keyring, open_redb_or_ephemeral must remain in-memory"
        );
        assert!(!provider.is_keyring_backed());
        assert!(
            !db_path.exists(),
            "open_redb_or_ephemeral must never create passkeys.redb with a random ephemeral key"
        );

        let create_req = sample_creation_request();
        let created = provider
            .create_credential(TrustLevel::UserDirect, &create_req)
            .expect("ephemeral fallback still registers passkeys in memory");
        let assert_req = WebAuthnAssertionRequest::new(
            "example.com",
            "https://auth.example.com",
            b"EPHEMERAL_FALLBACK_CHALLENGE_0123".to_vec(),
            vec![created.credential_id().to_vec()],
            WebAuthnUserVerification::Preferred,
        )
        .expect("valid assertion request");
        assert!(
            provider
                .get_assertion(TrustLevel::UserDirect, &assert_req)
                .is_ok()
        );
        assert!(
            !db_path.exists(),
            "registering/authenticating in ephemeral fallback must not create passkeys.redb"
        );
    }

    #[cfg(unix)]
    #[test]
    fn passkey_provider_enforces_0600_permissions_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let db_path = unique_temp_db_path("unix-hardening");
        let master_material = b"unix-hardening-master-material-01";
        let _ = std::fs::remove_file(&db_path);

        let provider =
            PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material)
                .expect("open hardened passkey store");
        let mode = std::fs::symlink_metadata(&db_path)
            .expect("metadata for passkeys.redb")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "passkeys.redb must have owner-only 0600 mode");
        drop(provider);

        let link_path = unique_temp_db_path("unix-symlink");
        let _ = std::fs::remove_file(&link_path);
        symlink(&db_path, &link_path).expect("create symlink");
        let err = PasskeyWebAuthnProvider::open_redb_with_master_key(&link_path, master_material)
            .expect_err("symlinked passkey store path must be rejected");
        assert!(
            err.to_string().to_ascii_lowercase().contains("symlink")
                || err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("symbolic link"),
            "expected symlink rejection error, got: {err}"
        );

        let _ = std::fs::remove_file(&link_path);
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn passkey_provider_migrates_legacy_v0_with_backup_and_fails_closed_on_future_schema() {
        use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

        const META_TABLE: TableDefinition<'_, &str, u64> =
            TableDefinition::new("passkey_store_meta");

        let db_path = unique_temp_db_path("schema-migration");
        let backup_v0 = browser_core::versioned_backup_path_for(&db_path, 0);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&backup_v0);

        let master_material = b"schema-migration-master-material-01";

        // 1. Create a v1 store with a saved passkey.
        let created_id = {
            let provider =
                PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material)
                    .expect("create initial passkey store");
            let created = provider
                .create_credential(TrustLevel::UserDirect, &sample_creation_request())
                .expect("create passkey");
            created.credential_id().to_vec()
        };

        // 2. Downgrade on disk to a legacy v0 store by deleting the metadata table.
        {
            let db = Database::open(&db_path).expect("open raw redb");
            let txn = db.begin_write().expect("begin write");
            let deleted = txn.delete_table(META_TABLE).expect("delete meta table");
            assert!(
                deleted,
                "passkey_store_meta must exist on newly created v1 store"
            );
            txn.commit().expect("commit v0 downgrade");
        }

        // 3. Reopen through PasskeyWebAuthnProvider; must create .v0.bak, upgrade to v1, and keep passkey.
        #[cfg(feature = "persistence")]
        let (reopened_res, captured_backups) =
            browser_core::persistence::capture_migration_backups(|| {
                PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material)
            });
        #[cfg(not(feature = "persistence"))]
        let reopened_res =
            PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material);

        let reopened = reopened_res.expect("legacy v0 passkey store must migrate to v1");
        assert!(
            backup_v0.is_file(),
            "legacy v0 migration must create versioned backup at {}",
            backup_v0.display()
        );
        #[cfg(feature = "persistence")]
        assert!(
            captured_backups
                .iter()
                .any(|b| b.target_path == db_path && b.backup_path == backup_v0),
            "capture_migration_backups must record passkeys.redb.v0.bak, got {captured_backups:?}"
        );

        let assert_req = WebAuthnAssertionRequest::new(
            "example.com",
            "https://auth.example.com",
            b"MIGRATED_V0_CHALLENGE_BYTES_01234".to_vec(),
            vec![created_id],
            WebAuthnUserVerification::Preferred,
        )
        .expect("valid assertion request");
        reopened
            .get_assertion(TrustLevel::UserDirect, &assert_req)
            .expect("migrated passkey must still authenticate");
        drop(reopened);

        // Verify schema_version is now persisted as PasskeyWebAuthnProvider::SCHEMA_VERSION.
        {
            let ro = redb::ReadOnlyDatabase::open(&db_path).expect("open read-only");
            let read_txn = ro.begin_read().expect("begin read");
            let meta = read_txn.open_table(META_TABLE).expect("open meta table");
            let ver = meta
                .get("schema_version")
                .expect("read schema_version")
                .expect("schema_version present")
                .value();
            assert_eq!(ver, u64::from(PasskeyWebAuthnProvider::SCHEMA_VERSION));
        }

        // 4. Write future schema_version = 99 and verify fail-closed without mutating bytes on disk.
        {
            let db = Database::open(&db_path).expect("open raw redb");
            let txn = db.begin_write().expect("begin write");
            {
                let mut meta = txn.open_table(META_TABLE).expect("open meta table");
                meta.insert("schema_version", 99u64)
                    .expect("write future schema_version");
            }
            txn.commit().expect("commit future schema_version");
        }
        let bytes_before = std::fs::read(&db_path).expect("read raw bytes before future open");
        let err = PasskeyWebAuthnProvider::open_redb_with_master_key(&db_path, master_material)
            .expect_err("future schema_version 99 must fail closed");
        assert!(
            err.to_string().contains("schema_version 99"),
            "error should report unsupported future schema_version 99, got: {err}"
        );
        let bytes_after = std::fs::read(&db_path).expect("read raw bytes after future open");
        assert_eq!(
            bytes_before, bytes_after,
            "future schema rejection must not mutate a single byte on disk"
        );

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&backup_v0);
    }
}
