//! The unlock provider lives in `storage_config.provider`.
//!
//! A cleartext (v1) database is `pin` without a PIN, a Phase 2 (v2) database
//! without the key defaults to `pin`, and an unknown value must never fall back
//! silently: it is a `STORAGE_ERROR` before anything is decrypted.

use std::path::Path;

use immurok_passkey::crypto::UnlockProvider;
use immurok_passkey::error::{Error, code};
use immurok_passkey::storage::sqlite::CredentialStore;
use immurok_passkey::webauthn::types::NativeResponse;

const PIN: &str = "1234";

fn credential(id: u8, user: &str) -> immurok_passkey::storage::sqlite::NewCredential {
    immurok_passkey::storage::sqlite::NewCredential {
        credential_id: vec![id; 32],
        rp_id: "auth.example".to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: vec![0x30, 0x82, 0x01, 0x20, id],
        discoverable: false,
        user_display_name: String::new(),
    }
}

/// v1 database with one credential.
fn cleartext_database(path: &Path) {
    let store = CredentialStore::open(path).expect("open v1");
    store
        .insert(credential(0xaa, "alice"))
        .expect("insert alice");
}

/// v2 database migrated with [`PIN`].
fn encrypted_database(path: &Path) {
    cleartext_database(path);
    let mut store = CredentialStore::open(path).expect("reopen v1");
    store.migrate_to_encrypted(PIN).expect("migrate to v2");
}

fn raw_config(path: &Path, key: &str) -> Option<String> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT value FROM storage_config WHERE key = ?1",
        [key],
        |row| row.get(0),
    )
    .ok()
}

fn set_raw_config(path: &Path, key: &str, value: &str) {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute(
        "INSERT INTO storage_config (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, value],
    )
    .expect("write storage_config");
}

fn delete_raw_config(path: &Path, key: &str) {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute("DELETE FROM storage_config WHERE key = ?1", [key])
        .expect("delete storage_config");
}

#[test]
fn a_cleartext_database_is_pin_without_a_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    cleartext_database(&path);

    let store = CredentialStore::open(&path).expect("open v1");
    assert_eq!(
        store.provider().expect("provider"),
        UnlockProvider::Pin,
        "a v1 store is unlocked by `pin` (migration is what installs the PIN)"
    );
}

#[test]
fn migration_records_the_pin_provider() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);

    assert_eq!(
        raw_config(&path, "provider").as_deref(),
        Some("pin"),
        "migration writes the provider explicitly"
    );
    let store = CredentialStore::open(&path).expect("open v2");
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Pin);
}

#[test]
fn a_phase_two_database_without_the_key_defaults_to_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);
    delete_raw_config(&path, "provider");

    let store = CredentialStore::open(&path).expect("open v2");
    assert_eq!(
        store.provider().expect("provider"),
        UnlockProvider::Pin,
        "a v2 store created before this change keeps requiring the PIN"
    );
    store.unlock(PIN).expect("the PIN still opens it");
}

#[test]
fn an_unknown_provider_is_a_storage_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);
    set_raw_config(&path, "provider", "yubikey");

    let store = CredentialStore::open(&path).expect("open v2");
    let err = store
        .provider()
        .expect_err("an unknown provider must not fall back");
    match &err {
        Error::StorageError(message) => {
            assert!(
                message.contains("yubikey"),
                "the message names the rejected value: {message}"
            );
        }
        other => panic!("expected StorageError, got {other:?}"),
    }
    assert_eq!(err.code(), code::STORAGE_ERROR);
}

#[test]
fn provider_values_round_trip_through_as_str_and_parse() {
    let providers = [
        (UnlockProvider::Pin, "pin"),
        (UnlockProvider::Keyring, "keyring"),
        (UnlockProvider::Tpm2, "tpm2"),
    ];
    for (provider, text) in providers {
        assert_eq!(provider.as_str(), text);
        assert_eq!(provider.to_string(), text, "Display matches as_str");
        assert_eq!(
            text.parse::<UnlockProvider>().expect("strict value"),
            provider,
            "from_str accepts the persisted form"
        );
    }
}

#[test]
fn an_unknown_provider_string_is_rejected_strictly() {
    for value in ["", "PIN", "Pin", " pin", "pin ", "secret-service"] {
        assert!(
            value.parse::<UnlockProvider>().is_err(),
            "`{value}` must not parse"
        );
    }
}

#[test]
fn unlock_unavailable_has_a_stable_wire_code_and_json() {
    assert_eq!(
        Error::UnlockUnavailable("x".to_owned()).code(),
        "UNLOCK_UNAVAILABLE"
    );
    assert_eq!(
        code::UNLOCK_UNAVAILABLE,
        "UNLOCK_UNAVAILABLE",
        "the extension matches the code literally"
    );

    let response = NativeResponse::error(
        Some("req-1".to_owned()),
        &Error::UnlockUnavailable("secret service is not running".to_owned()),
    );
    let json = serde_json::to_value(&response).expect("serialize response");
    assert_eq!(
        json,
        serde_json::json!({
            "id": "req-1",
            "ok": false,
            "error": {
                "code": "UNLOCK_UNAVAILABLE",
                "message": "unlock unavailable",
            },
        }),
        "the wire payload never leaks the internal reason"
    );
}
