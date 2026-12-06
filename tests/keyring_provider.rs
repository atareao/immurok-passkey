//! The `keyring` unlock provider: a 32-byte master key custodied by the
//! desktop Secret Service.
//!
//! Everything here runs against [`MemorySecretStore`]; the real Secret Service
//! is exercised by the `#[ignore]` test in `tests/keyring_secret_service.rs`.

use std::path::Path;
use std::sync::Arc;

use immurok_passkey::crypto::MASTER_KEY_LEN;
use immurok_passkey::crypto::keyring_provider::test_support::MemorySecretStore;
use immurok_passkey::crypto::keyring_provider::{KeyringProvider, SECRET_SERVICE, keyring_account};
use immurok_passkey::error::Error;

fn account() -> String {
    keyring_account(Path::new(
        "/home/alice/.local/share/immurok-passkey/credentials.db",
    ))
}

#[test]
fn the_entry_belongs_to_the_project_service() {
    assert_eq!(SECRET_SERVICE, "immurok-passkey");
}

#[test]
fn the_account_is_derived_from_the_database_path() {
    let account = account();
    let prefix = "master-key:";
    assert!(
        account.starts_with(prefix),
        "the account names what it holds: {account}"
    );
    let digest = &account[prefix.len()..];
    assert_eq!(digest.len(), 16, "16 hex characters: {account}");
    assert!(
        digest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "lowercase hex: {account}"
    );
    assert!(
        !account.contains("immurok-passkey") && !account.contains('/'),
        "the filesystem path is not stored in the keyring: {account}"
    );

    assert_eq!(
        account,
        keyring_account(Path::new(
            "/home/alice/.local/share/immurok-passkey/credentials.db"
        )),
        "the derivation is deterministic"
    );
    assert_ne!(
        account,
        keyring_account(Path::new(
            "/home/bob/.local/share/immurok-passkey/credentials.db"
        )),
        "two stores never share an entry"
    );
}

#[test]
fn store_and_load_round_trip() {
    let store = Arc::new(MemorySecretStore::new());
    let provider = KeyringProvider::new(store.clone(), account());

    let key = provider.store_key().expect("store a fresh key");
    assert_eq!(key.as_bytes().len(), MASTER_KEY_LEN);

    let loaded = provider.load().expect("load the stored key");
    assert_eq!(loaded.as_bytes(), key.as_bytes());
    assert_eq!(
        provider.load().expect("load twice").as_bytes(),
        key.as_bytes(),
        "loading never rewrites the entry"
    );
    assert!(store.contains(&account()));
}

#[test]
fn load_without_an_entry_is_unlock_unavailable() {
    let store = Arc::new(MemorySecretStore::new());
    let provider = KeyringProvider::new(store, account());

    let err = provider.load().expect_err("no entry yet");
    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert_eq!(err.code(), "UNLOCK_UNAVAILABLE");
}

#[test]
fn store_key_never_reuses_a_previous_key() {
    let store = Arc::new(MemorySecretStore::new());
    let provider = KeyringProvider::new(store, account());

    let first = provider.store_key().expect("first key");
    let second = provider.store_key().expect("second key");
    assert_ne!(
        first.as_bytes(),
        second.as_bytes(),
        "each activation generates fresh bytes"
    );
    assert_eq!(
        provider.load().expect("load").as_bytes(),
        second.as_bytes(),
        "the entry holds the newest key only"
    );
}

#[test]
fn deleting_an_entry_is_idempotent() {
    let store = Arc::new(MemorySecretStore::new());
    let provider = KeyringProvider::new(store.clone(), account());
    provider.store_key().expect("store");

    provider.remove_key().expect("delete");
    assert!(!store.contains(&account()));
    provider
        .remove_key()
        .expect("deleting a missing entry is not an error");
    assert!(matches!(
        provider.load().expect_err("gone"),
        Error::UnlockUnavailable(_)
    ));
}

#[test]
fn a_secret_of_the_wrong_length_is_unusable() {
    let store = Arc::new(MemorySecretStore::new());
    store.insert_raw(&account(), b"too-short");
    let provider = KeyringProvider::new(store, account());

    assert!(matches!(
        provider.load().expect_err("wrong length"),
        Error::UnlockUnavailable(_)
    ));
}

#[test]
fn the_master_key_never_reaches_a_debug_line() {
    let store = Arc::new(MemorySecretStore::new());
    let provider = KeyringProvider::new(store, account());
    let key = provider.store_key().expect("store");

    let rendered = format!("{key:?}");
    assert_eq!(rendered, "MasterKey([REDACTED])");
    assert!(!rendered.contains(&hex::encode(key.as_bytes())));
    assert!(!rendered.contains("42"));

    let provider_debug = format!("{provider:?}");
    assert!(
        !provider_debug.contains(&hex::encode(key.as_bytes())),
        "the provider never prints the key: {provider_debug}"
    );
}

#[test]
fn a_memory_store_can_be_seeded_with_a_known_key() {
    let store = MemorySecretStore::new();
    store.insert(&account(), [0x42; MASTER_KEY_LEN]);
    let provider = KeyringProvider::new(Arc::new(store), account());
    assert_eq!(
        provider.load().expect("seeded").as_bytes(),
        &[0x42; MASTER_KEY_LEN]
    );
}
