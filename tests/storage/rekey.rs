//! Generic re-encryption: `rekey` swaps the master key **and** the provider in
//! one immediate transaction, so the canary, every blob and
//! `storage_config.provider` always move together.

use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use immurok_passkey::crypto::UnlockProvider;
use immurok_passkey::crypto::tpm_provider::TPM_BLOB_NAME;
use immurok_passkey::crypto::tpm_provider::test_support::MemoryTpm;
use immurok_passkey::crypto::{AgeEncryptor, Argon2Params, MasterKey};
use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};

const RP: &str = "auth.example";
const PIN: &str = "viejo";
const DER_ALICE: [u8; 8] = [0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0x01];
const DER_BOB: [u8; 8] = [0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0x02];

fn credential(id: &[u8], user: &str, key: [u8; 8], discoverable: bool) -> NewCredential {
    NewCredential {
        credential_id: id.to_vec(),
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: key.to_vec(),
        discoverable,
        user_display_name: user.to_owned(),
    }
}

/// v1 database with two credentials, migrated to v2 and returned locked.
fn encrypted_database(path: &Path) {
    {
        let store = CredentialStore::open(path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice", DER_ALICE, true))
            .expect("insert alice");
        store
            .insert(credential(&[0xbb; 32], "bob", DER_BOB, false))
            .expect("insert bob");
    }
    let mut store = CredentialStore::open(path).expect("reopen v1");
    store.migrate_to_encrypted(PIN).expect("migrate to v2");
}

fn canary_ciphertext(path: &Path) -> Vec<u8> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    let encoded: String = conn
        .query_row(
            "SELECT value FROM storage_config WHERE key = 'canary'",
            [],
            |row| row.get(0),
        )
        .expect("canary config");
    BASE64.decode(encoded.as_bytes()).expect("decode canary")
}

fn blob_of(path: &Path, credential_id: &[u8]) -> Vec<u8> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT encrypted_blob FROM credentials WHERE credential_id = ?1",
        [credential_id],
        |row| row.get(0),
    )
    .expect("encrypted blob")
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

/// A fresh 32-byte key that is *not* derived from a PIN.
fn provider_key() -> MasterKey {
    MasterKey::new([0x42; 32])
}

#[test]
fn rekey_reesals_the_canary_and_every_blob_with_the_new_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);
    let bob_before = blob_of(&path, &[0xbb; 32]);

    let mut store = CredentialStore::open_encrypted(&path, PIN).expect("open unlocked");
    let rekeyed = store
        .rekey(&provider_key(), UnlockProvider::Keyring)
        .expect("rekey");
    assert_eq!(rekeyed, 2, "both encrypted blobs are re-sealed");

    assert_ne!(canary_ciphertext(&path), canary_before);
    assert_ne!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert_ne!(blob_of(&path, &[0xbb; 32]), bob_before);
    assert_eq!(
        raw_config(&path, "provider").as_deref(),
        Some("keyring"),
        "the provider moves with the blobs"
    );
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Keyring);

    // The unlocked store adopted the new key and keeps serving reads.
    let alice = store
        .find_discoverable_by_id(RP, &[0xaa; 32])
        .expect("find alice")
        .expect("alice exists");
    assert_eq!(alice.private_key_der, DER_ALICE);

    // A fresh store unlocked with the same 32 bytes decrypts everything.
    let mut reopened = CredentialStore::open(&path).expect("open keyring store");
    assert_eq!(
        reopened.provider().expect("provider"),
        UnlockProvider::Keyring
    );
    reopened
        .adopt_session(provider_key())
        .expect("adopt the provider key");
    let bob = reopened
        .find(RP, Some(&[vec![0xbb; 32]]))
        .expect("find bob with the provider key")
        .expect("bob exists");
    assert_eq!(bob.private_key_der, DER_BOB);
    assert!(reopened.adopt_session(MasterKey::new([0x43; 32])).is_err());
    assert!(
        matches!(
            reopened
                .unlock(PIN)
                .expect_err("the PIN no longer opens it"),
            Error::InvalidPin
        ),
        "the PIN derived key no longer validates the canary"
    );
}

#[test]
fn rekey_requires_an_unlocked_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);

    let mut store = CredentialStore::open(&path).expect("open locked v2");
    let err = store
        .rekey(&provider_key(), UnlockProvider::Keyring)
        .expect_err("a locked store cannot re-encrypt");
    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert_eq!(raw_config(&path, "provider").as_deref(), Some("pin"));
}

#[test]
fn rekey_on_a_cleartext_database_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice", DER_ALICE, true))
            .expect("insert");
    }

    let mut store = CredentialStore::open(&path).expect("open v1");
    let err = store
        .rekey(&provider_key(), UnlockProvider::Keyring)
        .expect_err("v1 has no salt or canary to re-seal");
    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert_eq!(raw_config(&path, "provider"), None, "nothing was written");
}

#[test]
fn a_failure_while_persisting_rolls_back_blobs_and_provider() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);
    let bob_before = blob_of(&path, &[0xbb; 32]);

    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "CREATE TRIGGER fail_canary BEFORE UPDATE ON storage_config
             WHEN NEW.key = 'canary'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated commit failure');
             END;",
        )
        .expect("install failure trigger");
    }

    let mut store = CredentialStore::open_encrypted(&path, PIN).expect("open unlocked");
    let err = store
        .rekey(&provider_key(), UnlockProvider::Keyring)
        .expect_err("the simulated failure must surface");
    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");

    assert_eq!(canary_ciphertext(&path), canary_before);
    assert_eq!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert_eq!(blob_of(&path, &[0xbb; 32]), bob_before);
    assert_eq!(
        raw_config(&path, "provider").as_deref(),
        Some("pin"),
        "the old provider stays in force"
    );
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Pin);

    // The old key is still the one that opens the store.
    assert_eq!(
        store
            .find(RP, Some(&[vec![0xaa; 32]]))
            .expect("read with the old key")
            .expect("alice exists")
            .private_key_der,
        DER_ALICE
    );
    CredentialStore::open_encrypted(&path, PIN).expect("the old PIN still works");
}

#[test]
fn rotate_pin_is_rejected_when_the_provider_is_not_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);

    // Flip the provider without touching the blobs: rotate_pin must refuse
    // before it derives, decrypts or writes anything.
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute(
            "UPDATE storage_config SET value = 'keyring' WHERE key = 'provider'",
            [],
        )
        .expect("set provider");
    }
    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);

    let mut store = CredentialStore::open_encrypted(&path, PIN).expect("open unlocked");
    let err = store
        .rotate_pin(PIN, "nuevo", &Argon2Params::default())
        .expect_err("rotation requires the pin provider");
    match err {
        Error::InvalidRequest(message) => {
            assert!(
                message.contains("keyring"),
                "the message names the real provider: {message}"
            );
            assert!(
                !message.contains(PIN),
                "the message never echoes a PIN: {message}"
            );
        }
        other => panic!("expected InvalidRequest, got {other:?}"),
    }

    assert_eq!(canary_ciphertext(&path), canary_before);
    assert_eq!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert_eq!(raw_config(&path, "provider").as_deref(), Some("keyring"));
}

// ---- provider transitions involving tpm2 ----------------------------------

/// Opens `path` with a software TPM, so no hardware is needed.
fn open_with_tpm(path: &Path, tpm: &Arc<MemoryTpm>) -> CredentialStore {
    CredentialStore::open_with_tpm_backend(path, tpm.clone()).expect("open with the software TPM")
}

fn tpm_blob(path: &Path) -> std::path::PathBuf {
    path.parent().expect("database dir").join(TPM_BLOB_NAME)
}

#[test]
fn moving_from_pin_to_tpm2_reencrypts_and_drops_the_pin_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);
    let tpm = Arc::new(MemoryTpm::new());

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);

    let mut store = open_with_tpm(&path, &tpm);
    store
        .unlock_with_provider(Some(PIN))
        .expect("unlock with the current PIN");
    let key = store
        .tpm_provider()
        .expect("tpm handle")
        .store_key()
        .expect("seal a fresh key");
    let rekeyed = store.rekey(&key, UnlockProvider::Tpm2).expect("rekey");

    assert_eq!(rekeyed, 2, "both blobs are re-sealed");
    assert_eq!(raw_config(&path, "provider").as_deref(), Some("tpm2"));
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Tpm2);
    assert_ne!(canary_ciphertext(&path), canary_before);
    assert_ne!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert!(tpm_blob(&path).exists(), "the sealed blob is on disk");

    // A locked store resolves the session with no PIN at all.
    let mut reopened = open_with_tpm(&path, &tpm);
    reopened
        .unlock_with_provider(None)
        .expect("tpm2 needs no PIN");
    assert_eq!(
        reopened
            .find_discoverable_by_id(RP, &[0xaa; 32])
            .expect("find alice")
            .expect("alice exists")
            .private_key_der,
        DER_ALICE
    );

    // The PIN no longer opens the store: the provider is the TPM now.
    let err = reopened.unlock(PIN).expect_err("the old PIN is just a PIN");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
}

#[test]
fn moving_from_tpm2_back_to_pin_reencrypts_and_removes_the_sealed_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);
    let tpm = Arc::new(MemoryTpm::new());

    let mut store = open_with_tpm(&path, &tpm);
    store.unlock_with_provider(Some(PIN)).expect("unlock");
    let key = store
        .tpm_provider()
        .expect("tpm handle")
        .store_key()
        .expect("seal");
    store
        .rekey(&key, UnlockProvider::Tpm2)
        .expect("move to tpm2");
    assert!(tpm_blob(&path).exists());

    let bob_before = blob_of(&path, &[0xbb; 32]);

    // The CLI derives the new PIN key with the persisted salt and hands it over.
    let mut store = open_with_tpm(&path, &tpm);
    store
        .unlock_with_provider(None)
        .expect("unseal the current key");
    let salt = store.required_salt().expect("salt");
    let new_key =
        AgeEncryptor::derive_master_key("nuevo", &salt, &Argon2Params::default()).expect("derive");
    store
        .rekey(&new_key, UnlockProvider::Pin)
        .expect("move back to pin");
    store
        .tpm_provider()
        .expect("tpm handle")
        .remove_blob()
        .expect("drop the sealed blob");

    assert_eq!(raw_config(&path, "provider").as_deref(), Some("pin"));
    assert_ne!(blob_of(&path, &[0xbb; 32]), bob_before);
    assert!(
        !tpm_blob(&path).exists(),
        "no sealed material is left behind"
    );
    CredentialStore::open_encrypted(&path, "nuevo").expect("the new PIN opens the store");
}

#[test]
fn a_failed_rekey_from_tpm2_leaves_the_sealed_blob_and_provider_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);
    let tpm = Arc::new(MemoryTpm::new());

    let mut store = open_with_tpm(&path, &tpm);
    store.unlock_with_provider(Some(PIN)).expect("unlock");
    let key = store
        .tpm_provider()
        .expect("tpm handle")
        .store_key()
        .expect("seal");
    store
        .rekey(&key, UnlockProvider::Tpm2)
        .expect("move to tpm2");

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);
    let sealed_before = std::fs::read(tpm_blob(&path)).expect("sealed blob");

    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "CREATE TRIGGER fail_canary BEFORE UPDATE ON storage_config
             WHEN NEW.key = 'canary'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated commit failure');
             END;",
        )
        .expect("install failure trigger");
    }

    let err = store
        .rekey(&provider_key(), UnlockProvider::Pin)
        .expect_err("the simulated failure must surface");
    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");

    assert_eq!(canary_ciphertext(&path), canary_before);
    assert_eq!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert_eq!(raw_config(&path, "provider").as_deref(), Some("tpm2"));
    assert_eq!(
        std::fs::read(tpm_blob(&path)).expect("sealed blob"),
        sealed_before,
        "the compensation only runs after a *successful* move away from tpm2"
    );

    // The TPM key still opens the store.
    let mut reopened = open_with_tpm(&path, &tpm);
    reopened
        .unlock_with_provider(None)
        .expect("the previous provider stays in force");
}
