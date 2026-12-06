//! Atomic PIN rotation on the SQLite store.
//!
//! The store must re-seal the canary **and** every encrypted credential with the
//! new PIN in a single immediate transaction. A wrong old PIN, an empty new PIN
//! or a failure while persisting leaves the database byte-for-byte untouched.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use immurok_passkey::crypto::Argon2Params;
use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};

const RP: &str = "auth.example";
const OLD_PIN: &str = "viejo";
const NEW_PIN: &str = "nuevo";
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

/// v1 database with two credentials (one resident, one not), migrated to v2 and
/// returned locked (no cached key).
fn encrypted_database(path: &std::path::Path) -> CredentialStore {
    {
        let store = CredentialStore::open(path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice", DER_ALICE, true))
            .expect("insert alice");
        store
            .insert(credential(&[0xbb; 32], "bob", DER_BOB, false))
            .expect("insert bob");
    }
    {
        let mut store = CredentialStore::open(path).expect("reopen v1");
        store.migrate_to_encrypted(OLD_PIN).expect("migrate to v2");
    }
    CredentialStore::open(path).expect("open locked v2")
}

fn canary_ciphertext(path: &std::path::Path) -> Vec<u8> {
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

fn blob_of(path: &std::path::Path, credential_id: &[u8]) -> Vec<u8> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT encrypted_blob FROM credentials WHERE credential_id = ?1",
        [credential_id],
        |row| row.get(0),
    )
    .expect("encrypted blob")
}

fn cleartext_rows(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT count(*) FROM credentials WHERE private_key_der IS NOT NULL",
        [],
        |row| row.get(0),
    )
    .expect("count cleartext rows")
}

/// The happy path: canary and every blob (resident or not) are re-sealed in one
/// go, the new PIN opens the store and the old one no longer does.
#[test]
fn rotating_the_pin_reencrypts_the_canary_and_every_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_database(&path);

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);
    let bob_before = blob_of(&path, &[0xbb; 32]);

    store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect("rotate PIN");

    assert_ne!(
        canary_ciphertext(&path),
        canary_before,
        "the canary is re-sealed with the new key"
    );
    assert_ne!(
        blob_of(&path, &[0xaa; 32]),
        alice_before,
        "the resident credential is re-encrypted"
    );
    assert_ne!(
        blob_of(&path, &[0xbb; 32]),
        bob_before,
        "non-resident credentials rotate too"
    );
    assert_eq!(cleartext_rows(&path), 0, "rotation never writes cleartext");

    // The rotated store was locked: it stays locked (no implicit unlock).
    assert!(matches!(
        store.find(RP, None).expect_err("still locked"),
        Error::StorageError(_)
    ));
    assert!(matches!(
        store.unlock(OLD_PIN).expect_err("the old PIN is dead"),
        Error::InvalidPin
    ));

    // A fresh open with the new PIN decrypts everything, including non-resident
    // credentials that never appear in the picker.
    let reopened = CredentialStore::open_encrypted(&path, NEW_PIN).expect("open with new PIN");
    let alice = reopened
        .find_discoverable_by_id(RP, &[0xaa; 32])
        .expect("find alice")
        .expect("alice exists");
    assert_eq!(alice.private_key_der, DER_ALICE);
    assert!(alice.discoverable);
    let bob = reopened
        .find(RP, Some(&[vec![0xbb; 32]]))
        .expect("find bob")
        .expect("bob exists");
    assert_eq!(bob.private_key_der, DER_BOB);
    assert!(!bob.discoverable);

    assert!(matches!(
        CredentialStore::open_encrypted(&path, OLD_PIN).expect_err("old PIN must fail"),
        Error::InvalidPin
    ));
}

/// An unlocked store adopts the rotated key only after the commit succeeds, so
/// it keeps serving reads without a new session.
#[test]
fn an_unlocked_store_adopts_the_new_key_after_the_commit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_database(&path);

    let mut store = CredentialStore::open_encrypted(&path, OLD_PIN).expect("open unlocked");
    store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect("rotate PIN");

    let alice = store
        .find(RP, Some(&[vec![0xaa; 32]]))
        .expect("read with the adopted key")
        .expect("alice exists");
    assert_eq!(alice.private_key_der, DER_ALICE);
}

/// A wrong old PIN is rejected against the canary before any ciphertext is
/// touched.
#[test]
fn rotating_with_a_wrong_old_pin_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_database(&path);

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);
    let bob_before = blob_of(&path, &[0xbb; 32]);

    let err = store
        .rotate_pin("otro-pin", NEW_PIN, &Argon2Params::default())
        .expect_err("wrong old PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");

    assert_eq!(canary_ciphertext(&path), canary_before);
    assert_eq!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert_eq!(blob_of(&path, &[0xbb; 32]), bob_before);

    assert!(store.unlock(OLD_PIN).is_ok(), "the old PIN still works");
    assert!(
        matches!(
            store
                .unlock(NEW_PIN)
                .expect_err("the new PIN was never installed"),
            Error::InvalidPin
        ),
        "a failed rotation does not install the new PIN"
    );
}

/// An empty new PIN is refused before deriving anything.
#[test]
fn rotating_to_an_empty_pin_is_invalid_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_database(&path);

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &[0xaa; 32]);

    let err = store
        .rotate_pin(OLD_PIN, "", &Argon2Params::default())
        .expect_err("empty new PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");

    assert_eq!(canary_ciphertext(&path), canary_before);
    assert_eq!(blob_of(&path, &[0xaa; 32]), alice_before);
    assert!(store.unlock(OLD_PIN).is_ok());
}

/// Rotation on a cleartext database is a hard error: there is no key to rotate.
#[test]
fn rotating_a_cleartext_database_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = CredentialStore::open(&path).expect("open v1");
    store
        .insert(credential(&[0xaa; 32], "alice", DER_ALICE, true))
        .expect("insert");

    let err = store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect_err("v1 has no canary");
    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert_eq!(cleartext_rows(&path), 1, "nothing was encrypted or lost");
}

/// Atomicity: a failure while writing the canary rolls back the credential
/// blobs that were already updated inside the same transaction.
#[test]
fn a_failure_while_persisting_rolls_back_every_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_database(&path);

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

    let err = store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect_err("the simulated failure must surface");
    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");

    assert_eq!(
        canary_ciphertext(&path),
        canary_before,
        "the canary is unchanged after the rollback"
    );
    assert_eq!(
        blob_of(&path, &[0xaa; 32]),
        alice_before,
        "the resident blob is unchanged after the rollback"
    );
    assert_eq!(
        blob_of(&path, &[0xbb; 32]),
        bob_before,
        "the non-resident blob is unchanged after the rollback"
    );

    let reopened =
        CredentialStore::open_encrypted(&path, OLD_PIN).expect("the old PIN is still valid");
    assert_eq!(
        reopened
            .find(RP, Some(&[vec![0xaa; 32]]))
            .expect("find")
            .expect("alice exists")
            .private_key_der,
        DER_ALICE
    );
    assert!(matches!(
        CredentialStore::open_encrypted(&path, NEW_PIN).expect_err("new PIN never installed"),
        Error::InvalidPin
    ));
}

/// A store without credentials still rotates its canary: the PIN change is
/// valid from the very first credential.
#[test]
fn rotating_an_empty_store_rotates_the_canary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    {
        let mut store = CredentialStore::open(&path).expect("open v1");
        store
            .migrate_to_encrypted(OLD_PIN)
            .expect("migrate empty store");
    }

    let canary_before = canary_ciphertext(&path);
    let mut store = CredentialStore::open(&path).expect("open locked v2");
    store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect("rotate the canary");

    assert_ne!(canary_ciphertext(&path), canary_before);
    assert!(matches!(
        store.unlock(OLD_PIN).expect_err("old PIN"),
        Error::InvalidPin
    ));
    assert!(store.unlock(NEW_PIN).is_ok(), "new PIN opens the store");
}
