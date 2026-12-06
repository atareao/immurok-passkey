//! Encrypted store: scenario 7 (tampered ciphertext) and scenario 8 (Fase 1
//! lookups keep working on migrated rows). Also covers insertion into an
//! encrypted store and the per-request PIN flow the host uses.

use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{
    CredentialStore, NewCredential, Revocation, UniqueCredential,
};

const RP: &str = "auth.example";
const PIN: &str = "123456";
const DER: [u8; 8] = [0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0xef];

fn credential(id: &[u8], user: &str) -> NewCredential {
    NewCredential {
        credential_id: id.to_vec(),
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: DER.to_vec(),
        discoverable: true,
        user_display_name: user.to_owned(),
    }
}

/// Creates a v1 database with `count` cleartext credentials and migrates it.
fn migrated_database(path: &std::path::Path, ids: &[&[u8]]) {
    let mut store = CredentialStore::open(path).expect("open v1");
    for (index, id) in ids.iter().enumerate() {
        store
            .insert(credential(id, &format!("user{index}")))
            .expect("insert");
    }
    store.migrate_to_encrypted(PIN).expect("migrate");
}

fn plaintext_rows(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT count(*) FROM credentials WHERE private_key_der IS NOT NULL",
        [],
        |row| row.get(0),
    )
    .expect("count cleartext rows")
}

/// Scenario 7.
#[test]
fn a_tampered_ciphertext_fails_decryption_without_panicking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    migrated_database(&path, &[&[0xaa; 32]]);

    let conn = rusqlite::Connection::open(&path).expect("raw open");
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT encrypted_blob FROM credentials WHERE credential_id = ?1",
            [vec![0xaa_u8; 32]],
            |row| row.get(0),
        )
        .expect("blob");
    let mut corrupt = blob;
    let middle = corrupt.len() / 2;
    corrupt[middle] ^= 0x01;
    conn.execute(
        "UPDATE credentials SET encrypted_blob = ?1 WHERE credential_id = ?2",
        rusqlite::params![corrupt, vec![0xaa_u8; 32]],
    )
    .expect("tamper");
    drop(conn);

    // The canary is untouched, so opening succeeds; the corrupted row does not.
    let store = CredentialStore::open_encrypted(&path, PIN).expect("the PIN is still valid");

    let err = store
        .find(RP, None)
        .expect_err("a tampered blob must not decrypt");
    assert!(
        matches!(err, Error::DecryptionFailed),
        "tampering maps to DecryptionFailed, got {err:?}"
    );

    let err = store
        .find_discoverable_by_id(RP, &[0xaa; 32])
        .expect_err("per-id lookup must fail the same way");
    assert!(matches!(err, Error::DecryptionFailed), "got {err:?}");

    // Metadata-only reads keep working and leak nothing secret.
    let entries = store.list_discoverable(RP).expect("metadata is readable");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].credential_id, vec![0xaa; 32]);
}

/// Scenario 8.
#[test]
fn phase1_lookups_keep_working_on_migrated_credentials() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    migrated_database(&path, &[&[0xaa; 32], &[0xbb; 32]]);

    let mut store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");

    let found = store
        .find(RP, Some(&[vec![0xbb; 32]]))
        .expect("find")
        .expect("some");
    assert_eq!(found.credential_id, vec![0xbb; 32]);
    assert_eq!(found.private_key_der, DER);
    assert!(found.discoverable, "the flag travels with the row");

    assert!(
        matches!(
            store.find_unique_for_rp(RP).expect("two credentials"),
            UniqueCredential::Ambiguous
        ),
        "two resident credentials are still ambiguous"
    );

    assert_eq!(
        store.bump_sign_count(&[0xbb; 32]).expect("bump"),
        2,
        "sign_count still increments"
    );
    let summaries = store.list().expect("list");
    assert_eq!(summaries.len(), 2);
    let bumped = summaries
        .iter()
        .find(|summary| summary.credential_id == vec![0xbb; 32])
        .expect("summary");
    assert_eq!(bumped.sign_count, 2);
    assert!(bumped.last_used_at.is_some());

    assert_eq!(
        store.revoke_prefix("aa").expect("revoke"),
        Revocation::Deleted {
            credential_id: vec![0xaa; 32]
        }
    );
    assert_eq!(store.list().expect("list").len(), 1);

    let UniqueCredential::Only(only) = store.find_unique_for_rp(RP).expect("one left") else {
        panic!("expected exactly one credential");
    };
    assert_eq!(only.private_key_der, DER);
}

/// Inserting into an unlocked store encrypts and never writes cleartext.
#[test]
fn inserting_into_an_encrypted_store_never_writes_cleartext() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    migrated_database(&path, &[]);

    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    store
        .insert(credential(&[0xcc; 32], "carol"))
        .expect("insert");

    assert_eq!(plaintext_rows(&path), 0, "no cleartext key is written");
    let found = store
        .find(RP, Some(&[vec![0xcc; 32]]))
        .expect("find")
        .expect("some");
    assert_eq!(found.private_key_der, DER);
}

/// The host receives the PIN per request: `unlock` derives a session and the
/// store itself never keeps the key.
#[test]
fn per_request_pin_unlocks_without_caching_the_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    migrated_database(&path, &[&[0xaa; 32]]);

    // A store opened without a PIN is locked for both reads and writes.
    let store = CredentialStore::open(&path).expect("open locked");
    assert!(matches!(
        store.find(RP, None).expect_err("locked read must fail"),
        Error::StorageError(_)
    ));
    assert!(matches!(
        store
            .insert(credential(&[0xbb; 32], "bob"))
            .expect_err("locked write must fail"),
        Error::StorageError(_)
    ));
    assert!(matches!(
        store.unlock("wrong-pin").expect_err("wrong PIN"),
        Error::InvalidPin
    ));

    let session = store.unlock(PIN).expect("correct PIN");
    let found = store
        .find_with(&session, RP, None)
        .expect("find with session")
        .expect("some");
    assert_eq!(found.private_key_der, DER);

    // The store stays locked: the session is the only holder of the key.
    assert!(matches!(
        store.find(RP, None).expect_err("still locked"),
        Error::StorageError(_)
    ));

    let discoverable = store
        .find_discoverable_by_id_with(&session, RP, &[0xaa; 32])
        .expect("find discoverable with session")
        .expect("some");
    assert_eq!(discoverable.private_key_der, DER);
}

/// Deciding "ambiguous" is metadata-only: a locked v2 store must not try to
/// decrypt either row just to reject the selection.
#[test]
fn find_unique_for_rp_is_ambiguous_on_a_locked_encrypted_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    migrated_database(&path, &[&[0xaa; 32], &[0xbb; 32]]);

    let store = CredentialStore::open(&path).expect("open locked v2");
    assert_eq!(
        store
            .find_unique_for_rp(RP)
            .expect("metadata-only decision"),
        UniqueCredential::Ambiguous
    );
}
