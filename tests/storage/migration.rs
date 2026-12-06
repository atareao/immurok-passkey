//! Migration v1 (clear) -> v2 (encrypted): scenarios 1-3.
//!
//! Scenario 1: `migrate_to_encrypted` encrypts every cleartext key, nulls the
//! cleartext column and records `schema_version`, `kdf_salt` and `canary`.
//! Scenario 2: a second migration is a no-op.
//! Scenario 3: the wrong PIN is rejected while opening.

use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};

const RP: &str = "auth.example";
const PIN: &str = "123456";
/// Stand-in for a PKCS#8 DER key: distinctive bytes we can grep for on disk.
const DER: [u8; 8] = [0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0xef];

fn credential(id: &[u8], user: &str) -> NewCredential {
    NewCredential {
        credential_id: id.to_vec(),
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: DER.to_vec(),
        discoverable: false,
        user_display_name: String::new(),
    }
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

fn encrypted_rows(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT count(*) FROM credentials WHERE encrypted_blob IS NOT NULL",
        [],
        |row| row.get(0),
    )
    .expect("count encrypted rows")
}

fn config_value(path: &std::path::Path, key: &str) -> Option<String> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT value FROM storage_config WHERE key = ?1",
        [key],
        |row| row.get(0),
    )
    .ok()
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

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Scenario 1.
#[test]
fn migrates_a_cleartext_database_to_encrypted_v2() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = CredentialStore::open(&path).expect("open v1");
        assert_eq!(
            store.migration_status().expect("status").schema_version,
            1,
            "a fresh database starts in cleartext v1"
        );
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
        store
            .insert(credential(&[0xbb; 32], "bob"))
            .expect("insert");
    }
    assert_eq!(plaintext_rows(&path), 2, "v1 stores the key in the clear");

    let mut store = CredentialStore::open(&path).expect("reopen v1");
    let report = store.migrate_to_encrypted(PIN).expect("migrate");
    assert_eq!(report.migrated, 2, "both credentials are encrypted");
    assert_eq!(report.skipped, 0);
    assert!(!report.already_v2);
    assert_eq!(
        store.migration_status().expect("status").schema_version,
        2,
        "schema_version is bumped"
    );
    drop(store);

    assert_eq!(plaintext_rows(&path), 0, "no cleartext key remains on disk");
    assert_eq!(encrypted_rows(&path), 2, "every row has a ciphertext");

    let salt = config_value(&path, "kdf_salt").expect("kdf_salt");
    assert_eq!(salt.len(), 24, "16-byte salt encoded as base64");
    let canary = config_value(&path, "canary").expect("canary");
    assert!(!canary.is_empty(), "canary blob is stored");

    let blob = blob_of(&path, &[0xaa; 32]);
    assert!(
        !contains(&blob, &DER),
        "the ciphertext must not embed the cleartext key"
    );

    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    let found = store
        .find(RP, Some(&[vec![0xaa; 32]]))
        .expect("find")
        .expect("some");
    assert_eq!(
        found.private_key_der, DER,
        "the key round-trips through the PIN"
    );
}

/// Scenario 2.
#[test]
fn migration_is_idempotent_and_does_not_re_encrypt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
    }

    let mut store = CredentialStore::open(&path).expect("reopen v1");
    let first = store.migrate_to_encrypted(PIN).expect("first migration");
    assert_eq!(first.migrated, 1);
    assert!(!first.already_v2);
    let before = blob_of(&path, &[0xaa; 32]);

    let second = store.migrate_to_encrypted(PIN).expect("second migration");
    assert!(second.already_v2, "the database is already v2");
    assert_eq!(second.migrated, 0, "nothing is re-encrypted");
    assert_eq!(second.skipped, 0);

    assert_eq!(
        blob_of(&path, &[0xaa; 32]),
        before,
        "the ciphertext is left byte-for-byte identical"
    );
    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    assert_eq!(
        store
            .find(RP, None)
            .expect("find")
            .expect("some")
            .private_key_der,
        DER
    );
}

/// Scenario 3.
#[test]
fn opening_with_the_wrong_pin_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
        drop(store);
    }
    let mut store = CredentialStore::open(&path).expect("reopen v1");
    store
        .migrate_to_encrypted(PIN)
        .expect("migrate to encrypted");
    drop(store);

    let err =
        CredentialStore::open_encrypted(&path, "not-the-pin").expect_err("wrong PIN must fail");
    assert!(
        matches!(err, Error::InvalidPin),
        "wrong PIN maps to InvalidPin, got {err:?}"
    );
}

/// A Fase 1 database keeps `private_key_der NOT NULL` and has no v2 columns;
/// opening and migrating it must upgrade the table in place.
#[test]
fn upgrades_a_legacy_v1_table_with_a_not_null_key_column() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "CREATE TABLE credentials (
                credential_id   BLOB PRIMARY KEY NOT NULL,
                rp_id           TEXT NOT NULL,
                rp_name         TEXT NOT NULL,
                user_id         BLOB NOT NULL,
                user_name       TEXT NOT NULL,
                private_key_der BLOB NOT NULL,
                sign_count      INTEGER NOT NULL DEFAULT 0,
                created_at      TEXT NOT NULL,
                last_used_at    TEXT
             );
             CREATE INDEX idx_credentials_rp_id ON credentials (rp_id);",
        )
        .expect("create Fase 1 schema");
        conn.execute(
            "INSERT INTO credentials (
                credential_id, rp_id, rp_name, user_id, user_name,
                private_key_der, sign_count, created_at
             ) VALUES (?1, ?2, 'Example', ?3, 'alice', ?4, 1, '2026-01-01T00:00:00.000Z')",
            rusqlite::params![vec![0xaa_u8; 32], RP, b"alice".to_vec(), DER.to_vec()],
        )
        .expect("insert legacy row");
    }
    assert_eq!(plaintext_rows(&path), 1);

    // Opening a legacy table adds the v2 columns without touching the rows.
    let mut store = CredentialStore::open(&path).expect("open legacy");
    assert_eq!(store.migration_status().expect("status").schema_version, 1);
    assert_eq!(store.list().expect("list").len(), 1, "legacy row survives");

    let report = store.migrate_to_encrypted(PIN).expect("migrate legacy");
    assert_eq!(report.migrated, 1);
    drop(store);

    assert_eq!(plaintext_rows(&path), 0, "the legacy cleartext is gone");
    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    let found = store.find(RP, None).expect("find").expect("some");
    assert_eq!(found.private_key_der, DER);
    assert!(!found.discoverable, "legacy rows are non-resident");
}

/// A cleartext database has no canary, so it cannot be opened with a PIN.
#[test]
fn opening_a_cleartext_database_with_a_pin_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
    }

    let err = CredentialStore::open_encrypted(&path, PIN).expect_err("v1 database has no canary");
    assert!(
        matches!(err, Error::StorageError(_)),
        "a non-encrypted database cannot be unlocked, got {err:?}"
    );

    // Control: once migrated, the same call succeeds with the same PIN.
    let mut store = CredentialStore::open(&path).expect("reopen v1");
    store.migrate_to_encrypted(PIN).expect("migrate");
    drop(store);
    assert!(
        CredentialStore::open_encrypted(&path, PIN).is_ok(),
        "a v2 database opens with its PIN"
    );
}

/// An empty PIN never derives a key.
#[test]
fn migrating_with_an_empty_pin_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
    }

    let mut store = CredentialStore::open(&path).expect("reopen v1");
    let err = store
        .migrate_to_encrypted("")
        .expect_err("empty PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
    assert_eq!(
        plaintext_rows(&path),
        1,
        "a failed migration leaves the database untouched"
    );
}
