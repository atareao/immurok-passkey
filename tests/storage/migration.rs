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
    assert!(!report.already_v3);
    assert_eq!(
        store.migration_status().expect("status").schema_version,
        3,
        "schema_version is bumped to v3"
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
    assert!(!first.already_v3);
    let before = blob_of(&path, &[0xaa; 32]);

    let second = store.migrate_to_encrypted(PIN).expect("second migration");
    assert!(second.already_v3, "the database is already encrypted (v3)");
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

/// Scenario: a v2 store is migrated to v3 when it is opened for writing.
#[test]
fn opening_a_v2_store_adds_the_key_epoch_and_keeps_every_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
        let mut store = CredentialStore::open(&path).expect("reopen v1");
        store.migrate_to_encrypted(PIN).expect("migrate");
    }
    let alice_before = blob_of(&path, &[0xaa; 32]);
    let canary_before = config_value(&path, "canary");

    // Rewind the file to a genuine v2 store: no `key_epoch` column and
    // `schema_version` back at 2, with the very blobs v2 wrote.
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "ALTER TABLE storage_config DROP COLUMN key_epoch;
             UPDATE storage_config SET value = '2' WHERE key = 'schema_version';",
        )
        .expect("rewind to v2");
        let version: String = conn
            .query_row(
                "SELECT value FROM storage_config WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .expect("schema version");
        assert_eq!(version, "2", "the fixture is a v2 store");
    }

    let store = CredentialStore::open(&path).expect("open v2");
    assert_eq!(
        store.migration_status().expect("status").schema_version,
        3,
        "opening a v2 store migrates it to v3"
    );
    assert_eq!(store.key_epoch().expect("key epoch"), 0, "starts at 0");
    drop(store);

    assert_eq!(blob_of(&path, &[0xaa; 32]), alice_before, "blobs untouched");
    assert_eq!(
        config_value(&path, "canary"),
        canary_before,
        "canary untouched"
    );

    // The key and provider of v2 still open and decrypt the store.
    let store = CredentialStore::open_encrypted(&path, PIN).expect("the v2 PIN still opens it");
    assert_eq!(
        store
            .find(RP, None)
            .expect("find")
            .expect("alice")
            .private_key_der,
        DER,
        "credentials still decrypt with the previous key"
    );
}

/// Scenario: a cleartext store reports epoch 0, and a migrated one starts at 0.
#[test]
fn a_cleartext_store_reports_epoch_zero_and_a_migration_starts_at_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    let mut store = CredentialStore::open(&path).expect("open v1");
    assert_eq!(store.key_epoch().expect("key epoch"), 0, "v1 has no epoch");
    store
        .insert(credential(&[0xaa; 32], "alice"))
        .expect("insert");
    store.migrate_to_encrypted(PIN).expect("migrate");

    assert_eq!(
        store.migration_status().expect("status").schema_version,
        3,
        "a migrated store is born in v3"
    );
    assert_eq!(
        store.key_epoch().expect("key epoch"),
        0,
        "epoch starts at 0"
    );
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

/// Rewinds a migrated store to a genuine v2 shape: no `key_epoch` column and
/// `schema_version = 2`.
fn rewind_to_v2(path: &std::path::Path) {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute_batch(
        "ALTER TABLE storage_config DROP COLUMN key_epoch;
         UPDATE storage_config SET value = '2' WHERE key = 'schema_version';",
    )
    .expect("rewind to v2");
}

/// A v1 store with one credential, migrated to the current encrypted schema.
fn encrypted_v3(path: &std::path::Path) {
    {
        let store = CredentialStore::open(path).expect("open v1");
        store
            .insert(credential(&[0xaa; 32], "alice"))
            .expect("insert");
    }
    let mut store = CredentialStore::open(path).expect("reopen v1");
    store.migrate_to_encrypted(PIN).expect("migrate");
}

/// Two opens of the same v2 store: the first migrates it, the second is a
/// no-op. The v3 `ALTER` runs inside an immediate transaction and re-checks the
/// column, so a concurrent or repeated open never aborts with `duplicate column
/// name`.
#[test]
fn opening_a_v2_store_twice_migrates_once_and_keeps_the_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_v3(&path);
    rewind_to_v2(&path);

    let first = CredentialStore::open(&path).expect("first open migrates v2 -> v3");
    assert_eq!(
        first.migration_status().expect("status").schema_version,
        3,
        "the first open upgrades the schema"
    );
    assert_eq!(
        first.key_epoch().expect("epoch"),
        0,
        "the column defaults to 0"
    );
    assert_eq!(first.list().expect("list").len(), 1, "data survives");
    drop(first);

    let second = CredentialStore::open(&path).expect("the second open is a no-op");
    assert_eq!(
        second.migration_status().expect("status").schema_version,
        3,
        "the schema stays at v3"
    );
    assert_eq!(second.key_epoch().expect("epoch"), 0);
    assert_eq!(second.list().expect("list").len(), 1, "data is untouched");
}

/// Retry after the `ALTER` already ran: a v2 marker with `key_epoch` present
/// must be upgraded without a `duplicate column name` failure.
#[test]
fn opening_a_v2_store_that_already_has_the_v3_column_does_not_fail() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    encrypted_v3(&path);
    rewind_to_v2(&path);
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "ALTER TABLE storage_config ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0;",
        )
        .expect("re-add the v3 column");
    }

    let store = CredentialStore::open(&path).expect("open with the column already there");
    assert_eq!(
        store.migration_status().expect("status").schema_version,
        3,
        "the version marker is still upgraded"
    );
    assert_eq!(store.key_epoch().expect("epoch"), 0);
}
