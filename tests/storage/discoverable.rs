//! Discoverable (resident) credentials: scenarios 4-6.

use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};

const RP: &str = "example.com";
const OTHER_RP: &str = "other.example";
const PIN: &str = "123456";
const DER: [u8; 8] = [0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0xef];

fn credential(
    rp: &str,
    id: &[u8],
    user: &str,
    display_name: &str,
    discoverable: bool,
) -> NewCredential {
    NewCredential {
        credential_id: id.to_vec(),
        rp_id: rp.to_owned(),
        rp_name: format!("{rp} RP"),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: DER.to_vec(),
        discoverable,
        user_display_name: display_name.to_owned(),
    }
}

/// Creates a v1 database, migrates it to v2 and opens it with the PIN.
fn encrypted_store(path: &std::path::Path) -> CredentialStore {
    {
        let mut store = CredentialStore::open(path).expect("open v1");
        store.migrate_to_encrypted(PIN).expect("migrate");
    }
    CredentialStore::open_encrypted(path, PIN).expect("open encrypted")
}

/// Scenario 4.
#[test]
fn a_discoverable_credential_is_stored_encrypted_and_listed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = encrypted_store(&path);
        store
            .insert(credential(RP, &[0xaa; 32], "alice", "Alice A.", true))
            .expect("insert discoverable");
    }

    let conn = rusqlite::Connection::open(&path).expect("raw open");
    let (discoverable, key_is_null, blob_is_null, display_name): (i64, bool, bool, String) = conn
        .query_row(
            "SELECT discoverable, private_key_der IS NULL, encrypted_blob IS NULL, user_display_name
               FROM credentials WHERE credential_id = ?1",
            [vec![0xaa_u8; 32]],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("row");
    assert_eq!(discoverable, 1, "discoverable flag is persisted");
    assert!(key_is_null, "the cleartext key column is empty");
    assert!(!blob_is_null, "the ciphertext is stored");
    assert_eq!(display_name, "Alice A.");

    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    let entries = store.list_discoverable(RP).expect("list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].credential_id, vec![0xaa; 32]);
    assert_eq!(entries[0].rp_id, RP);
    assert_eq!(entries[0].user_id, b"alice");
    assert_eq!(entries[0].user_name, "alice");
    assert_eq!(entries[0].user_display_name, "Alice A.");
    assert!(entries[0].last_used_at.is_none());
    assert!(!entries[0].created_at.is_empty());
}

/// Scenario 5.
#[test]
fn list_discoverable_filters_by_rp_and_orders_by_last_use() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = encrypted_store(&path);
        store
            .insert(credential(RP, &[0xaa; 32], "alice", "Alice", true))
            .expect("insert a");
        store
            .insert(credential(RP, &[0xbb; 32], "bob", "Bob", true))
            .expect("insert b");
        store
            .insert(credential(RP, &[0xcc; 32], "carol", "Carol", true))
            .expect("insert c");
        // A non-resident credential for the same RP must not show up.
        store
            .insert(credential(RP, &[0xdd; 32], "dave", "Dave", false))
            .expect("insert non-resident");
        // Resident credentials for another RP must not show up either.
        store
            .insert(credential(OTHER_RP, &[0xee; 32], "erin", "Erin", true))
            .expect("insert other rp");
        store
            .insert(credential(OTHER_RP, &[0xef; 32], "frank", "Frank", true))
            .expect("insert other rp");
    }

    // Deterministic recency: a < c < b.
    let conn = rusqlite::Connection::open(&path).expect("raw open");
    for (id, used_at) in [
        ([0xaa_u8; 32], "2026-01-01T00:00:01.000Z"),
        ([0xbb_u8; 32], "2026-01-01T00:00:03.000Z"),
        ([0xcc_u8; 32], "2026-01-01T00:00:02.000Z"),
    ] {
        conn.execute(
            "UPDATE credentials SET last_used_at = ?1 WHERE credential_id = ?2",
            rusqlite::params![used_at, id.to_vec()],
        )
        .expect("set last_used_at");
    }
    drop(conn);

    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    let entries = store.list_discoverable(RP).expect("list");
    let ids: Vec<Vec<u8>> = entries
        .iter()
        .map(|entry| entry.credential_id.clone())
        .collect();
    assert_eq!(
        ids,
        vec![vec![0xbb; 32], vec![0xcc; 32], vec![0xaa; 32]],
        "most recently used first, other RPs and non-resident rows excluded"
    );
    // `DiscoverableEntry` only carries metadata: no key material by construction.
    assert_eq!(entries[0].user_display_name, "Bob");
    assert_eq!(entries[1].user_display_name, "Carol");
    assert_eq!(
        entries[0].last_used_at.as_deref(),
        Some("2026-01-01T00:00:03.000Z")
    );
}

/// Scenario 6.
#[test]
fn find_discoverable_by_id_returns_the_decrypted_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = encrypted_store(&path);
        store
            .insert(credential(RP, &[0xaa; 32], "alice", "Alice A.", true))
            .expect("insert discoverable");
        store
            .insert(credential(RP, &[0xbb; 32], "bob", "Bob", false))
            .expect("insert non-resident");
    }

    let store = CredentialStore::open_encrypted(&path, PIN).expect("open encrypted");
    let found = store
        .find_discoverable_by_id(RP, &[0xaa; 32])
        .expect("find")
        .expect("some");
    assert_eq!(found.credential_id, vec![0xaa; 32]);
    assert_eq!(found.private_key_der, DER, "the key is decrypted");
    assert!(found.discoverable);
    assert_eq!(found.user_display_name, "Alice A.");
    assert_eq!(found.sign_count, 1);

    assert!(
        store
            .find_discoverable_by_id(RP, &[0xff; 32])
            .expect("unknown id")
            .is_none()
    );
    assert!(
        store
            .find_discoverable_by_id(OTHER_RP, &[0xaa; 32])
            .expect("wrong rp")
            .is_none()
    );
    assert!(
        store
            .find_discoverable_by_id(RP, &[0xbb; 32])
            .expect("non-resident row")
            .is_none(),
        "only resident credentials are returned to the picker"
    );
}
