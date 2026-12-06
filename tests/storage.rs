//! SQLite credential store: permissions, schema, lookups and revocation.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{
    CredentialStore, NewCredential, Revocation, UniqueCredential, resolve_db_path,
};

const RP: &str = "auth.example";

fn credential(rp: &str, id: &[u8], user: &str) -> NewCredential {
    NewCredential {
        credential_id: id.to_vec(),
        rp_id: rp.to_owned(),
        rp_name: format!("{rp} RP"),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: vec![0x30, 0x01, 0x02],
        discoverable: false,
        user_display_name: String::new(),
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn creates_directory_0700_and_database_0600() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("nested").join("credentials.db");

    let store = CredentialStore::open(&path).expect("open store");
    assert_eq!(mode(path.parent().expect("parent")), 0o700, "dir mode");
    assert_eq!(mode(&path), 0o600, "db mode");
    drop(store);
}

#[test]
fn fixes_loose_permissions_on_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    drop(CredentialStore::open(&path).expect("first open"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    drop(CredentialStore::open(&path).expect("reopen"));

    assert_eq!(mode(&path), 0o600, "reopen must tighten file mode");
}

#[test]
fn schema_and_index_are_created() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    drop(CredentialStore::open(&path).expect("open store"));

    let conn = rusqlite::Connection::open(&path).expect("raw open");
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'credentials'",
            [],
            |row| row.get(0),
        )
        .expect("table query");
    assert_eq!(tables, 1);

    let indexes: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_credentials_rp_id'",
            [],
            |row| row.get(0),
        )
        .expect("index query");
    assert_eq!(indexes, 1);

    let mut statement = conn
        .prepare("PRAGMA table_info(credentials)")
        .expect("prepare pragma");
    let columns: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(1))
        .expect("pragma rows")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect columns");
    for expected in [
        "credential_id",
        "rp_id",
        "rp_name",
        "user_id",
        "user_name",
        "private_key_der",
        "sign_count",
        "created_at",
        "last_used_at",
    ] {
        assert!(
            columns.iter().any(|column| column == expected),
            "{expected}"
        );
    }
}

#[test]
fn reopening_the_same_database_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");

    {
        let store = CredentialStore::open(&path).expect("first");
        store
            .insert(credential(RP, &[0xaa; 32], "alice"))
            .expect("insert");
    }
    let store = CredentialStore::open(&path).expect("second");
    assert_eq!(store.list().expect("list").len(), 1, "row survives reopen");
}

#[test]
fn duplicate_credential_id_is_rejected_without_overwriting() {
    let store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("first insert");

    let err = store
        .insert(credential(RP, &[0xaa; 32], "mallory"))
        .expect_err("duplicate must fail");
    assert!(matches!(err, Error::StorageError(_)));

    let list = store.list().expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].user_name, "alice", "original row is untouched");
}

#[test]
fn insert_sets_initial_sign_count_and_null_last_used() {
    let store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert");

    let list = store.list().expect("list");
    assert_eq!(list[0].sign_count, 1);
    assert!(list[0].last_used_at.is_none());
    assert_eq!(list[0].hex_prefix(), "aa".repeat(8));
}

#[test]
fn find_returns_the_most_recently_used_credential() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert a");
    store
        .insert(credential(RP, &[0xbb; 32], "bob"))
        .expect("insert b");

    store.bump_sign_count(&[0xaa; 32]).expect("use a");

    let found = store.find(RP, None).expect("find").expect("some");
    assert_eq!(found.credential_id, vec![0xaa; 32]);
}

#[test]
fn find_filters_by_allow_list() {
    let store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert");
    store
        .insert(credential(RP, &[0xbb; 32], "bob"))
        .expect("insert");

    let allowed = store
        .find(RP, Some(&[vec![0xbb; 32]]))
        .expect("find")
        .expect("some");
    assert_eq!(allowed.credential_id, vec![0xbb; 32]);

    assert!(
        store
            .find(RP, Some(&[vec![0xcc; 32]]))
            .expect("find")
            .is_none()
    );
    assert!(
        store
            .find(RP, Some(&[]))
            .expect("empty allow list")
            .is_none()
    );
    assert!(store.find("other.example", None).expect("find").is_none());
}

#[test]
fn find_unique_for_rp_reports_none_one_or_ambiguous() {
    let store = CredentialStore::open_in_memory().expect("store");

    assert!(matches!(
        store.find_unique_for_rp(RP).expect("empty"),
        UniqueCredential::None
    ));

    store
        .insert(credential("other.example", &[0xcc; 32], "carol"))
        .expect("insert other rp");
    assert!(
        matches!(
            store.find_unique_for_rp(RP).expect("only other rp"),
            UniqueCredential::None
        ),
        "credentials of another rpId must not count"
    );

    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert a");
    let UniqueCredential::Only(found) = store.find_unique_for_rp(RP).expect("one") else {
        panic!("expected exactly one credential");
    };
    assert_eq!(found.credential_id, vec![0xaa; 32]);
    assert_eq!(found.user_id, b"alice");
    assert_eq!(found.private_key_der, vec![0x30, 0x01, 0x02]);

    store
        .insert(credential(RP, &[0xbb; 32], "bob"))
        .expect("insert b");
    assert!(matches!(
        store.find_unique_for_rp(RP).expect("two"),
        UniqueCredential::Ambiguous
    ));
}

#[test]
fn find_unique_for_rp_returns_the_remaining_credential_after_revoking_the_other() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert a");
    store
        .insert(credential(RP, &[0xbb; 32], "bob"))
        .expect("insert b");

    // Make `b` the most recently used, then remove `a`.
    store.bump_sign_count(&[0xbb; 32]).expect("use b");
    assert!(matches!(
        store.revoke_prefix("aa").expect("revoke a"),
        Revocation::Deleted { .. }
    ));

    let UniqueCredential::Only(found) = store.find_unique_for_rp(RP).expect("one left") else {
        panic!("expected exactly one credential");
    };
    assert_eq!(
        found.credential_id,
        vec![0xbb; 32],
        "most recently used wins"
    );
    assert_eq!(found.user_name, "bob");
    assert_eq!(found.sign_count, 2, "sign_count survives selection");
    assert_eq!(found.private_key_der, vec![0x30, 0x01, 0x02]);
}

#[test]
fn find_returns_private_key_and_user_handle() {
    let store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert");

    let found = store.find(RP, None).expect("find").expect("some");
    assert_eq!(found.private_key_der, vec![0x30, 0x01, 0x02]);
    assert_eq!(found.user_id, b"alice");
    assert_eq!(found.user_name, "alice");
    assert_eq!(found.sign_count, 1);
}

#[test]
fn sign_count_increments_monotonically() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert");

    assert_eq!(store.bump_sign_count(&[0xaa; 32]).expect("bump"), 2);
    assert_eq!(store.bump_sign_count(&[0xaa; 32]).expect("bump"), 3);
    assert_eq!(store.list().expect("list")[0].sign_count, 3);
    assert!(store.list().expect("list")[0].last_used_at.is_some());
}

#[test]
fn bump_of_missing_credential_is_a_storage_error() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    let err = store
        .bump_sign_count(&[0xee; 32])
        .expect_err("missing credential");
    assert!(matches!(err, Error::StorageError(_)));
}

#[test]
fn revoke_with_unique_prefix_deletes_the_credential() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert");

    let revocation = store.revoke_prefix("AA").expect("revoke");
    assert_eq!(
        revocation,
        Revocation::Deleted {
            credential_id: vec![0xaa; 32]
        }
    );
    assert!(store.list().expect("list").is_empty());
}

#[test]
fn revoke_with_shared_prefix_is_ambiguous() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    let mut first = [0u8; 32];
    first[0] = 0x11;
    first[1] = 0x22;
    let mut second = [0u8; 32];
    second[0] = 0x11;
    second[1] = 0x33;
    store
        .insert(credential(RP, &first, "alice"))
        .expect("insert");
    store
        .insert(credential(RP, &second, "bob"))
        .expect("insert");

    let revocation = store.revoke_prefix("11").expect("revoke");
    assert_eq!(revocation, Revocation::Ambiguous { matches: 2 });
    assert_eq!(store.list().expect("list").len(), 2, "nothing deleted");
}

#[test]
fn revoke_unknown_prefix_is_not_found() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(RP, &[0xaa; 32], "alice"))
        .expect("insert");

    assert_eq!(
        store.revoke_prefix("ff").expect("revoke"),
        Revocation::NotFound
    );
    assert_eq!(store.list().expect("list").len(), 1);
}

#[test]
fn revoke_rejects_non_hex_prefixes() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    for prefix in ["", "zz", "aa bb", "0xaa"] {
        let err = store.revoke_prefix(prefix).expect_err("invalid prefix");
        assert!(matches!(err, Error::InvalidRequest(_)), "{prefix:?}");
    }
}

#[test]
fn resolves_database_path_with_expected_precedence() {
    let override_dir = Path::new("/srv/immurok");
    assert_eq!(
        resolve_db_path(
            Some(override_dir),
            Some(Path::new("/xdg")),
            Some(Path::new("/home/u"))
        ),
        Some(override_dir.join("credentials.db"))
    );
    assert_eq!(
        resolve_db_path(None, Some(Path::new("/xdg")), Some(Path::new("/home/u"))),
        Some(Path::new("/xdg/immurok-passkey/credentials.db").to_path_buf())
    );
    assert_eq!(
        resolve_db_path(None, None, Some(Path::new("/home/u"))),
        Some(Path::new("/home/u/.local/share/immurok-passkey/credentials.db").to_path_buf())
    );
    assert_eq!(resolve_db_path(None, None, None), None);
}

/// Key material must never reach a `Debug` line: the DER is replaced by a
/// marker while the rest of the row stays inspectable.
#[test]
fn debug_redacts_private_key_material() {
    let new_credential = NewCredential {
        credential_id: vec![0xaa; 32],
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: b"alice".to_vec(),
        user_name: "alice".to_owned(),
        private_key_der: vec![0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0xef],
        discoverable: true,
        user_display_name: "Alice".to_owned(),
    };
    let rendered = format!("{new_credential:?}");
    assert!(
        rendered.contains("<redacted>"),
        "no redaction marker: {rendered}"
    );
    for leaked in ["48, 130", "222, 173, 190, 239", "222"] {
        assert!(
            !rendered.contains(leaked),
            "`{leaked}` leaks from the DER: {rendered}"
        );
    }
    assert!(rendered.contains("auth.example"), "metadata stays visible");
    assert!(rendered.contains("alice"));

    let store = CredentialStore::open_in_memory().expect("store");
    store.insert(new_credential).expect("insert");
    let UniqueCredential::Only(stored) = store.find_unique_for_rp(RP).expect("only") else {
        panic!("expected a single credential");
    };
    let rendered = format!("{stored:?}");
    assert!(rendered.contains("<redacted>"), "no marker: {rendered}");
    for leaked in ["48, 130", "222, 173, 190, 239", "222"] {
        assert!(
            !rendered.contains(leaked),
            "`{leaked}` leaks from the stored key: {rendered}"
        );
    }
    assert!(rendered.contains("sign_count"));
}
