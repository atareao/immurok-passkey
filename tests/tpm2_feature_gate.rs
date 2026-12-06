//! Behaviour when the host is compiled **without** the optional `tpm2`
//! feature.
//!
//! The whole crate is gated on `not(feature = "tpm2")`, so the tests run only
//! in the TPM-less build and disappear from the default build. Nothing here
//! references `crypto::tpm_provider`: a TPM-less build must not need it.
//!
//! The store is moved to the `tpm2` provider by writing `storage_config`
//! directly, exactly the way a legacy database sealed on a TPM machine looks to
//! a build that cannot talk to the TPM.

#![cfg(not(feature = "tpm2"))]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use immurok_passkey::Config;
use immurok_passkey::error::Error;
use immurok_passkey::ipc::{Verification, read_frame, write_frame};
use immurok_passkey::run_host_with_deps;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};
use immurok_passkey::webauthn::flow::Verifier;

const RP: &str = "auth.example";
const PIN: &str = "1234";

fn credential(id: u8) -> NewCredential {
    NewCredential {
        credential_id: vec![id; 32],
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: vec![id],
        user_name: "alice".to_owned(),
        private_key_der: vec![0x30, 0x82, 0x01, 0x20, 0xde, 0xad, id],
        discoverable: false,
        user_display_name: String::new(),
    }
}

/// v2 database, protected by [`PIN`], whose recorded provider is `tpm2`.
fn seed_v2_on_tpm2(path: &Path) {
    let store = CredentialStore::open(path).expect("open v1");
    store.insert(credential(0xaa)).expect("insert alice");
    drop(store);

    let mut store = CredentialStore::open(path).expect("reopen v1");
    store.migrate_to_encrypted(PIN).expect("migrate to v2");
    drop(store);

    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute(
        "UPDATE storage_config SET value = 'tpm2' WHERE key = 'provider'",
        [],
    )
    .expect("record the tpm2 provider");
}

/// Genuine v2 database protected by [`PIN`], with the `pin` provider recorded
/// and no `key_epoch` column: opening it would run the v3 migration.
fn seed_v2_on_pin(path: &Path) {
    seed_v2_on_tpm2(path);
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute_batch(
        "UPDATE storage_config SET value = 'pin' WHERE key = 'provider';
         UPDATE storage_config SET value = '2' WHERE key = 'schema_version';
         ALTER TABLE storage_config DROP COLUMN key_epoch;",
    )
    .expect("rewind to a v2 pin store");
}

struct AllowVerifier;

impl Verifier for AllowVerifier {
    fn verify(&self) -> Verification {
        Verification::Verified
    }
}

fn config_value(path: &Path, key: &str) -> Option<String> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT value FROM storage_config WHERE key = ?1",
        [key],
        |row| row.get(0),
    )
    .ok()
}

fn run_binary(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_immurok-passkey"))
        .args(args)
        .env("IMMUROK_PASSKEY_DATA_DIR", data_dir)
        .env_remove("XDG_DATA_HOME")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_SOCKET")
        .stdin(Stdio::null())
        .output()
        .expect("run binary")
}

/// A `get` against a `tpm2` store cannot be served by a build with no TPM
/// support: it must be an `UNLOCK_UNAVAILABLE` naming the missing feature and
/// must not leak anything from the store.
#[test]
fn resolve_session_on_tpm2_provider_without_the_feature_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("credentials.db");
    seed_v2_on_tpm2(&path);

    let store = CredentialStore::open(&path).expect("open v2");
    let err = store
        .resolve_session(None)
        .expect_err("a build without tpm2 must not open a tpm2 store");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert_eq!(err.code(), "UNLOCK_UNAVAILABLE", "got {err:?}");
    let message = err.to_string();
    assert!(
        message.contains("built without tpm2 support"),
        "names the missing feature: {message:?}"
    );
}

/// `unlock set-tpm2` in a build without TPM support: actionable failure, no
/// change to the store.
#[test]
fn set_tpm2_without_the_feature_fails_and_leaves_the_store_untouched() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("credentials.db");
    seed_v2_on_tpm2(&path);
    let before = std::fs::read(&path).expect("read database");

    let output = run_binary(dir.path(), &["unlock", "set-tpm2"]);
    assert!(
        !output.status.success(),
        "a build without tpm2 must fail, status {:?}",
        output.status.code()
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("built without tpm2 support"),
        "names the missing feature: {combined:?}"
    );
    assert_eq!(
        config_value(&path, "provider").as_deref(),
        Some("tpm2"),
        "the active provider never changes"
    );
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database stays byte-identical"
    );
}

/// `unlock set-tpm2` on a v2 `pin` store must fail before `open_existing_store`
/// runs: no PIN prompt (stdin is empty) and the database is not migrated to v3
/// nor otherwise mutated.
#[test]
fn set_tpm2_on_a_pin_store_fails_before_opening_or_migrating_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("credentials.db");
    seed_v2_on_pin(&path);
    let before = std::fs::read(&path).expect("read database");

    let output = run_binary(dir.path(), &["unlock", "set-tpm2"]);
    assert!(
        !output.status.success(),
        "a build without tpm2 must fail, status {:?}",
        output.status.code()
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("built without tpm2 support"),
        "names the missing feature: {combined:?}"
    );
    assert_eq!(
        config_value(&path, "schema_version").as_deref(),
        Some("2"),
        "the store is not migrated"
    );
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database stays byte-identical"
    );
}

/// Host-level `get` against a `tpm2` store: the wire answer is
/// `UNLOCK_UNAVAILABLE`, not a storage error, and no stored data leaks.
#[test]
fn host_get_on_a_tpm2_store_without_the_feature_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("credentials.db");
    seed_v2_on_tpm2(&path);

    let mut store = CredentialStore::open(&path).expect("open v2");
    let config = Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        vec![RP.to_owned()],
        false,
        Vec::new(),
    )
    .expect("valid config");

    let payload = serde_json::to_vec(&serde_json::json!({
        "id": "req-tpm2-get",
        "action": "get",
        "origin": "https://auth.example",
        "rpId": RP,
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": []
    }))
    .expect("json");
    let mut input = Vec::new();
    write_frame(&mut input, &payload).expect("frame input");
    let mut output = Vec::new();
    run_host_with_deps(
        &config,
        None,
        Some(&mut store),
        &AllowVerifier,
        Cursor::new(input),
        &mut output,
    )
    .expect("host loop");

    let mut cursor = Cursor::new(output);
    let frame = read_frame(&mut cursor)
        .expect("read response")
        .expect("one response frame");
    let response: serde_json::Value = serde_json::from_slice(&frame).expect("response JSON");
    assert_eq!(response["id"], "req-tpm2-get");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "UNLOCK_UNAVAILABLE");
    assert!(
        !frame.windows(5).any(|window| window == b"alice"),
        "the store's user data must not leak: {response}"
    );
}
