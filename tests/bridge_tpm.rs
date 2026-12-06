//! Wire behaviour when the store is unlocked by the `tpm2` provider:
//! `create`, `get` and `discoverable` must work with no PIN (or with a bogus
//! one) and the blobs must still be encrypted with the key unsealed from the
//! TPM.
//!
//! Everything runs against the software TPM double, so no hardware (and no
//! membership of the `tss` group) is required.

#![cfg(feature = "tpm2")]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use immurok_passkey::Config;
use immurok_passkey::crypto::UnlockProvider;
use immurok_passkey::crypto::tpm_provider::TPM_BLOB_NAME;
use immurok_passkey::crypto::tpm_provider::test_support::MemoryTpm;
use immurok_passkey::ipc::{Verification, read_frame, write_frame};
use immurok_passkey::run_host_with_deps;
use immurok_passkey::storage::sqlite::CredentialStore;
use immurok_passkey::webauthn::flow::Verifier;
use immurok_passkey::webauthn::types::b64u_encode;
use serde_json::{Value, json};

const RP: &str = "auth.example";
const ORIGIN: &str = "https://auth.example";
const PIN: &str = "viejo";
const CHALLENGE: &str = "Y2hhbGxlbmdl";

struct MockVerifier;

impl Verifier for MockVerifier {
    fn verify(&self) -> Verification {
        Verification::Verified
    }
}

fn config() -> Config {
    Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        vec![RP.to_owned()],
        false,
        Vec::new(),
    )
    .expect("valid config")
}

/// v2 database migrated with [`PIN`] plus one shared software TPM.
struct Fixture {
    path: PathBuf,
    tpm: Arc<MemoryTpm>,
}

impl Fixture {
    /// Empty v2 database: the credentials each test needs are created through
    /// the wire, so their keys are real P-256 keys.
    fn new(dir: &Path) -> Self {
        let path = dir.join("credentials.db");
        {
            let mut store = CredentialStore::open(&path).expect("open v1");
            store.migrate_to_encrypted(PIN).expect("migrate to v2");
        }
        Self {
            path,
            tpm: Arc::new(MemoryTpm::new()),
        }
    }

    /// Moves the store to the `tpm2` provider, sealing a fresh key.
    fn switch_to_tpm2(&self) {
        let mut store = self.store().expect("open with the software TPM");
        store
            .unlock_with_provider(Some(PIN))
            .expect("unlock with the current PIN");
        let key = store
            .tpm_provider()
            .expect("tpm handle")
            .store_key()
            .expect("seal the provider key");
        store.rekey(&key, UnlockProvider::Tpm2).expect("rekey");
        assert_eq!(store.provider().expect("provider"), UnlockProvider::Tpm2);
    }

    fn store(&self) -> Result<CredentialStore, immurok_passkey::Error> {
        CredentialStore::open_with_tpm_backend(&self.path, self.tpm.clone())
    }

    fn sealed_blob(&self) -> PathBuf {
        self.path
            .parent()
            .expect("database dir")
            .join(TPM_BLOB_NAME)
    }
}

fn create_request(pin: Option<&str>) -> Value {
    let mut request = json!({
        "id": "create",
        "action": "create",
        "origin": ORIGIN,
        "rp": { "id": RP, "name": "Example" },
        "user": { "id": b64u_encode(b"bob"), "name": "bob", "displayName": "Bob" },
        "challenge": CHALLENGE,
        "residentKey": "required",
    });
    if let Some(pin) = pin {
        request["pin"] = Value::String(pin.to_owned());
    }
    request
}

fn get_request_for(credential_id: &str, pin: Option<&str>) -> Value {
    let mut request = json!({
        "id": "get",
        "action": "get",
        "origin": ORIGIN,
        "rpId": RP,
        "challenge": CHALLENGE,
        "allowCredentials": [credential_id],
    });
    if let Some(pin) = pin {
        request["pin"] = Value::String(pin.to_owned());
    }
    request
}

fn discoverable_request(pin: Option<&str>) -> Value {
    let mut request = json!({
        "id": "disc",
        "action": "discoverable",
        "origin": ORIGIN,
        "rpId": RP,
    });
    if let Some(pin) = pin {
        request["pin"] = Value::String(pin.to_owned());
    }
    request
}

fn run(store: &mut CredentialStore, requests: &[Value]) -> Vec<Value> {
    let mut input = Vec::new();
    for request in requests {
        let body = serde_json::to_vec(request).expect("serialize request");
        write_frame(&mut input, &body).expect("write frame");
    }

    let mut output = Vec::new();
    run_host_with_deps(
        &config(),
        None,
        Some(store),
        &MockVerifier,
        Cursor::new(input),
        &mut output,
    )
    .expect("host loop");

    let mut cursor = Cursor::new(output);
    let mut responses = Vec::new();
    while let Some(frame) = read_frame(&mut cursor).expect("read response") {
        responses.push(serde_json::from_slice(&frame).expect("response is JSON"));
    }
    responses
}

fn error_code(response: &Value) -> &str {
    response["error"]["code"].as_str().expect("error code")
}

fn cleartext_rows(path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT count(*) FROM credentials WHERE private_key_der IS NOT NULL",
        [],
        |row| row.get(0),
    )
    .expect("count cleartext rows")
}

fn has_encrypted_blob(path: &Path, credential_id: &[u8]) -> bool {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT encrypted_blob IS NOT NULL FROM credentials WHERE credential_id = ?1",
        [credential_id],
        |row| row.get::<_, bool>(0),
    )
    .expect("encrypted blob flag")
}

fn create_credential(store: &mut CredentialStore) -> String {
    let responses = run(store, &[create_request(None)]);
    assert_eq!(responses[0]["ok"], true, "create succeeds: {responses:?}");
    responses[0]["credentialId"]
        .as_str()
        .expect("credential id")
        .to_owned()
}

#[test]
fn create_without_pin_persists_an_encrypted_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_tpm2();

    let mut store = fixture.store().expect("open locked tpm2 store");
    let responses = run(&mut store, &[create_request(None)]);
    assert_eq!(responses[0]["ok"], true, "create succeeds: {responses:?}");

    let credential_id = immurok_passkey::webauthn::types::b64u_decode(
        responses[0]["credentialId"]
            .as_str()
            .expect("credential id"),
    )
    .expect("decode id");
    assert!(has_encrypted_blob(&fixture.path, &credential_id));
    assert_eq!(
        cleartext_rows(&fixture.path),
        0,
        "nothing is written in the clear"
    );
    assert!(fixture.sealed_blob().exists(), "the key is sealed on disk");
}

#[test]
fn get_ignores_a_garbage_pin_on_a_tpm_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_tpm2();

    let mut store = fixture.store().expect("open locked tpm2 store");
    let credential_id = create_credential(&mut store);

    let responses = run(
        &mut store,
        &[get_request_for(&credential_id, Some("not-a-pin"))],
    );
    assert_eq!(
        responses[0]["ok"], true,
        "the PIN is ignored, not validated: {responses:?}"
    );
    assert_eq!(
        responses[0]["signCount"], 2,
        "registration left 1, this assertion is 2"
    );
}

#[test]
fn discoverable_works_without_a_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_tpm2();

    let mut store = fixture.store().expect("open locked tpm2 store");
    create_credential(&mut store);

    let responses = run(&mut store, &[discoverable_request(None)]);
    assert_eq!(
        responses[0]["ok"], true,
        "discoverable succeeds: {responses:?}"
    );
    assert_eq!(responses[0]["totalCount"], 1);
}

#[test]
fn an_unreachable_tpm_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_tpm2();

    // Same store, a machine whose TPM is now unreachable.
    let mut store =
        CredentialStore::open_with_tpm_backend(&fixture.path, Arc::new(MemoryTpm::unavailable()))
            .expect("open locked store");

    let responses = run(
        &mut store,
        &[
            discoverable_request(None),
            get_request_for(&b64u_encode(&[0xaa; 32]), None),
            create_request(None),
        ],
    );
    for response in &responses {
        assert_eq!(response["ok"], false, "nothing decrypts: {responses:?}");
        assert_eq!(error_code(response), "UNLOCK_UNAVAILABLE");
        assert_eq!(
            response["error"]["message"], "unlock unavailable",
            "the public message leaks no internals"
        );
    }
}

#[test]
fn a_corrupted_sealed_blob_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_tpm2();

    // Simulate a truncated / overwritten blob, as a failed disk write would.
    let mut blob = std::fs::read(fixture.sealed_blob()).expect("read the sealed blob");
    blob.truncate(blob.len() / 2);
    std::fs::write(fixture.sealed_blob(), &blob).expect("corrupt the sealed blob");

    let mut store = fixture.store().expect("open locked store");
    let responses = run(
        &mut store,
        &[discoverable_request(None), create_request(None)],
    );
    for response in &responses {
        assert_eq!(error_code(response), "UNLOCK_UNAVAILABLE", "{responses:?}");
    }
}
