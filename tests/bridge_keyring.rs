//! Wire behaviour when the store is unlocked by the `keyring` provider:
//! `create`, `get` and `discoverable` must work with no PIN (or with a bogus
//! one) and the blobs must still be encrypted with the provider key.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use immurok_passkey::Config;
use immurok_passkey::crypto::UnlockProvider;
use immurok_passkey::crypto::keyring_provider::SecretStore;
use immurok_passkey::crypto::keyring_provider::test_support::MemorySecretStore;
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

/// v2 database migrated with [`PIN`] plus the shared mock Secret Service.
struct Fixture {
    path: PathBuf,
    secrets: Arc<dyn SecretStore>,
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
            secrets: Arc::new(MemorySecretStore::new()),
        }
    }

    /// Moves the store to the `keyring` provider, seeding the mock service.
    fn switch_to_keyring(&self) {
        let mut store = self
            .store_with_secrets()
            .expect("open with the mock secret service");
        store
            .unlock_with_provider(Some(PIN))
            .expect("unlock with the current PIN");
        let key = store
            .keyring_provider()
            .expect("keyring handle")
            .store_key()
            .expect("store the provider key");
        store.rekey(&key, UnlockProvider::Keyring).expect("rekey");
        assert_eq!(store.provider().expect("provider"), UnlockProvider::Keyring);
    }

    fn store_with_secrets(&self) -> Result<CredentialStore, immurok_passkey::Error> {
        CredentialStore::open_with_secret_store(&self.path, self.secrets.clone())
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

/// Runs a `create` and returns the new credential id (base64url).
fn create_credential(store: &mut CredentialStore) -> String {
    let responses = run(store, &[create_request(None)]);
    assert_eq!(responses[0]["ok"], true, "create succeeds: {responses:?}");
    responses[0]["credentialId"]
        .as_str()
        .expect("credential id")
        .to_owned()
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

#[test]
fn create_without_pin_persists_an_encrypted_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_keyring();

    let mut store = fixture
        .store_with_secrets()
        .expect("open locked keyring store");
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
}

#[test]
fn get_ignores_a_garbage_pin_on_a_keyring_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_keyring();

    let mut store = fixture
        .store_with_secrets()
        .expect("open locked keyring store");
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
    fixture.switch_to_keyring();

    let mut store = fixture
        .store_with_secrets()
        .expect("open locked keyring store");
    create_credential(&mut store);

    let responses = run(&mut store, &[discoverable_request(None)]);
    assert_eq!(
        responses[0]["ok"], true,
        "discoverable succeeds: {responses:?}"
    );
    assert_eq!(responses[0]["totalCount"], 1);
}

#[test]
fn a_deleted_keyring_entry_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    fixture.switch_to_keyring();

    // Remove the entry behind the store's back, as a wiped keyring would.
    let mut store = fixture
        .store_with_secrets()
        .expect("open locked keyring store");
    store
        .keyring_provider()
        .expect("keyring handle")
        .remove_key()
        .expect("delete the entry");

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
fn the_pin_provider_still_requires_a_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());

    let mut store = fixture.store_with_secrets().expect("open locked v2 store");
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Pin);

    let responses = run(
        &mut store,
        &[
            create_request(None),
            get_request_for(&b64u_encode(&[0xaa; 32]), None),
            discoverable_request(None),
            create_request(Some("wrong")),
        ],
    );
    for response in &responses {
        assert_eq!(error_code(response), "INVALID_PIN", "{responses:?}");
    }

    let responses = run(&mut store, &[create_request(Some(PIN))]);
    assert_eq!(
        responses[0]["ok"], true,
        "the right PIN still works: {responses:?}"
    );
    let credential_id = responses[0]["credentialId"]
        .as_str()
        .expect("credential id")
        .to_owned();
    let responses = run(&mut store, &[get_request_for(&credential_id, Some(PIN))]);
    assert_eq!(responses[0]["ok"], true, "{responses:?}");
    let responses = run(&mut store, &[get_request_for(&credential_id, None)]);
    assert_eq!(error_code(&responses[0]), "INVALID_PIN");
}

#[test]
fn the_tpm2_provider_reports_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = Fixture::new(dir.path());
    {
        let conn = rusqlite::Connection::open(&fixture.path).expect("raw open");
        conn.execute(
            "UPDATE storage_config SET value = 'tpm2' WHERE key = 'provider'",
            [],
        )
        .expect("set provider");
    }

    let mut store = fixture.store_with_secrets().expect("open locked store");
    let responses = run(
        &mut store,
        &[
            get_request_for(&b64u_encode(&[0xaa; 32]), Some(PIN)),
            discoverable_request(None),
        ],
    );
    for response in &responses {
        assert_eq!(error_code(response), "UNLOCK_UNAVAILABLE", "{responses:?}");
    }
}
