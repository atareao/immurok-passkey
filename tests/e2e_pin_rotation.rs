//! End-to-end PIN rotation: credentials created with one PIN must keep working
//! with the new one, and the old PIN must be dead everywhere.

use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use immurok_passkey::Config;
use immurok_passkey::crypto::Argon2Params;
use immurok_passkey::ipc::{Verification, read_frame, write_frame};
use immurok_passkey::run_host_with_deps;
use immurok_passkey::storage::sqlite::CredentialStore;
use immurok_passkey::webauthn::assertion::signing_payload;
use immurok_passkey::webauthn::crypto::verify_der;
use immurok_passkey::webauthn::flow::Verifier;
use immurok_passkey::webauthn::types::{b64u_decode, b64u_encode};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use serde_json::{Value, json};

const RP: &str = "pocket-id.example";
const ORIGIN: &str = "https://pocket-id.example";
const OLD_PIN: &str = "viejo";
const NEW_PIN: &str = "nuevo";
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

/// Migrates an empty database to v2 with `OLD_PIN` and returns a locked store.
fn encrypted_store(path: &std::path::Path) -> CredentialStore {
    {
        let mut store = CredentialStore::open(path).expect("open v1");
        store.migrate_to_encrypted(OLD_PIN).expect("migrate to v2");
    }
    CredentialStore::open(path).expect("open locked v2")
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

fn create_request(id: &str, user: &str, pin: &str) -> Value {
    json!({
        "id": id,
        "action": "create",
        "origin": ORIGIN,
        "rp": { "id": RP, "name": "Pocket ID" },
        "user": {
            "id": b64u_encode(user.as_bytes()),
            "name": user,
            "displayName": format!("{user} (resident)"),
        },
        "challenge": CHALLENGE,
        "residentKey": "required",
        "pin": pin,
    })
}

fn discoverable_request(pin: &str) -> Value {
    json!({
        "id": "disc",
        "action": "discoverable",
        "origin": ORIGIN,
        "rpId": RP,
        "pin": pin,
    })
}

fn get_request(credential_id: &str, pin: &str) -> Value {
    json!({
        "id": "get",
        "action": "get",
        "origin": ORIGIN,
        "rpId": RP,
        "challenge": CHALLENGE,
        "allowCredentials": [],
        "credentialId": credential_id,
        "pin": pin,
    })
}

fn registration_key(response: &Value) -> VerifyingKey {
    let spki = b64u_decode(
        response["response"]["publicKey"]
            .as_str()
            .expect("create response carries a public key"),
    )
    .expect("decode public key");
    VerifyingKey::from_public_key_der(&spki).expect("valid SPKI P-256 key")
}

fn assert_assertion_verifies(response: &Value, key: &VerifyingKey) {
    let auth_data = b64u_decode(
        response["authenticatorData"]
            .as_str()
            .expect("flat authenticatorData"),
    )
    .expect("decode authenticatorData");
    let client_data = b64u_decode(
        response["response"]["clientDataJSON"]
            .as_str()
            .expect("clientDataJSON"),
    )
    .expect("decode clientDataJSON");
    let signature = b64u_decode(response["signature"].as_str().expect("flat signature"))
        .expect("decode signature");

    verify_der(key, &signing_payload(&auth_data, &client_data), &signature)
        .expect("the assertion verifies after the PIN rotation");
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

/// The whole journey: two credentials sealed with the old PIN, an atomic
/// rotation, then discovery, selection and a cryptographically checked signature
/// with the new PIN while the old one is rejected on every route.
#[test]
fn rotating_the_pin_keeps_every_credential_usable_and_kills_the_old_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[
            create_request("create-alice", "alice", OLD_PIN),
            create_request("create-bob", "bob", OLD_PIN),
        ],
    );
    assert_eq!(created[0]["ok"], true, "alice: {:?}", created[0]);
    assert_eq!(created[1]["ok"], true, "bob: {:?}", created[1]);
    let alice_id = created[0]["credentialId"]
        .as_str()
        .expect("alice credentialId")
        .to_owned();
    let bob_id = created[1]["credentialId"]
        .as_str()
        .expect("bob credentialId")
        .to_owned();
    let bob_key = registration_key(&created[1]);
    let alice_raw = b64u_decode(&alice_id).expect("decode alice id");
    let bob_raw = b64u_decode(&bob_id).expect("decode bob id");

    let canary_before = canary_ciphertext(&path);
    let alice_before = blob_of(&path, &alice_raw);
    let bob_before = blob_of(&path, &bob_raw);

    store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect("rotate the PIN");

    assert_ne!(canary_ciphertext(&path), canary_before, "canary rotated");
    assert_ne!(blob_of(&path, &alice_raw), alice_before, "alice rotated");
    assert_ne!(blob_of(&path, &bob_raw), bob_before, "bob rotated");

    // Discovery works with the new PIN and no longer with the old one.
    let responses = run(
        &mut store,
        &[discoverable_request(NEW_PIN), discoverable_request(OLD_PIN)],
    );
    assert_eq!(responses[0]["ok"], true, "new PIN: {:?}", responses[0]);
    assert_eq!(responses[0]["totalCount"], 2);
    assert_eq!(
        responses[1]["error"]["code"], "INVALID_PIN",
        "the old PIN is dead: {:?}",
        responses[1]
    );

    // Signing with the new PIN still verifies against the registered key.
    let responses = run(
        &mut store,
        &[get_request(&bob_id, NEW_PIN), get_request(&bob_id, OLD_PIN)],
    );
    let signed = &responses[0];
    assert_eq!(signed["ok"], true, "get with the new PIN: {signed:?}");
    assert_eq!(signed["credentialId"], json!(bob_id));
    assert_eq!(signed["userHandle"], json!(b64u_encode(b"bob")));
    assert_eq!(signed["signCount"], 2);
    assert_assertion_verifies(signed, &bob_key);

    assert_eq!(responses[1]["error"]["code"], "INVALID_PIN");
    assert!(responses[1].get("signature").is_none());

    // A fresh process (new store handle) sees the rotated database.
    let reopened =
        CredentialStore::open_encrypted(&path, NEW_PIN).expect("reopen with the new PIN");
    let alice = reopened
        .find_discoverable_by_id(RP, &alice_raw)
        .expect("find alice")
        .expect("alice exists");
    assert_eq!(alice.user_name, "alice");
    assert_eq!(
        reopened.list_discoverable(RP).expect("list").len(),
        2,
        "both credentials decrypt after the rotation"
    );
    assert!(
        CredentialStore::open_encrypted(&path, OLD_PIN).is_err(),
        "the old PIN never opens the rotated database"
    );
}

/// Rotating twice in a row keeps the chain consistent: the second rotation
/// starts from the key installed by the first.
#[test]
fn a_second_rotation_chains_on_the_first_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[create_request("create-alice", "alice", OLD_PIN)],
    );
    let alice_id = created[0]["credentialId"]
        .as_str()
        .expect("credentialId")
        .to_owned();
    let key = registration_key(&created[0]);

    store
        .rotate_pin(OLD_PIN, NEW_PIN, &Argon2Params::default())
        .expect("first rotation");
    store
        .rotate_pin(NEW_PIN, "tercero", &Argon2Params::default())
        .expect("second rotation");

    let responses = run(
        &mut store,
        &[
            get_request(&alice_id, "tercero"),
            get_request(&alice_id, NEW_PIN),
            get_request(&alice_id, OLD_PIN),
        ],
    );

    assert_eq!(responses[0]["ok"], true, "{:?}", responses[0]);
    assert_assertion_verifies(&responses[0], &key);
    assert_eq!(responses[1]["error"]["code"], "INVALID_PIN");
    assert_eq!(responses[2]["error"]["code"], "INVALID_PIN");
}
