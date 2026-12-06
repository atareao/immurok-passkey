//! End-to-end usernameless journeys over the real host loop and a real encrypted
//! SQLite store.
//!
//! These tests cover the whole chain the extension drives: a resident `create`
//! that only persists ciphertext, the `discoverable` picker listing, the
//! usernameless `get` (single credential and explicit selection) and a
//! cryptographic check of the emitted assertion. Nothing is mocked except the
//! biometric daemon.

use std::io::Cursor;

use immurok_passkey::Config;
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
const OTHER_RP: &str = "id.other.example";
const OTHER_ORIGIN: &str = "https://id.other.example";
const PIN: &str = "246813";
const CHALLENGE: &str = "Y2hhbGxlbmdl";

struct MockVerifier;

impl Verifier for MockVerifier {
    fn verify(&self) -> Verification {
        Verification::Verified
    }
}

fn config_for(rp_ids: &[&str]) -> Config {
    Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        rp_ids.iter().map(|rp| (*rp).to_owned()).collect(),
        false,
        Vec::new(),
    )
    .expect("valid config")
}

/// Creates an empty v1 database, migrates it to v2 with `PIN` and returns a
/// locked store (no cached key), exactly like the host opens it at start-up.
fn encrypted_store(path: &std::path::Path) -> CredentialStore {
    {
        let mut store = CredentialStore::open(path).expect("open v1");
        store.migrate_to_encrypted(PIN).expect("migrate to v2");
    }
    CredentialStore::open(path).expect("open locked v2")
}

fn run_with(config: &Config, store: &mut CredentialStore, requests: &[Value]) -> Vec<Value> {
    let mut input = Vec::new();
    for request in requests {
        let body = serde_json::to_vec(request).expect("serialize request");
        write_frame(&mut input, &body).expect("write frame");
    }

    let mut output = Vec::new();
    run_host_with_deps(
        config,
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

fn run(store: &mut CredentialStore, requests: &[Value]) -> Vec<Value> {
    run_with(&config_for(&[RP]), store, requests)
}

fn create_request(id: &str, rp: &str, origin: &str, user: &str, pin: &str) -> Value {
    json!({
        "id": id,
        "action": "create",
        "origin": origin,
        "rp": { "id": rp, "name": "Pocket ID" },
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

fn get_request(credential_id: Option<&str>, pin: Option<&str>) -> Value {
    let mut request = json!({
        "id": "get",
        "action": "get",
        "origin": ORIGIN,
        "rpId": RP,
        "challenge": CHALLENGE,
        "allowCredentials": [],
    });
    if let Some(credential_id) = credential_id {
        request["credentialId"] = json!(credential_id);
    }
    if let Some(pin) = pin {
        request["pin"] = json!(pin);
    }
    request
}

/// Verifying key carried by a successful `create` response (SPKI DER).
fn registration_key(response: &Value) -> VerifyingKey {
    let spki = b64u_decode(
        response["response"]["publicKey"]
            .as_str()
            .expect("create response carries a public key"),
    )
    .expect("decode public key");
    VerifyingKey::from_public_key_der(&spki).expect("valid SPKI P-256 key")
}

/// Verifies the assertion signature over `authenticatorData || SHA256(clientDataJSON)`.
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
        .expect("the assertion verifies with the registered public key");
    assert_eq!(auth_data.len(), 37, "rpIdHash + flags + signCount only");
    assert_eq!(auth_data[32] & 0x01, 0x01, "user presence is set");
}

/// No key material (plaintext or ciphertext) ever leaves the host.
fn assert_no_key_material(response: &Value) {
    assert!(response.get("privateKey").is_none());
    assert!(response.get("private_key_der").is_none());
    assert!(response.get("encryptedBlob").is_none());
    let serialized = serde_json::to_string(response).expect("serialize");
    assert!(!serialized.contains("PRIVATE KEY"), "{serialized}");
}

/// A resident registration persists exactly what the usernameless flow needs:
/// an encrypted blob, the residency flag and no cleartext key column.
#[test]
fn resident_create_on_an_encrypted_store_persists_only_ciphertext() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let responses = run(
        &mut store,
        &[create_request("create-alice", RP, ORIGIN, "alice", PIN)],
    );
    let created = &responses[0];
    assert_eq!(created["ok"], true, "create failed: {created:?}");
    assert_eq!(created["response"]["credProps"]["rk"], true);
    assert_no_key_material(created);

    let conn = rusqlite::Connection::open(&path).expect("raw open");
    let (discoverable, key_is_null, blob, display_name): (i64, bool, Vec<u8>, String) = conn
        .query_row(
            "SELECT discoverable, private_key_der IS NULL, encrypted_blob, user_display_name
               FROM credentials WHERE credential_id = ?1",
            [
                b64u_decode(created["credentialId"].as_str().expect("credentialId"))
                    .expect("decode credential id"),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("credential row");
    assert_eq!(discoverable, 1, "the residency flag is persisted");
    assert!(key_is_null, "the cleartext key column stays NULL");
    assert_eq!(display_name, "alice (resident)");
    let armored = String::from_utf8(blob).expect("age armor is ASCII");
    assert!(
        armored.contains("BEGIN AGE ENCRYPTED FILE"),
        "the key is stored as an age ciphertext"
    );
    assert!(!armored.contains("PRIVATE KEY"), "no PKCS#8 on disk");
}

/// `discoverable` returns the picker metadata for the only resident credential,
/// and a wrong PIN never discloses the listing.
#[test]
fn discoverable_lists_the_resident_credential_with_metadata() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[create_request("create-alice", RP, ORIGIN, "alice", PIN)],
    );
    let credential_id = created[0]["credentialId"]
        .as_str()
        .expect("credentialId")
        .to_owned();

    let responses = run(&mut store, &[discoverable_request(PIN)]);
    let listed = &responses[0];
    assert_eq!(listed["ok"], true, "discoverable failed: {listed:?}");
    assert_eq!(listed["totalCount"], 1);
    let entries = listed["credentials"].as_array().expect("credentials array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["credentialId"], json!(credential_id));
    assert_eq!(entries[0]["rpId"], RP);
    assert_eq!(entries[0]["userName"], "alice");
    assert_eq!(entries[0]["userDisplayName"], "alice (resident)");
    assert_eq!(
        entries[0]["userHandle"],
        json!(b64u_encode(b"alice")),
        "the user handle is part of the picker metadata"
    );
    assert!(entries[0]["createdAt"].as_str().is_some());

    let wrong = run(&mut store, &[discoverable_request("000000")]);
    assert_eq!(wrong[0]["ok"], false);
    assert_eq!(wrong[0]["error"]["code"], "INVALID_PIN");
    assert!(wrong[0].get("credentials").is_none());
}

/// With a single credential, an empty `allowCredentials` keeps the Phase 1
/// behaviour: the host signs, increments the counter and returns no key.
#[test]
fn usernameless_get_with_a_single_credential_signs_and_increments_the_counter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[create_request("create-alice", RP, ORIGIN, "alice", PIN)],
    );
    let credential_id = created[0]["credentialId"]
        .as_str()
        .expect("credentialId")
        .to_owned();
    let key = registration_key(&created[0]);

    let responses = run(
        &mut store,
        &[get_request(None, Some(PIN)), get_request(None, Some(PIN))],
    );

    let first = &responses[0];
    assert_eq!(first["ok"], true, "get failed: {first:?}");
    assert_eq!(first["credentialId"], json!(credential_id));
    assert_eq!(first["userHandle"], json!(b64u_encode(b"alice")));
    assert_eq!(first["signCount"], 2, "registration left the counter at 1");
    assert_no_key_material(first);
    assert_assertion_verifies(first, &key);

    assert_eq!(
        responses[1]["signCount"], 3,
        "every assertion increments the counter"
    );
}

/// Several resident credentials cannot be guessed: the host asks for a
/// selection, then signs exactly the picked one with a 1 -> 2 counter bump.
#[test]
fn usernameless_get_with_several_credentials_requires_a_selection_then_signs_the_pick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[
            create_request("create-alice", RP, ORIGIN, "alice", PIN),
            create_request("create-bob", RP, ORIGIN, "bob", PIN),
        ],
    );
    assert_eq!(created[0]["ok"], true, "alice: {:?}", created[0]);
    assert_eq!(created[1]["ok"], true, "bob: {:?}", created[1]);
    let bob_id = created[1]["credentialId"]
        .as_str()
        .expect("bob credentialId")
        .to_owned();
    let bob_key = registration_key(&created[1]);

    let responses = run(
        &mut store,
        &[
            get_request(None, Some(PIN)),
            get_request(Some(&bob_id), Some(PIN)),
            get_request(Some(&bob_id), Some(PIN)),
        ],
    );

    assert_eq!(responses[0]["ok"], false);
    assert_eq!(responses[0]["error"]["code"], "SELECTION_REQUIRED");
    assert!(responses[0].get("signature").is_none());

    let picked = &responses[1];
    assert_eq!(picked["ok"], true, "picked get failed: {picked:?}");
    assert_eq!(picked["credentialId"], json!(bob_id));
    assert_eq!(picked["userHandle"], json!(b64u_encode(b"bob")));
    assert_eq!(picked["signCount"], 2, "the picked credential goes 1 -> 2");
    assert_no_key_material(picked);
    assert_assertion_verifies(picked, &bob_key);

    assert_eq!(
        responses[2]["signCount"], 3,
        "the picked credential keeps counting"
    );
}

/// A wrong PIN fails both encrypted routes without producing a signature.
#[test]
fn a_wrong_pin_is_invalid_pin_for_discoverable_and_get() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[create_request("create-alice", RP, ORIGIN, "alice", PIN)],
    );
    let credential_id = created[0]["credentialId"]
        .as_str()
        .expect("credentialId")
        .to_owned();

    let responses = run(
        &mut store,
        &[
            discoverable_request("000000"),
            get_request(Some(&credential_id), Some("000000")),
        ],
    );

    for response in &responses {
        assert_eq!(response["ok"], false, "{response:?}");
        assert_eq!(response["error"]["code"], "INVALID_PIN");
        assert!(response.get("signature").is_none());
        assert!(response.get("authenticatorData").is_none());
        assert!(response.get("credentials").is_none());
    }
}

/// A credential registered for another relying party is never signed, even when
/// its id and the right PIN are supplied.
#[test]
fn a_credential_of_another_rp_never_signs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);
    let config = config_for(&[RP, OTHER_RP]);

    let created = run_with(
        &config,
        &mut store,
        &[create_request(
            "create-eva",
            OTHER_RP,
            OTHER_ORIGIN,
            "eva",
            PIN,
        )],
    );
    assert_eq!(created[0]["ok"], true, "create failed: {:?}", created[0]);
    let eva_id = created[0]["credentialId"]
        .as_str()
        .expect("credentialId")
        .to_owned();

    let responses = run_with(
        &config,
        &mut store,
        &[
            get_request(Some(&eva_id), Some(PIN)),
            discoverable_request(PIN),
        ],
    );

    assert_eq!(responses[0]["ok"], false, "{:?}", responses[0]);
    assert_eq!(responses[0]["error"]["code"], "NOT_ALLOWED");
    assert!(responses[0].get("signature").is_none());
    assert!(responses[0].get("userHandle").is_none());

    assert_eq!(responses[1]["ok"], true);
    assert_eq!(
        responses[1]["totalCount"], 0,
        "the other RP's credential is not listed for this rpId"
    );
}

/// The on-disk ciphertext never contains the PKCS#8 key in the clear, even for a
/// credential created directly on the encrypted store.
#[test]
fn neither_plaintext_nor_ciphertext_embeds_the_private_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path);

    let created = run(
        &mut store,
        &[create_request("create-alice", RP, ORIGIN, "alice", PIN)],
    );
    let credential_id = b64u_decode(created[0]["credentialId"].as_str().expect("credentialId"))
        .expect("decode credential id");

    let conn = rusqlite::Connection::open(&path).expect("raw open");
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT encrypted_blob FROM credentials WHERE credential_id = ?1",
            [credential_id],
            |row| row.get(0),
        )
        .expect("encrypted blob");
    assert!(
        !blob.windows(11).any(|window| window == b"PRIVATE KEY"),
        "the armor payload is not a readable key"
    );
    // The whole database file is free of the PKCS#8 sequence that would betray a
    // cleartext key; the only columns holding it are NULL.
    let database = std::fs::read(&path).expect("read database file");
    assert!(
        !database.windows(11).any(|window| window == b"PRIVATE KEY"),
        "no PEM key material is persisted"
    );
}
