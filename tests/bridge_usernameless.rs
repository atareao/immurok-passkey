//! Wire-level scenarios for the usernameless `get` flow (5-7).
//!
//! These drive the real host loop with an injected store and a mock verifier so
//! the signed assertions, the selection rules and the "no private key on the
//! wire" guarantee are checked end to end.

use std::io::Cursor;

use immurok_passkey::Config;
use immurok_passkey::ipc::{Verification, read_frame, write_frame};
use immurok_passkey::run_host_with_deps;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};
use immurok_passkey::webauthn::assertion::signing_payload;
use immurok_passkey::webauthn::crypto::{CredentialKeypair, verify_der};
use immurok_passkey::webauthn::flow::Verifier;
use immurok_passkey::webauthn::types::{b64u_decode, b64u_encode};
use serde_json::{Value, json};

const RP: &str = "pocket-id.example";
const ORIGIN: &str = "https://pocket-id.example";
const OTHER_RP: &str = "id.other.example";
const PIN: &str = "246813";
const CHALLENGE: &str = "Y2hhbGxlbmdl";

struct MockVerifier;

impl Verifier for MockVerifier {
    fn verify(&self) -> Verification {
        Verification::Verified
    }
}

fn config() -> Config {
    config_for(&[RP])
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

fn credential(id: u8, rp_id: &str, user: &str, der: Vec<u8>, discoverable: bool) -> NewCredential {
    NewCredential {
        credential_id: vec![id; 32],
        rp_id: rp_id.to_owned(),
        rp_name: "Pocket ID".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: der,
        discoverable,
        user_display_name: user.to_owned(),
    }
}

fn resident(id: u8, user: &str, der: Vec<u8>) -> NewCredential {
    credential(id, RP, user, der, true)
}

fn run(store: &mut CredentialStore, requests: &[Value]) -> Vec<Value> {
    run_with(&config(), store, requests)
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

fn encrypted_store(path: &std::path::Path, credentials: &[NewCredential]) -> CredentialStore {
    {
        let store = CredentialStore::open(path).expect("open v1");
        for credential in credentials {
            store.insert(credential.clone()).expect("insert credential");
        }
    }
    {
        let mut store = CredentialStore::open(path).expect("reopen v1");
        store.migrate_to_encrypted(PIN).expect("migrate to v2");
    }
    CredentialStore::open(path).expect("open locked v2")
}

fn get_without_allow_list() -> Value {
    json!({
        "id": "get",
        "action": "get",
        "origin": ORIGIN,
        "rpId": RP,
        "challenge": CHALLENGE,
        "allowCredentials": [],
    })
}

fn signed_fields(response: &Value) -> (Vec<u8>, Vec<u8>) {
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
    (auth_data, client_data)
}

/// Scenario 5: a `get` with the picked `credentialId` + a valid PIN decrypts the
/// key, signs and returns only the assertion (never the private key).
#[test]
fn get_with_credential_id_and_pin_signs_without_leaking_the_key() {
    let alice = CredentialKeypair::generate();
    let bob = CredentialKeypair::generate();
    let alice_der = alice.to_pkcs8_der().expect("alice der");
    let bob_der = bob.to_pkcs8_der().expect("bob der");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(
        &path,
        &[
            resident(0xaa, "alice", alice_der),
            resident(0xbb, "bob", bob_der.clone()),
        ],
    );

    let mut request = get_without_allow_list();
    request["credentialId"] = json!(b64u_encode(&[0xbb; 32]));
    request["pin"] = json!(PIN);

    let responses = run(&mut store, &[request]);
    let response = &responses[0];
    assert_eq!(response["ok"], true, "get failed: {response:?}");
    assert_eq!(response["credentialId"], json!(b64u_encode(&[0xbb; 32])));
    assert_eq!(response["userHandle"], json!(b64u_encode(b"bob")));
    assert_eq!(response["signCount"], 2, "counter bumped from 1 to 2");

    let (auth_data, client_data) = signed_fields(response);
    assert_eq!(auth_data.len(), 37);
    let signature = b64u_decode(response["signature"].as_str().expect("flat signature"))
        .expect("decode signature");
    verify_der(
        bob.verifying_key(),
        &signing_payload(&auth_data, &client_data),
        &signature,
    )
    .expect("signature verifies with Bob's key");

    // Absolutely no private key material travels to the extension.
    assert!(response.get("privateKey").is_none());
    assert!(response.get("private_key_der").is_none());
    assert!(response.get("encryptedBlob").is_none());
    let serialized = serde_json::to_string(response).expect("serialize");
    assert!(
        !serialized.contains(&b64u_encode(&bob_der)),
        "the private key ciphertext/plaintext is never echoed"
    );
}

/// The PIN is not cached between frames: a wrong or missing PIN on a later frame
/// must fail even after a successful unlock in the same host loop.
#[test]
fn pin_is_not_cached_between_frames() {
    let keypair = CredentialKeypair::generate();
    let der = keypair.to_pkcs8_der().expect("der");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path, &[resident(0xcc, "dave", der)]);

    let mut good = get_without_allow_list();
    good["id"] = json!("good");
    good["credentialId"] = json!(b64u_encode(&[0xcc; 32]));
    good["pin"] = json!(PIN);

    let mut bad = good.clone();
    bad["id"] = json!("bad");
    bad["pin"] = json!("000000");

    let mut missing = good.clone();
    missing["id"] = json!("missing");
    missing.as_object_mut().expect("object").remove("pin");

    let responses = run(&mut store, &[good, bad, missing]);
    assert_eq!(responses[0]["ok"], true, "first frame: {:?}", responses[0]);
    assert_eq!(responses[1]["ok"], false);
    assert_eq!(responses[1]["error"]["code"], "INVALID_PIN");
    assert!(responses[1].get("signature").is_none());
    assert_eq!(responses[2]["ok"], false);
    assert_eq!(
        responses[2]["error"]["code"], "INVALID_PIN",
        "a missing PIN is rejected on an encrypted store"
    );
}

/// Scenario 6: several resident credentials and no selection → `SELECTION_REQUIRED`.
#[test]
fn get_without_selection_requires_a_pick_when_several_credentials_exist() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(resident(0xaa, "alice", vec![0x30, 0x01]))
        .expect("seed alice");
    store
        .insert(resident(0xbb, "bob", vec![0x30, 0x02]))
        .expect("seed bob");

    let responses = run(&mut store, &[get_without_allow_list()]);
    let response = &responses[0];

    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "SELECTION_REQUIRED");
    assert!(response.get("signature").is_none());
    assert!(response.get("authenticatorData").is_none());
}

/// Scenario 7: a single credential keeps the Phase 1 behaviour and signs.
#[test]
fn get_without_selection_signs_the_only_credential() {
    let keypair = CredentialKeypair::generate();
    let der = keypair.to_pkcs8_der().expect("der");

    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(NewCredential {
            credential_id: vec![0x77; 32],
            rp_id: RP.to_owned(),
            rp_name: "Pocket ID".to_owned(),
            user_id: b"carol".to_vec(),
            user_name: "carol".to_owned(),
            private_key_der: der,
            discoverable: false,
            user_display_name: "Carol".to_owned(),
        })
        .expect("seed carol");

    let responses = run(&mut store, &[get_without_allow_list()]);
    let response = &responses[0];
    assert_eq!(response["ok"], true, "get failed: {response:?}");
    assert_eq!(response["userHandle"], json!(b64u_encode(b"carol")));

    let (auth_data, client_data) = signed_fields(response);
    let signature = b64u_decode(response["signature"].as_str().expect("flat signature"))
        .expect("decode signature");
    verify_der(
        keypair.verifying_key(),
        &signing_payload(&auth_data, &client_data),
        &signature,
    )
    .expect("signature verifies");
}

/// Scenario 6 (compat): several **non-resident** credentials and no selection
/// keep the Phase 1 `NOT_ALLOWED`; only resident ones may open the picker.
#[test]
fn get_without_selection_and_only_non_resident_credentials_is_not_allowed() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(credential(0xaa, RP, "alice", vec![0x30, 0x01], false))
        .expect("seed alice");
    store
        .insert(credential(0xbb, RP, "bob", vec![0x30, 0x02], false))
        .expect("seed bob");

    let responses = run(&mut store, &[get_without_allow_list()]);
    let response = &responses[0];

    assert_eq!(response["ok"], false);
    assert_eq!(
        response["error"]["code"], "NOT_ALLOWED",
        "non-resident duplicates keep the Phase 1 behaviour"
    );
    assert!(response.get("signature").is_none());
    assert!(response.get("authenticatorData").is_none());
    assert!(response.get("userHandle").is_none());
}

/// Cross-RP at the wire level: a `credentialId` that belongs to another rpId is
/// never signed, even with the right PIN, and no metadata leaks back.
#[test]
fn get_with_a_credential_of_another_rp_does_not_sign_or_leak() {
    let keypair = CredentialKeypair::generate();
    let der = keypair.to_pkcs8_der().expect("der");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(
        &path,
        &[credential(0xdd, OTHER_RP, "bob", der.clone(), true)],
    );

    let mut request = get_without_allow_list();
    request["credentialId"] = json!(b64u_encode(&[0xdd; 32]));
    request["pin"] = json!(PIN);

    let responses = run_with(&config_for(&[RP, OTHER_RP]), &mut store, &[request]);
    let response = &responses[0];

    assert_eq!(
        response["ok"], false,
        "cross-RP must not sign: {response:?}"
    );
    assert_eq!(response["error"]["code"], "NOT_ALLOWED");
    assert!(response.get("signature").is_none());
    assert!(response.get("authenticatorData").is_none());
    assert!(response.get("userHandle").is_none());

    let serialized = serde_json::to_string(response).expect("serialize");
    assert!(
        !serialized.contains(&b64u_encode(&der)),
        "no key material for the other RP is echoed"
    );
    assert!(
        !serialized.contains(&b64u_encode(b"bob")),
        "no user handle for the other RP is echoed"
    );
    assert!(
        !serialized.contains(&b64u_encode(&[0xdd; 32])),
        "the credential id of the other RP is not echoed"
    );
}

/// A request whose `origin` does not match its `rpId` is rejected by policy
/// before any key is decrypted.
#[test]
fn get_with_a_mismatched_origin_is_rejected_before_signing() {
    let keypair = CredentialKeypair::generate();
    let der = keypair.to_pkcs8_der().expect("der");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(
        &path,
        &[credential(0xdd, OTHER_RP, "bob", der.clone(), true)],
    );

    let mut request = get_without_allow_list();
    request["rpId"] = json!(OTHER_RP);
    request["origin"] = json!(ORIGIN);
    request["credentialId"] = json!(b64u_encode(&[0xdd; 32]));
    request["pin"] = json!(PIN);

    let responses = run_with(&config_for(&[RP, OTHER_RP]), &mut store, &[request]);
    let response = &responses[0];

    assert_eq!(response["ok"], false, "{response:?}");
    assert_eq!(response["error"]["code"], "ORIGIN_NOT_ALLOWED");
    assert!(response.get("signature").is_none());
    assert!(response.get("authenticatorData").is_none());

    let serialized = serde_json::to_string(response).expect("serialize");
    assert!(!serialized.contains(&b64u_encode(&der)));
}
