//! Registration and authentication use cases driven by an in-memory store and
//! a mock biometric verifier.

use std::cell::Cell;

use immurok_passkey::Config;
use immurok_passkey::ipc::Verification;
use immurok_passkey::storage::sqlite::CredentialStore;
use immurok_passkey::webauthn::crypto::{CredentialKeypair, verify_der};
use immurok_passkey::webauthn::flow::{MAX_CHALLENGE_BYTES, MAX_USER_ID_BYTES, Verifier, handle};
use immurok_passkey::webauthn::types::{
    NativeRequest, NativeResponse, b64u_decode, b64u_encode, parse_request,
};
use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest as _, Sha256};

const RP: &str = "auth.example";
const ORIGIN: &str = "https://auth.example";
const CHALLENGE: &str = "Y2hhbGxlbmdl";

struct MockVerifier {
    result: Cell<Verification>,
    calls: Cell<usize>,
}

impl MockVerifier {
    fn new(result: Verification) -> Self {
        Self {
            result: Cell::new(result),
            calls: Cell::new(0),
        }
    }

    fn set(&self, result: Verification) {
        self.result.set(result);
    }

    fn calls(&self) -> usize {
        self.calls.get()
    }
}

impl Verifier for MockVerifier {
    fn verify(&self) -> Verification {
        self.calls.set(self.calls.get() + 1);
        self.result.get()
    }
}

fn config(require_uv_on_register: bool) -> Config {
    Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        vec![RP.to_owned()],
        require_uv_on_register,
        Vec::new(),
    )
    .expect("valid config")
}

fn parse(value: serde_json::Value) -> NativeRequest {
    let bytes = serde_json::to_vec(&value).expect("json");
    parse_request(&bytes).1.expect("valid request")
}

fn create_request_full(
    origin: &str,
    exclude: &[Vec<u8>],
    challenge: &str,
    user_id: &str,
    user_verification: Option<&str>,
) -> NativeRequest {
    let exclude_credentials: Vec<serde_json::Value> = exclude
        .iter()
        .map(|id| serde_json::json!({ "type": "public-key", "id": b64u_encode(id) }))
        .collect();
    let mut value = serde_json::json!({
        "id": "req-create",
        "action": "create",
        "origin": origin,
        "rp": { "id": RP, "name": "Example" },
        "user": { "id": user_id, "name": "alice", "displayName": "Alice" },
        "challenge": challenge,
        "excludeCredentials": exclude_credentials,
    });
    if let Some(user_verification) = user_verification {
        value["userVerification"] = serde_json::Value::String(user_verification.to_owned());
    }
    parse(value)
}

fn create_request(origin: &str, exclude: &[Vec<u8>]) -> NativeRequest {
    create_request_full(origin, exclude, CHALLENGE, "dXNlcg", None)
}

fn get_request(origin: &str, allow: &[Vec<u8>]) -> NativeRequest {
    let allow_credentials: Vec<serde_json::Value> = allow
        .iter()
        .map(|id| serde_json::json!({ "type": "public-key", "id": b64u_encode(id) }))
        .collect();
    parse(serde_json::json!({
        "id": "req-get",
        "action": "get",
        "origin": origin,
        "rpId": RP,
        "challenge": CHALLENGE,
        "allowCredentials": allow_credentials,
    }))
}

/// Builds a `get` using the short extension shape: a bare base64url id list.
fn get_request_short(origin: &str, allow: &[Vec<u8>]) -> NativeRequest {
    let allow_ids: Vec<String> = allow.iter().map(|id| b64u_encode(id)).collect();
    parse(serde_json::json!({
        "id": "req-get-short",
        "action": "get",
        "origin": origin,
        "rpId": RP,
        "challenge": CHALLENGE,
        "allowCredentials": allow_ids,
    }))
}

/// Builds a `create` using the short extension shape for exclusions.
fn create_request_short_exclude(origin: &str, exclude: &[Vec<u8>]) -> NativeRequest {
    let exclude_ids: Vec<String> = exclude.iter().map(|id| b64u_encode(id)).collect();
    parse(serde_json::json!({
        "id": "req-create-short",
        "action": "create",
        "origin": origin,
        "rp": { "id": RP, "name": "Example" },
        "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
        "challenge": CHALLENGE,
        "excludeCredentials": exclude_ids,
    }))
}

fn error_code(response: &NativeResponse) -> &str {
    response.error.as_ref().expect("error payload").code
}

/// Inserts a dummy credential directly, bypassing the WebAuthn flow.
fn seed_credential(store: &CredentialStore, rp: &str, id: &[u8], user: &str) {
    store
        .insert(immurok_passkey::storage::sqlite::NewCredential {
            credential_id: id.to_vec(),
            rp_id: rp.to_owned(),
            rp_name: format!("{rp} RP"),
            user_id: user.as_bytes().to_vec(),
            user_name: user.to_owned(),
            private_key_der: vec![0x30, 0x01, 0x02],
            discoverable: false,
            user_display_name: String::new(),
        })
        .expect("seed credential");
}

fn response_data(response: &NativeResponse) -> &immurok_passkey::webauthn::types::ResponseData {
    response.response.as_ref().expect("response data")
}

fn created_credential_id(response: &NativeResponse) -> Vec<u8> {
    b64u_decode(response.credential_id.as_deref().expect("credential id")).expect("decode id")
}

fn cbor_bytes_field(value: &ciborium::Value, name: &str) -> Vec<u8> {
    let ciborium::Value::Map(entries) = value else {
        panic!("expected CBOR map");
    };
    entries
        .iter()
        .find_map(|(key, value)| {
            matches!(key, ciborium::Value::Text(text) if text == name).then_some(value)
        })
        .and_then(|value| match value {
            ciborium::Value::Bytes(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing bytes field {name}"))
}

fn attestation_auth_data(response: &NativeResponse) -> Vec<u8> {
    let data = response_data(response);
    let attestation = b64u_decode(
        data.attestation_object
            .as_deref()
            .expect("attestationObject"),
    )
    .expect("decode attestation");
    let value: ciborium::Value = ciborium::from_reader(attestation.as_slice()).expect("cbor");
    cbor_bytes_field(&value, "authData")
}

/// Extracts the `COSE_Key` coordinates (`-2` = x, `-3` = y) from authData.
fn cose_coordinates(cose_key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let value: ciborium::Value = ciborium::from_reader(cose_key).expect("COSE key");
    let ciborium::Value::Map(entries) = value else {
        panic!("COSE key must be a map");
    };
    let coordinate = |key: i128| -> [u8; 32] {
        let bytes = entries
            .iter()
            .find_map(|(candidate, value)| {
                matches!(candidate, ciborium::Value::Integer(number) if i128::from(*number) == key)
                    .then_some(value)
            })
            .and_then(|value| match value {
                ciborium::Value::Bytes(bytes) => Some(bytes.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing COSE coordinate {key}"));
        let mut out = [0_u8; 32];
        out.copy_from_slice(&bytes);
        out
    };
    (coordinate(-2), coordinate(-3))
}

#[test]
fn create_persists_a_verifiable_credential() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(response.ok, "create failed: {:?}", response.error);
    assert_eq!(verifier.calls(), 1, "UV must run once");

    let credential_id = created_credential_id(&response);
    assert_eq!(credential_id.len(), 32);

    let list = store.list().expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].sign_count, 1, "registration stores sign_count 1");

    let data = response_data(&response);
    let auth_data = attestation_auth_data(&response);
    assert_eq!(auth_data[32], 0x45, "UP + UV + AT");
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 1]);

    let (x, y) = cose_coordinates(&auth_data[87..]);
    assert_eq!(x.len(), 32);
    assert_eq!(y.len(), 32);

    let stored = store.find(RP, None).expect("find").expect("stored");
    let keypair = CredentialKeypair::from_pkcs8_der(&stored.private_key_der).expect("keypair");
    let expected_spki = keypair.to_public_key_spki_der().expect("spki");
    let returned_spki =
        b64u_decode(data.public_key.as_deref().expect("public key")).expect("decode spki");
    assert_eq!(
        returned_spki, expected_spki,
        "response key matches stored key"
    );
    assert_eq!(data.public_key_algorithm, Some(-7));
}

#[test]
fn excluded_credential_fails_before_user_verification() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(immurok_passkey::storage::sqlite::NewCredential {
            credential_id: vec![0xaa; 32],
            rp_id: RP.to_owned(),
            rp_name: "Example".to_owned(),
            user_id: b"user".to_vec(),
            user_name: "alice".to_owned(),
            private_key_der: vec![0x30],
            discoverable: false,
            user_display_name: String::new(),
        })
        .expect("seed");
    let verifier = MockVerifier::new(Verification::Denied);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        create_request(ORIGIN, &[vec![0xaa; 32]]),
    );
    assert_eq!(error_code(&response), "INVALID_STATE");
    assert_eq!(
        verifier.calls(),
        0,
        "must not gate before the duplicate check"
    );
    assert_eq!(store.list().expect("list").len(), 1);
}

#[test]
fn create_maps_user_verification_failures() {
    let cases = [
        (Verification::Denied, "USER_VERIFICATION_FAILED"),
        (Verification::Unavailable, "DAEMON_UNAVAILABLE"),
        (Verification::Timeout, "VERIFY_TIMEOUT"),
    ];

    for (result, expected) in cases {
        let config = config(true);
        let mut store = CredentialStore::open_in_memory().expect("store");
        let verifier = MockVerifier::new(result);

        let response = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
        assert!(!response.ok);
        assert_eq!(error_code(&response), expected);
        assert!(store.list().expect("list").is_empty(), "no row on failure");
    }
}

#[test]
fn registration_without_uv_policy_skips_the_verifier_and_clears_uv() {
    let config = config(false);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Denied);

    let response = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(response.ok, "create failed: {:?}", response.error);
    assert_eq!(verifier.calls(), 0);
    assert_eq!(store.list().expect("list").len(), 1);
    assert_eq!(
        attestation_auth_data(&response)[32],
        0x41,
        "UP + AT only, no UV"
    );
}

#[test]
fn preferred_user_verification_does_not_force_uv_when_policy_is_off() {
    let config = config(false);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Denied);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        create_request_full(ORIGIN, &[], CHALLENGE, "dXNlcg", Some("preferred")),
    );
    assert!(response.ok, "create failed: {:?}", response.error);
    assert_eq!(verifier.calls(), 0, "preferred never forces the gate");
    assert_eq!(attestation_auth_data(&response)[32], 0x41);
}

#[test]
fn required_user_verification_forces_uv_even_when_policy_is_off() {
    let config = config(false);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        create_request_full(ORIGIN, &[], CHALLENGE, "dXNlcg", Some("required")),
    );
    assert!(response.ok, "create failed: {:?}", response.error);
    assert_eq!(verifier.calls(), 1, "required forces the gate");
    assert_eq!(attestation_auth_data(&response)[32], 0x45);
}

#[test]
fn create_rejects_origin_not_matching_the_rp() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        create_request("https://evil.example", &[]),
    );
    assert_eq!(error_code(&response), "ORIGIN_NOT_ALLOWED");
    assert_eq!(verifier.calls(), 0);
    assert!(store.list().expect("list").is_empty());
}

#[test]
fn origin_policy_is_evaluated_before_text_lengths() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);
    let request = parse(serde_json::json!({
        "id": "req-create",
        "action": "create",
        "origin": "https://evil.example",
        "rp": { "id": RP, "name": "x".repeat(1000) },
        "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
        "challenge": CHALLENGE,
    }));

    let response = handle(&config, &mut store, &verifier, request);
    assert_eq!(error_code(&response), "ORIGIN_NOT_ALLOWED");
}

#[test]
fn create_rejects_bad_challenge_or_user_id_without_persisting() {
    let oversized_challenge = b64u_encode(&[0_u8; MAX_CHALLENGE_BYTES + 1]);
    let oversized_user = b64u_encode(&[0_u8; MAX_USER_ID_BYTES + 1]);
    let cases = [
        (String::new(), "dXNlcg".to_owned()),
        ("not base64url!".to_owned(), "dXNlcg".to_owned()),
        (oversized_challenge, "dXNlcg".to_owned()),
        (CHALLENGE.to_owned(), String::new()),
        (CHALLENGE.to_owned(), "not base64url!".to_owned()),
        (CHALLENGE.to_owned(), oversized_user),
    ];

    for (challenge, user_id) in cases {
        let config = config(true);
        let mut store = CredentialStore::open_in_memory().expect("store");
        let verifier = MockVerifier::new(Verification::Verified);

        let response = handle(
            &config,
            &mut store,
            &verifier,
            create_request_full(ORIGIN, &[], &challenge, &user_id, None),
        );
        assert_eq!(
            error_code(&response),
            "INVALID_REQUEST",
            "challenge={challenge:?} user_id={user_id:?}"
        );
        assert!(store.list().expect("list").is_empty(), "no row persisted");
        assert_eq!(verifier.calls(), 0);
    }
}

#[test]
fn get_signs_with_the_stored_key_and_increments_the_counter() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(created.ok, "create failed: {:?}", created.error);
    let credential_id = created_credential_id(&created);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        get_request(ORIGIN, &[credential_id]),
    );
    assert!(response.ok, "get failed: {:?}", response.error);

    let data = response_data(&response);
    let auth_data = b64u_decode(data.authenticator_data.as_deref().expect("authData"))
        .expect("decode authData");
    assert_eq!(auth_data.len(), 37);
    assert_eq!(auth_data[32], 0x05);
    assert_eq!(
        &auth_data[33..37],
        &[0, 0, 0, 2],
        "counter incremented to 2"
    );

    let client_data = b64u_decode(data.client_data_json.as_deref().expect("clientData"))
        .expect("decode clientData");
    let payload = immurok_passkey::webauthn::assertion::signing_payload(&auth_data, &client_data);
    let signature = b64u_decode(data.signature.as_deref().expect("signature")).expect("decode sig");

    let stored = store.find(RP, None).expect("find").expect("stored");
    let keypair = CredentialKeypair::from_pkcs8_der(&stored.private_key_der).expect("keypair");
    verify_der(keypair.verifying_key(), &payload, &signature).expect("signature verifies");

    assert_eq!(
        data.user_handle.as_deref(),
        Some(b64u_encode(b"user").as_str())
    );
    assert_eq!(store.list().expect("list")[0].sign_count, 2);
    assert_eq!(verifier.calls(), 2, "create + get");
}

#[test]
fn assertion_verifies_with_the_cose_key_from_attestation() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(created.ok, "create failed: {:?}", created.error);
    let credential_id = created_credential_id(&created);

    let auth_data = attestation_auth_data(&created);
    let (x, y) = cose_coordinates(&auth_data[87..]);

    let asserted = handle(
        &config,
        &mut store,
        &verifier,
        get_request(ORIGIN, &[credential_id]),
    );
    assert!(asserted.ok, "get failed: {:?}", asserted.error);

    let data = response_data(&asserted);
    let assertion_auth = b64u_decode(
        data.authenticator_data
            .as_deref()
            .expect("authenticatorData"),
    )
    .expect("decode authData");
    let client_json = b64u_decode(data.client_data_json.as_deref().expect("clientDataJSON"))
        .expect("decode clientDataJSON");
    let signature =
        b64u_decode(data.signature.as_deref().expect("signature")).expect("decode signature");

    // Independent verification: rebuild the key from the attested COSE
    // coordinates and verify with p256 + sha2 directly (no crate helpers).
    let mut payload = Vec::with_capacity(assertion_auth.len() + 32);
    payload.extend_from_slice(&assertion_auth);
    payload.extend_from_slice(&Sha256::digest(&client_json));

    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("public key");
    let signature = p256::ecdsa::Signature::from_der(&signature).expect("DER signature");
    verifying_key
        .verify(&payload, &signature)
        .expect("independent signature verification");
}

#[test]
fn get_respects_allow_credentials_without_touching_the_verifier() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);
    let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(created.ok, "create failed: {:?}", created.error);
    let credential_id = created_credential_id(&created);

    let unknown = handle(
        &config,
        &mut store,
        &verifier,
        get_request(ORIGIN, &[vec![0xee; 32]]),
    );
    assert_eq!(error_code(&unknown), "NOT_ALLOWED");
    assert_eq!(verifier.calls(), 1, "no UV for a filtered-out credential");

    let allowed = handle(
        &config,
        &mut store,
        &verifier,
        get_request(ORIGIN, &[credential_id]),
    );
    assert!(allowed.ok, "get failed: {:?}", allowed.error);
    assert_eq!(verifier.calls(), 2);
}

#[test]
fn get_with_empty_allow_credentials_selects_the_only_credential() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);
    let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(created.ok, "create failed: {:?}", created.error);
    let created_id = created_credential_id(&created);
    assert_eq!(verifier.calls(), 1);

    let response = handle(&config, &mut store, &verifier, get_request(ORIGIN, &[]));
    assert!(response.ok, "get failed: {:?}", response.error);
    assert_eq!(verifier.calls(), 2, "UV runs once for the assertion");
    assert_eq!(
        b64u_decode(response.credential_id.as_deref().expect("credential id")).expect("decode id"),
        created_id,
        "the only credential is selected"
    );

    let data = response_data(&response);
    assert_eq!(
        data.user_handle.as_deref(),
        Some(b64u_encode(b"user").as_str())
    );
    let auth_data = b64u_decode(data.authenticator_data.as_deref().expect("authData"))
        .expect("decode authData");
    assert_eq!(auth_data.len(), 37);
    assert_eq!(auth_data[32], 0x05, "UP + UV");
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 2], "counter incremented");

    let client_data = b64u_decode(data.client_data_json.as_deref().expect("clientData"))
        .expect("decode clientData");
    let payload = immurok_passkey::webauthn::assertion::signing_payload(&auth_data, &client_data);
    let signature = b64u_decode(data.signature.as_deref().expect("signature")).expect("decode sig");
    let stored = store.find(RP, None).expect("find").expect("stored");
    let keypair = CredentialKeypair::from_pkcs8_der(&stored.private_key_der).expect("keypair");
    verify_der(keypair.verifying_key(), &payload, &signature).expect("signature verifies");

    assert_eq!(store.list().expect("list")[0].sign_count, 2);
}

#[test]
fn get_with_empty_allow_credentials_and_no_credential_is_not_allowed() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(&config, &mut store, &verifier, get_request(ORIGIN, &[]));
    assert_eq!(error_code(&response), "NOT_ALLOWED");
    assert_eq!(verifier.calls(), 0, "no credential means no UV");
}

#[test]
fn get_with_empty_allow_credentials_uv_failures_leave_the_credential_untouched() {
    for (result, expected) in [
        (Verification::Denied, "USER_VERIFICATION_FAILED"),
        (Verification::Timeout, "VERIFY_TIMEOUT"),
    ] {
        let config = config(true);
        let mut store = CredentialStore::open_in_memory().expect("store");
        let verifier = MockVerifier::new(Verification::Verified);
        let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
        assert!(created.ok, "create failed: {:?}", created.error);
        assert!(
            store.list().expect("list")[0].last_used_at.is_none(),
            "registration does not stamp last_used_at"
        );

        verifier.set(result);
        let response = handle(&config, &mut store, &verifier, get_request(ORIGIN, &[]));
        assert_eq!(error_code(&response), expected);
        assert!(
            response.response.is_none(),
            "no assertion payload on failure"
        );

        let listed = store.list().expect("list");
        assert_eq!(listed[0].sign_count, 1, "counter must stay at 1");
        assert!(
            listed[0].last_used_at.is_none(),
            "failed UV must not stamp last_used_at"
        );
        assert_eq!(verifier.calls(), 2, "create + the failed assertion");
    }
}

#[test]
fn get_with_empty_allow_credentials_and_two_credentials_is_ambiguous() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    seed_credential(&store, RP, &[0xaa; 32], "alice");
    seed_credential(&store, RP, &[0xbb; 32], "bob");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(&config, &mut store, &verifier, get_request(ORIGIN, &[]));
    assert_eq!(error_code(&response), "NOT_ALLOWED");
    assert_eq!(verifier.calls(), 0, "ambiguity never reaches UV");
    for credential in store.list().expect("list") {
        assert_eq!(credential.sign_count, 1, "counters are untouched");
    }
}

#[test]
fn get_with_empty_allow_credentials_ignores_credentials_of_other_rps() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);
    let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(created.ok, "create failed: {:?}", created.error);

    // A second credential for a different RP must not create ambiguity.
    seed_credential(&store, "other.example", &[0xcc; 32], "carol");

    let response = handle(&config, &mut store, &verifier, get_request(ORIGIN, &[]));
    assert!(response.ok, "get failed: {:?}", response.error);
    assert_eq!(
        response_data(&response).user_handle.as_deref(),
        Some(b64u_encode(b"user").as_str())
    );
    assert_eq!(
        store
            .find(RP, None)
            .expect("find")
            .expect("stored")
            .sign_count,
        2
    );
}

#[test]
fn get_accepts_short_and_object_allow_credentials() {
    for short in [true, false] {
        let config = config(true);
        let mut store = CredentialStore::open_in_memory().expect("store");
        let verifier = MockVerifier::new(Verification::Verified);

        let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
        assert!(created.ok, "create failed: {:?}", created.error);
        let credential_id = created_credential_id(&created);

        let request = if short {
            get_request_short(ORIGIN, std::slice::from_ref(&credential_id))
        } else {
            get_request(ORIGIN, std::slice::from_ref(&credential_id))
        };
        let response = handle(&config, &mut store, &verifier, request);
        assert!(
            response.ok,
            "short={short} get failed: {:?}",
            response.error
        );
        assert_eq!(store.list().expect("list")[0].sign_count, 2);
    }
}

#[test]
fn create_with_short_exclude_credentials_detects_duplicates() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(immurok_passkey::storage::sqlite::NewCredential {
            credential_id: vec![0xaa; 32],
            rp_id: RP.to_owned(),
            rp_name: "Example".to_owned(),
            user_id: b"user".to_vec(),
            user_name: "alice".to_owned(),
            private_key_der: vec![0x30],
            discoverable: false,
            user_display_name: String::new(),
        })
        .expect("seed");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        create_request_short_exclude(ORIGIN, &[vec![0xaa; 32]]),
    );
    assert_eq!(error_code(&response), "INVALID_STATE");
    assert_eq!(verifier.calls(), 0, "duplicate check runs before UV");
    assert_eq!(store.list().expect("list").len(), 1);
}

#[test]
fn get_with_unknown_short_allow_id_is_still_not_allowed() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);
    let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
    assert!(created.ok, "create failed: {:?}", created.error);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        get_request_short(ORIGIN, &[vec![0xee; 32]]),
    );
    assert_eq!(error_code(&response), "NOT_ALLOWED");
    assert_eq!(verifier.calls(), 1, "only the create gate ran");
}

#[test]
fn get_without_any_credential_is_not_allowed_and_skips_uv() {
    let config = config(true);
    let mut store = CredentialStore::open_in_memory().expect("store");
    let verifier = MockVerifier::new(Verification::Verified);

    let response = handle(
        &config,
        &mut store,
        &verifier,
        get_request(ORIGIN, &[vec![0xaa; 32]]),
    );
    assert_eq!(error_code(&response), "NOT_ALLOWED");
    assert_eq!(verifier.calls(), 0);
}

#[test]
fn get_uv_failures_leave_the_counter_untouched() {
    for (result, expected) in [
        (Verification::Denied, "USER_VERIFICATION_FAILED"),
        (Verification::Timeout, "VERIFY_TIMEOUT"),
    ] {
        let config = config(true);
        let mut store = CredentialStore::open_in_memory().expect("store");
        let verifier = MockVerifier::new(Verification::Verified);
        let created = handle(&config, &mut store, &verifier, create_request(ORIGIN, &[]));
        assert!(created.ok, "create failed: {:?}", created.error);
        let credential_id = created_credential_id(&created);

        verifier.set(result);
        let response = handle(
            &config,
            &mut store,
            &verifier,
            get_request(ORIGIN, &[credential_id]),
        );
        assert_eq!(error_code(&response), expected);
        assert!(
            response_data_optional(&response).is_none(),
            "no assertion payload on failure"
        );
        assert_eq!(
            store.list().expect("list")[0].sign_count,
            1,
            "counter must stay at 1"
        );
    }
}

fn response_data_optional(
    response: &NativeResponse,
) -> Option<&immurok_passkey::webauthn::types::ResponseData> {
    response.response.as_ref()
}
