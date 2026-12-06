//! Wire-level scenarios for the `discoverable` bridge action (2-4) plus the
//! resident-key registration flag (scenario 1).
//!
//! Everything is driven through [`run_host_with_deps`] so the tests exercise the
//! real frame parser, the action dispatch and the JSON response shape.

use std::io::Cursor;

use immurok_passkey::Config;
use immurok_passkey::ipc::{Verification, read_frame, write_frame};
use immurok_passkey::run_host_with_deps;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};
use immurok_passkey::webauthn::flow::Verifier;
use immurok_passkey::webauthn::types::b64u_decode;
use serde_json::{Value, json};

const RP: &str = "pocket-id.example";
const ORIGIN: &str = "https://pocket-id.example";
const PIN: &str = "246813";
const CHALLENGE: &str = "Y2hhbGxlbmdl";

/// `UP | AT`, the only flags a registration without user verification sets.
const FLAGS_UP_AT: u8 = 0x41;
/// Reserved-for-future-use bits of the `authData` flags byte (`RFU1` and the
/// WebAuthn-undefined `0x20`). No signed structure may set them.
const RFU_BITS: u8 = 0x02 | 0x20;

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

fn resident(id: u8, user: &str, display: &str) -> NewCredential {
    NewCredential {
        credential_id: vec![id; 32],
        rp_id: RP.to_owned(),
        rp_name: "Pocket ID".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: vec![0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0xef],
        discoverable: true,
        user_display_name: display.to_owned(),
    }
}

/// Runs every request through the host loop and returns the decoded responses.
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

/// Creates a v1 database with `credentials`, migrates it to v2, applies the
/// deterministic recency and returns a *locked* store (no cached key).
fn encrypted_store(
    path: &std::path::Path,
    credentials: &[NewCredential],
    recency: &[(u8, &str)],
) -> CredentialStore {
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
    {
        let conn = rusqlite::Connection::open(path).expect("raw open");
        for (id, used_at) in recency {
            conn.execute(
                "UPDATE credentials SET last_used_at = ?1 WHERE credential_id = ?2",
                rusqlite::params![used_at, vec![*id; 32]],
            )
            .expect("set last_used_at");
        }
    }
    CredentialStore::open(path).expect("open locked v2")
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

/// Scenario 1: `create` with `residentKey: "required"` stores a discoverable
/// credential and reports it through `credProps.rk`, never through the signed
/// `authData`.
#[test]
fn create_with_resident_key_persists_a_discoverable_credential() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[json!({
            "id": "create-rk",
            "action": "create",
            "origin": ORIGIN,
            "rp": { "id": RP, "name": "Pocket ID" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": CHALLENGE,
            "residentKey": "required",
        })],
    );
    let response = &responses[0];
    assert_eq!(response["ok"], true, "create failed: {response:?}");

    let listed = store.list_discoverable(RP).expect("list discoverable");
    assert_eq!(listed.len(), 1, "resident credential is discoverable");
    assert_eq!(listed[0].user_name, "alice");

    assert_eq!(
        response["response"]["credProps"]["rk"], true,
        "residency is reported to the client via credProps"
    );

    let auth_data = b64u_decode(
        response["response"]["authenticatorData"]
            .as_str()
            .expect("authenticatorData"),
    )
    .expect("decode authData");
    assert_eq!(auth_data[32], FLAGS_UP_AT, "UP and AT only");
    assert_eq!(
        auth_data[32] & RFU_BITS,
        0,
        "signed authData never carries RFU bits"
    );
}

/// A non-resident registration reports `credProps.rk = false` and keeps the
/// same standard flags: the `authData` is byte-identical in shape.
#[test]
fn create_without_resident_key_is_not_discoverable() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[json!({
            "id": "create-plain",
            "action": "create",
            "origin": ORIGIN,
            "rp": { "id": RP, "name": "Pocket ID" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": CHALLENGE,
        })],
    );
    let response = &responses[0];
    assert_eq!(response["ok"], true, "create failed: {response:?}");
    assert!(store.list_discoverable(RP).expect("list").is_empty());
    assert_eq!(response["response"]["credProps"]["rk"], false);

    let auth_data = b64u_decode(
        response["response"]["authenticatorData"]
            .as_str()
            .expect("authenticatorData"),
    )
    .expect("decode authData");
    assert_eq!(auth_data[32], FLAGS_UP_AT, "UP and AT only");
    assert_eq!(
        auth_data[32] & RFU_BITS,
        0,
        "no RFU bits without residentKey"
    );
}

/// `residentKey: "preferred"` is treated like `"required"`: the credential is
/// stored as discoverable and reported as such.
#[test]
fn create_with_preferred_resident_key_is_discoverable() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[json!({
            "id": "create-preferred",
            "action": "create",
            "origin": ORIGIN,
            "rp": { "id": RP, "name": "Pocket ID" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": CHALLENGE,
            "residentKey": "preferred",
        })],
    );
    let response = &responses[0];
    assert_eq!(response["ok"], true, "create failed: {response:?}");
    assert_eq!(store.list_discoverable(RP).expect("list").len(), 1);
    assert_eq!(response["response"]["credProps"]["rk"], true);
}

/// The legacy `requireResidentKey: true` boolean still asks for residency.
#[test]
fn create_with_legacy_require_resident_key_is_discoverable() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[json!({
            "id": "create-legacy",
            "action": "create",
            "origin": ORIGIN,
            "rp": { "id": RP, "name": "Pocket ID" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": CHALLENGE,
            "requireResidentKey": true,
        })],
    );
    let response = &responses[0];
    assert_eq!(response["ok"], true, "create failed: {response:?}");
    assert_eq!(store.list_discoverable(RP).expect("list").len(), 1);
    assert_eq!(response["response"]["credProps"]["rk"], true);
}

/// `residentKey: "discouraged"` wins over the legacy boolean.
#[test]
fn create_with_discouraged_resident_key_is_not_discoverable() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[json!({
            "id": "create-discouraged",
            "action": "create",
            "origin": ORIGIN,
            "rp": { "id": RP, "name": "Pocket ID" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": CHALLENGE,
            "residentKey": "discouraged",
            "requireResidentKey": true,
        })],
    );
    let response = &responses[0];
    assert_eq!(response["ok"], true, "create failed: {response:?}");
    assert!(store.list_discoverable(RP).expect("list").is_empty());
    assert_eq!(response["response"]["credProps"]["rk"], false);
}

/// An unknown `residentKey` is a malformed request, never a silent `false`.
#[test]
fn create_with_unknown_resident_key_is_invalid_request() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[json!({
            "id": "create-unknown-rk",
            "action": "create",
            "origin": ORIGIN,
            "rp": { "id": RP, "name": "Pocket ID" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": CHALLENGE,
            "residentKey": "sometimes",
        })],
    );
    let response = &responses[0];
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_REQUEST");
    assert!(
        store.list().expect("list").is_empty(),
        "a malformed request persists nothing"
    );
}

/// Resident and non-resident registrations share the very same standard
/// `authData` prefix: same flags, same counter, no RFU bits anywhere.
#[test]
fn create_reports_the_same_standard_auth_data_with_and_without_residency() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(
        &mut store,
        &[
            json!({
                "id": "create-resident",
                "action": "create",
                "origin": ORIGIN,
                "rp": { "id": RP, "name": "Pocket ID" },
                "user": { "id": "YWxpY2U", "name": "alice", "displayName": "Alice" },
                "challenge": CHALLENGE,
                "residentKey": "required",
            }),
            json!({
                "id": "create-non-resident",
                "action": "create",
                "origin": ORIGIN,
                "rp": { "id": RP, "name": "Pocket ID" },
                "user": { "id": "Ym9i", "name": "bob", "displayName": "Bob" },
                "challenge": CHALLENGE,
            }),
        ],
    );

    let resident = b64u_decode(
        responses[0]["response"]["authenticatorData"]
            .as_str()
            .expect("resident authenticatorData"),
    )
    .expect("decode resident authData");
    let plain = b64u_decode(
        responses[1]["response"]["authenticatorData"]
            .as_str()
            .expect("non-resident authenticatorData"),
    )
    .expect("decode non-resident authData");

    // rpIdHash(32) + flags(1) + signCount(4) are identical: only the credential
    // id (and therefore the attested key) differs.
    assert_eq!(
        &resident[..37],
        &plain[..37],
        "residency must not change the signed prefix"
    );
    assert_eq!(resident[32], FLAGS_UP_AT);
    assert_eq!(plain[32], FLAGS_UP_AT);
    assert_eq!(resident[32] & RFU_BITS, 0);
    assert_eq!(plain[32] & RFU_BITS, 0);
}

/// On an encrypted (v2) database a resident `create` needs the PIN; a wrong or
/// missing PIN is `INVALID_PIN` and stores nothing.
#[test]
fn create_resident_on_an_encrypted_store_requires_the_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(&path, &[], &[]);

    let create = json!({
        "id": "create-v2",
        "action": "create",
        "origin": ORIGIN,
        "rp": { "id": RP, "name": "Pocket ID" },
        "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
        "challenge": CHALLENGE,
        "residentKey": "required",
        "pin": PIN,
    });

    let responses = run(&mut store, std::slice::from_ref(&create));
    assert_eq!(responses[0]["ok"], true, "create: {:?}", responses[0]);
    assert_eq!(responses[0]["response"]["credProps"]["rk"], true);
    assert_eq!(store.list_discoverable(RP).expect("list").len(), 1);

    // The key was written encrypted: no cleartext DER column anywhere.
    let conn = rusqlite::Connection::open(&path).expect("raw open");
    let (cleartext, encrypted): (i64, i64) = conn
        .query_row(
            "SELECT SUM(private_key_der IS NOT NULL), SUM(encrypted_blob IS NOT NULL)
               FROM credentials",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("count key columns");
    assert_eq!(cleartext, 0, "registration never writes a cleartext key");
    assert_eq!(encrypted, 1, "registration writes the encrypted blob");

    let mut wrong_pin = create.clone();
    wrong_pin["id"] = json!("create-v2-wrong-pin");
    wrong_pin["pin"] = json!("000000");
    let mut no_pin = create;
    no_pin["id"] = json!("create-v2-no-pin");
    no_pin.as_object_mut().expect("object").remove("pin");

    let responses = run(&mut store, &[wrong_pin, no_pin]);
    for response in &responses {
        assert_eq!(response["ok"], false, "expected INVALID_PIN: {response:?}");
        assert_eq!(response["error"]["code"], "INVALID_PIN");
        assert!(response.get("credentialId").is_none());
    }
    assert_eq!(
        store.list_discoverable(RP).expect("list").len(),
        1,
        "failed registrations persist nothing"
    );
}

/// `cancel` is acknowledged without touching storage or the wire payload.
#[test]
fn cancel_is_a_noop_acknowledged_without_touching_storage() {
    let mut store = CredentialStore::open_in_memory().expect("store");
    store
        .insert(resident(0xaa, "alice", "Alice"))
        .expect("seed credential");

    let responses = run(
        &mut store,
        &[json!({
            "id": "cancel-1",
            "action": "cancel",
            "origin": ORIGIN,
        })],
    );
    let response = &responses[0];

    assert_eq!(response["id"], "cancel-1");
    assert_eq!(response["ok"], true, "cancel is a no-op, not an error");
    for absent in [
        "credentialId",
        "rawId",
        "type",
        "response",
        "signature",
        "authenticatorData",
        "userHandle",
        "credentials",
    ] {
        assert!(
            response.get(absent).is_none(),
            "cancel carries no `{absent}`: {response:?}"
        );
    }
    assert!(
        response["error"].is_null(),
        "cancel reports no structured error: {response:?}"
    );
    assert_eq!(
        store.list_discoverable(RP).expect("list").len(),
        1,
        "cancel must not mutate storage"
    );
}

/// Scenario 2: `discoverable` lists resident credentials newest-first.
#[test]
fn discoverable_lists_resident_credentials_newest_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(
        &path,
        &[
            resident(0xaa, "alice", "Alice"),
            resident(0xbb, "bob", "Bob"),
        ],
        &[
            (0xaa, "2026-01-01T00:00:01.000Z"),
            (0xbb, "2026-01-01T00:00:02.000Z"),
        ],
    );

    let responses = run(&mut store, &[discoverable_request(PIN)]);
    let response = &responses[0];

    assert_eq!(response["ok"], true, "discoverable failed: {response:?}");
    assert_eq!(response["totalCount"], 2);
    let credentials = response["credentials"]
        .as_array()
        .expect("credentials array");
    assert_eq!(credentials.len(), 2);
    assert_eq!(credentials[0]["userName"], "bob", "newest first");
    assert_eq!(credentials[1]["userName"], "alice");
    assert_eq!(credentials[0]["userDisplayName"], "Bob");
    assert_eq!(credentials[0]["rpId"], RP);
    assert_eq!(credentials[0]["lastUsedAt"], "2026-01-01T00:00:02.000Z");
    assert!(
        credentials[0]["credentialId"].as_str().is_some(),
        "credentialId is base64url"
    );
    assert!(
        credentials[0]["userHandle"].as_str().is_some(),
        "userHandle is base64url"
    );
    // The listing is metadata only: no key material ever travels.
    let serialized = serde_json::to_string(response).expect("serialize");
    assert!(
        !serialized.contains("private"),
        "no private material: {serialized}"
    );
    assert!(response.get("signature").is_none());
    assert!(response.get("authenticatorData").is_none());
}

/// Scenario 3: a wrong PIN yields `INVALID_PIN` and never leaks the listing.
#[test]
fn discoverable_with_a_wrong_pin_is_invalid_pin_and_lists_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    let mut store = encrypted_store(
        &path,
        &[resident(0xaa, "alice", "Alice")],
        &[(0xaa, "2026-01-01T00:00:01.000Z")],
    );

    let responses = run(&mut store, &[discoverable_request("000000")]);
    let response = &responses[0];

    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_PIN");
    assert!(
        response.get("credentials").is_none(),
        "no metadata is disclosed on a bad PIN: {response:?}"
    );
    assert!(response.get("totalCount").is_none());
}

/// Scenario 4: an RP without resident credentials returns an empty list.
#[test]
fn discoverable_without_credentials_returns_an_empty_list() {
    let mut store = CredentialStore::open_in_memory().expect("store");

    let responses = run(&mut store, &[discoverable_request(PIN)]);
    let response = &responses[0];

    assert_eq!(response["ok"], true, "discoverable failed: {response:?}");
    assert_eq!(response["credentials"], json!([]));
    assert_eq!(response["totalCount"], 0);
}
