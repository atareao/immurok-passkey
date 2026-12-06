//! Integration tests for the native host loop over a real frame stream.

use std::io::Cursor;
use std::path::PathBuf;

use immurok_passkey::Config;
use immurok_passkey::crypto::{MasterKey, UnlockProvider};
use immurok_passkey::ipc::{Verification, read_frame, write_frame};
use immurok_passkey::run_host_with;
use immurok_passkey::run_host_with_deps;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};
use immurok_passkey::webauthn::flow::Verifier;

fn config() -> Config {
    Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        vec!["auth.example".to_owned()],
        true,
        Vec::new(),
    )
    .expect("valid config")
}

fn run(config: &Config, caller: Option<&str>, frames: &[&[u8]]) -> Vec<serde_json::Value> {
    let mut input = Vec::new();
    for frame in frames {
        write_frame(&mut input, frame).expect("frame input");
    }

    let mut output = Vec::new();
    run_host_with(config, caller, Cursor::new(input), &mut output).expect("host loop");

    let mut cursor = Cursor::new(output);
    let mut responses = Vec::new();
    while let Some(frame) = read_frame(&mut cursor).expect("read response frame") {
        responses.push(serde_json::from_slice(&frame).expect("response is JSON"));
    }
    responses
}

fn valid_get() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": "req-get",
        "action": "get",
        "origin": "https://auth.example",
        "rpId": "auth.example",
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": []
    }))
    .expect("json")
}

#[test]
fn unknown_action_returns_unsupported_action_with_id() {
    let responses = run(&config(), None, &[br#"{"id":"abc","action":"deleteAll"}"#]);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["id"], "abc");
    assert_eq!(responses[0]["ok"], false);
    assert_eq!(responses[0]["error"]["code"], "UNSUPPORTED_ACTION");
}

#[test]
fn malformed_json_returns_invalid_request_with_null_id() {
    let responses = run(&config(), None, &[b"this is not json"]);
    assert_eq!(responses.len(), 1);
    assert!(responses[0]["id"].is_null());
    assert_eq!(responses[0]["error"]["code"], "INVALID_REQUEST");
}

#[test]
fn valid_request_without_a_database_reports_storage_error() {
    let payload = valid_get();
    let responses = run(&config(), None, &[&payload]);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["id"], "req-get");
    assert_eq!(responses[0]["ok"], false);
    assert_eq!(responses[0]["error"]["code"], "STORAGE_ERROR");
}

#[test]
fn eof_without_frames_produces_no_output() {
    let responses = run(&config(), None, &[]);
    assert!(responses.is_empty());
}

#[test]
fn loop_answers_every_frame_until_eof() {
    let payload = valid_get();
    let responses = run(&config(), None, &[&payload, &payload, &payload]);
    assert_eq!(responses.len(), 3);
    assert!(responses.iter().all(|response| response["id"] == "req-get"));
}

#[test]
fn extension_origin_mismatch_wins_over_a_valid_request() {
    let restricted = Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        vec!["auth.example".to_owned()],
        true,
        vec!["chrome-extension://good".to_owned()],
    )
    .expect("valid config");

    let payload = valid_get();
    let denied = run(&restricted, Some("chrome-extension://bad/"), &[&payload]);
    assert_eq!(denied[0]["error"]["code"], "ORIGIN_NOT_ALLOWED");

    let allowed = run(&restricted, Some("chrome-extension://good/"), &[&payload]);
    assert_eq!(allowed[0]["error"]["code"], "STORAGE_ERROR");
}

#[test]
fn truncated_frame_is_reported_and_host_exits_cleanly() {
    let mut input = 10_u32.to_ne_bytes().to_vec();
    input.extend_from_slice(b"abc");

    let mut output = Vec::new();
    run_host_with(&config(), None, Cursor::new(input), &mut output).expect("clean exit");

    let mut cursor = Cursor::new(output);
    let frame = read_frame(&mut cursor)
        .expect("read")
        .expect("one error frame");
    let response: serde_json::Value = serde_json::from_slice(&frame).expect("json");
    assert!(response["id"].is_null());
    assert_eq!(response["error"]["code"], "INVALID_REQUEST");
}

#[test]
fn empty_frame_is_rejected_and_the_loop_continues() {
    let payload = valid_get();
    let mut input = Vec::new();
    input.extend_from_slice(&0_u32.to_ne_bytes());
    write_frame(&mut input, &payload).expect("frame input");

    let mut output = Vec::new();
    run_host_with(&config(), None, Cursor::new(input), &mut output).expect("host loop");

    let mut cursor = Cursor::new(output);
    let first = read_frame(&mut cursor).expect("read").expect("first frame");
    let first: serde_json::Value = serde_json::from_slice(&first).expect("json");
    assert!(first["id"].is_null());
    assert_eq!(first["error"]["code"], "INVALID_REQUEST");

    let second = read_frame(&mut cursor)
        .expect("read")
        .expect("second frame");
    let second: serde_json::Value = serde_json::from_slice(&second).expect("json");
    assert_eq!(second["id"], "req-get");
    assert_eq!(second["error"]["code"], "STORAGE_ERROR");
}

/// Scenario 8: `cancel` is acknowledged even when no database is available, so
/// an aborted ceremony never surfaces a storage error to the page.
#[test]
fn cancel_is_acknowledged_without_a_database() {
    let responses = run(&config(), None, &[br#"{"id":"cx","action":"cancel"}"#]);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["id"], "cx");
    assert_eq!(responses[0]["ok"], true, "cancel never needs storage");
    assert!(responses[0]["error"].is_null());
    assert!(responses[0].get("signature").is_none());
    assert!(responses[0].get("credentialId").is_none());
}

const REKEY_PIN: &str = "viejo";
const REKEY_BYTE: u8 = 0x42;

/// Re-keys the store from inside user verification, i.e. after `create`
/// resolved its session but before it writes the credential.
struct RekeyingVerifier {
    path: PathBuf,
}

impl Verifier for RekeyingVerifier {
    fn verify(&self) -> Verification {
        let mut rival = CredentialStore::open_encrypted(&self.path, REKEY_PIN).expect("rival open");
        rival
            .rekey(&MasterKey::new([REKEY_BYTE; 32]), UnlockProvider::Keyring)
            .expect("rival rekey");
        Verification::Verified
    }
}

fn rekeying_config() -> Config {
    Config::from_parts(
        "/run/immurok/pam.sock",
        40,
        vec!["auth.example".to_owned()],
        true,
        Vec::new(),
    )
    .expect("valid config")
}

fn create_request() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": "req-create",
        "action": "create",
        "origin": "https://auth.example",
        "rp": { "id": "auth.example", "name": "Example" },
        "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
        "challenge": "Y2hhbGxlbmdl",
        "excludeCredentials": [],
        "pin": REKEY_PIN
    }))
    .expect("json")
}

/// `resolve_session` -> `rekey` -> `create`/INSERT: the epoch guard makes the
/// write fail, and the wire answer names the conflict as a storage error.
#[test]
fn create_after_a_concurrent_rekey_is_a_storage_error_naming_the_conflict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    {
        let store = CredentialStore::open(&path).expect("open v1");
        store
            .insert(NewCredential {
                credential_id: vec![0xaa; 32],
                rp_id: "auth.example".to_owned(),
                rp_name: "Example".to_owned(),
                user_id: b"alice".to_vec(),
                user_name: "alice".to_owned(),
                private_key_der: vec![0x30, 0x82, 0x01, 0x20, 0xde, 0xad, 0xbe, 0x01],
                discoverable: false,
                user_display_name: String::new(),
            })
            .expect("seed credential");
    }
    {
        let mut store = CredentialStore::open(&path).expect("reopen v1");
        store.migrate_to_encrypted(REKEY_PIN).expect("migrate");
    }
    let mut store = CredentialStore::open_encrypted(&path, REKEY_PIN).expect("open encrypted");

    let payload = create_request();
    let mut input = Vec::new();
    write_frame(&mut input, &payload).expect("frame input");
    let mut output = Vec::new();
    run_host_with_deps(
        &rekeying_config(),
        None,
        Some(&mut store),
        &RekeyingVerifier { path },
        Cursor::new(input),
        &mut output,
    )
    .expect("host loop");

    let mut cursor = Cursor::new(output);
    let frame = read_frame(&mut cursor)
        .expect("read response")
        .expect("one response frame");
    let response: serde_json::Value = serde_json::from_slice(&frame).expect("response JSON");
    assert_eq!(response["id"], "req-create");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "STORAGE_ERROR");
    let message = response["error"]["message"]
        .as_str()
        .expect("error message is a string");
    assert!(
        message.starts_with("rekey conflict"),
        "the wire message names the conflict: {message:?}"
    );
}
