//! End-to-end construction of registration and authentication artifacts using
//! only the crate's public API.

use ciborium::Value;
use immurok_passkey::webauthn::assertion;
use immurok_passkey::webauthn::attestation;
use immurok_passkey::webauthn::crypto::{
    CredentialKeypair, generate_credential_id, sha256, verify_der,
};

const RP_ID: &str = "auth.example";
const ORIGIN: &str = "https://auth.example";
const CHALLENGE: &str = "ZHVtbXktY2hhbGxlbmdl";

#[test]
fn registration_artifacts_are_self_consistent() {
    let keypair = CredentialKeypair::generate();
    let credential_id = generate_credential_id();
    let cose = keypair.cose_key().expect("cose");

    let auth_data = attestation::build_auth_data(RP_ID, &credential_id, &cose, 1, true)
        .expect("attested authData");
    assert_eq!(&auth_data[..32], &sha256(RP_ID.as_bytes()));
    assert_eq!(auth_data[32], 0x45);

    let attestation_object = attestation::build_attestation_object(&auth_data).expect("object");
    let decoded: Value = ciborium::from_reader(attestation_object.as_slice()).expect("decode");
    let Value::Map(entries) = decoded else {
        panic!("attestationObject must be a map");
    };
    let field = |name: &str| {
        entries
            .iter()
            .find_map(|(key, value)| {
                matches!(key, Value::Text(text) if text == name).then_some(value)
            })
            .unwrap_or_else(|| panic!("missing field {name}"))
    };
    assert_eq!(field("fmt"), &Value::Text("none".to_owned()));
    assert_eq!(field("authData"), &Value::Bytes(auth_data));

    let client_data = attestation::build_client_data_json(CHALLENGE, ORIGIN).expect("clientData");
    assert!(client_data.contains(&format!("\"challenge\":\"{CHALLENGE}\"")));
    assert!(client_data.ends_with("\"crossOrigin\":false}"));
}

#[test]
fn assertion_signature_verifies_with_the_registered_public_key() {
    let keypair = CredentialKeypair::generate();
    let spki = keypair.to_public_key_spki_der().expect("spki");
    assert_eq!(spki[0], 0x30);

    let auth_data = assertion::build_auth_data(RP_ID, 2);
    assert_eq!(auth_data.len(), 37);
    assert_eq!(auth_data[32], 0x05);

    let client_data = assertion::build_client_data_json(CHALLENGE, ORIGIN).expect("clientData");
    let payload = assertion::signing_payload(&auth_data, client_data.as_bytes());
    let signature = keypair.sign_der(&payload).expect("sign");

    verify_der(keypair.verifying_key(), &payload, &signature).expect("verify");
}

#[test]
fn pkcs8_roundtrip_keeps_signatures_valid() {
    let original = CredentialKeypair::generate();
    let stored = original.to_pkcs8_der().expect("export");

    let reloaded = CredentialKeypair::from_pkcs8_der(&stored).expect("import");
    let auth_data = assertion::build_auth_data(RP_ID, 3);
    let client_data = assertion::build_client_data_json(CHALLENGE, ORIGIN).expect("clientData");
    let payload = assertion::signing_payload(&auth_data, client_data.as_bytes());
    let signature = reloaded.sign_der(&payload).expect("sign");

    verify_der(original.verifying_key(), &payload, &signature)
        .expect("signature from reloaded key verifies");
}

#[test]
fn credential_ids_are_32_bytes_and_distinct() {
    let first = generate_credential_id();
    let second = generate_credential_id();
    assert_eq!(first.len(), 32);
    assert_eq!(second.len(), 32);
    assert_ne!(first, second);
}
