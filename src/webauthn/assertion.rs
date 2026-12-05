//! Authentication artifacts: the 37-byte `authData`, the `get` client data and
//! the signed payload.

use crate::error::Error;
use crate::webauthn::crypto::sha256;

/// User Present flag.
pub const FLAG_UP: u8 = 0x01;
/// User Verified flag.
pub const FLAG_UV: u8 = 0x04;
/// Assertion flags: UP + UV.
pub const ASSERTION_FLAGS: u8 = FLAG_UP | FLAG_UV;

/// Exact length of the assertion `authData`.
pub const AUTH_DATA_LEN: usize = 32 + 1 + 4;

/// Builds the 37-byte assertion `authData`:
/// `SHA-256(rpId) | flags(0x05) | signCount(4 BE)`.
#[must_use]
pub fn build_auth_data(rp_id: &str, sign_count: u32) -> [u8; AUTH_DATA_LEN] {
    let mut auth_data = [0_u8; AUTH_DATA_LEN];
    auth_data[..32].copy_from_slice(&sha256(rp_id.as_bytes()));
    auth_data[32] = ASSERTION_FLAGS;
    auth_data[33..].copy_from_slice(&sign_count.to_be_bytes());
    auth_data
}

/// Builds the authentication `clientDataJSON`.
///
/// Key order is fixed: `type`, `challenge`, `origin`, `crossOrigin`.
///
/// # Errors
///
/// Returns [`Error::HostInternal`] if JSON string escaping fails.
pub fn build_client_data_json(challenge: &str, origin: &str) -> Result<String, Error> {
    let challenge = serde_json::to_string(challenge)
        .map_err(|err| Error::HostInternal(format!("challenge escaping failed: {err}")))?;
    let origin = serde_json::to_string(origin)
        .map_err(|err| Error::HostInternal(format!("origin escaping failed: {err}")))?;
    Ok(format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":{challenge},\"origin\":{origin},\"crossOrigin\":false}}"
    ))
}

/// Signature payload: `authData || SHA-256(clientDataJSON)`.
#[must_use]
pub fn signing_payload(auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let digest = sha256(client_data_json);
    let mut payload = Vec::with_capacity(auth_data.len() + digest.len());
    payload.extend_from_slice(auth_data);
    payload.extend_from_slice(&digest);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn::crypto::{CredentialKeypair, verify_der};

    const RP_ID: &str = "auth.example";

    #[test]
    fn auth_data_is_exactly_37_bytes_with_expected_layout() {
        let auth_data = build_auth_data(RP_ID, 7);
        assert_eq!(auth_data.len(), AUTH_DATA_LEN);
        assert_eq!(&auth_data[..32], &sha256(RP_ID.as_bytes()));
        assert_eq!(auth_data[32], 0x05);
        assert_eq!(&auth_data[33..], &[0x00, 0x00, 0x00, 0x07]);
    }

    #[test]
    fn sign_count_is_big_endian() {
        let auth_data = build_auth_data(RP_ID, 0x0504_0302);
        assert_eq!(&auth_data[33..], &[0x05, 0x04, 0x03, 0x02]);
    }

    #[test]
    fn client_data_json_is_byte_exact() {
        let json =
            build_client_data_json("Y2hhbGxlbmdl", "https://auth.example").expect("clientDataJSON");
        assert_eq!(
            json,
            r#"{"type":"webauthn.get","challenge":"Y2hhbGxlbmdl","origin":"https://auth.example","crossOrigin":false}"#
        );
    }

    #[test]
    fn signing_payload_is_auth_data_plus_client_data_hash() {
        let auth_data = build_auth_data(RP_ID, 3);
        let client_data =
            build_client_data_json("Y2hhbGxlbmdl", "https://auth.example").expect("clientDataJSON");
        let payload = signing_payload(&auth_data, client_data.as_bytes());
        assert_eq!(payload.len(), AUTH_DATA_LEN + 32);
        assert_eq!(&payload[..AUTH_DATA_LEN], &auth_data);
        assert_eq!(&payload[AUTH_DATA_LEN..], &sha256(client_data.as_bytes()));
    }

    #[test]
    fn payload_signature_verifies_and_rejects_tampering() {
        let keypair = CredentialKeypair::generate();
        let auth_data = build_auth_data(RP_ID, 1);
        let client_data =
            build_client_data_json("Y2hhbGxlbmdl", "https://auth.example").expect("clientDataJSON");
        let payload = signing_payload(&auth_data, client_data.as_bytes());

        let signature = keypair.sign_der(&payload).expect("sign");
        verify_der(keypair.verifying_key(), &payload, &signature).expect("verify");

        let mut tampered = payload.clone();
        tampered[0] ^= 0xff;
        assert!(verify_der(keypair.verifying_key(), &tampered, &signature).is_err());
    }

    #[test]
    fn altering_the_challenge_breaks_verification() {
        let keypair = CredentialKeypair::generate();
        let auth_data = build_auth_data(RP_ID, 1);
        let client_data =
            build_client_data_json("Y2hhbGxlbmdl", "https://auth.example").expect("clientDataJSON");
        let signature = keypair
            .sign_der(&signing_payload(&auth_data, client_data.as_bytes()))
            .expect("sign");

        let altered = client_data.replace("Y2hhbGxlbmdl", "Y2hhbGxlbmdlX");
        let payload = signing_payload(&auth_data, altered.as_bytes());
        assert!(verify_der(keypair.verifying_key(), &payload, &signature).is_err());
    }
}
