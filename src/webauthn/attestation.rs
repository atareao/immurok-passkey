//! Registration artifacts: authenticated `authData`, `attestationObject` and
//! `clientDataJSON` for `webauthn.create`.

use ciborium::Value;

use crate::error::Error;
use crate::webauthn::crypto::sha256;

/// User Present flag.
pub const FLAG_UP: u8 = 0x01;
/// User Verified flag.
pub const FLAG_UV: u8 = 0x04;
/// Attested credential data included flag.
pub const FLAG_AT: u8 = 0x40;
/// Bits reserved for future use (`RFU1` = `0x02`, plus the WebAuthn-undefined
/// `0x20`). Signed authenticator data must never set them.
///
/// Residency is **not** a `WebAuthn` flag: it lives in storage and is reported
/// to the client through `credProps.rk` in the registration response. There is
/// deliberately no `RK` constant here.
pub const FLAG_RFU_MASK: u8 = 0x02 | 0x20;

/// AAGUID length in bytes (all zero for `fmt = none`).
pub const AAGUID_LEN: usize = 16;
/// Sign counter stored when a credential is registered.
pub const REGISTER_SIGN_COUNT: u32 = 1;

/// Builds the attested `authData`.
///
/// Layout: `rpIdHash(32) | flags(1) | signCount(4 BE) | AAGUID(16) |
/// credentialIdLength(2 BE) | credentialId | COSE_Key`.
///
/// The flags always include UP and AT; UV is only set when `user_verified` is
/// true, so the authenticator data reflects whether a fresh biometric check
/// actually happened. Resident and non-resident credentials produce the exact
/// same shape: residency is never encoded in the signed bytes and no RFU bit is
/// set (see [`FLAG_RFU_MASK`]).
///
/// # Errors
///
/// Returns [`Error::CryptoError`] if the credential id does not fit in the
/// 16-bit length field.
pub fn build_auth_data(
    rp_id: &str,
    credential_id: &[u8],
    cose_key: &[u8],
    sign_count: u32,
    user_verified: bool,
) -> Result<Vec<u8>, Error> {
    let credential_len = u16::try_from(credential_id.len())
        .map_err(|_| Error::CryptoError("credential id is too long".to_owned()))?;

    let flags = FLAG_UP | FLAG_AT | if user_verified { FLAG_UV } else { 0 };

    let mut auth_data =
        Vec::with_capacity(32 + 1 + 4 + AAGUID_LEN + 2 + credential_id.len() + cose_key.len());
    auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0_u8; AAGUID_LEN]);
    auth_data.extend_from_slice(&credential_len.to_be_bytes());
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(cose_key);
    Ok(auth_data)
}

/// Builds the CBOR `attestationObject` for `fmt = "none"`.
///
/// # Errors
///
/// Returns [`Error::CryptoError`] if CBOR serialization fails.
pub fn build_attestation_object(auth_data: &[u8]) -> Result<Vec<u8>, Error> {
    let object = Value::Map(vec![
        (
            Value::Text("fmt".to_owned()),
            Value::Text("none".to_owned()),
        ),
        (Value::Text("attStmt".to_owned()), Value::Map(Vec::new())),
        (
            Value::Text("authData".to_owned()),
            Value::Bytes(auth_data.to_vec()),
        ),
    ]);

    let mut out = Vec::new();
    ciborium::into_writer(&object, &mut out)
        .map_err(|err| Error::CryptoError(format!("attestationObject encoding failed: {err}")))?;
    Ok(out)
}

/// Builds the registration `clientDataJSON`.
///
/// The challenge string is echoed verbatim (JSON-escaped only) and the key order
/// is fixed: `type`, `challenge`, `origin`, `crossOrigin`.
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
        "{{\"type\":\"webauthn.create\",\"challenge\":{challenge},\"origin\":{origin},\"crossOrigin\":false}}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RP_ID: &str = "auth.example";
    const CREDENTIAL_ID: [u8; 32] = [0x11; 32];

    fn tiny_cose() -> Vec<u8> {
        vec![0xa0]
    }

    #[test]
    fn auth_data_has_exact_offsets_and_flags() {
        let cose = tiny_cose();
        let auth_data = build_auth_data(RP_ID, &CREDENTIAL_ID, &cose, REGISTER_SIGN_COUNT, true)
            .expect("authData");

        assert_eq!(&auth_data[0..32], &sha256(RP_ID.as_bytes()));
        assert_eq!(auth_data[32], 0x45);
        assert_eq!(&auth_data[33..37], &[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(&auth_data[37..53], &[0_u8; 16], "AAGUID is zeroed");
        assert_eq!(&auth_data[53..55], &[0x00, 0x20], "credential id length");
        assert_eq!(&auth_data[55..87], &CREDENTIAL_ID);
        assert_eq!(&auth_data[87..], cose.as_slice());
        assert_eq!(auth_data.len(), 87 + cose.len());
    }

    #[test]
    fn auth_data_flags_are_up_uv_at() {
        let auth_data =
            build_auth_data(RP_ID, &CREDENTIAL_ID, &tiny_cose(), 1, true).expect("authData");
        assert_eq!(auth_data[32], FLAG_UP | FLAG_UV | FLAG_AT);
        assert_eq!(auth_data[32], 0x45);
    }

    #[test]
    fn auth_data_without_uv_sets_only_up_and_at() {
        let auth_data =
            build_auth_data(RP_ID, &CREDENTIAL_ID, &tiny_cose(), 1, false).expect("authData");
        assert_eq!(auth_data[32], FLAG_UP | FLAG_AT);
        assert_eq!(auth_data[32], 0x41);
    }

    #[test]
    fn auth_data_never_sets_reserved_bits() {
        for user_verified in [false, true] {
            let auth_data = build_auth_data(RP_ID, &CREDENTIAL_ID, &tiny_cose(), 1, user_verified)
                .expect("authData");
            assert_eq!(
                auth_data[32] & FLAG_RFU_MASK,
                0,
                "user_verified={user_verified}: no RFU bits in the signed authData"
            );
        }
    }

    #[test]
    fn auth_data_sign_count_is_big_endian() {
        let auth_data = build_auth_data(RP_ID, &CREDENTIAL_ID, &tiny_cose(), 0x0102_0304, true)
            .expect("authData");
        assert_eq!(&auth_data[33..37], &[0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn attestation_object_decodes_as_none_attestation() {
        let auth_data =
            build_auth_data(RP_ID, &CREDENTIAL_ID, &tiny_cose(), 1, true).expect("authData");
        let encoded = build_attestation_object(&auth_data).expect("attestationObject");

        let value: Value = ciborium::from_reader(encoded.as_slice()).expect("decode CBOR");
        let Value::Map(entries) = value else {
            panic!("expected CBOR map");
        };
        let get = |key: &str| {
            entries
                .iter()
                .find_map(|(candidate, value)| {
                    matches!(candidate, Value::Text(text) if text == key).then_some(value)
                })
                .unwrap_or_else(|| panic!("missing key {key}"))
        };
        assert_eq!(get("fmt"), &Value::Text("none".to_owned()));
        assert_eq!(get("attStmt"), &Value::Map(Vec::new()));
        assert_eq!(get("authData"), &Value::Bytes(auth_data));
    }

    #[test]
    fn client_data_json_is_byte_exact_and_echoes_challenge() {
        let challenge = "dGVzdC1jaGFsbGVuZ2U";
        let origin = "https://auth.example";
        let json = build_client_data_json(challenge, origin).expect("clientDataJSON");
        assert_eq!(
            json,
            r#"{"type":"webauthn.create","challenge":"dGVzdC1jaGFsbGVuZ2U","origin":"https://auth.example","crossOrigin":false}"#
        );
        assert_eq!(
            json,
            format!(
                "{{\"type\":\"webauthn.create\",\"challenge\":\"{challenge}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}"
            )
        );
        assert!(!json.contains(": "), "no spaces after separators");
    }

    #[test]
    fn client_data_json_rejects_oversized_credential_id() {
        let too_long = vec![0_u8; usize::from(u16::MAX) + 1];
        let err = build_auth_data(RP_ID, &too_long, &tiny_cose(), 1, true).expect_err("too long");
        assert!(matches!(err, Error::CryptoError(_)));
    }
}
