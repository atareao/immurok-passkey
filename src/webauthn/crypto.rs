//! P-256 / ES256 primitives, COSE key encoding and PKCS#8 persistence helpers.
//!
//! The COSE key is encoded by hand (map of five entries) so the byte layout is
//! deterministic and covered by tests; `ciborium` is only used for the CBOR
//! envelope in [`super::attestation`].

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::error::Error;

/// Length of a generated `credential_id` in bytes.
pub const CREDENTIAL_ID_LEN: usize = 32;
/// COSE algorithm identifier for ES256.
pub const COSE_ALG_ES256: i64 = -7;
/// COSE curve identifier for NIST P-256.
pub const COSE_CRV_P256: i64 = 1;

/// Generates a random 32-byte credential identifier.
#[must_use]
pub fn generate_credential_id() -> [u8; CREDENTIAL_ID_LEN] {
    let mut id = [0_u8; CREDENTIAL_ID_LEN];
    OsRng.fill_bytes(&mut id);
    id
}

/// A freshly generated or reloaded P-256 signing key.
///
/// Deliberately not `Clone`: copying key material around is never needed (the
/// flow generates or reloads a key per request) and duplicating secrets in
/// memory should be an explicit decision.
pub struct CredentialKeypair {
    signing: SigningKey,
}

impl std::fmt::Debug for CredentialKeypair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialKeypair")
            .finish_non_exhaustive()
    }
}

impl CredentialKeypair {
    /// Generates a new random P-256 key pair.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::random(&mut OsRng),
        }
    }

    /// Reconstructs a key pair from PKCS#8 DER.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] when the DER is not a valid PKCS#8 P-256
    /// private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        SigningKey::from_pkcs8_der(der)
            .map(|signing| Self { signing })
            .map_err(|err| Error::CryptoError(format!("invalid PKCS#8 private key: {err}")))
    }

    /// Serializes the private key as PKCS#8 DER.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if PKCS#8 encoding fails.
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, Error> {
        self.signing
            .to_pkcs8_der()
            .map(|document| document.as_bytes().to_vec())
            .map_err(|err| Error::CryptoError(format!("PKCS#8 encoding failed: {err}")))
    }

    /// Public verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        self.signing.verifying_key()
    }

    /// Uncompressed public point coordinates `(x, y)`, 32 bytes each.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if the encoded point lacks coordinates.
    pub fn public_key_point(&self) -> Result<([u8; 32], [u8; 32]), Error> {
        let point = self.signing.verifying_key().to_encoded_point(false);
        let x = point
            .x()
            .ok_or_else(|| Error::CryptoError("P-256 point has no x coordinate".to_owned()))?;
        let y = point
            .y()
            .ok_or_else(|| Error::CryptoError("P-256 point has no y coordinate".to_owned()))?;
        let mut x_bytes = [0_u8; 32];
        let mut y_bytes = [0_u8; 32];
        x_bytes.copy_from_slice(x);
        y_bytes.copy_from_slice(y);
        Ok((x_bytes, y_bytes))
    }

    /// SPKI DER encoding of the public key, returned to the extension so
    /// `getPublicKey()` works.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if SPKI encoding fails.
    pub fn to_public_key_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.signing
            .verifying_key()
            .to_public_key_der()
            .map(|document| document.as_bytes().to_vec())
            .map_err(|err| Error::CryptoError(format!("SPKI encoding failed: {err}")))
    }

    /// CBOR `COSE_Key` for this public key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if the public point cannot be read.
    pub fn cose_key(&self) -> Result<Vec<u8>, Error> {
        let (x, y) = self.public_key_point()?;
        Ok(cose_key(&x, &y))
    }

    /// Signs `message` with ECDSA P-256/SHA-256 and returns an ASN.1 DER
    /// signature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if DER serialization fails.
    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature: Signature = self.signing.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

/// Encodes a canonical CBOR `COSE_Key` (EC2, ES256, P-256).
///
/// Layout (canonical map, five pairs):
/// `0xA5 01 02 03 26 20 01 21 58 20 <x> 22 58 20 <y>`.
#[must_use]
pub fn cose_key(public_x: &[u8; 32], public_y: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(77);
    out.push(0xa5); // map(5)
    out.extend_from_slice(&[0x01, 0x02]); // 1 (kty) -> 2 (EC2)
    out.extend_from_slice(&[0x03, 0x26]); // 3 (alg) -> -7 (ES256)
    out.extend_from_slice(&[0x20, 0x01]); // -1 (crv) -> 1 (P-256)
    out.extend_from_slice(&[0x21, 0x58, 0x20]); // -2 (x) -> bstr(32)
    out.extend_from_slice(public_x);
    out.extend_from_slice(&[0x22, 0x58, 0x20]); // -3 (y) -> bstr(32)
    out.extend_from_slice(public_y);
    out
}

/// Verifies a DER signature over `message`.
///
/// # Errors
///
/// Returns [`Error::CryptoError`] when parsing or verification fails.
pub fn verify_der(key: &VerifyingKey, message: &[u8], signature_der: &[u8]) -> Result<(), Error> {
    let signature = Signature::from_der(signature_der)
        .map_err(|err| Error::CryptoError(format!("invalid DER signature: {err}")))?;
    key.verify(message, &signature)
        .map_err(|_| Error::CryptoError("signature verification failed".to_owned()))
}

/// SHA-256 digest helper.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;

    fn integer(value: &Value) -> i128 {
        match value {
            Value::Integer(number) => i128::from(*number),
            other => panic!("expected integer, got {other:?}"),
        }
    }

    fn entry(entries: &[(Value, Value)], key: i128) -> &Value {
        entries
            .iter()
            .find_map(|(candidate, value)| (integer(candidate) == key).then_some(value))
            .unwrap_or_else(|| panic!("missing COSE key {key}"))
    }

    #[test]
    fn generated_credential_id_is_32_bytes_and_unique() {
        let first = generate_credential_id();
        let second = generate_credential_id();
        assert_eq!(first.len(), CREDENTIAL_ID_LEN);
        assert_eq!(second.len(), CREDENTIAL_ID_LEN);
        assert_ne!(first, second);
    }

    #[test]
    fn cose_key_decodes_with_expected_entries() {
        let keypair = CredentialKeypair::generate();
        let (x, y) = keypair.public_key_point().expect("point");
        assert_eq!(x.len(), 32);
        assert_eq!(y.len(), 32);

        let encoded = keypair.cose_key().expect("cose");
        let value: Value = ciborium::from_reader(encoded.as_slice()).expect("decode cbor");
        let Value::Map(entries) = value else {
            panic!("expected CBOR map");
        };
        assert_eq!(entries.len(), 5);
        assert_eq!(integer(entry(&entries, 1)), 2, "kty = EC2");
        assert_eq!(integer(entry(&entries, 3)), i128::from(COSE_ALG_ES256));
        assert_eq!(integer(entry(&entries, -1)), i128::from(COSE_CRV_P256));
        assert_eq!(entry(&entries, -2), &Value::Bytes(x.to_vec()));
        assert_eq!(entry(&entries, -3), &Value::Bytes(y.to_vec()));
    }

    #[test]
    fn cose_encoding_is_canonical() {
        let encoded = cose_key(&[0_u8; 32], &[1_u8; 32]);
        assert_eq!(encoded[0], 0xa5);
        assert_eq!(&encoded[1..6], &[0x01, 0x02, 0x03, 0x26, 0x20]);
        assert_eq!(encoded.len(), 77);
    }

    #[test]
    fn pkcs8_roundtrip_preserves_the_public_key() {
        let original = CredentialKeypair::generate();
        let der = original.to_pkcs8_der().expect("export");
        let restored = CredentialKeypair::from_pkcs8_der(&der).expect("import");
        assert_eq!(
            original.public_key_point().expect("original"),
            restored.public_key_point().expect("restored")
        );
    }

    #[test]
    fn invalid_pkcs8_is_a_crypto_error() {
        let err = CredentialKeypair::from_pkcs8_der(&[0_u8; 8]).expect_err("must fail");
        assert!(matches!(err, Error::CryptoError(_)));
    }

    #[test]
    fn signature_is_der_and_verifies() {
        let keypair = CredentialKeypair::generate();
        let message = b"authData || clientDataHash";
        let signature = keypair.sign_der(message).expect("sign");
        assert_eq!(signature[0], 0x30, "DER SEQUENCE tag");
        assert_ne!(signature.len(), 64, "DER is not a raw r||s pair");

        verify_der(keypair.verifying_key(), message, &signature).expect("verify");
    }

    #[test]
    fn tampered_message_fails_verification() {
        let keypair = CredentialKeypair::generate();
        let signature = keypair.sign_der(b"original").expect("sign");
        let err = verify_der(keypair.verifying_key(), b"tampered", &signature)
            .expect_err("must not verify");
        assert!(matches!(err, Error::CryptoError(_)));
    }

    #[test]
    fn spki_public_key_is_der_sequence() {
        let keypair = CredentialKeypair::generate();
        let spki = keypair.to_public_key_spki_der().expect("spki");
        assert_eq!(spki[0], 0x30, "DER SEQUENCE tag");
        assert!(spki.len() > 64);
    }

    #[test]
    fn sha256_matches_known_vector() {
        let digest = sha256(b"abc");
        assert_eq!(
            hex::encode(digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
