//! Integration tests for the at-rest crypto module (change
//! `fase2-cifrado-residente`, milestone M1).
//!
//! Scenarios 1-5 and 7 of `openspec/changes/fase2-cifrado-residente/specs/crypto/spec.md`
//! are exercised through the public crate API. Scenario 6 (TPM) is out of
//! scope for M1.

use immurok_passkey::Error;
use immurok_passkey::crypto::{
    AgeEncryptor, Argon2Params, EncryptedBlob, MAX_PLAINTEXT_LEN, MasterKey, RotationSet,
    generate_salt,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

const SALT: [u8; 16] = [0x42; 16];
const CANARY: &[u8] = b"immurok-canary!\x00";

fn fast_params() -> Argon2Params {
    // Much cheaper than the production defaults so the suite stays quick.
    Argon2Params {
        memory_kib: 8 * 1024,
        iterations: 2,
        parallelism: 1,
        hash_len: 32,
        salt_len: 16,
    }
}

fn encryptor_for(pin: &str, params: &Argon2Params) -> AgeEncryptor {
    let master = AgeEncryptor::derive_master_key(pin, &SALT, params).expect("derive master key");
    AgeEncryptor::from_master_key_with_salt(master, SALT).expect("build encryptor")
}

/// A 500-byte payload that stands in for a serialized `StoredCredential`.
fn credential_payload(seed: u8) -> Vec<u8> {
    (0..500u32).map(|i| (i as u8).wrapping_add(seed)).collect()
}

fn is_armor_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

const BEGIN_MARKER: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const END_MARKER: &[u8] = b"-----END AGE ENCRYPTED FILE-----";

/// Flips exactly one bit of a base64 character in the armored body, keeping
/// the armor itself structurally valid.
fn flip_one_ciphertext_bit(ciphertext: &mut [u8]) {
    let start = ciphertext
        .windows(BEGIN_MARKER.len())
        .position(|window| window == BEGIN_MARKER)
        .expect("armored header")
        + BEGIN_MARKER.len();

    for mask in [0b1u8, 0b10, 0b100, 0b1000, 0b1_0000, 0b10_0000] {
        for byte in &mut ciphertext[start..] {
            let flipped = *byte ^ mask;
            if is_armor_base64(flipped) {
                *byte = flipped;
                return;
            }
        }
    }

    panic!("no flippable base64 character in the armored payload");
}

/// Corrupts one base64 character of the payload body (just before the END
/// marker), never the armor header or footer.
fn corrupt_armored_body_byte(ciphertext: &mut [u8]) {
    let end = ciphertext
        .windows(END_MARKER.len())
        .position(|window| window == END_MARKER)
        .expect("armored footer");

    for mask in [0b1u8, 0b10, 0b100, 0b1000, 0b1_0000, 0b10_0000] {
        for byte in ciphertext[..end].iter_mut().rev() {
            let flipped = *byte ^ mask;
            if is_armor_base64(flipped) {
                *byte = flipped;
                return;
            }
        }
    }

    panic!("no flippable base64 character in the armored payload");
}

// Scenario 1: derivación determinista Argon2id.
#[test]
fn scenario_1_argon2id_derivation_is_deterministic() {
    let params = Argon2Params::default();
    assert_eq!(params.memory_kib, 65_536);
    assert_eq!(params.iterations, 3);
    assert_eq!(params.parallelism, 4);
    assert_eq!(params.hash_len, 32);
    assert_eq!(params.salt_len, 16);

    let first =
        AgeEncryptor::derive_master_key("123456", &SALT, &params).expect("first derivation");
    let second =
        AgeEncryptor::derive_master_key("123456", &SALT, &params).expect("second derivation");

    assert_eq!(
        first.as_bytes(),
        second.as_bytes(),
        "derivation must be deterministic"
    );
    assert_ne!(first.as_bytes(), &[0u8; 32]);

    // The derived bytes are a valid age X25519 identity.
    let encryptor = AgeEncryptor::from_master_key_with_salt(first, SALT)
        .expect("master key is a valid age identity");
    assert!(encryptor.public_key().starts_with("age1"));

    // A different PIN derives a different key.
    let other = AgeEncryptor::derive_master_key("654321", &SALT, &params).expect("other PIN");
    assert_ne!(second.as_bytes(), other.as_bytes());
}

// Scenario 2: cifrado/descifrado round-trip.
#[test]
fn scenario_2_encrypt_decrypt_round_trip_is_armored() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let plaintext = credential_payload(0x11);

    let blob = encryptor.encrypt(&plaintext).expect("encrypt");
    assert_eq!(blob.version, 1);

    let armored = std::str::from_utf8(&blob.ciphertext).expect("armor is ASCII");
    // The spec writes "AGE-ENCRYPTED"; age's actual armor marker uses spaces.
    assert!(
        armored.contains("-----BEGIN AGE ENCRYPTED FILE-----"),
        "missing age armor header: {armored}"
    );
    assert!(armored.contains("-----END AGE ENCRYPTED FILE-----"));

    let decrypted = encryptor.decrypt(&blob).expect("decrypt");
    assert_eq!(decrypted, plaintext);
}

// Scenario 3: PIN incorrecto produce error en descifrado.
#[test]
fn scenario_3_wrong_pin_yields_decryption_failed() {
    let params = fast_params();
    let right = encryptor_for("correcto", &params);
    let blob = right.encrypt(&credential_payload(3)).expect("encrypt");

    let wrong = encryptor_for("incorrecto", &params);
    let err = wrong
        .decrypt(&blob)
        .expect_err("wrong PIN must not decrypt");

    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
    // No plaintext and no PIN material leak into the error.
    assert!(!err.to_string().contains("incorrecto"));
}

// Scenario 4: tamper detection (bit-flip en ciphertext).
#[test]
fn scenario_4_bit_flip_is_detected() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let mut blob = encryptor.encrypt(&credential_payload(4)).expect("encrypt");

    flip_one_ciphertext_bit(&mut blob.ciphertext);

    let err = encryptor
        .decrypt(&blob)
        .expect_err("tampered blob must not decrypt");
    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
}

// Scenario 5: rotación de PIN (re-cifrado masivo, canario obligatorio).
#[test]
fn scenario_5_pin_rotation_reencrypts_every_blob() {
    let params = fast_params();
    let old_pin = "viejo";
    let new_pin = "nuevo";

    let encryptor = encryptor_for(old_pin, &params);
    let mut canary = encryptor.encrypt(CANARY).expect("encrypt canary");
    let plaintexts: Vec<Vec<u8>> = (0..100u8).map(credential_payload).collect();
    let mut blobs: Vec<EncryptedBlob> = plaintexts
        .iter()
        .map(|plaintext| encryptor.encrypt(plaintext).expect("encrypt"))
        .collect();

    let new_encryptor = encryptor
        .rotate_pin(
            old_pin,
            new_pin,
            &params,
            RotationSet {
                canary: &mut canary,
                credentials: &mut blobs,
            },
        )
        .expect("rotate PIN");

    // The returned encryptor was rebound to the new identity; the receiver is
    // left untouched (the caller decides when to adopt it).
    assert_eq!(
        new_encryptor.decrypt(&canary).expect("canary with new key"),
        CANARY
    );
    for (blob, expected) in blobs.iter().zip(&plaintexts) {
        assert_eq!(
            new_encryptor
                .decrypt(blob)
                .expect("decrypt with rotated key"),
            *expected
        );
    }

    // The new PIN decrypts; the old one does not.
    let fresh_new = encryptor_for(new_pin, &params);
    for (blob, expected) in blobs.iter().zip(&plaintexts) {
        assert_eq!(fresh_new.decrypt(blob).expect("new PIN"), *expected);
    }
    assert_eq!(fresh_new.decrypt(&canary).expect("new PIN canary"), CANARY);

    let old_encryptor = encryptor_for(old_pin, &params);
    let err = old_encryptor
        .decrypt(&blobs[0])
        .expect_err("old PIN must not decrypt");
    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
    assert!(matches!(
        old_encryptor.decrypt(&canary),
        Err(Error::DecryptionFailed)
    ));
}

// Scenario 7: zeroize en drop (verificado sobre la implementación de Zeroize
// y el contrato ZeroizeOnDrop; no se lee memoria liberada).
#[test]
fn scenario_7_master_key_is_zeroized() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MasterKey>();

    let mut key = AgeEncryptor::derive_master_key("123456", &SALT, &fast_params()).expect("derive");
    assert_ne!(key.as_bytes(), &[0u8; 32]);

    key.zeroize();
    assert_eq!(key.as_bytes(), &[0u8; 32], "Zeroize must wipe every byte");
}

#[test]
fn empty_pin_is_rejected() {
    let err = AgeEncryptor::derive_master_key("", &SALT, &fast_params())
        .expect_err("empty PIN must be rejected");
    assert!(
        matches!(err, Error::InvalidPin),
        "unexpected error: {err:?}"
    );
}

#[test]
fn invalid_argon2_output_length_is_rejected() {
    let params = Argon2Params {
        hash_len: 16,
        ..fast_params()
    };
    let err = AgeEncryptor::derive_master_key("123456", &SALT, &params)
        .expect_err("hash_len must match the master key length");
    assert!(
        matches!(err, Error::CryptoError(_)),
        "unexpected error: {err:?}"
    );
}

#[test]
fn argon2_params_out_of_bounds_are_rejected() {
    let too_little_memory = Argon2Params {
        memory_kib: 8 * 1024 - 1,
        ..fast_params()
    };
    let too_much_memory = Argon2Params {
        memory_kib: 1024 * 1024 + 1,
        ..fast_params()
    };
    let no_iterations = Argon2Params {
        iterations: 0,
        ..fast_params()
    };
    let too_many_iterations = Argon2Params {
        iterations: 11,
        ..fast_params()
    };
    let no_parallelism = Argon2Params {
        parallelism: 0,
        ..fast_params()
    };
    let too_much_parallelism = Argon2Params {
        parallelism: 17,
        ..fast_params()
    };
    let wrong_salt_len = Argon2Params {
        salt_len: 8,
        ..fast_params()
    };

    for params in [
        too_little_memory,
        too_much_memory,
        no_iterations,
        too_many_iterations,
        no_parallelism,
        too_much_parallelism,
        wrong_salt_len,
    ] {
        let err = params
            .validate()
            .expect_err("out-of-bounds params must be rejected");
        assert!(
            matches!(err, Error::CryptoError(_)),
            "unexpected error: {err:?}"
        );
    }

    fast_params().validate().expect("fast params are valid");
}

#[test]
fn generated_salts_are_random() {
    let first = generate_salt().expect("first salt");
    let second = generate_salt().expect("second salt");

    assert_ne!(first, [0u8; 16]);
    assert_ne!(first, second);
}

#[test]
fn unsupported_blob_version_is_rejected() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let mut blob = encryptor.encrypt(b"payload").expect("encrypt");
    blob.version = 99;

    let err = encryptor
        .decrypt(&blob)
        .expect_err("unknown version must be rejected");
    assert!(
        matches!(err, Error::CryptoError(_)),
        "unexpected error: {err:?}"
    );
}

#[test]
fn rotation_with_wrong_old_pin_leaves_blobs_untouched() {
    let params = fast_params();
    let encryptor = encryptor_for("viejo", &params);
    let mut canary = encryptor.encrypt(CANARY).expect("encrypt canary");
    let mut blobs = vec![encryptor.encrypt(b"payload").expect("encrypt")];
    let canary_before = canary.clone();
    let blobs_before = blobs.clone();

    let err = encryptor
        .rotate_pin(
            "otro",
            "nuevo",
            &params,
            RotationSet {
                canary: &mut canary,
                credentials: &mut blobs,
            },
        )
        .expect_err("wrong old PIN must abort rotation");

    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        canary, canary_before,
        "failed rotation must not mutate the canary"
    );
    assert_eq!(
        blobs[0], blobs_before[0],
        "failed rotation must not mutate blobs"
    );
}

#[test]
fn rotation_with_empty_new_pin_is_rejected() {
    let params = fast_params();
    let encryptor = encryptor_for("viejo", &params);
    let mut canary = encryptor.encrypt(CANARY).expect("encrypt canary");
    let mut blobs = vec![encryptor.encrypt(b"payload").expect("encrypt")];
    let canary_before = canary.clone();

    let err = encryptor
        .rotate_pin(
            "viejo",
            "",
            &params,
            RotationSet {
                canary: &mut canary,
                credentials: &mut blobs,
            },
        )
        .expect_err("empty new PIN must abort rotation");

    assert!(
        matches!(err, Error::InvalidPin),
        "unexpected error: {err:?}"
    );
    assert_eq!(canary, canary_before);
}

#[test]
fn rotation_without_credentials_still_rotates_the_canary() {
    let params = fast_params();
    let encryptor = encryptor_for("viejo", &params);
    let mut canary = encryptor.encrypt(CANARY).expect("encrypt canary");

    let new_encryptor = encryptor
        .rotate_pin(
            "viejo",
            "nuevo",
            &params,
            RotationSet {
                canary: &mut canary,
                credentials: &mut [],
            },
        )
        .expect("a store with no credentials can still rotate its PIN");

    assert_eq!(
        new_encryptor.decrypt(&canary).expect("canary rotated"),
        CANARY
    );
}

// Scenario 7 (endurecimiento): propiedades adicionales obligatorias.
#[test]
fn encryption_is_non_deterministic() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let plaintext = b"same plaintext";

    let first = encryptor.encrypt(plaintext).expect("first encrypt");
    let second = encryptor.encrypt(plaintext).expect("second encrypt");

    assert_ne!(
        first.ciphertext, second.ciphertext,
        "age must use a fresh file key per encryption"
    );
}

#[test]
fn empty_plaintext_round_trips() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let blob = encryptor.encrypt(b"").expect("encrypt empty");
    assert_eq!(encryptor.decrypt(&blob).expect("decrypt empty"), b"");
}

#[test]
fn truncated_blob_is_decryption_failed() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let mut blob = encryptor.encrypt(&credential_payload(7)).expect("encrypt");
    let truncated_len = blob.ciphertext.len() / 2;
    blob.ciphertext.truncate(truncated_len);

    let err = encryptor
        .decrypt(&blob)
        .expect_err("truncated blob must not decrypt");
    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
}

#[test]
fn non_armored_garbage_is_decryption_failed() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let blob = EncryptedBlob {
        ciphertext: b"this is not an armored age file".to_vec(),
        version: 1,
    };

    let err = encryptor
        .decrypt(&blob)
        .expect_err("garbage must not decrypt");
    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
}

#[test]
fn tampered_armored_body_is_decryption_failed() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let mut blob = encryptor.encrypt(&credential_payload(9)).expect("encrypt");

    corrupt_armored_body_byte(&mut blob.ciphertext);

    let err = encryptor
        .decrypt(&blob)
        .expect_err("tampered body must not decrypt");
    assert!(
        matches!(err, Error::DecryptionFailed),
        "unexpected error: {err:?}"
    );
}

#[test]
fn oversized_plaintext_is_rejected_on_decrypt() {
    let encryptor = encryptor_for("correcto", &fast_params());
    let blob = encryptor
        .encrypt(&vec![0u8; MAX_PLAINTEXT_LEN + 1])
        .expect("encrypt oversized");

    let err = encryptor
        .decrypt(&blob)
        .expect_err("decrypt must cap the plaintext size");
    assert!(
        matches!(err, Error::CryptoError(_)),
        "unexpected error: {err:?}"
    );
}

#[test]
fn master_key_debug_is_redacted() {
    let key = AgeEncryptor::derive_master_key("123456", &SALT, &fast_params()).expect("derive");
    let rendered = format!("{key:?}");

    // The exact rendering proves no key byte leaks into the debug output.
    assert_eq!(rendered, "MasterKey([REDACTED])");
}
