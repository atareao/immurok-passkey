//! Contract of the `tpm2` unlock provider, exercised against the injectable
//! [`TpmBackend`] trait.
//!
//! The software test double ([`MemoryTpm`]) stands in for the TPM so every
//! behaviour an attacker can trigger — a corrupted blob, a blob sealed on
//! another machine, a machine without a reachable TPM — is covered without
//! hardware. The last test talks to the real `/dev/tpmrm0` and is `#[ignore]`d;
//! see its doc comment for how to run it.
//!
//! The test double is compiled only in debug builds, exactly like the
//! file-backed keyring mock, so a release binary cannot be pointed at it.

#![cfg(feature = "tpm2")]

use std::sync::Arc;

use immurok_passkey::crypto::MasterKey;
use immurok_passkey::crypto::tpm_provider::test_support::MemoryTpm;
use immurok_passkey::crypto::tpm_provider::{
    TPM_BLOB_NAME, TpmProvider, TssBackend, tpm_blob_path,
};
use immurok_passkey::error::Error;

fn key(byte: u8) -> MasterKey {
    MasterKey::new([byte; 32])
}

#[test]
fn seal_and_unseal_round_trip_through_the_backend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);

    let sealed = provider.seal(&key(0x11)).expect("seal");
    assert!(!sealed.is_empty(), "a sealed blob is produced");

    let unsealed = provider.unseal(&sealed).expect("unseal");
    assert_eq!(unsealed.as_bytes(), key(0x11).as_bytes());
}

#[test]
fn store_key_persists_a_0600_blob_next_to_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);

    let stored = provider.store_key().expect("seal a fresh key");
    let blob_path = provider.blob_path();
    assert_eq!(blob_path, dir.path().join(TPM_BLOB_NAME));
    assert_eq!(blob_path, tpm_blob_path(&db));
    assert!(blob_path.exists(), "the sealed blob reaches the disk");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(blob_path)
            .expect("blob metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the sealed blob is owner-only");
    }

    assert_eq!(
        provider.load().expect("load from disk").as_bytes(),
        stored.as_bytes()
    );

    provider.remove_blob().expect("remove");
    assert!(!blob_path.exists());
    provider
        .remove_blob()
        .expect("removing a missing blob succeeds");
}

#[test]
fn an_oversized_blob_is_refused_without_being_buffered_whole() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);
    std::fs::write(provider.blob_path(), vec![0u8; 4097]).expect("write an oversized blob");

    let err = provider
        .load()
        .expect_err("an oversized blob must be refused");
    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert!(err.to_string().contains("4096"), "names the limit: {err}");
}

#[test]
fn the_sealed_blob_never_carries_the_cleartext_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);
    let secret = key(0x5a);

    let sealed = provider.seal(&secret).expect("seal");
    assert_ne!(sealed.as_slice(), secret.as_bytes().as_slice());
    assert!(
        !sealed
            .windows(secret.as_bytes().len())
            .any(|window| window == secret.as_bytes()),
        "no run of the blob equals the master key"
    );

    let on_disk = std::fs::read(provider.blob_path()).expect("read the sealed blob");
    assert_eq!(on_disk, sealed, "the file holds exactly the sealed blob");
    assert!(
        !on_disk
            .windows(secret.as_bytes().len())
            .any(|window| window == secret.as_bytes()),
        "the key is not recoverable from the file"
    );
}

#[test]
fn a_corrupted_blob_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);

    for corrupt in [
        Vec::new(),
        vec![0x00; 8],
        vec![0xff; 96],
        b"not-a-sealed-blob-at-all".to_vec(),
    ] {
        let err = provider
            .unseal(&corrupt)
            .expect_err("a corrupted blob cannot be unsealed");
        assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
        assert_eq!(err.code(), "UNLOCK_UNAVAILABLE");
    }
}

#[test]
fn a_blob_sealed_on_another_machine_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let here = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);
    let elsewhere =
        TpmProvider::for_database(Arc::new(MemoryTpm::with_machine_key([0x7f; 32])), &db);

    let sealed = here.seal(&key(0x22)).expect("seal here");
    let err = elsewhere
        .unseal(&sealed)
        .expect_err("another TPM cannot unseal it");
    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
}

#[test]
fn a_missing_blob_is_unlock_unavailable_and_names_the_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::new()), &db);

    let err = provider.load().expect_err("there is nothing sealed yet");
    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert!(
        err.to_string().contains("unlock set-tpm2"),
        "the message is actionable: {err}"
    );
}

#[test]
fn an_unavailable_tpm_points_at_the_tss_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(MemoryTpm::unavailable()), &db);

    for err in [
        provider.store_key().expect_err("no TPM to seal with"),
        provider
            .unseal(&[0u8; 64])
            .expect_err("no TPM to unseal with"),
    ] {
        assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
        let message = err.to_string();
        assert!(message.contains("tss"), "mentions the group: {message}");
        assert!(
            message.contains("usermod"),
            "shows how to fix it: {message}"
        );
    }
}

/// Real hardware round-trip. Ignored by default because the TPM resource
/// manager is only readable by the `tss` group.
///
/// Run it with:
///
/// ```text
/// sudo usermod -aG tss "$USER"   # log out and back in afterwards
/// cargo test --test tpm_provider -- --ignored --nocapture
/// ```
#[test]
#[ignore = "needs /dev/tpmrm0 and membership of the `tss` group"]
fn the_real_tpm_seals_and_unseals_32_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("credentials.db");
    let provider = TpmProvider::for_database(Arc::new(TssBackend::new()), &db);

    let stored = provider.store_key().expect("seal to the real TPM");
    assert_eq!(
        provider
            .load()
            .expect("unseal from the real TPM")
            .as_bytes(),
        stored.as_bytes()
    );

    let sealed = std::fs::read(provider.blob_path()).expect("read the sealed blob");
    let err = provider
        .unseal(&sealed[..sealed.len() - 1])
        .expect_err("a truncated blob is refused");
    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
}
