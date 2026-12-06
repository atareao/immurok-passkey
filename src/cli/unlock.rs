//! Unlock-provider commands: `unlock provider`, `unlock set-pin`,
//! `unlock set-keyring` and `unlock set-tpm2`.
//!
//! Every `set-*` re-encrypts the whole store through [`CredentialStore::rekey`],
//! so the canary, the blobs and `storage_config.provider` change in a single
//! transaction. The provider that is currently in force has to be unlocked
//! first: `pin` asks for the current PIN, `keyring` reads the key from the
//! Secret Service and `tpm2` unseals it from the TPM.
//!
//! Moving *away* from a provider deletes the material it can no longer use
//! (the keyring entry or the sealed blob), and a failed move to `keyring` or
//! `tpm2` deletes whatever the new provider had already custodied, so a failed
//! command never leaves orphan key material behind.
//!
//! The commands take their I/O by argument, so they are testable without a
//! terminal or a subprocess; the binary only adds the stdin/TTY plumbing.

use std::io::Write;

use crate::cli::pin::{SCHEMA_VERSION_ENCRYPTED, validate_pin};
use crate::crypto::UnlockProvider;
use crate::crypto::age_wrapper::{AgeEncryptor, Argon2Params};
use crate::crypto::keyring_provider::KeyringProvider;
#[cfg(feature = "tpm2")]
use crate::crypto::tpm_provider::TpmProvider;
use crate::error::Error;
use crate::storage::sqlite::CredentialStore;

/// Reports the active provider, the store schema and its `key_epoch`.
///
/// Never asks for a secret and never modifies the database: the epoch is read
/// from `storage_config`, so a store that predates v3 reports `0`.
///
/// # Errors
///
/// Returns [`Error::StorageError`] when `provider` or the schema version cannot
/// be read (including an unknown value in `storage_config`) and
/// [`Error::HostInternal`] when writing to `out` fails.
pub fn provider(store: &CredentialStore, out: &mut impl Write) -> Result<(), Error> {
    let provider = store.provider()?;
    let status = store.migration_status()?;
    let state = if status.schema_version >= SCHEMA_VERSION_ENCRYPTED {
        "encrypted"
    } else {
        "not encrypted"
    };
    write_line(
        out,
        &format!(
            "provider: {provider} (schema v{}, {state}, key_epoch: {})",
            status.schema_version,
            store.key_epoch()?
        ),
    )
}

/// Re-encrypts the store and protects it with `new_pin`.
///
/// `current_pin` is required only when the store is currently unlocked by the
/// `pin` provider; with `keyring` or `tpm2` the key comes from the provider
/// itself. The new PIN is validated before the store is opened for writing.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when `new_pin` is out of range,
/// [`Error::InvalidPin`] for a missing or wrong current PIN,
/// [`Error::UnlockUnavailable`] when the current provider cannot supply its key,
/// and [`Error::StorageError`] when the store is cleartext (v1) or the
/// re-encryption transaction fails (nothing is changed then).
pub fn set_pin(
    store: &mut CredentialStore,
    current_pin: Option<&str>,
    new_pin: &str,
    out: &mut impl Write,
) -> Result<(), Error> {
    validate_pin(new_pin)?;
    let previous = store.provider()?;
    unlock_current(store, previous, current_pin)?;

    let salt = store.required_salt()?;
    let key = AgeEncryptor::derive_master_key(new_pin, &salt, &Argon2Params::default())?;
    let rekeyed = store.rekey(&key, UnlockProvider::Pin)?;

    // The old provider can no longer decrypt anything: drop its material so it
    // does not keep a stale copy of a key for a store that no longer uses it.
    remove_stale_provider_material(store, previous);

    write_line(
        out,
        &format!("provider set to pin (re-encrypted {rekeyed} credentials)"),
    )
}

/// Re-encrypts the store and custodies the key in the desktop Secret Service.
///
/// A store that already uses `keyring` is left untouched: the command verifies
/// that the custodied entry is present and actually decrypts the store, then
/// reports `0` re-encrypted credentials and exits successfully.
///
/// The freshly stored key is read back before the database is touched: a store
/// that was re-encrypted with a key the Secret Service cannot serve would be
/// unopenable, so a read-back mismatch aborts with nothing written.
///
/// # Errors
///
/// Returns [`Error::InvalidPin`] for a missing or wrong current PIN,
/// [`Error::UnlockUnavailable`] when the Secret Service is unreachable, the
/// previous provider cannot supply its key or the stored key does not read back,
/// and [`Error::StorageError`] when the store is cleartext (v1) or the
/// re-encryption transaction fails.
pub fn set_keyring(
    store: &mut CredentialStore,
    current_pin: Option<&str>,
    out: &mut impl Write,
) -> Result<(), Error> {
    let previous = store.provider()?;
    if previous == UnlockProvider::Keyring {
        // "Already keyring" is only a no-op when the entry is there and opens
        // the store; otherwise the store is unopenable and this must fail.
        store.resolve_session(None)?;
        return write_line(
            out,
            "provider unchanged: keyring (re-encrypted 0 credentials)",
        );
    }

    unlock_current(store, previous, current_pin)?;
    let keyring = store.keyring_provider()?;
    // Store the new key first: if the re-encryption fails, the store still opens
    // with the previous provider and the stale entry is removed below. The other
    // order would leave a re-encrypted store whose key never reached custody.
    let key = keyring.store_key()?;
    // Durability gate: the database may only be re-encrypted with a key that is
    // *provably* readable back from the Secret Service.
    match keyring.load() {
        Ok(readback) if readback.as_bytes() == key.as_bytes() => {}
        Ok(_) => {
            discard_keyring_material(&keyring);
            return Err(Error::UnlockUnavailable(
                "the keyring entry does not hold the key that was just stored; \
                 nothing was changed"
                    .to_owned(),
            ));
        }
        Err(err) => {
            discard_keyring_material(&keyring);
            return Err(Error::UnlockUnavailable(format!(
                "the keyring entry could not be read back after storing it: {err}; \
                 nothing was changed"
            )));
        }
    }
    match store.rekey(&key, UnlockProvider::Keyring) {
        Ok(rekeyed) => {
            remove_stale_provider_material(store, previous);
            write_line(
                out,
                &format!("provider set to keyring (re-encrypted {rekeyed} credentials)"),
            )
        }
        Err(err) => {
            discard_keyring_material(&keyring);
            Err(err)
        }
    }
}

/// Re-encrypts the store and seals the key to this machine's TPM.
///
/// A store that already uses `tpm2` is left untouched: the command verifies
/// that the sealed blob is present and actually unseals the store, then reports
/// `0` re-encrypted credentials and exits successfully. The sealed blob lives
/// next to the database (`master.key.tpm`, mode `0600`) and the cleartext key
/// never reaches the disk.
///
/// The freshly sealed blob is read back and unsealed before the database is
/// touched: a store re-encrypted with a key the blob cannot reproduce would be
/// unopenable, so a read-back mismatch aborts with nothing written.
///
/// # Errors
///
/// Returns [`Error::InvalidPin`] for a missing or wrong current PIN,
/// [`Error::UnlockUnavailable`] when the TPM cannot seal or read back the key
/// (with a hint about the `tss` group) or the current provider cannot supply its
/// key, and [`Error::StorageError`] when the store is cleartext (v1) or the
/// re-encryption transaction fails (the sealed blob is then removed).
#[cfg(feature = "tpm2")]
pub fn set_tpm2(
    store: &mut CredentialStore,
    current_pin: Option<&str>,
    out: &mut impl Write,
) -> Result<(), Error> {
    let previous = store.provider()?;
    if previous == UnlockProvider::Tpm2 {
        // "Already tpm2" is only a no-op when the blob is there and unseals;
        // otherwise the store is unopenable and this must fail.
        store.resolve_session(None)?;
        return write_line(out, "provider unchanged: tpm2 (re-encrypted 0 credentials)");
    }

    unlock_current(store, previous, current_pin)?;
    let tpm = store.tpm_provider()?;
    // Seal before touching the database: without a sealed key there is nothing
    // to switch to, and a failure here must leave the store intact.
    let key = tpm.store_key()?;
    // Durability gate: reading the blob back and unsealing it proves both that
    // the file is on disk and that this TPM can recover the very same key.
    match tpm.load() {
        Ok(readback) if readback.as_bytes() == key.as_bytes() => {}
        Ok(_) => {
            discard_tpm_material(&tpm);
            return Err(Error::UnlockUnavailable(
                "the sealed TPM blob does not unseal to the key that was just sealed; \
                 nothing was changed"
                    .to_owned(),
            ));
        }
        Err(err) => {
            discard_tpm_material(&tpm);
            return Err(Error::UnlockUnavailable(format!(
                "the sealed TPM blob could not be read back after sealing it: {err}; \
                 nothing was changed"
            )));
        }
    }
    match store.rekey(&key, UnlockProvider::Tpm2) {
        Ok(rekeyed) => {
            remove_stale_provider_material(store, previous);
            write_line(
                out,
                &format!("provider set to tpm2 (re-encrypted {rekeyed} credentials)"),
            )
        }
        Err(err) => {
            // The sealed blob belongs to a key that never reached the store.
            discard_tpm_material(&tpm);
            Err(err)
        }
    }
}

/// Re-encrypts the store and seals the key to this machine's TPM.
///
/// This build was compiled without the `tpm2` feature (and therefore without
/// the `tss-esapi` dependency), so there is no TPM backend to seal to. The
/// command fails before touching the store and names the missing feature.
///
/// # Errors
///
/// Always returns [`Error::UnlockUnavailable`] mentioning `built without tpm2
/// support`.
#[cfg(not(feature = "tpm2"))]
pub fn set_tpm2(
    _store: &mut CredentialStore,
    _current_pin: Option<&str>,
    _out: &mut impl Write,
) -> Result<(), Error> {
    Err(Error::UnlockUnavailable(
        "built without tpm2 support; recompile with the `tpm2` feature to use \
         `unlock set-tpm2`"
            .to_owned(),
    ))
}

/// Unlocks `store` with whatever the current `provider` demands.
fn unlock_current(
    store: &mut CredentialStore,
    provider: UnlockProvider,
    current_pin: Option<&str>,
) -> Result<(), Error> {
    match provider {
        UnlockProvider::Pin => {
            let pin = current_pin.ok_or(Error::InvalidPin)?;
            store.unlock_with_provider(Some(pin))
        }
        UnlockProvider::Keyring | UnlockProvider::Tpm2 => store.unlock_with_provider(None),
    }
}

/// Best-effort removal of a keyring entry custodied by a move that aborts.
///
/// The database was never touched, so the entry belongs to no store: leaving it
/// behind would only keep a key nobody uses. A cleanup failure is logged, never
/// turned into a second error that would hide the original one.
fn discard_keyring_material(keyring: &KeyringProvider) {
    if let Err(err) = keyring.remove_key() {
        tracing::debug!(error = %err, "could not remove the keyring entry of an aborted move");
    }
}

/// Best-effort removal of a sealed blob written by a move that aborts.
///
/// See [`discard_keyring_material`].
#[cfg(feature = "tpm2")]
fn discard_tpm_material(tpm: &TpmProvider) {
    if let Err(err) = tpm.remove_blob() {
        tracing::debug!(error = %err, "could not remove the sealed blob of an aborted move");
    }
}

/// Best-effort removal of the material the previous provider no longer needs.
///
/// The re-encryption already succeeded, so a cleanup failure must not turn the
/// command into an error: the leftover entry or blob decrypts nothing.
fn remove_stale_provider_material(store: &CredentialStore, previous: UnlockProvider) {
    match previous {
        UnlockProvider::Keyring => match store.keyring_provider() {
            Ok(provider) => {
                if let Err(err) = provider.remove_key() {
                    tracing::debug!(error = %err, "could not remove the stale keyring entry");
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "could not reach the keyring to clean up");
            }
        },
        UnlockProvider::Tpm2 => remove_stale_tpm_material(store),
        UnlockProvider::Pin => {}
    }
}

/// Best-effort removal of the sealed blob the previous `tpm2` provider used.
///
/// Only a build with the `tpm2` feature can reach a TPM, so a build without it
/// has no sealed material to clean up.
#[cfg(feature = "tpm2")]
fn remove_stale_tpm_material(store: &CredentialStore) {
    match store.tpm_provider() {
        Ok(provider) => {
            if let Err(err) = provider.remove_blob() {
                tracing::debug!(error = %err, "could not remove the stale sealed blob");
            }
        }
        Err(err) => {
            tracing::debug!(error = %err, "could not reach the TPM to clean up");
        }
    }
}

/// No-op counterpart of the `tpm2` cleanup for a build without that feature.
#[cfg(not(feature = "tpm2"))]
fn remove_stale_tpm_material(_store: &CredentialStore) {}

fn write_line(out: &mut impl Write, line: &str) -> Result<(), Error> {
    writeln!(out, "{line}").map_err(|err| Error::HostInternal(format!("write output: {err}")))
}
