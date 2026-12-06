//! Coverage of `immurok-passkey unlock provider|set-pin|set-keyring|set-tpm2`.
//!
//! The library functions are exercised against real on-disk SQLite databases
//! with an injected [`MemorySecretStore`]; the binary is spawned for the parts
//! that only exist in `main`: stdin handling, argv guards and exit codes. The
//! process tests select the file-backed mock keyring through
//! `IMMUROK_PASSKEY_KEYRING_MOCK_FILE`, which is compiled out of release builds.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use immurok_passkey::cli::unlock;
use immurok_passkey::crypto::MasterKey;
use immurok_passkey::crypto::UnlockProvider;
use immurok_passkey::crypto::keyring_provider::SecretStore;
use immurok_passkey::crypto::keyring_provider::keyring_account;
use immurok_passkey::crypto::keyring_provider::test_support::MemorySecretStore;
#[cfg(feature = "tpm2")]
use immurok_passkey::crypto::tpm_provider::TPM_BLOB_NAME;
#[cfg(feature = "tpm2")]
use immurok_passkey::crypto::tpm_provider::TpmBackend;
#[cfg(feature = "tpm2")]
use immurok_passkey::crypto::tpm_provider::test_support::MemoryTpm;
use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};
use zeroize::Zeroizing;

const RP: &str = "auth.example";
const PIN: &str = "1234";
const NEW_PIN: &str = "987654";
/// Environment variable read by the debug-only file-backed Secret Service.
const MOCK_KEYRING_ENV: &str = "IMMUROK_PASSKEY_KEYRING_MOCK_FILE";
/// Environment variable read by the debug-only TPM device override.
const MOCK_TPM_DEVICE_ENV: &str = "IMMUROK_PASSKEY_TPM_DEVICE";

fn credential(id: u8, user: &str) -> NewCredential {
    NewCredential {
        credential_id: vec![id; 32],
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: vec![0x30, 0x82, 0x01, 0x20, 0xde, 0xad, id],
        discoverable: false,
        user_display_name: String::new(),
    }
}

/// Cleartext (v1) database with two credentials at `path`.
fn seed_v1(path: &Path) {
    let store = CredentialStore::open(path).expect("open v1");
    store
        .insert(credential(0xaa, "alice"))
        .expect("insert alice");
    store.insert(credential(0xbb, "bob")).expect("insert bob");
}

/// v2 database protected by [`PIN`].
fn seed_v2(path: &Path) {
    seed_v1(path);
    let mut store = CredentialStore::open(path).expect("reopen v1");
    store.migrate_to_encrypted(PIN).expect("migrate to v2");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("utf8 output")
}

fn config_value(path: &Path, key: &str) -> Option<String> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT value FROM storage_config WHERE key = ?1",
        [key],
        |row| row.get(0),
    )
    .ok()
}

/// Every ciphertext on disk, ordered by credential id.
fn blobs(path: &Path) -> Vec<Vec<u8>> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    let mut statement = conn
        .prepare(
            "SELECT encrypted_blob FROM credentials
              WHERE encrypted_blob IS NOT NULL
              ORDER BY credential_id",
        )
        .expect("prepare blob scan");
    statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .expect("query blobs")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect blobs")
}

fn open_with_secrets(path: &Path, secrets: &Arc<MemorySecretStore>) -> CredentialStore {
    CredentialStore::open_with_secret_store(path, secrets.clone())
        .expect("open with mock secret service")
}

/// A Secret Service that accepts writes but answers a *different* key on read.
///
/// The returned key never matches what `store_key` just stored: exactly the
/// durability failure the read-back check must catch before a `rekey`.
#[derive(Debug, Default)]
struct CorruptingSecretStore {
    inner: MemorySecretStore,
}

impl SecretStore for CorruptingSecretStore {
    fn get(&self, _account: &str) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
        Ok(Some(Zeroizing::new([0x99; 32])))
    }

    fn set(&self, account: &str, key: &MasterKey) -> Result<(), Error> {
        self.inner.set(account, key)
    }

    fn delete(&self, account: &str) -> Result<(), Error> {
        self.inner.delete(account)
    }
}

/// A TPM that seals for real but unseals to a *different* key.
#[cfg(feature = "tpm2")]
#[derive(Debug)]
struct CorruptingTpm {
    inner: MemoryTpm,
}

#[cfg(feature = "tpm2")]
impl TpmBackend for CorruptingTpm {
    fn seal(&self, key: &MasterKey) -> Result<Vec<u8>, Error> {
        self.inner.seal(key)
    }

    fn unseal(&self, _blob: &[u8]) -> Result<MasterKey, Error> {
        Ok(MasterKey::new([0x99; 32]))
    }
}

/// Makes the next `rekey` abort halfway through its transaction.
fn install_rekey_failure(path: &Path) {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute_batch(
        "CREATE TRIGGER fail_canary BEFORE UPDATE ON storage_config
         WHEN NEW.key = 'canary'
         BEGIN
             SELECT RAISE(ABORT, 'simulated commit failure');
         END;",
    )
    .expect("install failure trigger");
}

// ---- unlock provider ------------------------------------------------------

#[test]
fn provider_reports_pin_on_a_cleartext_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let store = CredentialStore::open(&path).expect("open v1");
    let mut out = Vec::new();
    unlock::provider(&store, &mut out).expect("provider");

    let report = text(&out);
    assert!(report.contains("pin"), "names the provider: {report:?}");
    assert!(report.contains("schema v1"), "names the schema: {report:?}");
    assert!(
        report.contains("key_epoch: 0"),
        "a cleartext store reports epoch 0: {report:?}"
    );
    assert!(
        report.contains("not encrypted"),
        "reports the cleartext store: {report:?}"
    );
}

#[test]
fn provider_reports_the_encrypted_store_and_the_default_provider() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);

    let store = CredentialStore::open(&path).expect("open v2");
    let mut out = Vec::new();
    unlock::provider(&store, &mut out).expect("provider");

    let report = text(&out);
    assert!(report.contains("pin"), "names the provider: {report:?}");
    assert!(report.contains("schema v3"), "names the schema: {report:?}");
    assert!(report.contains("encrypted"), "reports v3: {report:?}");
    assert!(
        report.contains("key_epoch: 0"),
        "a freshly migrated store reports epoch 0: {report:?}"
    );
    assert!(
        !report.contains("not encrypted"),
        "v2 is never reported as cleartext: {report:?}"
    );
}

#[test]
fn provider_never_modifies_the_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = std::fs::read(&path).expect("read database");

    // `open_read_only` is the constructor `main` uses for `unlock provider`: it
    // opens with `SQLITE_OPEN_READ_ONLY` and skips `ensure_schema`, so this
    // covers the real command path instead of `ensure_schema` idempotence.
    let store = CredentialStore::open_read_only(&path).expect("open read-only");
    let mut out = Vec::new();
    unlock::provider(&store, &mut out).expect("provider");

    let report = text(&out);
    assert!(report.contains("schema v3"), "reports v3: {report:?}");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "`unlock provider` is read-only"
    );
}

#[test]
fn provider_reports_tpm2_from_the_config_in_every_build() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    // `tpm2` is a persisted value, not a compiled one: it must be reported (and
    // parsed) whether or not the `tpm2` feature is present. No TPM access and
    // no TPM-only import is involved, so this runs in both builds.
    // (The feature only gates the implementation, never the provider value.)
    let conn = rusqlite::Connection::open(&path).expect("raw open");
    conn.execute(
        "UPDATE storage_config SET value = 'tpm2' WHERE key = 'provider'",
        [],
    )
    .expect("record the tpm2 provider");

    let store = CredentialStore::open_read_only(&path).expect("open read-only");
    let mut out = Vec::new();
    unlock::provider(&store, &mut out).expect("provider");

    let report = text(&out);
    assert!(report.contains("tpm2"), "names the provider: {report:?}");
    assert!(report.contains("schema v3"), "names the schema: {report:?}");
    assert!(
        !report.contains("not encrypted"),
        "v2 is never reported as cleartext: {report:?}"
    );
}

/// Scenario: `unlock provider` reports the epoch, before and after a rekey.
#[test]
fn provider_reports_the_key_epoch_without_asking_for_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);

    let mut store = CredentialStore::open(&path).expect("open");
    store.unlock_with_provider(Some(PIN)).expect("unlock");
    store
        .rekey(&MasterKey::new([0x77; 32]), UnlockProvider::Keyring)
        .expect("rekey");

    let store = CredentialStore::open_read_only(&path).expect("open read-only");
    let mut out = Vec::new();
    unlock::provider(&store, &mut out).expect("provider");
    let report = text(&out);
    assert!(report.contains("keyring"), "names the provider: {report:?}");
    assert!(report.contains("schema v3"), "names the schema: {report:?}");
    assert!(
        report.contains("key_epoch: 1"),
        "the rekey bump is reported: {report:?}"
    );
}

// ---- unlock set-pin -------------------------------------------------------

#[test]
fn set_pin_reesals_the_store_with_the_new_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);

    let mut store = CredentialStore::open(&path).expect("open locked v2");
    let mut out = Vec::new();
    unlock::set_pin(&mut store, Some(PIN), NEW_PIN, &mut out).expect("set pin");

    let report = text(&out);
    assert!(report.contains("pin"), "names the new provider: {report:?}");
    assert!(
        report.contains("re-encrypted 2 credentials"),
        "counts the re-sealed blobs: {report:?}"
    );
    assert_ne!(blobs(&path), before, "the ciphertexts changed");
    assert_eq!(
        config_value(&path, "provider").as_deref(),
        Some("pin"),
        "the provider stays pin"
    );

    CredentialStore::open_encrypted(&path, NEW_PIN).expect("the new PIN opens the store");
    let err = CredentialStore::open_encrypted(&path, PIN).expect_err("the old PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
}

#[test]
fn set_pin_reads_the_current_pin_when_the_provider_is_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);

    let mut store = CredentialStore::open(&path).expect("open locked v2");
    let mut out = Vec::new();
    let err = unlock::set_pin(&mut store, None, NEW_PIN, &mut out)
        .expect_err("the current PIN is required");

    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(blobs(&path), before, "the store is untouched");
    assert_eq!(
        config_value(&path, "provider").as_deref(),
        Some("pin"),
        "the provider is untouched"
    );
}

#[test]
fn set_pin_rejects_a_short_new_pin_before_touching_the_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);

    let mut store = CredentialStore::open(&path).expect("open locked v2");
    let mut out = Vec::new();
    let err = unlock::set_pin(&mut store, Some(PIN), "abc", &mut out)
        .expect_err("a 3-character PIN is a usage error");

    match err {
        Error::InvalidRequest(message) => {
            assert!(message.contains('4'), "names the minimum: {message}");
            assert!(!message.contains("abc"), "never echoes the PIN: {message}");
        }
        other => panic!("expected InvalidRequest, got {other:?}"),
    }
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(blobs(&path), before, "the database is untouched");
    CredentialStore::open_encrypted(&path, PIN).expect("the old PIN still works");
}

#[test]
fn set_pin_with_a_wrong_current_pin_leaves_the_store_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);

    let mut store = CredentialStore::open(&path).expect("open locked v2");
    let mut out = Vec::new();
    let err = unlock::set_pin(&mut store, Some("0000"), NEW_PIN, &mut out)
        .expect_err("a wrong current PIN must fail");

    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
    assert_eq!(blobs(&path), before, "the store is untouched");
    CredentialStore::open_encrypted(&path, PIN).expect("the old PIN still works");
}

#[test]
fn set_pin_on_a_cleartext_store_asks_for_a_migration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let mut store = CredentialStore::open(&path).expect("open v1");
    let mut out = Vec::new();
    let err = unlock::set_pin(&mut store, Some(PIN), NEW_PIN, &mut out)
        .expect_err("v1 has no key to re-seal");

    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert!(out.is_empty(), "nothing is reported on failure");
}

// ---- unlock set-keyring ---------------------------------------------------

#[test]
fn set_keyring_moves_the_store_and_custodies_the_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    unlock::set_keyring(&mut store, Some(PIN), &mut out).expect("set keyring");

    let report = text(&out);
    assert!(
        report.contains("keyring"),
        "names the new provider: {report:?}"
    );
    assert!(
        report.contains("re-encrypted 2 credentials"),
        "counts the re-sealed blobs: {report:?}"
    );
    assert_ne!(blobs(&path), before, "the ciphertexts changed");
    assert_eq!(config_value(&path, "provider").as_deref(), Some("keyring"));
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Keyring);
    assert!(
        secrets.contains(&keyring_account(&path)),
        "the 32-byte key lives in the Secret Service, not in the database"
    );

    // A locked store resolves the session without any PIN.
    let mut reopened = open_with_secrets(&path, &secrets);
    reopened
        .unlock_with_provider(None)
        .expect("no PIN needed for keyring");
    assert_eq!(
        reopened
            .find(RP, Some(&[vec![0xaa; 32]]))
            .expect("find alice")
            .expect("alice exists")
            .private_key_der,
        credential(0xaa, "alice").private_key_der,
        "the provider key decrypts the store"
    );
}

#[test]
fn set_keyring_on_a_cleartext_store_asks_for_a_migration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    let err =
        unlock::set_keyring(&mut store, Some(PIN), &mut out).expect_err("v1 has no key to re-seal");

    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert!(
        !secrets.contains(&keyring_account(&path)),
        "nothing is written to the keyring on failure"
    );
    assert_eq!(config_value(&path, "provider"), None, "nothing was written");
}

#[test]
fn set_keyring_twice_is_a_no_op() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    unlock::set_keyring(&mut store, Some(PIN), &mut out).expect("first activation");
    let after_first = blobs(&path);

    let mut out = Vec::new();
    unlock::set_keyring(&mut store, None, &mut out).expect("second activation");
    let report = text(&out);
    assert!(
        report.contains("provider unchanged: keyring"),
        "reports that nothing changed: {report:?}"
    );
    assert_eq!(blobs(&path), after_first, "the blobs are untouched");
}

#[test]
fn set_keyring_with_a_wrong_pin_leaves_the_keyring_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    let err =
        unlock::set_keyring(&mut store, Some("0000"), &mut out).expect_err("a wrong PIN must fail");

    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
    assert_eq!(blobs(&path), before, "the store is untouched");
    assert!(
        !secrets.contains(&keyring_account(&path)),
        "no key is custodied for a store that was never re-encrypted"
    );
}

#[test]
fn set_keyring_aborts_when_the_stored_key_does_not_read_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = std::fs::read(&path).expect("read database");
    let secrets = Arc::new(CorruptingSecretStore::default());

    let mut store = CredentialStore::open_with_secret_store(&path, secrets.clone())
        .expect("open with the corrupting secret service");
    let mut out = Vec::new();
    let err = unlock::set_keyring(&mut store, Some(PIN), &mut out)
        .expect_err("a key that does not read back must abort the move");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert!(
        err.to_string().contains("nothing was changed"),
        "the error says the store is intact: {err}"
    );
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database is byte-identical"
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("pin"));
    assert!(
        !secrets.inner.contains(&keyring_account(&path)),
        "the unreadable entry is not left behind"
    );
}

#[test]
fn a_failed_rekey_from_pin_removes_the_new_keyring_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let secrets = Arc::new(MemorySecretStore::new());
    install_rekey_failure(&path);
    let before = std::fs::read(&path).expect("read database");

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    let err = unlock::set_keyring(&mut store, Some(PIN), &mut out)
        .expect_err("the simulated rekey failure must surface");

    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database is byte-identical"
    );
    assert_eq!(
        config_value(&path, "provider").as_deref(),
        Some("pin"),
        "the previous provider stays in force"
    );
    assert!(
        !secrets.contains(&keyring_account(&path)),
        "the key custodied before the failed move is compensated away"
    );
    CredentialStore::open_encrypted(&path, PIN).expect("the old PIN still opens the store");
}

#[test]
fn set_keyring_is_not_a_noop_without_the_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    {
        let mut store = open_with_secrets(&path, &secrets);
        let mut out = Vec::new();
        unlock::set_keyring(&mut store, Some(PIN), &mut out).expect("set keyring");
    }
    assert!(secrets.remove(&keyring_account(&path)), "wipe the entry");
    let before = std::fs::read(&path).expect("read database");

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    let err = unlock::set_keyring(&mut store, None, &mut out)
        .expect_err("without the entry the store is unopenable, not unchanged");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert_eq!(err.code(), "UNLOCK_UNAVAILABLE");
    assert!(
        err.to_string().contains("unlock set-pin"),
        "the error names the recovery path: {err}"
    );
    assert!(out.is_empty(), "nothing is reported as a successful no-op");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the store is untouched"
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("keyring"));
}

#[test]
fn set_pin_from_keyring_needs_only_the_new_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    unlock::set_keyring(&mut store, Some(PIN), &mut out).expect("set keyring");

    let mut out = Vec::new();
    unlock::set_pin(&mut store, None, NEW_PIN, &mut out).expect("back to pin");
    assert!(
        text(&out).contains("re-encrypted 2 credentials"),
        "reports the re-seal: {:?}",
        text(&out)
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("pin"));
    assert!(
        !secrets.contains(&keyring_account(&path)),
        "the keyring entry is removed once the store no longer uses it"
    );

    CredentialStore::open_encrypted(&path, NEW_PIN).expect("the new PIN opens the store");
}

#[test]
fn set_pin_when_the_keyring_entry_is_gone_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let secrets = Arc::new(MemorySecretStore::new());

    {
        let mut store = open_with_secrets(&path, &secrets);
        let mut out = Vec::new();
        unlock::set_keyring(&mut store, Some(PIN), &mut out).expect("set keyring");
    }
    assert!(secrets.remove(&keyring_account(&path)), "wipe the entry");

    let mut store = open_with_secrets(&path, &secrets);
    let mut out = Vec::new();
    let err = unlock::set_pin(&mut store, None, NEW_PIN, &mut out)
        .expect_err("without the key there is nothing to re-encrypt");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert_eq!(err.code(), "UNLOCK_UNAVAILABLE");
    assert!(out.is_empty(), "nothing is reported on failure");
}

// ---- unlock set-tpm2 ------------------------------------------------------

#[cfg(feature = "tpm2")]
fn open_with_tpm(path: &Path, tpm: &Arc<MemoryTpm>) -> CredentialStore {
    CredentialStore::open_with_tpm_backend(path, tpm.clone()).expect("open with the software TPM")
}

#[cfg(feature = "tpm2")]
fn sealed_blob(path: &Path) -> PathBuf {
    path.parent().expect("database dir").join(TPM_BLOB_NAME)
}

/// Moves the store at `path` to `tpm2` through the CLI function.
#[cfg(feature = "tpm2")]
fn switch_to_tpm2(path: &Path, tpm: &Arc<MemoryTpm>) {
    let mut store = open_with_tpm(path, tpm);
    let mut out = Vec::new();
    unlock::set_tpm2(&mut store, Some(PIN), &mut out).expect("set tpm2");
}

#[test]
#[cfg(feature = "tpm2")]
fn set_tpm2_seals_the_key_and_reesals_the_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = blobs(&path);
    let tpm = Arc::new(MemoryTpm::new());

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    unlock::set_tpm2(&mut store, Some(PIN), &mut out).expect("set tpm2");

    let report = text(&out);
    assert!(
        report.contains("tpm2"),
        "names the new provider: {report:?}"
    );
    assert!(
        report.contains("re-encrypted 2 credentials"),
        "counts the re-sealed blobs: {report:?}"
    );
    assert_ne!(blobs(&path), before, "the ciphertexts changed");
    assert_eq!(config_value(&path, "provider").as_deref(), Some("tpm2"));
    assert_eq!(store.provider().expect("provider"), UnlockProvider::Tpm2);
    assert!(
        sealed_blob(&path).exists(),
        "the master key is sealed next to the database"
    );

    // A locked store resolves the session without any PIN.
    let mut reopened = open_with_tpm(&path, &tpm);
    reopened
        .unlock_with_provider(None)
        .expect("no PIN needed for tpm2");
    assert_eq!(
        reopened
            .find(RP, Some(&[vec![0xaa; 32]]))
            .expect("find alice")
            .expect("alice exists")
            .private_key_der,
        credential(0xaa, "alice").private_key_der,
        "the unsealed key decrypts the store"
    );
}

#[test]
#[cfg(feature = "tpm2")]
fn set_tpm2_without_a_tpm_leaves_the_store_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = std::fs::read(&path).expect("read database");
    let tpm = Arc::new(MemoryTpm::unavailable());

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    let err = unlock::set_tpm2(&mut store, Some(PIN), &mut out)
        .expect_err("without a TPM there is nothing to seal to");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert_eq!(err.code(), "UNLOCK_UNAVAILABLE");
    assert!(
        err.to_string().contains("tss"),
        "the message points at the group: {err}"
    );
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database is untouched"
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("pin"));
    assert!(
        !sealed_blob(&path).exists(),
        "no sealed material is left behind"
    );
}

#[test]
#[cfg(feature = "tpm2")]
fn set_tpm2_twice_is_a_no_op() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let tpm = Arc::new(MemoryTpm::new());

    switch_to_tpm2(&path, &tpm);
    let after_first = blobs(&path);

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    unlock::set_tpm2(&mut store, None, &mut out).expect("second activation");
    let report = text(&out);
    assert!(
        report.contains("provider unchanged: tpm2"),
        "reports that nothing changed: {report:?}"
    );
    assert_eq!(blobs(&path), after_first, "the blobs are untouched");
}

#[test]
#[cfg(feature = "tpm2")]
fn set_tpm2_aborts_when_the_blob_does_not_unseal_to_the_same_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = std::fs::read(&path).expect("read database");
    let backend = Arc::new(CorruptingTpm {
        inner: MemoryTpm::new(),
    });

    let mut store = CredentialStore::open_with_tpm_backend(&path, backend)
        .expect("open with the corrupting TPM");
    let mut out = Vec::new();
    let err = unlock::set_tpm2(&mut store, Some(PIN), &mut out)
        .expect_err("a blob that unseals to another key must abort the move");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert!(
        err.to_string().contains("nothing was changed"),
        "the error says the store is intact: {err}"
    );
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database is byte-identical"
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("pin"));
    assert!(
        !sealed_blob(&path).exists(),
        "the blob sealed before the aborted move is removed"
    );
}

#[test]
#[cfg(feature = "tpm2")]
fn a_failed_rekey_from_pin_removes_the_new_sealed_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let tpm = Arc::new(MemoryTpm::new());
    install_rekey_failure(&path);
    let before = std::fs::read(&path).expect("read database");

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    let err = unlock::set_tpm2(&mut store, Some(PIN), &mut out)
        .expect_err("the simulated rekey failure must surface");

    assert!(matches!(err, Error::StorageError(_)), "got {err:?}");
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database is byte-identical"
    );
    assert_eq!(
        config_value(&path, "provider").as_deref(),
        Some("pin"),
        "the previous provider stays in force"
    );
    assert!(
        !sealed_blob(&path).exists(),
        "the blob sealed before the failed move is compensated away"
    );
    CredentialStore::open_encrypted(&path, PIN).expect("the old PIN still opens the store");
}

#[test]
#[cfg(feature = "tpm2")]
fn set_tpm2_is_not_a_noop_without_the_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let tpm = Arc::new(MemoryTpm::new());

    switch_to_tpm2(&path, &tpm);
    std::fs::remove_file(sealed_blob(&path)).expect("wipe the sealed blob");
    let before = std::fs::read(&path).expect("read database");

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    let err = unlock::set_tpm2(&mut store, None, &mut out)
        .expect_err("without the blob the store is unopenable, not unchanged");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert!(
        err.to_string().contains("unlock set-tpm2"),
        "the error names the recovery command: {err}"
    );
    assert!(out.is_empty(), "nothing is reported as a successful no-op");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the store is untouched"
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("tpm2"));
}

#[test]
#[cfg(feature = "tpm2")]
fn set_pin_from_tpm2_needs_only_the_new_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let tpm = Arc::new(MemoryTpm::new());

    switch_to_tpm2(&path, &tpm);
    assert!(sealed_blob(&path).exists());

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    unlock::set_pin(&mut store, None, NEW_PIN, &mut out).expect("back to pin");
    assert!(
        text(&out).contains("re-encrypted 2 credentials"),
        "reports the re-seal: {:?}",
        text(&out)
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("pin"));
    assert!(
        !sealed_blob(&path).exists(),
        "the sealed blob is removed once the store no longer uses it"
    );

    CredentialStore::open_encrypted(&path, NEW_PIN).expect("the new PIN opens the store");
}

#[test]
#[cfg(feature = "tpm2")]
fn set_keyring_from_tpm2_unseals_the_current_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let tpm = Arc::new(MemoryTpm::new());
    let secrets = Arc::new(MemorySecretStore::new());

    switch_to_tpm2(&path, &tpm);

    let mut store =
        CredentialStore::open_with_backends(&path, Some(secrets.clone()), Some(tpm.clone()))
            .expect("open with both backends");
    let mut out = Vec::new();
    unlock::set_keyring(&mut store, None, &mut out).expect("move to keyring");

    assert_eq!(config_value(&path, "provider").as_deref(), Some("keyring"));
    assert!(
        secrets.contains(&keyring_account(&path)),
        "the new key reached the Secret Service"
    );
    assert!(
        !sealed_blob(&path).exists(),
        "the sealed blob is removed once the store no longer uses it"
    );
}

#[test]
#[cfg(feature = "tpm2")]
fn set_pin_when_the_sealed_blob_is_gone_is_unlock_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let tpm = Arc::new(MemoryTpm::new());

    switch_to_tpm2(&path, &tpm);
    std::fs::remove_file(sealed_blob(&path)).expect("wipe the sealed blob");

    let mut store = open_with_tpm(&path, &tpm);
    let mut out = Vec::new();
    let err = unlock::set_pin(&mut store, None, NEW_PIN, &mut out)
        .expect_err("without the sealed key there is nothing to re-encrypt");

    assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    assert_eq!(err.code(), "UNLOCK_UNAVAILABLE");
    assert!(out.is_empty(), "nothing is reported on failure");
    assert_eq!(config_value(&path, "provider").as_deref(), Some("tpm2"));
}

// ---- binary ---------------------------------------------------------------

/// Runs the binary with `args` and a sandboxed data directory.
fn run_binary(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_immurok-passkey"))
        .args(args)
        .env("IMMUROK_PASSKEY_DATA_DIR", data_dir)
        .env_remove("XDG_DATA_HOME")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_SOCKET")
        .env_remove(MOCK_KEYRING_ENV)
        .env_remove(MOCK_TPM_DEVICE_ENV)
        .stdin(Stdio::null())
        .output()
        .expect("run binary")
}

/// Runs the binary feeding `input` to stdin and `env` to its environment.
fn run_binary_with_stdin(
    data_dir: &Path,
    args: &[&str],
    input: &str,
    env: &[(&str, &Path)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_immurok-passkey"));
    command
        .args(args)
        .env("IMMUROK_PASSKEY_DATA_DIR", data_dir)
        .env_remove("XDG_DATA_HOME")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_SOCKET")
        .env_remove(MOCK_KEYRING_ENV)
        .env_remove(MOCK_TPM_DEVICE_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }

    let mut child = command.spawn().expect("spawn binary");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait for binary")
}

fn mock_keyring(dir: &Path) -> PathBuf {
    dir.join("mock-keyring")
}

#[test]
fn unlock_provider_reports_the_store_through_the_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let output = run_binary(dir.path(), &["unlock", "provider"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "provider succeeds, stderr: {:?}",
        text(&output.stderr)
    );
    let stdout = text(&output.stdout);
    assert!(stdout.contains("pin"), "names the provider: {stdout:?}");
    assert!(stdout.contains("schema v1"), "names the schema: {stdout:?}");
}

#[test]
fn unlock_provider_on_a_missing_store_creates_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");

    let output = run_binary(dir.path(), &["unlock", "provider"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "a missing store is a failure, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("no credential store"),
        "explains the missing store: {stderr:?}"
    );
    assert_eq!(
        std::fs::read_dir(dir.path())
            .expect("read data dir")
            .count(),
        0,
        "`unlock provider` creates nothing"
    );
}

#[test]
fn unlock_provider_does_not_touch_a_cleartext_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);
    let before = std::fs::read(&path).expect("read database");

    let output = run_binary(dir.path(), &["unlock", "provider"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "provider succeeds, stderr: {:?}",
        text(&output.stderr)
    );
    let stdout = text(&output.stdout);
    assert!(stdout.contains("schema v1"), "reports v1: {stdout:?}");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "reporting the provider must not apply the v2 schema to a v1 store"
    );
}

#[test]
fn unlock_set_keyring_without_the_entry_exits_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let keyring = mock_keyring(dir.path());
    let env = &[(MOCK_KEYRING_ENV, keyring.as_path())];

    let first = run_binary_with_stdin(dir.path(), &["unlock", "set-keyring"], "1234\n", env);
    assert_eq!(
        first.status.code(),
        Some(0),
        "set-keyring succeeds, stderr: {:?}",
        text(&first.stderr)
    );
    std::fs::remove_file(&keyring).expect("wipe the mock keyring");
    let before = std::fs::read(&path).expect("read database");

    let again = run_binary_with_stdin(dir.path(), &["unlock", "set-keyring"], "", env);
    assert_eq!(
        again.status.code(),
        Some(1),
        "no entry means the store is unopenable, stderr: {:?}",
        text(&again.stderr)
    );
    let stderr = text(&again.stderr);
    assert!(
        stderr.contains("no keyring entry"),
        "explains the missing entry: {stderr:?}"
    );
    assert!(
        stderr.contains("unlock set-pin"),
        "names the recovery command: {stderr:?}"
    );
    assert!(
        text(&again.stdout).is_empty(),
        "no false 'unchanged' report: {:?}",
        text(&again.stdout)
    );
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the store is untouched"
    );
    assert_eq!(config_value(&path, "provider").as_deref(), Some("keyring"));
}

#[test]
fn unlock_set_keyring_round_trips_through_the_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let keyring = mock_keyring(dir.path());
    let env = &[(MOCK_KEYRING_ENV, keyring.as_path())];

    let output = run_binary_with_stdin(dir.path(), &["unlock", "set-keyring"], "1234\n", env);
    assert_eq!(
        output.status.code(),
        Some(0),
        "set-keyring succeeds, stderr: {:?}",
        text(&output.stderr)
    );
    let stdout = text(&output.stdout);
    assert!(stdout.contains("keyring"), "names it: {stdout:?}");
    assert!(
        stdout.contains("re-encrypted 2 credentials"),
        "counts the blobs: {stdout:?}"
    );
    assert!(
        !stdout.contains("1234") && !text(&output.stderr).contains("1234"),
        "the PIN never reaches stdout nor stderr"
    );
    assert!(
        text(&output.stderr).contains(MOCK_KEYRING_ENV),
        "the debug mock warns that the key is on disk in the clear: {:?}",
        text(&output.stderr)
    );
    assert!(keyring.exists(), "the mock keyring holds the key");
    let entries = std::fs::read_to_string(&keyring).expect("read the mock keyring");
    assert!(
        entries.starts_with("mock:"),
        "mock entries use their own account prefix"
    );

    let output = run_binary(dir.path(), &["unlock", "provider"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).contains("keyring"),
        "the provider is now keyring: {:?}",
        text(&output.stdout)
    );

    // Re-running is a no-op, not a re-encryption.
    let again = run_binary_with_stdin(dir.path(), &["unlock", "set-keyring"], "", env);
    assert_eq!(
        again.status.code(),
        Some(0),
        "idempotent, stderr: {:?}",
        text(&again.stderr)
    );
    assert!(
        text(&again.stdout).contains("re-encrypted 0 credentials"),
        "nothing is re-encrypted: {:?}",
        text(&again.stdout)
    );
}

#[test]
fn unlock_set_pin_from_keyring_needs_only_the_new_pin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let keyring = mock_keyring(dir.path());
    let env = &[(MOCK_KEYRING_ENV, keyring.as_path())];

    let to_keyring = run_binary_with_stdin(dir.path(), &["unlock", "set-keyring"], "1234\n", env);
    assert_eq!(
        to_keyring.status.code(),
        Some(0),
        "set-keyring succeeds, stderr: {:?}",
        text(&to_keyring.stderr)
    );

    let to_pin = run_binary_with_stdin(dir.path(), &["unlock", "set-pin"], "987654\n", env);
    assert_eq!(
        to_pin.status.code(),
        Some(0),
        "set-pin succeeds with one line, stderr: {:?}",
        text(&to_pin.stderr)
    );
    assert!(
        text(&to_pin.stdout).contains("re-encrypted 2 credentials"),
        "counts the blobs: {:?}",
        text(&to_pin.stdout)
    );

    let output = run_binary(dir.path(), &["unlock", "provider"]);
    assert!(
        text(&output.stdout).contains("pin"),
        "the provider is pin again: {:?}",
        text(&output.stdout)
    );
    CredentialStore::open_encrypted(&path, NEW_PIN).expect("the new PIN opens the store");
    let err = CredentialStore::open_encrypted(&path, PIN).expect_err("the old PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
}

#[test]
fn unlock_set_pin_reads_the_current_pin_after_the_new_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);

    let output = run_binary_with_stdin(dir.path(), &["unlock", "set-pin"], "987654\n1234\n", &[]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "set-pin succeeds, stderr: {:?}",
        text(&output.stderr)
    );
    assert!(
        text(&output.stdout).contains("re-encrypted 2 credentials"),
        "counts the blobs: {:?}",
        text(&output.stdout)
    );

    CredentialStore::open_encrypted(&path, NEW_PIN).expect("the new PIN opens the store");
    let err = CredentialStore::open_encrypted(&path, PIN).expect_err("the old PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
}

#[test]
fn a_short_new_pin_is_a_usage_error_and_leaves_the_store_byte_identical() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = std::fs::read(&path).expect("read database");

    let output = run_binary_with_stdin(dir.path(), &["unlock", "set-pin"], "abc\n", &[]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "an out-of-range PIN is a usage error, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("PIN must be between"),
        "explains the accepted length: {stderr:?}"
    );
    assert!(!stderr.contains("abc"), "never echoes the PIN: {stderr:?}");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database stays byte-identical"
    );
}

#[test]
#[cfg(feature = "tpm2")]
fn unlock_set_tpm2_without_a_tpm_exits_one_and_leaves_the_store_untouched() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v2(&path);
    let before = std::fs::read(&path).expect("read database");

    // A device node that cannot exist: deterministic on any machine, TPM or not.
    let missing = Path::new("/dev/immurok-passkey-no-tpm");
    let env = &[(MOCK_TPM_DEVICE_ENV, missing)];
    let output = run_binary_with_stdin(dir.path(), &["unlock", "set-tpm2"], "1234\n", env);
    assert_eq!(
        output.status.code(),
        Some(1),
        "an unavailable provider is a domain error, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("TPM2") || stderr.contains("tpm2"),
        "names the provider: {stderr:?}"
    );
    assert!(
        stderr.contains("tss"),
        "explains the group to join: {stderr:?}"
    );
    assert!(
        !stderr.contains(PIN),
        "the current PIN never reaches stderr: {stderr:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database stays byte-identical"
    );
    assert!(
        !dir.path().join(TPM_BLOB_NAME).exists(),
        "no sealed blob is left behind"
    );
}

#[test]
fn a_positional_pin_after_unlock_is_rejected_without_being_echoed() {
    let dir = tempfile::tempdir().expect("tempdir");

    for args in [
        &["unlock", "set-pin", "1234"][..],
        &["unlock", "set-keyring", "1234"][..],
        &["unlock", "set-pin", "--pin=1234"][..],
        &["unlock", "set-keyring", "--pin", "1234"][..],
    ] {
        let output = run_binary(dir.path(), args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "usage error for {args:?}, stderr: {:?}",
            text(&output.stderr)
        );
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("stdin"),
            "points at stdin for {args:?}: {stderr:?}"
        );
        assert!(
            !stderr.contains("1234"),
            "the rejected PIN is not echoed for {args:?}: {stderr:?}"
        );
        assert!(
            text(&output.stdout).is_empty(),
            "stdout stays clean for {args:?}"
        );
    }
}
