//! The `keyring` unlock provider: 32 random bytes custodied by the desktop
//! Secret Service (D-Bus), never written to disk or to the database.
//!
//! A store using this provider keeps `provider = keyring` in `storage_config`
//! and nothing else: the master key lives in the login keyring under a service
//! (`immurok-passkey`) and an account derived from the database path.
//!
//! The [`SecretStore`] trait keeps the crypto side independent from D-Bus:
//! [`SecretServiceStore`] is the production backend and the debug-only
//! `test_support::MemorySecretStore` an in-process one used by tests.
//!
//! Every failure to *reach* or *read* the Secret Service surfaces as
//! [`Error::UnlockUnavailable`]; there is no fallback to the PIN or to cleartext.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::age_wrapper::{MASTER_KEY_LEN, MasterKey};
use crate::error::Error;

/// Name of the Secret Service entry collection used by this project.
pub const SECRET_SERVICE: &str = "immurok-passkey";

/// Prefix of the account name (`master-key:<16 hex>`).
const ACCOUNT_PREFIX: &str = "master-key:";

/// Custodian of the provider's 32-byte master key.
///
/// Implementations are `Send + Sync` because the native host resolves a session
/// per frame and the CLI keeps one store per process.
pub trait SecretStore: Send + Sync {
    /// Reads the key stored under `account`.
    ///
    /// `Ok(None)` means "there is no entry", which callers turn into
    /// [`Error::UnlockUnavailable`]. A backend that cannot be reached is an
    /// error, never `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the backend is unreachable or
    /// the entry does not hold exactly [`MASTER_KEY_LEN`] bytes.
    fn get(&self, account: &str) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>, Error>;

    /// Stores `key` under `account`, replacing any previous value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the backend cannot be reached
    /// or refuses the write.
    fn set(&self, account: &str, key: &MasterKey) -> Result<(), Error>;

    /// Deletes the entry under `account`; a missing entry is not an error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the backend cannot be reached.
    fn delete(&self, account: &str) -> Result<(), Error>;
}

/// Account name of the keyring entry that belongs to `db_path`.
///
/// The name is `master-key:` plus the first 16 hex characters of the SHA-256 of
/// the database path, so two stores never share an entry and the filesystem
/// path itself is not copied into the keyring.
#[must_use]
pub fn keyring_account(db_path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(db_path.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    format!("{ACCOUNT_PREFIX}{}", hex::encode(&digest[..8]))
}

/// A fresh 32-byte master key from the operating system CSPRNG.
///
/// # Errors
///
/// Returns [`Error::CryptoError`] when the OS RNG is unavailable.
pub fn generate_master_key() -> Result<MasterKey, Error> {
    let mut bytes = [0u8; MASTER_KEY_LEN];
    let result = OsRng.try_fill_bytes(&mut bytes);
    let key = MasterKey::new(bytes);
    // `bytes` was copied into `key`; wipe the stack copy either way.
    bytes.zeroize();
    result.map_err(|err| Error::CryptoError(format!("OS RNG unavailable: {err}")))?;
    Ok(key)
}

/// Turns a raw backend secret into a master key, rejecting wrong lengths.
///
/// The intermediate fixed-size buffer is wiped on drop; [`MasterKey`] owns the
/// copy that outlives it.
fn master_key_from_secret(secret: &[u8]) -> Result<MasterKey, Error> {
    let bytes = Zeroizing::new(<[u8; MASTER_KEY_LEN]>::try_from(secret).map_err(|_| {
        Error::UnlockUnavailable(format!(
            "keyring entry holds {} bytes, expected {MASTER_KEY_LEN}",
            secret.len()
        ))
    })?);
    Ok(MasterKey::new(*bytes))
}

/// Provider handle bound to one account of a [`SecretStore`].
#[derive(Clone)]
pub struct KeyringProvider {
    store: Arc<dyn SecretStore>,
    account: String,
}

impl KeyringProvider {
    /// Binds `store` to an explicit account name.
    #[must_use]
    pub fn new(store: Arc<dyn SecretStore>, account: impl Into<String>) -> Self {
        Self {
            store,
            account: account.into(),
        }
    }

    /// Binds `store` to the account derived from `db_path`.
    #[must_use]
    pub fn for_database(store: Arc<dyn SecretStore>, db_path: &Path) -> Self {
        Self::new(store, keyring_account(db_path))
    }

    /// The account this provider reads and writes.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Loads the master key custodied for this account.
    ///
    /// A missing entry is an actionable [`Error::UnlockUnavailable`]: it names
    /// the recovery path instead of only stating that nothing was found.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when there is no entry or the
    /// backend cannot be reached.
    pub fn load(&self) -> Result<MasterKey, Error> {
        match self.store.get(&self.account)? {
            Some(secret) => Ok(MasterKey::new(*secret)),
            None => Err(Error::UnlockUnavailable(format!(
                "no keyring entry `{}` for service `{SECRET_SERVICE}`; restore it in the \
                 desktop keyring or switch to another provider with \
                 `immurok-passkey unlock set-pin`",
                self.account
            ))),
        }
    }

    /// Generates a fresh random key and stores it, replacing any previous one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the backend cannot be reached
    /// and [`Error::CryptoError`] when the OS RNG fails.
    pub fn store_key(&self) -> Result<MasterKey, Error> {
        let key = generate_master_key()?;
        self.store.set(&self.account, &key)?;
        Ok(key)
    }

    /// Deletes the entry; deleting a missing entry succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the backend cannot be reached.
    pub fn remove_key(&self) -> Result<(), Error> {
        self.store.delete(&self.account)
    }
}

impl fmt::Debug for KeyringProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyringProvider")
            .field("service", &SECRET_SERVICE)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Production backend: the desktop Secret Service over D-Bus.
///
/// `keyring` is built with `sync-secret-service`, so no async runtime is
/// required. A missing entry is `Ok(None)`; every other failure (service not
/// running, locked collection, D-Bus error) is [`Error::UnlockUnavailable`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SecretServiceStore;

impl SecretServiceStore {
    /// Creates the stateless handle.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Maps a `keyring` failure into the wire-level "unlock unavailable" error.
fn secret_service_error(err: keyring::Error) -> Error {
    Error::UnlockUnavailable(format!("secret service: {err}"))
}

impl SecretStore for SecretServiceStore {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>, Error> {
        let entry = keyring::Entry::new(SECRET_SERVICE, account).map_err(secret_service_error)?;
        match entry.get_secret() {
            // The crate hands back a plain Vec: move it into a wiping buffer.
            Ok(secret) => {
                let secret = Zeroizing::new(secret);
                master_key_from_secret(secret.as_slice())
                    .map(|key| Some(Zeroizing::new(*key.as_bytes())))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(secret_service_error(err)),
        }
    }

    fn set(&self, account: &str, key: &MasterKey) -> Result<(), Error> {
        let entry = keyring::Entry::new(SECRET_SERVICE, account).map_err(secret_service_error)?;
        entry
            .set_secret(key.as_bytes())
            .map_err(secret_service_error)
    }

    fn delete(&self, account: &str) -> Result<(), Error> {
        let entry = keyring::Entry::new(SECRET_SERVICE, account).map_err(secret_service_error)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(secret_service_error(err)),
        }
    }
}

/// Test-only backends: compiled out of release builds.
///
/// They exist so the CLI can be exercised end to end in a process test on a
/// machine without a running Secret Service or TPM, and they are selected only
/// through [`MOCK_FILE_ENV`] (file store) or by explicit injection (memory
/// store), never in production.
#[cfg(debug_assertions)]
pub mod test_support {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard};

    use super::{MASTER_KEY_LEN, MasterKey, SecretStore, Zeroizing, master_key_from_secret};
    use crate::error::Error;

    /// Environment variable that points the debug binary at a mock keyring file.
    pub const MOCK_FILE_ENV: &str = "IMMUROK_PASSKEY_KEYRING_MOCK_FILE";

    /// Prefix of the account names written to the mock file, so an entry it
    /// creates can never collide with a real Secret Service account.
    const MOCK_ACCOUNT_PREFIX: &str = "mock:";

    /// Warning printed when the debug-only file store is selected.
    ///
    /// The file holds the master key in the clear and typically lives under
    /// `/tmp`; a developer who exports the variable must know it.
    fn warn_about_mock_file(path: &std::path::Path) {
        eprintln!(
            "warning: {MOCK_FILE_ENV} is set; the master key is kept in plain text at {} \
             (debug builds only)",
            path.display()
        );
    }

    /// In-process [`SecretStore`] used by tests and headless setups.
    ///
    /// Only compiled in debug builds, together with the other test doubles, so
    /// a release binary can never be pointed at it.
    #[derive(Debug, Default)]
    pub struct MemorySecretStore {
        entries: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    }

    impl MemorySecretStore {
        /// Creates an empty store.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        fn entries(&self) -> MutexGuard<'_, HashMap<String, Zeroizing<Vec<u8>>>> {
            // A poisoned lock only means another thread panicked while holding
            // it; the map itself is still consistent, so recover instead of
            // panicking.
            match self.entries.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            }
        }

        /// Seeds an entry with raw bytes (used to simulate a corrupt secret).
        pub fn insert_raw(&self, account: &str, secret: &[u8]) {
            self.entries()
                .insert(account.to_owned(), Zeroizing::new(secret.to_vec()));
        }

        /// Seeds an entry with a full-length key.
        pub fn insert(&self, account: &str, key: [u8; MASTER_KEY_LEN]) {
            self.entries()
                .insert(account.to_owned(), Zeroizing::new(key.to_vec()));
        }

        /// Removes an entry, reporting whether it existed.
        pub fn remove(&self, account: &str) -> bool {
            self.entries().remove(account).is_some()
        }

        /// Whether an entry exists.
        #[must_use]
        pub fn contains(&self, account: &str) -> bool {
            self.entries().contains_key(account)
        }
    }

    impl SecretStore for MemorySecretStore {
        fn get(&self, account: &str) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>, Error> {
            match self.entries().get(account) {
                Some(secret) => master_key_from_secret(secret.as_slice())
                    .map(|key| Some(Zeroizing::new(*key.as_bytes()))),
                None => Ok(None),
            }
        }

        fn set(&self, account: &str, key: &MasterKey) -> Result<(), Error> {
            self.insert(account, *key.as_bytes());
            Ok(())
        }

        fn delete(&self, account: &str) -> Result<(), Error> {
            self.remove(account);
            Ok(())
        }
    }

    /// One `mock:<account> hex-key` entry per line, mode `0600`.
    #[derive(Debug, Clone)]
    pub struct FileSecretStore {
        path: PathBuf,
    }

    impl FileSecretStore {
        /// Opens (or creates on first write) the file at `path`.
        #[must_use]
        pub fn new(path: impl Into<PathBuf>) -> Self {
            Self { path: path.into() }
        }

        /// Reads [`MOCK_FILE_ENV`]; `None` when it is unset or empty.
        ///
        /// Emits a one-line warning on stderr when it selects the file store,
        /// because the key is written in the clear.
        #[must_use]
        pub fn from_env() -> Option<Self> {
            let path = std::env::var_os(MOCK_FILE_ENV)
                .map(PathBuf::from)
                .filter(|path| !path.as_os_str().is_empty())?;
            warn_about_mock_file(&path);
            Some(Self::new(path))
        }

        fn read_lines(&self) -> Result<Vec<(String, String)>, Error> {
            // Only a missing file means "no entries"; permission, encoding and
            // other I/O failures must never masquerade as an empty keyring.
            let contents = match std::fs::read_to_string(&self.path) {
                Ok(contents) => contents,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(err) => {
                    return Err(Error::UnlockUnavailable(format!(
                        "mock keyring `{}`: {err}",
                        self.path.display()
                    )));
                }
            };
            Ok(contents
                .lines()
                .filter_map(|line| {
                    let (account, key) = line.split_once(' ')?;
                    Some((account.to_owned(), key.to_owned()))
                })
                .collect())
        }

        fn write_lines(&self, lines: &[(String, String)]) -> Result<(), Error> {
            let body: String = lines
                .iter()
                .map(|(account, key)| format!("{account} {key}\n"))
                .collect();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            use std::io::Write as _;
            let mut file = options.open(&self.path).map_err(|err| {
                Error::UnlockUnavailable(format!("mock keyring `{}`: {err}", self.path.display()))
            })?;
            file.write_all(body.as_bytes()).map_err(|err| {
                Error::UnlockUnavailable(format!("mock keyring `{}`: {err}", self.path.display()))
            })
        }
    }

    impl FileSecretStore {
        /// File account name for `account`; the prefix keeps mock entries
        /// distinguishable from real Secret Service accounts.
        fn file_account(account: &str) -> String {
            format!("{MOCK_ACCOUNT_PREFIX}{account}")
        }
    }

    impl SecretStore for FileSecretStore {
        fn get(&self, account: &str) -> Result<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>, Error> {
            let wanted = Self::file_account(account);
            let Some((_, encoded)) = self
                .read_lines()?
                .into_iter()
                .find(|(name, _)| *name == wanted)
            else {
                return Ok(None);
            };
            let secret = Zeroizing::new(hex::decode(encoded).map_err(|_| {
                Error::UnlockUnavailable("mock keyring: invalid hex entry".to_owned())
            })?);
            master_key_from_secret(secret.as_slice())
                .map(|key| Some(Zeroizing::new(*key.as_bytes())))
        }

        fn set(&self, account: &str, key: &MasterKey) -> Result<(), Error> {
            let file_account = Self::file_account(account);
            let mut lines = self.read_lines()?;
            lines.retain(|(name, _)| *name != file_account);
            lines.push((file_account, hex::encode(key.as_bytes())));
            self.write_lines(&lines)
        }

        fn delete(&self, account: &str) -> Result<(), Error> {
            let file_account = Self::file_account(account);
            let mut lines = self.read_lines()?;
            lines.retain(|(name, _)| *name != file_account);
            self.write_lines(&lines)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_never_contains_the_path() {
        let account = keyring_account(Path::new("/home/alice/credentials.db"));
        assert!(account.starts_with("master-key:"));
        assert_eq!(account.len(), "master-key:".len() + 16);
        assert!(!account.contains("alice"));
    }

    #[test]
    fn generated_keys_are_32_bytes_and_distinct() {
        let first = generate_master_key().expect("first");
        let second = generate_master_key().expect("second");
        assert_eq!(first.as_bytes().len(), MASTER_KEY_LEN);
        assert_ne!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    #[cfg(all(unix, debug_assertions))]
    fn an_unreadable_mock_file_is_not_reported_as_missing() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mock-keyring");
        std::fs::write(&path, "mock:master-key:abcd 00\n").expect("write mock keyring");
        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o000);
        std::fs::set_permissions(&path, permissions).expect("chmod 000");
        if std::fs::read_to_string(&path).is_ok() {
            // Running as root: mode 000 does not deny the read, so there is no
            // permission failure to assert.
            return;
        }

        let store = test_support::FileSecretStore::new(&path);
        let err = store
            .get("master-key:abcd")
            .expect_err("a permission error must not look like a missing entry");
        assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
        assert!(
            err.to_string().contains("mock keyring"),
            "names the file: {err}"
        );

        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(&path, permissions).expect("restore mode");
    }
}
