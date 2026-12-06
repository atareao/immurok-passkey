//! SQLite credential store.
//!
//! One [`CredentialStore`] holds a single [`rusqlite::Connection`] for the whole
//! process. The directory is created with mode `0700` and the database file is
//! forced to `0600`, correcting looser permissions if it already exists.
//!
//! # Two schema versions
//!
//! - **v1 (cleartext):** `private_key_der` holds the PKCS#8 DER key in the
//!   clear. This is the Fase 1 layout and it is only kept for compatibility.
//! - **v2 (encrypted):** the key lives in `encrypted_blob` as an armored age
//!   ciphertext bound to a PIN-derived master key, and `private_key_der` is
//!   `NULL`. Metadata (relying party, user handle, counters) stays in the
//!   clear.
//! - **v3 (encrypted + generation):** v2 plus the `storage_config.key_epoch`
//!   column. `rekey` bumps it inside its transaction and every insert checks it
//!   inside its own write, so a request that captured an older key generation
//!   can never persist a credential sealed with a replaced key. Opening a v2
//!   store migrates it to v3 with a plain `ALTER TABLE`: no blob is rewritten
//!   and no extra secret is asked for.
//!
//! `storage_config` records `schema_version`, the store-wide Argon2 `kdf_salt`,
//! a `canary` blob, the active `provider` and the `key_epoch` column. The canary is a fixed 16-byte plaintext encrypted with
//! the master key: opening a store derives the key and decrypts the canary, so
//! a wrong PIN is detected without touching any credential.
//!
//! # Supplying the PIN
//!
//! The PIN arrives with every native-messaging request, so the host derives a
//! [`PinSession`] per request ([`CredentialStore::unlock`]) and calls the
//! `*_with` methods with it. [`CredentialStore::open_encrypted`] caches the
//! session for the process and exists for the CLI and the tests.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::types::Value;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior, params,
    params_from_iter,
};
use tracing::debug;

use crate::crypto::age_wrapper::{
    AgeEncryptor, Argon2Params, BLOB_VERSION, EncryptedBlob, MasterKey, RotationSet, SALT_LEN,
    generate_salt,
};
use crate::crypto::keyring_provider::{KeyringProvider, SecretServiceStore, SecretStore};
use crate::crypto::provider::UnlockProvider;
#[cfg(feature = "tpm2")]
use crate::crypto::tpm_provider::{TpmBackend, TpmProvider, TssBackend};
use crate::error::Error;

/// Directory name under the XDG data home.
const DATA_DIR: &str = "immurok-passkey";
/// Database file name.
const DB_FILE: &str = "credentials.db";

/// Longest hex prefix shown by `list`.
const DISPLAY_PREFIX_BYTES: usize = 8;

/// `storage_config` key holding the schema version.
const CONFIG_SCHEMA_VERSION: &str = "schema_version";
/// `storage_config` key holding the base64 Argon2 salt.
const CONFIG_KDF_SALT: &str = "kdf_salt";
/// `storage_config` key holding the base64 canary ciphertext.
const CONFIG_CANARY: &str = "canary";
/// `storage_config` key holding the active [`UnlockProvider`], e.g. `pin`.
const CONFIG_PROVIDER: &str = "provider";

/// Schema version of a cleartext database (Fase 1).
const SCHEMA_VERSION_CLEAR: u32 = 1;
/// First schema version that keeps the keys encrypted.
const SCHEMA_VERSION_ENCRYPTED: u32 = 2;
/// Current schema version: encrypted keys plus the `key_epoch` generation.
const SCHEMA_VERSION_CURRENT: u32 = 3;

/// Fixed plaintext encrypted into the canary, used to validate the PIN.
const CANARY_PLAINTEXT: &[u8] = b"immurok-canary!\x00";

/// Shared column list for full credential rows.
const CREDENTIAL_COLUMNS: &str = "credential_id, rp_id, user_id, user_name, \
     private_key_der, encrypted_blob, sign_count, discoverable, user_display_name";

/// Recency order used by every lookup: used rows first, newest first.
const RECENCY_ORDER: &str =
    "ORDER BY (last_used_at IS NULL) ASC, last_used_at DESC, created_at DESC";

/// Schema applied to every database. Older databases miss the v2 columns; they
/// are added by [`ensure_schema`].
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS credentials (
    credential_id     BLOB PRIMARY KEY NOT NULL,
    rp_id             TEXT NOT NULL,
    rp_name           TEXT NOT NULL,
    user_id           BLOB NOT NULL,
    user_name         TEXT NOT NULL,
    private_key_der   BLOB,
    encrypted_blob    BLOB,
    discoverable      INTEGER NOT NULL DEFAULT 0,
    user_display_name TEXT NOT NULL DEFAULT '',
    sign_count        INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL,
    last_used_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_credentials_rp_id ON credentials (rp_id);
CREATE TABLE IF NOT EXISTS storage_config (
    key       TEXT PRIMARY KEY,
    value     TEXT NOT NULL,
    key_epoch INTEGER NOT NULL DEFAULT 0
);
";

/// Columns introduced by v2, with the `ALTER TABLE` used on legacy databases.
const V2_COLUMNS: [(&str, &str); 3] = [
    (
        "encrypted_blob",
        "ALTER TABLE credentials ADD COLUMN encrypted_blob BLOB",
    ),
    (
        "discoverable",
        "ALTER TABLE credentials ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "user_display_name",
        "ALTER TABLE credentials ADD COLUMN user_display_name TEXT NOT NULL DEFAULT ''",
    ),
];

/// Column added by v3, with the `ALTER TABLE` used on v2 databases.
const V3_CONFIG_COLUMN: (&str, &str) = (
    "key_epoch",
    "ALTER TABLE storage_config ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0",
);

/// Indexes that must exist in every version.
const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS idx_credentials_rp_id ON credentials (rp_id);
CREATE INDEX IF NOT EXISTS idx_cred_rp_discoverable
    ON credentials (rp_id, discoverable) WHERE discoverable = 1;
";

/// Placeholder that replaces key material in `Debug` output.
const REDACTED_KEY: &str = "<redacted>";

/// A credential to persist after a successful registration.
///
/// `Debug` is written by hand so the PKCS#8 key never reaches a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct NewCredential {
    /// 32-byte credential identifier.
    pub credential_id: Vec<u8>,
    /// Relying party identifier.
    pub rp_id: String,
    /// Relying party display name.
    pub rp_name: String,
    /// Decoded `WebAuthn` user handle.
    pub user_id: Vec<u8>,
    /// Account name.
    pub user_name: String,
    /// PKCS#8 DER private key.
    pub private_key_der: Vec<u8>,
    /// Whether the credential is resident (discoverable).
    pub discoverable: bool,
    /// Human readable account name shown by the picker.
    pub user_display_name: String,
}

impl std::fmt::Debug for NewCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewCredential")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("user_id", &self.user_id)
            .field("user_name", &self.user_name)
            .field("private_key_der", &REDACTED_KEY)
            .field("discoverable", &self.discoverable)
            .field("user_display_name", &self.user_display_name)
            .finish()
    }
}

/// A credential loaded for authentication.
///
/// `Debug` is written by hand so the decrypted PKCS#8 key never reaches a log
/// line.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCredential {
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// Relying party identifier.
    pub rp_id: String,
    /// Decoded user handle.
    pub user_id: Vec<u8>,
    /// Account name.
    pub user_name: String,
    /// PKCS#8 DER private key, decrypted in memory when the store is v2.
    pub private_key_der: Vec<u8>,
    /// Current signature counter.
    pub sign_count: u32,
    /// Whether the credential is resident (discoverable).
    pub discoverable: bool,
    /// Human readable account name.
    pub user_display_name: String,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("user_id", &self.user_id)
            .field("user_name", &self.user_name)
            .field("private_key_der", &REDACTED_KEY)
            .field("sign_count", &self.sign_count)
            .field("discoverable", &self.discoverable)
            .field("user_display_name", &self.user_display_name)
            .finish()
    }
}

/// Picker entry for a resident credential (no secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverableEntry {
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// Relying party identifier.
    pub rp_id: String,
    /// Decoded user handle.
    pub user_id: Vec<u8>,
    /// Account name.
    pub user_name: String,
    /// Human readable account name.
    pub user_display_name: String,
    /// Last successful use, ISO-8601, if any.
    pub last_used_at: Option<String>,
    /// Creation time, ISO-8601.
    pub created_at: String,
}

/// Schema version of the credential database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationStatus {
    /// `1` = cleartext, `2` = encrypted at rest, `3` = encrypted plus the
    /// `key_epoch` generation.
    pub schema_version: u32,
}

/// Outcome of [`CredentialStore::migrate_to_encrypted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    /// Credentials encrypted by this call.
    pub migrated: usize,
    /// Rows that needed no work (already encrypted, or without key material).
    pub skipped: usize,
    /// Whether the database was already at the current encrypted schema (`v3`).
    pub already_v3: bool,
}

/// A per-request unlock session.
///
/// The host receives the PIN (or, with the `keyring`/`tpm2` providers, reads the
/// master key from the provider) with every request, so a session is resolved
/// once per request, validated against the canary and dropped when the request
/// ends. The store keeps no key of its own when it was opened through
/// [`CredentialStore::open`].
pub struct UnlockSession {
    encryptor: AgeEncryptor,
    /// `key_epoch` read when the session was resolved.
    key_epoch: u64,
    /// Provider that supplied the key for this session.
    provider: UnlockProvider,
}

impl UnlockSession {
    /// Key generation this session's master key belongs to.
    ///
    /// [`CredentialStore::insert_with`] re-checks it inside the write, so a
    /// session resolved before a [`CredentialStore::rekey`] cannot persist a
    /// credential sealed with the replaced key.
    #[must_use]
    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Provider that resolved this session.
    #[must_use]
    pub fn provider(&self) -> UnlockProvider {
        self.provider
    }
}

impl std::fmt::Debug for UnlockSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockSession([REDACTED])")
    }
}

/// Historical name of [`UnlockSession`], from when the PIN was the only
/// provider. Kept so existing call sites keep compiling.
pub type PinSession = UnlockSession;

/// Row rendered by the `list` command (no private key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSummary {
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// Relying party identifier.
    pub rp_id: String,
    /// Account name.
    pub user_name: String,
    /// Current signature counter.
    pub sign_count: u32,
    /// Last successful use, ISO-8601, if any.
    pub last_used_at: Option<String>,
}

impl CredentialSummary {
    /// Short lowercase hex prefix of the credential identifier.
    #[must_use]
    pub fn hex_prefix(&self) -> String {
        let end = self.credential_id.len().min(DISPLAY_PREFIX_BYTES);
        hex::encode(&self.credential_id[..end])
    }
}

/// Result of a `revoke` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// Exactly one credential matched and was deleted.
    Deleted {
        /// Deleted credential identifier.
        credential_id: Vec<u8>,
    },
    /// Several credentials matched; nothing was deleted.
    Ambiguous {
        /// Number of matching credentials.
        matches: usize,
    },
    /// No credential matched.
    NotFound,
}

/// Outcome of selecting a discoverable credential for a relying party.
///
/// Used when a `get` arrives without `allowCredentials`: the bridge can only
/// proceed when the choice is unambiguous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UniqueCredential {
    /// Exactly one credential exists for the relying party.
    Only(StoredCredential),
    /// No credential exists for the relying party.
    None,
    /// Two or more credentials exist; the user cannot be inferred.
    Ambiguous,
}

/// Full credential row as read from SQLite, before key decryption.
struct RawCredential {
    credential_id: Vec<u8>,
    rp_id: String,
    user_id: Vec<u8>,
    user_name: String,
    private_key_der: Option<Vec<u8>>,
    encrypted_blob: Option<Vec<u8>>,
    sign_count: i64,
    discoverable: i64,
    user_display_name: String,
}

fn read_raw_credential(row: &Row<'_>) -> rusqlite::Result<RawCredential> {
    Ok(RawCredential {
        credential_id: row.get(0)?,
        rp_id: row.get(1)?,
        user_id: row.get(2)?,
        user_name: row.get(3)?,
        private_key_der: row.get(4)?,
        encrypted_blob: row.get(5)?,
        sign_count: row.get(6)?,
        discoverable: row.get(7)?,
        user_display_name: row.get(8)?,
    })
}

/// Every column needed to rebuild the table during a migration.
struct MigrationRow {
    credential_id: Vec<u8>,
    rp_id: String,
    rp_name: String,
    user_id: Vec<u8>,
    user_name: String,
    private_key_der: Option<Vec<u8>>,
    encrypted_blob: Option<Vec<u8>>,
    discoverable: i64,
    user_display_name: String,
    sign_count: i64,
    created_at: String,
    last_used_at: Option<String>,
}

/// Decrypts an armored age blob with `encryptor`.
///
/// The salt is not needed to decrypt (age uses the identity only); the store
/// keeps a single global salt in `storage_config`.
fn decrypt_key(encryptor: &AgeEncryptor, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    encryptor.decrypt(&EncryptedBlob {
        ciphertext: ciphertext.to_vec(),
        version: BLOB_VERSION,
    })
}

/// Reads and base64-decodes the canary ciphertext from `storage_config`.
fn read_canary_ciphertext(conn: &Connection) -> Result<Vec<u8>, Error> {
    let encoded: String = conn
        .query_row(
            "SELECT value FROM storage_config WHERE key = ?1",
            params![CONFIG_CANARY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| Error::StorageError(format!("read canary: {err}")))?
        .ok_or_else(|| Error::StorageError("encrypted database has no canary".to_owned()))?;
    BASE64
        .decode(encoded.as_bytes())
        .map_err(|err| Error::StorageError(format!("decode canary: {err}")))
}

/// Whether `encryptor` decrypts the canary into the expected plaintext.
///
/// A wrong key and a tampered canary are indistinguishable here on purpose:
/// the caller decides whether that means `INVALID_PIN` or `UNLOCK_UNAVAILABLE`.
fn canary_matches(encryptor: &AgeEncryptor, ciphertext: &[u8]) -> bool {
    decrypt_key(encryptor, ciphertext).is_ok_and(|plaintext| plaintext == CANARY_PLAINTEXT)
}

/// Derives an age encryptor from a PIN and the store-wide salt.
fn derive_encryptor(pin: &str, salt: [u8; SALT_LEN]) -> Result<AgeEncryptor, Error> {
    derive_encryptor_with_params(pin, salt, &Argon2Params::default())
}

/// Derives an age encryptor with explicit Argon2 parameters.
fn derive_encryptor_with_params(
    pin: &str,
    salt: [u8; SALT_LEN],
    params: &Argon2Params,
) -> Result<AgeEncryptor, Error> {
    let master = AgeEncryptor::derive_master_key(pin, &salt, params)?;
    AgeEncryptor::from_master_key_with_salt(master, salt)
}

/// Reads every credential that holds an encrypted key, in one snapshot.
///
/// Rows without key material (`encrypted_blob IS NULL`) have nothing to
/// re-encrypt and are skipped, mirroring the migration.
fn read_encrypted_blobs(conn: &Connection) -> Result<(Vec<Vec<u8>>, Vec<EncryptedBlob>), Error> {
    let mut statement = conn
        .prepare(
            "SELECT credential_id, encrypted_blob FROM credentials
              WHERE encrypted_blob IS NOT NULL",
        )
        .map_err(|err| Error::StorageError(format!("prepare PIN rotation scan: {err}")))?;

    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|err| Error::StorageError(format!("scan encrypted credentials: {err}")))?;

    let mut credential_ids = Vec::new();
    let mut blobs = Vec::new();
    for row in rows {
        let (credential_id, ciphertext) =
            row.map_err(|err| Error::StorageError(format!("read encrypted credential: {err}")))?;
        credential_ids.push(credential_id);
        blobs.push(EncryptedBlob {
            ciphertext,
            version: BLOB_VERSION,
        });
    }
    Ok((credential_ids, blobs))
}

/// Reads the next `credential_id` from a metadata-only cursor.
fn next_credential_id(rows: &mut rusqlite::Rows<'_>) -> Result<Option<Vec<u8>>, Error> {
    let Some(row) = rows
        .next()
        .map_err(|err| Error::StorageError(format!("read unique credential: {err}")))?
    else {
        return Ok(None);
    };
    row.get::<_, Vec<u8>>(0)
        .map(Some)
        .map_err(|err| Error::StorageError(format!("read unique credential: {err}")))
}

/// Converts a raw row into a [`StoredCredential`], decrypting the key when
/// needed.
fn into_stored(
    raw: RawCredential,
    encryptor: Option<&AgeEncryptor>,
) -> Result<StoredCredential, Error> {
    let private_key_der = match (raw.private_key_der, raw.encrypted_blob.as_deref()) {
        // A cleartext row wins: the store has not been migrated yet.
        (Some(der), _) => der,
        (None, Some(blob)) => {
            let encryptor = encryptor.ok_or_else(|| Error::StorageError(LOCKED.to_owned()))?;
            decrypt_key(encryptor, blob)?
        }
        (None, None) => {
            return Err(Error::StorageError(
                "credential has no private key material".to_owned(),
            ));
        }
    };

    Ok(StoredCredential {
        credential_id: raw.credential_id,
        rp_id: raw.rp_id,
        user_id: raw.user_id,
        user_name: raw.user_name,
        private_key_der,
        sign_count: u32::try_from(raw.sign_count)
            .map_err(|_| Error::StorageError("stored sign_count is out of range".to_owned()))?,
        discoverable: raw.discoverable != 0,
        user_display_name: raw.user_display_name,
    })
}

/// Message used when a key is needed but the store holds no session.
const LOCKED: &str =
    "credentials database is encrypted: open it with a PIN or use a per-request session";

/// Synchronous SQLite-backed credential store.
pub struct CredentialStore {
    conn: Connection,
    encryptor: Option<AgeEncryptor>,
    /// Path the database was opened from; the `keyring` account is derived
    /// from it. `None` for in-memory stores.
    db_path: Option<PathBuf>,
    /// Injected Secret Service backend (tests, headless hosts). When absent the
    /// store falls back to the desktop `SecretServiceStore` on demand.
    keyring: Option<KeyringProvider>,
    /// Injected TPM backend (tests, headless hosts). When absent the store
    /// falls back to the real `tss-esapi` backend on demand.
    #[cfg(feature = "tpm2")]
    tpm: Option<TpmProvider>,
}

impl std::fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStore")
            .field(
                "session",
                &if self.encryptor.is_some() {
                    "unlocked"
                } else {
                    "locked"
                },
            )
            .finish_non_exhaustive()
    }
}

impl CredentialStore {
    /// Opens (or creates) the database at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the directory or database cannot be
    /// created, permissions cannot be set, or the schema cannot be applied.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|err| {
                Error::StorageError(format!(
                    "create data directory `{}`: {err}",
                    parent.display()
                ))
            })?;
            set_mode(parent, 0o700)?;
        }

        create_file_0600(path)?;
        let conn = Connection::open(path).map_err(|err| {
            Error::StorageError(format!("open database `{}`: {err}", path.display()))
        })?;
        set_mode(path, 0o600)?;
        let mut store = Self::from_connection(conn)?;
        store.db_path = Some(path.to_path_buf());
        Ok(store)
    }

    /// Opens (or creates) the database at `path` with an explicit Secret Service
    /// backend.
    ///
    /// Production uses the desktop [`SecretServiceStore`]; tests (and headless
    /// deployments without a D-Bus session) inject their own [`SecretStore`].
    /// The keyring account is still derived from `path`, so the injected
    /// backend sees exactly the entries a real one would.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    pub fn open_with_secret_store(
        path: &Path,
        secrets: Arc<dyn SecretStore>,
    ) -> Result<Self, Error> {
        let mut store = Self::open(path)?;
        store.keyring = Some(KeyringProvider::for_database(secrets, path));
        Ok(store)
    }

    /// Opens an existing database for metadata reads without applying the
    /// schema.
    ///
    /// [`Self::open`] runs [`ensure_schema`], which adds the v2 columns and
    /// indexes and therefore *modifies* a legacy database. `unlock provider` is
    /// specified as read-only, so it opens the file with `SQLITE_OPEN_READ_ONLY`
    /// and skips the schema step: it can read `schema_version` and `provider`
    /// and nothing else. The file is never created.
    ///
    /// `pin status` still goes through [`Self::open`] and shares the same
    /// pre-existing debt (it may touch a v1 store); fixing that is out of scope.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the file does not exist or cannot be
    /// opened read-only.
    pub fn open_read_only(path: &Path) -> Result<Self, Error> {
        if !path.is_file() {
            return Err(Error::StorageError(format!(
                "no credential store ({})",
                path.display()
            )));
        }
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|err| {
                Error::StorageError(format!("open database `{}`: {err}", path.display()))
            })?;
        let mut store = Self::from_connection_without_schema(conn)?;
        store.db_path = Some(path.to_path_buf());
        Ok(store)
    }

    /// Opens (or creates) the database at `path` with explicit provider
    /// backends.
    ///
    /// Production uses the real [`SecretServiceStore`] and [`TssBackend`];
    /// tests and headless hosts inject their own. A `None` backend falls back
    /// to the production one on demand, exactly as if it had not been given.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    #[cfg(feature = "tpm2")]
    pub fn open_with_backends(
        path: &Path,
        secrets: Option<Arc<dyn SecretStore>>,
        tpm: Option<Arc<dyn TpmBackend>>,
    ) -> Result<Self, Error> {
        let mut store = Self::open(path)?;
        store.keyring = secrets.map(|secrets| KeyringProvider::for_database(secrets, path));
        store.tpm = tpm.map(|backend| TpmProvider::for_database(backend, path));
        Ok(store)
    }

    /// Opens (or creates) the database at `path` with an explicit TPM backend.
    ///
    /// Production uses the real [`TssBackend`]; tests inject a software double.
    /// The sealed blob path is still derived from `path`, so the injected
    /// backend writes exactly where a real one would.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    #[cfg(feature = "tpm2")]
    pub fn open_with_tpm_backend(path: &Path, backend: Arc<dyn TpmBackend>) -> Result<Self, Error> {
        Self::open_with_backends(path, None, Some(backend))
    }

    /// Opens an ephemeral in-memory database for tests.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] if the schema cannot be applied.
    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()
            .map_err(|err| Error::StorageError(format!("open in-memory database: {err}")))?;
        Self::from_connection(conn)
    }

    /// Opens the database at the default user location.
    ///
    /// In debug builds the Secret Service backend can be replaced by a file with
    /// `IMMUROK_PASSKEY_KEYRING_MOCK_FILE` (see the `test_support` module in
    /// `crypto::keyring_provider`), which is how the `unlock` commands are
    /// exercised end to end without a running keyring daemon. The hook is
    /// compiled out of release builds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the path cannot be resolved or the
    /// database cannot be opened.
    pub fn open_default() -> Result<Self, Error> {
        let path = default_db_path()?;
        let store = Self::open(&path)?;
        // Debug builds let a test point the keyring at a plain file.
        #[cfg(debug_assertions)]
        let mut store = store;
        #[cfg(debug_assertions)]
        if let Some(file_store) =
            crate::crypto::keyring_provider::test_support::FileSecretStore::from_env()
        {
            store.keyring = Some(KeyringProvider::for_database(Arc::new(file_store), &path));
        }
        Ok(store)
    }

    /// Opens an encrypted database, deriving and caching the master key.
    ///
    /// Convenience for the CLI and the tests. The host resolves a fresh
    /// [`UnlockSession`] per request with [`Self::unlock`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPin`] when `pin` does not decrypt the canary and
    /// [`Error::StorageError`] when the database is cleartext (v1) or damaged.
    pub fn open_encrypted(path: &Path, pin: &str) -> Result<Self, Error> {
        let mut store = Self::open(path)?;
        let session = store.unlock(pin)?;
        store.encryptor = Some(session.encryptor);
        Ok(store)
    }

    /// Derives a per-request [`UnlockSession`] from `pin`.
    ///
    /// The PIN is stretched with Argon2id using the store-wide salt and
    /// validated against the canary blob, so no credential is decrypted to tell
    /// a good PIN from a bad one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPin`] for a wrong or empty PIN and
    /// [`Error::StorageError`] when the database is cleartext (v1) or damaged.
    pub fn unlock(&self, pin: &str) -> Result<UnlockSession, Error> {
        let salt = self
            .kdf_salt()?
            .ok_or_else(|| Error::StorageError(NOT_ENCRYPTED.to_owned()))?;
        let encryptor = derive_encryptor(pin, salt)?;
        // A wrong PIN (or a damaged canary) must not surface an age error.
        if !canary_matches(&encryptor, &read_canary_ciphertext(&self.conn)?) {
            return Err(Error::InvalidPin);
        }
        Ok(UnlockSession {
            encryptor,
            key_epoch: self.key_epoch()?,
            provider: self.provider()?,
        })
    }

    /// Builds and caches a session from a raw 32-byte master key.
    ///
    /// This is how a provider that is *not* the PIN (`keyring`, `tpm2`) turns
    /// its custodied key into a session, and how the CLI keeps the store
    /// unlocked across a `rekey`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the database is cleartext (v1) or
    /// damaged and [`Error::UnlockUnavailable`] when the key does not decrypt
    /// the canary: an unusable provider key must never degrade to another one.
    pub fn adopt_session(&mut self, key: MasterKey) -> Result<(), Error> {
        let session = self.session_from_master(key)?;
        self.encryptor = Some(session.encryptor);
        Ok(())
    }

    /// Validates a raw 32-byte master key against the canary, without caching it.
    ///
    /// # Errors
    ///
    /// See [`Self::adopt_session`].
    fn session_from_master(&self, key: MasterKey) -> Result<UnlockSession, Error> {
        let salt = self
            .kdf_salt()?
            .ok_or_else(|| Error::StorageError(NOT_ENCRYPTED.to_owned()))?;
        let encryptor = AgeEncryptor::from_master_key_with_salt(key, salt)?;
        if !canary_matches(&encryptor, &read_canary_ciphertext(&self.conn)?) {
            return Err(Error::UnlockUnavailable(
                "the provider key does not decrypt this store".to_owned(),
            ));
        }
        Ok(UnlockSession {
            encryptor,
            key_epoch: self.key_epoch()?,
            provider: self.provider()?,
        })
    }

    /// Handle to the Secret Service entry that belongs to this store.
    ///
    /// Uses the injected backend when there is one ([`Self::open_with_secret_store`])
    /// and the desktop Secret Service otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] for an in-memory store, which has no
    /// account: the account is derived from the database path.
    pub fn keyring_provider(&self) -> Result<KeyringProvider, Error> {
        if let Some(provider) = &self.keyring {
            return Ok(provider.clone());
        }
        let path = self.db_path.as_deref().ok_or_else(|| {
            Error::StorageError(
                "the keyring account needs on-disk database path; in-memory stores have none"
                    .to_owned(),
            )
        })?;
        Ok(KeyringProvider::for_database(
            Arc::new(SecretServiceStore::new()),
            path,
        ))
    }

    /// Handle to the sealed blob that belongs to this store.
    ///
    /// Uses the injected backend when there is one
    /// ([`Self::open_with_tpm_backend`]) and the kernel TPM resource manager
    /// otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] for an in-memory store, whose sealed
    /// blob path is derived from the database path and therefore has none.
    #[cfg(feature = "tpm2")]
    pub fn tpm_provider(&self) -> Result<TpmProvider, Error> {
        if let Some(provider) = &self.tpm {
            return Ok(provider.clone());
        }
        let path = self.db_path.as_deref().ok_or_else(|| {
            Error::StorageError(
                "the sealed TPM blob needs an on-disk database path; in-memory stores have none"
                    .to_owned(),
            )
        })?;
        Ok(TpmProvider::for_database(Arc::new(TssBackend::new()), path))
    }

    /// Unseals the `tpm2` provider key and turns it into a session.
    ///
    /// # Errors
    ///
    /// See [`Self::tpm_provider`] and [`Self::session_from_master`].
    #[cfg(feature = "tpm2")]
    fn resolve_tpm2_session(&self) -> Result<Option<UnlockSession>, Error> {
        let key = self.tpm_provider()?.load()?;
        self.session_from_master(key).map(Some)
    }

    /// Fails every `tpm2` store in a build without the `tpm2` feature.
    ///
    /// No TPM library is linked into this build, so a store whose provider is
    /// `tpm2` cannot be unlocked any other way.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::UnlockUnavailable`] mentioning `built without tpm2
    /// support`.
    #[cfg(not(feature = "tpm2"))]
    fn resolve_tpm2_session(&self) -> Result<Option<UnlockSession>, Error> {
        Err(Error::UnlockUnavailable(
            "built without tpm2 support".to_owned(),
        ))
    }

    /// Resolves the session the active unlock provider demands, without caching it.
    ///
    /// - v1 (cleartext): `Ok(None)`, no key involved (Phase 1 compatibility).
    /// - `pin`: the request's `pin` is required and validated (`INVALID_PIN`).
    /// - `keyring`: the key comes from the Secret Service; a `pin` is ignored.
    ///   A missing or unreachable entry is [`Error::UnlockUnavailable`].
    /// - `tpm2`: the key is unsealed from `<db_dir>/master.key.tpm`; a `pin` is
    ///   ignored. A missing blob, another machine's blob or an unreachable TPM
    ///   is [`Error::UnlockUnavailable`].
    ///
    /// The returned session also carries the `key_epoch` and the provider that
    /// were in force when the key was derived; the `create` path hands that
    /// epoch to [`Self::insert_with`], which re-checks it inside the write.
    ///
    /// # Errors
    ///
    /// See the per-provider behaviour above; an unknown provider value is an
    /// [`Error::StorageError`].
    pub fn resolve_session(&self, pin: Option<&str>) -> Result<Option<UnlockSession>, Error> {
        if !self.is_encrypted()? {
            return Ok(None);
        }
        match self.provider()? {
            UnlockProvider::Pin => {
                let pin = pin.ok_or(Error::InvalidPin)?;
                self.unlock(pin).map(Some)
            }
            UnlockProvider::Keyring => {
                let key = self.keyring_provider()?.load()?;
                self.session_from_master(key).map(Some)
            }
            UnlockProvider::Tpm2 => self.resolve_tpm2_session(),
        }
    }

    /// Resolves the provider session and caches it on the store.
    ///
    /// Convenience for the CLI, which needs one unlocked store across several
    /// steps (unlock with the current provider, then [`Self::rekey`]).
    ///
    /// # Errors
    ///
    /// See [`Self::resolve_session`].
    pub fn unlock_with_provider(&mut self, pin: Option<&str>) -> Result<(), Error> {
        if let Some(session) = self.resolve_session(pin)? {
            self.encryptor = Some(session.encryptor);
        }
        Ok(())
    }

    /// The store-wide Argon2 salt, or an actionable "not encrypted" error.
    ///
    /// Needed by the CLI to derive a PIN-based master key before [`Self::rekey`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the database is cleartext (v1) or
    /// when `kdf_salt` cannot be read.
    pub fn required_salt(&self) -> Result<[u8; SALT_LEN], Error> {
        self.kdf_salt()?
            .ok_or_else(|| Error::StorageError(NOT_ENCRYPTED.to_owned()))
    }

    /// Encrypts every cleartext private key in place (v1 -> v2).
    ///
    /// The whole rewrite runs in a single immediate transaction: a failure
    /// leaves the database untouched. When the database is already encrypted
    /// (v3) the PIN is still validated (and the session cached) but nothing is
    /// rewritten.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPin`] for an empty or wrong PIN and
    /// [`Error::StorageError`] on SQLite failures.
    pub fn migrate_to_encrypted(&mut self, pin: &str) -> Result<MigrationReport, Error> {
        if self.schema_version()? >= SCHEMA_VERSION_ENCRYPTED {
            let session = self.unlock(pin)?;
            self.encryptor = Some(session.encryptor);
            return Ok(MigrationReport {
                migrated: 0,
                skipped: self.count_cleartext_rows()?,
                already_v3: true,
            });
        }

        let salt = match self.kdf_salt()? {
            Some(salt) => salt,
            None => generate_salt()?,
        };
        // Fails fast on an empty PIN, before any write.
        let encryptor = derive_encryptor(pin, salt)?;
        let canary = encryptor.encrypt(CANARY_PLAINTEXT)?;

        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Error::StorageError(format!("begin migration transaction: {err}")))?;

        let rows = read_migration_rows(&transaction)?;
        let mut migrated = 0;
        let mut skipped = 0;
        let mut sealed = Vec::with_capacity(rows.len());
        for mut row in rows {
            if row.encrypted_blob.is_some() {
                skipped += 1;
            } else if let Some(der) = row.private_key_der.take() {
                row.encrypted_blob = Some(encryptor.encrypt(&der)?.ciphertext);
                migrated += 1;
            } else {
                skipped += 1;
            }
            sealed.push(row);
        }

        // `private_key_der` is NOT NULL in legacy tables, so the column has to
        // be rebuilt to allow NULL rather than ALTERed in place.
        transaction
            .execute_batch(
                "CREATE TABLE credentials_v2 (
                    credential_id     BLOB PRIMARY KEY NOT NULL,
                    rp_id             TEXT NOT NULL,
                    rp_name           TEXT NOT NULL,
                    user_id           BLOB NOT NULL,
                    user_name         TEXT NOT NULL,
                    private_key_der   BLOB,
                    encrypted_blob    BLOB,
                    discoverable      INTEGER NOT NULL DEFAULT 0,
                    user_display_name TEXT NOT NULL DEFAULT '',
                    sign_count        INTEGER NOT NULL DEFAULT 0,
                    created_at        TEXT NOT NULL,
                    last_used_at      TEXT
                 );",
            )
            .map_err(|err| Error::StorageError(format!("create credentials_v2: {err}")))?;

        {
            let mut insert = transaction
                .prepare(
                    "INSERT INTO credentials_v2 (
                        credential_id, rp_id, rp_name, user_id, user_name,
                        private_key_der, encrypted_blob, discoverable,
                        user_display_name, sign_count, created_at, last_used_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )
                .map_err(|err| Error::StorageError(format!("prepare migration insert: {err}")))?;
            for row in &sealed {
                insert
                    .execute(params![
                        row.credential_id,
                        row.rp_id,
                        row.rp_name,
                        row.user_id,
                        row.user_name,
                        // The cleartext key is written as NULL, never copied.
                        Option::<Vec<u8>>::None,
                        row.encrypted_blob,
                        row.discoverable,
                        row.user_display_name,
                        row.sign_count,
                        row.created_at,
                        row.last_used_at,
                    ])
                    .map_err(|err| Error::StorageError(format!("migrate credential: {err}")))?;
            }
        }

        transaction
            .execute_batch(&format!(
                "DROP TABLE credentials;
                 ALTER TABLE credentials_v2 RENAME TO credentials;
                 {INDEXES}"
            ))
            .map_err(|err| Error::StorageError(format!("swap credentials table: {err}")))?;

        set_config(
            &transaction,
            CONFIG_SCHEMA_VERSION,
            &SCHEMA_VERSION_CURRENT.to_string(),
        )?;
        set_config(&transaction, CONFIG_KDF_SALT, &BASE64.encode(salt))?;
        set_config(
            &transaction,
            CONFIG_CANARY,
            &BASE64.encode(&canary.ciphertext),
        )?;
        // Fresh migrations always start with the PIN provider; switching it is
        // an explicit `unlock set-*` operation.
        set_config(&transaction, CONFIG_PROVIDER, UnlockProvider::Pin.as_str())?;

        transaction
            .commit()
            .map_err(|err| Error::StorageError(format!("commit migration: {err}")))?;

        self.encryptor = Some(encryptor);
        debug!(migrated, skipped, "credentials database migrated to v3");
        Ok(MigrationReport {
            migrated,
            skipped,
            already_v3: false,
        })
    }

    /// Rotates the PIN that protects the store.
    ///
    /// Re-encrypts the canary and every credential with `key` and records
    /// `provider` as the new unlock provider.
    ///
    /// The store must already be unlocked with the current provider
    /// ([`Self::open_encrypted`], [`Self::adopt_session`] or
    /// [`Self::unlock_with_provider`]): that session supplies the *old* key, so
    /// an unauthenticated caller can never rewrite the store.
    ///
    /// The caller also owns the coherence between `key` and `provider`.
    /// [`UnlockProvider::Pin`] expects a key **derived from a PIN** with this
    /// store's `kdf_salt` (for example via
    /// [`AgeEncryptor::derive_master_key`]), not a raw random key: the PIN
    /// provider re-derives the same bytes from the PIN on every unlock, so a
    /// random key recorded as `pin` would leave the store unopenable. The
    /// `keyring` and `tpm2` providers expect the 32 CSPRNG bytes their backend
    /// custodies. This method cannot check that coherence; the CLI call sites
    /// are responsible for it.
    ///
    /// Everything happens inside a single `IMMEDIATE` transaction: the blobs,
    /// the canary and `storage_config.provider` either all change or none does.
    /// The new key is adopted only after the commit, so a failure always leaves
    /// the store usable with the previous provider.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the database is cleartext (v1), when
    /// the store is locked or when the transaction fails,
    /// [`Error::DecryptionFailed`] if the current key cannot decrypt a blob, and
    /// [`Error::CryptoError`] when the new key cannot encrypt.
    pub fn rekey(&mut self, key: &MasterKey, provider: UnlockProvider) -> Result<usize, Error> {
        let salt = self
            .kdf_salt()?
            .ok_or_else(|| Error::StorageError(NOT_ENCRYPTED.to_owned()))?;
        let new_encryptor =
            AgeEncryptor::from_master_key_with_salt(MasterKey::new(*key.as_bytes()), salt)?;

        let old_encryptor = self
            .encryptor
            .as_ref()
            .ok_or_else(|| Error::StorageError(LOCKED.to_owned()))?;

        let rekeyed = {
            let transaction = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|err| Error::StorageError(format!("begin rekey transaction: {err}")))?;

            let (credential_ids, mut blobs) = read_encrypted_blobs(&transaction)?;
            let mut canary = EncryptedBlob {
                ciphertext: read_canary_ciphertext(&transaction)?,
                version: BLOB_VERSION,
            };
            old_encryptor.reencrypt_to(
                &new_encryptor,
                RotationSet {
                    canary: &mut canary,
                    credentials: &mut blobs,
                },
            )?;

            {
                let mut update = transaction
                    .prepare("UPDATE credentials SET encrypted_blob = ?1 WHERE credential_id = ?2")
                    .map_err(|err| Error::StorageError(format!("prepare rekey update: {err}")))?;
                for (credential_id, blob) in credential_ids.iter().zip(&blobs) {
                    update
                        .execute(params![blob.ciphertext, credential_id])
                        .map_err(|err| {
                            Error::StorageError(format!("re-encrypt credential ciphertext: {err}"))
                        })?;
                }
            }
            set_config(
                &transaction,
                CONFIG_CANARY,
                &BASE64.encode(&canary.ciphertext),
            )?;
            set_config(&transaction, CONFIG_PROVIDER, provider.as_str())?;
            // Same transaction as the blobs and the provider: a request that
            // captured the previous epoch can no longer pass its insert guard
            // once this commits, and a rollback leaves the epoch untouched.
            transaction
                .execute("UPDATE storage_config SET key_epoch = key_epoch + 1", [])
                .map_err(|err| Error::StorageError(format!("bump key_epoch: {err}")))?;

            transaction
                .commit()
                .map_err(|err| Error::StorageError(format!("commit rekey: {err}")))?;
            blobs.len()
        };

        // Never adopt a key whose blobs are not on disk yet.
        self.encryptor = Some(new_encryptor);
        debug!(credentials = rekeyed, provider = %provider, "credentials database rekeyed");
        Ok(rekeyed)
    }

    /// Rotates the PIN that protects the store.
    ///
    /// Only the `pin` provider has a PIN: with `keyring` or `tpm2` this fails
    /// with [`Error::InvalidRequest`] naming the real provider, before anything
    /// is derived or written.
    ///
    /// The `old_pin` is validated against the canary before anything is
    /// rewritten. Then the canary and every encrypted credential are re-sealed
    /// with `new_pin` through [`Self::rekey`], in the same single immediate
    /// transaction. The salt never changes, so the new key is derived with the
    /// very salt persisted in `storage_config`.
    ///
    /// The store only adopts the rotated key when it was already unlocked; a
    /// locked store stays locked and the next request derives the new key from
    /// its own PIN.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPin`] for an empty new PIN or a wrong old PIN,
    /// [`Error::InvalidRequest`] when the provider is not `pin`,
    /// [`Error::DecryptionFailed`] if a credential cannot be decrypted with the
    /// old key, [`Error::StorageError`] when the database is not encrypted or
    /// the transaction fails (nothing is changed in that case), and
    /// [`Error::CryptoError`] on derivation or encryption failures.
    pub fn rotate_pin(
        &mut self,
        old_pin: &str,
        new_pin: &str,
        params: &Argon2Params,
    ) -> Result<(), Error> {
        if new_pin.is_empty() {
            return Err(Error::InvalidPin);
        }

        let provider = self.provider()?;
        if provider != UnlockProvider::Pin {
            return Err(Error::InvalidRequest(format!(
                "credentials database is unlocked by the `{provider}` provider; \
                 PIN rotation only applies to the `pin` provider"
            )));
        }

        let salt = self
            .kdf_salt()?
            .ok_or_else(|| Error::StorageError(NOT_ENCRYPTED.to_owned()))?;
        // Validate the old PIN against the canary before any row is rewritten.
        let old_encryptor = derive_encryptor_with_params(old_pin, salt, params)?;
        if !canary_matches(&old_encryptor, &read_canary_ciphertext(&self.conn)?) {
            return Err(Error::InvalidPin);
        }
        let new_master = AgeEncryptor::derive_master_key(new_pin, &salt, params)?;

        // `rekey` needs the old key cached for the duration of the call only.
        let was_unlocked = self.encryptor.is_some();
        self.encryptor = Some(old_encryptor);
        let rotated = self.rekey(&new_master, UnlockProvider::Pin);
        if !was_unlocked {
            self.encryptor = None;
        }
        rotated.map(|_| ())
    }

    /// The unlock provider recorded in `storage_config`.
    ///
    /// Defaults to [`UnlockProvider::Pin`]: a cleartext (v1) database has no
    /// key source of its own and a Phase 2 database was always PIN protected.
    /// An unknown value is a hard [`Error::StorageError`], never a fallback.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when `storage_config` cannot be read or
    /// when `provider` holds an unsupported value.
    pub fn provider(&self) -> Result<UnlockProvider, Error> {
        if !self.is_encrypted()? {
            return Ok(UnlockProvider::Pin);
        }
        match self.config_get(CONFIG_PROVIDER)? {
            None => Ok(UnlockProvider::Pin),
            Some(raw) => raw.parse::<UnlockProvider>(),
        }
    }

    /// Current schema version of the database.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the version cannot be read.
    pub fn migration_status(&self) -> Result<MigrationStatus, Error> {
        Ok(MigrationStatus {
            schema_version: self.schema_version()?,
        })
    }

    /// Key generation (`key_epoch`) of the store.
    ///
    /// [`Self::rekey`] bumps it inside the same transaction that re-seals the
    /// canary and the blobs, so it changes if and only if the master key on disk
    /// changed. Every row of `storage_config` carries the same value (the v3
    /// `ALTER TABLE` default and the `rekey` bump keep them in step), which is
    /// why the aggregate read is unambiguous.
    ///
    /// A cleartext (v1) store and a file that predates v3 both report `0`: that
    /// is also the value a freshly migrated store starts from, so it never
    /// collides with a generation produced by a `rekey`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the column cannot be read.
    pub fn key_epoch(&self) -> Result<u64, Error> {
        if !table_columns(&self.conn, "storage_config")?.contains(V3_CONFIG_COLUMN.0) {
            return Ok(0);
        }
        let epoch: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(key_epoch), 0) FROM storage_config",
                [],
                |row| row.get(0),
            )
            .map_err(|err| Error::StorageError(format!("read key_epoch: {err}")))?;
        u64::try_from(epoch)
            .map_err(|_| Error::StorageError(format!("invalid key_epoch `{epoch}`")))
    }

    /// Number of credentials whose key material is encrypted at rest.
    ///
    /// Rows without key material (`encrypted_blob IS NULL`) are not counted, so
    /// this is exactly the number of blobs a PIN rotation re-seals — not the
    /// number of rows.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures.
    pub fn encrypted_row_count(&self) -> Result<usize, Error> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT count(*) FROM credentials WHERE encrypted_blob IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .map_err(|err| Error::StorageError(format!("count encrypted rows: {err}")))?;
        usize::try_from(count)
            .map_err(|_| Error::StorageError("encrypted row count out of range".to_owned()))
    }

    /// Inserts a new credential. A duplicate `credential_id` fails without
    /// overwriting the existing row.
    ///
    /// On an encrypted (v2/v3) store the private key is sealed into
    /// `encrypted_blob`; the row is only written once the store is unlocked
    /// ([`Self::open_encrypted`], [`Self::unlock`] + [`Self::insert_with`]).
    /// This cached-session variant trusts the store's own key, so it does not
    /// re-check the generation; the `create` path uses [`Self::insert_with`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures, including duplicates,
    /// and when an encrypted store is locked.
    pub fn insert(&self, credential: NewCredential) -> Result<(), Error> {
        self.insert_inner(credential, self.encryptor.as_ref(), None)
    }

    /// [`Self::insert`] with an explicit per-request [`PinSession`].
    ///
    /// The session's [`PinSession::key_epoch`] is re-checked **inside** the
    /// write: the guard and the row are one statement, so a [`Self::rekey`]
    /// that committed after the session was resolved makes it write nothing.
    ///
    /// # Errors
    ///
    /// See [`Self::insert`], plus [`Error::EpochConflict`] when the store was
    /// re-keyed after the session was resolved: no row is persisted in that
    /// case.
    pub fn insert_with(
        &self,
        session: &PinSession,
        credential: NewCredential,
    ) -> Result<(), Error> {
        self.insert_inner(
            credential,
            Some(&session.encryptor),
            Some(session.key_epoch),
        )
    }

    fn insert_inner(
        &self,
        credential: NewCredential,
        encryptor: Option<&AgeEncryptor>,
        expected_epoch: Option<u64>,
    ) -> Result<(), Error> {
        let (private_key_der, encrypted_blob) = match encryptor {
            Some(encryptor) => (
                None,
                Some(encryptor.encrypt(&credential.private_key_der)?.ciphertext),
            ),
            None if self.is_encrypted()? => {
                return Err(Error::StorageError(LOCKED.to_owned()));
            }
            None => (Some(credential.private_key_der), None),
        };

        // `None` disables the guard; the value is compared by SQLite below.
        let epoch_guard = expected_epoch
            .map(|epoch| {
                i64::try_from(epoch)
                    .map_err(|_| Error::StorageError(format!("invalid key_epoch `{epoch}`")))
            })
            .transpose()?;

        // Single statement: the epoch check and the row write share one
        // implicit transaction, so no `rekey` can commit in between. `changed`
        // counts exactly the rows the guard let through.
        let changed = self
            .conn
            .execute(
                "INSERT INTO credentials (
                    credential_id, rp_id, rp_name, user_id, user_name,
                    private_key_der, encrypted_blob, discoverable, user_display_name,
                    sign_count, created_at, last_used_at
                 ) SELECT
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1,
                    strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), NULL
                 WHERE ?10 IS NULL
                    OR (SELECT MAX(key_epoch) FROM storage_config) = ?10",
                params![
                    credential.credential_id,
                    credential.rp_id,
                    credential.rp_name,
                    credential.user_id,
                    credential.user_name,
                    private_key_der,
                    encrypted_blob,
                    credential.discoverable,
                    credential.user_display_name,
                    epoch_guard,
                ],
            )
            .map_err(|err| Error::StorageError(format!("insert credential: {err}")))?;
        if changed == 1 {
            return Ok(());
        }
        if expected_epoch.is_some() {
            return Err(Error::EpochConflict);
        }
        Err(Error::StorageError(
            "insert credential: no row was written".to_owned(),
        ))
    }

    /// Whether `credential_id` already exists for `rp_id`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures.
    pub fn exists(&self, rp_id: &str, credential_id: &[u8]) -> Result<bool, Error> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM credentials WHERE rp_id = ?1 AND credential_id = ?2 LIMIT 1",
                params![rp_id, credential_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| Error::StorageError(format!("look up credential: {err}")))?;
        Ok(found.is_some())
    }

    /// Finds the most recently used credential for `rp_id`.
    ///
    /// When `allow` is `Some`, only those identifiers are considered (an empty
    /// slice matches nothing). On an encrypted store the key is decrypted with
    /// the cached session.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures or when an encrypted
    /// store is locked, and [`Error::DecryptionFailed`] for a tampered
    /// ciphertext.
    pub fn find(
        &self,
        rp_id: &str,
        allow: Option<&[Vec<u8>]>,
    ) -> Result<Option<StoredCredential>, Error> {
        self.find_inner(rp_id, allow, self.encryptor.as_ref())
    }

    /// [`Self::find`] with an explicit per-request [`PinSession`].
    ///
    /// # Errors
    ///
    /// See [`Self::find`].
    pub fn find_with(
        &self,
        session: &PinSession,
        rp_id: &str,
        allow: Option<&[Vec<u8>]>,
    ) -> Result<Option<StoredCredential>, Error> {
        self.find_inner(rp_id, allow, Some(&session.encryptor))
    }

    fn find_inner(
        &self,
        rp_id: &str,
        allow: Option<&[Vec<u8>]>,
        encryptor: Option<&AgeEncryptor>,
    ) -> Result<Option<StoredCredential>, Error> {
        let mut sql = format!("SELECT {CREDENTIAL_COLUMNS} FROM credentials WHERE rp_id = ?1");
        let mut values: Vec<Value> = vec![Value::Text(rp_id.to_owned())];

        if let Some(ids) = allow {
            if ids.is_empty() {
                return Ok(None);
            }
            sql.push_str(" AND credential_id IN (");
            for (index, id) in ids.iter().enumerate() {
                if index > 0 {
                    sql.push(',');
                }
                sql.push_str(&format!("?{}", index + 2));
                values.push(Value::Blob(id.clone()));
            }
            sql.push(')');
        }

        sql.push(' ');
        sql.push_str(RECENCY_ORDER);
        sql.push_str(" LIMIT 1");

        let mut statement = self
            .conn
            .prepare(&sql)
            .map_err(|err| Error::StorageError(format!("prepare credential lookup: {err}")))?;

        let found = statement
            .query_row(params_from_iter(values), read_raw_credential)
            .optional()
            .map_err(|err| Error::StorageError(format!("read credential: {err}")))?;

        found.map(|raw| into_stored(raw, encryptor)).transpose()
    }

    /// Selects the sole credential for `rp_id`, if the choice is unambiguous.
    ///
    /// Decides `None` / `Only` / `Ambiguous` from metadata only and decrypts the
    /// private key **only** in the `Only` case, so an encrypted store never
    /// unwraps keys for rows it is about to reject. The two-row `LIMIT 2` read
    /// keeps the same recency order as [`Self::find`].
    ///
    /// Asymmetry with the `credentialId` picker path: this method accepts any
    /// credential of the RP (resident or not, Phase 1 compatibility), while
    /// [`Self::find_discoverable_by_id`] requires `discoverable = 1` because the
    /// caller explicitly picked it from the resident-credential list.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures or when an encrypted
    /// store is locked, and [`Error::DecryptionFailed`] for a tampered
    /// ciphertext.
    pub fn find_unique_for_rp(&self, rp_id: &str) -> Result<UniqueCredential, Error> {
        self.find_unique_inner(rp_id, self.encryptor.as_ref())
    }

    /// [`Self::find_unique_for_rp`] with an explicit per-request [`PinSession`].
    ///
    /// # Errors
    ///
    /// See [`Self::find_unique_for_rp`].
    pub fn find_unique_for_rp_with(
        &self,
        session: &PinSession,
        rp_id: &str,
    ) -> Result<UniqueCredential, Error> {
        self.find_unique_inner(rp_id, Some(&session.encryptor))
    }

    fn find_unique_inner(
        &self,
        rp_id: &str,
        encryptor: Option<&AgeEncryptor>,
    ) -> Result<UniqueCredential, Error> {
        let (first, second) = {
            let mut statement = self
                .conn
                .prepare(&format!(
                    "SELECT credential_id FROM credentials WHERE rp_id = ?1 {RECENCY_ORDER} LIMIT 2"
                ))
                .map_err(|err| {
                    Error::StorageError(format!("prepare unique credential lookup: {err}"))
                })?;

            let mut rows = statement
                .query(params![rp_id])
                .map_err(|err| Error::StorageError(format!("query unique credential: {err}")))?;

            (
                next_credential_id(&mut rows)?,
                next_credential_id(&mut rows)?,
            )
        };

        match (first, second) {
            (None, _) => Ok(UniqueCredential::None),
            (Some(_), Some(_)) => Ok(UniqueCredential::Ambiguous),
            (Some(credential_id), None) => {
                // Only the unambiguous match is materialised (and decrypted).
                let stored = self
                    .load_credential_by_id(&credential_id, encryptor)?
                    .ok_or_else(|| {
                        Error::StorageError(
                            "credential disappeared during unique selection".to_owned(),
                        )
                    })?;
                Ok(UniqueCredential::Only(stored))
            }
        }
    }

    /// Loads one credential row (any residency) by its identifier.
    fn load_credential_by_id(
        &self,
        credential_id: &[u8],
        encryptor: Option<&AgeEncryptor>,
    ) -> Result<Option<StoredCredential>, Error> {
        let found = self
            .conn
            .query_row(
                &format!(
                    "SELECT {CREDENTIAL_COLUMNS} FROM credentials WHERE credential_id = ?1 LIMIT 1"
                ),
                params![credential_id],
                read_raw_credential,
            )
            .optional()
            .map_err(|err| Error::StorageError(format!("read credential: {err}")))?;

        found.map(|raw| into_stored(raw, encryptor)).transpose()
    }

    /// Lists resident credentials for `rp_id`, most recently used first.
    ///
    /// Only metadata is read; no private key is touched.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures.
    pub fn list_discoverable(&self, rp_id: &str) -> Result<Vec<DiscoverableEntry>, Error> {
        let mut statement = self
            .conn
            .prepare(&format!(
                "SELECT credential_id, rp_id, user_id, user_name, user_display_name,
                        last_used_at, created_at
                   FROM credentials WHERE rp_id = ?1 AND discoverable = 1 {RECENCY_ORDER}"
            ))
            .map_err(|err| Error::StorageError(format!("prepare discoverable list: {err}")))?;

        let rows = statement
            .query_map(params![rp_id], |row| {
                Ok(DiscoverableEntry {
                    credential_id: row.get(0)?,
                    rp_id: row.get(1)?,
                    user_id: row.get(2)?,
                    user_name: row.get(3)?,
                    user_display_name: row.get(4)?,
                    last_used_at: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|err| Error::StorageError(format!("list discoverable credentials: {err}")))?;

        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|err| Error::StorageError(format!("collect discoverable credentials: {err}")))
    }

    /// Loads one resident credential for `rp_id`, decrypting its private key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures or when the store is
    /// locked, and [`Error::DecryptionFailed`] for a tampered ciphertext.
    pub fn find_discoverable_by_id(
        &self,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Option<StoredCredential>, Error> {
        self.find_discoverable_by_id_inner(rp_id, credential_id, self.encryptor.as_ref())
    }

    /// [`Self::find_discoverable_by_id`] with an explicit [`PinSession`].
    ///
    /// # Errors
    ///
    /// See [`Self::find_discoverable_by_id`].
    pub fn find_discoverable_by_id_with(
        &self,
        session: &PinSession,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Option<StoredCredential>, Error> {
        self.find_discoverable_by_id_inner(rp_id, credential_id, Some(&session.encryptor))
    }

    fn find_discoverable_by_id_inner(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        encryptor: Option<&AgeEncryptor>,
    ) -> Result<Option<StoredCredential>, Error> {
        let found = self
            .conn
            .query_row(
                &format!(
                    "SELECT {CREDENTIAL_COLUMNS} FROM credentials
                      WHERE rp_id = ?1 AND credential_id = ?2 AND discoverable = 1
                      LIMIT 1"
                ),
                params![rp_id, credential_id],
                read_raw_credential,
            )
            .optional()
            .map_err(|err| Error::StorageError(format!("read discoverable credential: {err}")))?;

        found.map(|raw| into_stored(raw, encryptor)).transpose()
    }

    /// Atomically increments `sign_count` and refreshes `last_used_at`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] if the row does not exist or the
    /// transaction cannot be committed.
    pub fn bump_sign_count(&mut self, credential_id: &[u8]) -> Result<u32, Error> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Error::StorageError(format!("begin sign count transaction: {err}")))?;

        let updated: Option<i64> = transaction
            .query_row(
                "UPDATE credentials
                    SET sign_count = sign_count + 1,
                        last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                  WHERE credential_id = ?1
                    AND sign_count < 4294967295
                 RETURNING sign_count",
                params![credential_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| Error::StorageError(format!("increment sign count: {err}")))?;

        let Some(sign_count) = updated else {
            return Err(Error::StorageError(
                "credential not found or sign_count is exhausted".to_owned(),
            ));
        };

        transaction
            .commit()
            .map_err(|err| Error::StorageError(format!("commit sign count: {err}")))?;

        u32::try_from(sign_count)
            .map_err(|_| Error::StorageError("sign_count out of range".to_owned()))
    }

    /// Lists credentials without private key material.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures.
    pub fn list(&self) -> Result<Vec<CredentialSummary>, Error> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT credential_id, rp_id, user_name, sign_count, last_used_at \
                 FROM credentials ORDER BY created_at DESC",
            )
            .map_err(|err| Error::StorageError(format!("prepare list: {err}")))?;

        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })
            .map_err(|err| Error::StorageError(format!("list credentials: {err}")))?;

        let mut summaries = Vec::new();
        for row in rows {
            let (credential_id, rp_id, user_name, sign_count, last_used_at) =
                row.map_err(|err| Error::StorageError(format!("collect credentials: {err}")))?;
            let sign_count = u32::try_from(sign_count)
                .map_err(|_| Error::StorageError("stored sign_count is out of range".to_owned()))?;
            summaries.push(CredentialSummary {
                credential_id,
                rp_id,
                user_name,
                sign_count,
                last_used_at,
            });
        }
        Ok(summaries)
    }

    /// Deletes the credential identified by a case-insensitive hex prefix.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`] for a non-hex prefix and
    /// [`Error::StorageError`] for SQLite failures.
    pub fn revoke_prefix(&mut self, prefix: &str) -> Result<Revocation, Error> {
        if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::InvalidRequest(format!(
                "`{prefix}` is not a valid hexadecimal prefix"
            )));
        }

        let needle = prefix.to_ascii_lowercase();
        let mut statement = self
            .conn
            .prepare("SELECT credential_id FROM credentials")
            .map_err(|err| Error::StorageError(format!("prepare revoke lookup: {err}")))?;
        let ids = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|err| Error::StorageError(format!("scan credentials: {err}")))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|err| Error::StorageError(format!("collect credentials: {err}")))?;
        drop(statement);

        let matches: Vec<Vec<u8>> = ids
            .into_iter()
            .filter(|id| hex::encode(id).starts_with(&needle))
            .collect();

        match matches.len() {
            0 => Ok(Revocation::NotFound),
            1 => {
                let credential_id = matches
                    .into_iter()
                    .next()
                    .ok_or_else(|| Error::StorageError("unreachable empty match set".to_owned()))?;
                self.conn
                    .execute(
                        "DELETE FROM credentials WHERE credential_id = ?1",
                        params![credential_id],
                    )
                    .map_err(|err| Error::StorageError(format!("delete credential: {err}")))?;
                debug!(prefix, "revoked credential");
                Ok(Revocation::Deleted { credential_id })
            }
            matches => Ok(Revocation::Ambiguous { matches }),
        }
    }

    fn from_connection(conn: Connection) -> Result<Self, Error> {
        let store = Self::from_connection_without_schema(conn)?;
        ensure_schema(&store.conn)?;
        Ok(store)
    }

    /// Wraps a connection without applying the schema (read-only opens).
    fn from_connection_without_schema(conn: Connection) -> Result<Self, Error> {
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|err| Error::StorageError(format!("set busy timeout: {err}")))?;
        Ok(Self {
            conn,
            encryptor: None,
            db_path: None,
            keyring: None,
            #[cfg(feature = "tpm2")]
            tpm: None,
        })
    }

    /// Reads `storage_config`, returning `None` for a missing key.
    fn config_get(&self, key: &str) -> Result<Option<String>, Error> {
        config_get(&self.conn, key)
    }

    /// Schema version stored in `storage_config` (`1` when absent).
    fn schema_version(&self) -> Result<u32, Error> {
        config_schema_version(&self.conn)
    }

    /// Whether the database is at v2 (encrypted at rest).
    fn is_encrypted(&self) -> Result<bool, Error> {
        Ok(self.schema_version()? >= SCHEMA_VERSION_ENCRYPTED)
    }

    /// The store-wide Argon2 salt, when the database is encrypted.
    fn kdf_salt(&self) -> Result<Option<[u8; SALT_LEN]>, Error> {
        let Some(encoded) = self.config_get(CONFIG_KDF_SALT)? else {
            return Ok(None);
        };
        let bytes = BASE64
            .decode(encoded.as_bytes())
            .map_err(|err| Error::StorageError(format!("decode kdf_salt: {err}")))?;
        let salt = bytes
            .try_into()
            .map_err(|_| Error::StorageError(format!("kdf_salt must be {SALT_LEN} bytes")))?;
        Ok(Some(salt))
    }

    /// Number of rows that still hold a cleartext private key.
    fn count_cleartext_rows(&self) -> Result<usize, Error> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT count(*) FROM credentials WHERE private_key_der IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .map_err(|err| Error::StorageError(format!("count cleartext rows: {err}")))?;
        usize::try_from(count)
            .map_err(|_| Error::StorageError("cleartext row count out of range".to_owned()))
    }
}

/// Message returned when the database has no encryption metadata.
const NOT_ENCRYPTED: &str =
    "credentials database is not encrypted (schema v1): run 'immurok-passkey pin migrate' first";

/// Column names of `table`, as reported by `PRAGMA table_info`.
fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, Error> {
    let mut columns = HashSet::new();
    let mut statement = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|err| Error::StorageError(format!("read {table} columns: {err}")))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|err| Error::StorageError(format!("read {table} columns: {err}")))?;
    for column in rows {
        columns
            .insert(column.map_err(|err| Error::StorageError(format!("read column name: {err}")))?);
    }
    Ok(columns)
}

/// Applies the schema, adds the v2 columns and migrates an encrypted v2
/// database to v3.
///
/// The v2 -> v3 step only adds `storage_config.key_epoch` (default `0`) and
/// records the new version: no blob is re-encrypted, no secret is needed and a
/// cleartext (v1) store keeps its version, so it is never mistaken for an
/// encrypted one.
fn ensure_schema(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(SCHEMA)
        .map_err(|err| Error::StorageError(format!("apply schema: {err}")))?;

    let credentials_columns = table_columns(conn, "credentials")?;
    for (name, ddl) in V2_COLUMNS {
        if !credentials_columns.contains(name) {
            conn.execute_batch(ddl)
                .map_err(|err| Error::StorageError(format!("add column {name}: {err}")))?;
        }
    }

    let (name, ddl) = V3_CONFIG_COLUMN;
    if !table_columns(conn, "storage_config")?.contains(name) {
        // `BEGIN IMMEDIATE` serialises concurrent opens: the loser waits for
        // the winner, then sees the column in the re-check and skips the
        // `ALTER`. Without it two processes opening the same v2 store could
        // both pass `table_columns` and one would abort with `duplicate column
        // name`, turning a normal start-up into a failure.
        let transaction = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
            .map_err(|err| Error::StorageError(format!("begin v3 migration: {err}")))?;
        if !table_columns(&transaction, "storage_config")?.contains(name) {
            transaction
                .execute_batch(ddl)
                .map_err(|err| Error::StorageError(format!("add column {name}: {err}")))?;
        }
        transaction
            .commit()
            .map_err(|err| Error::StorageError(format!("commit v3 migration: {err}")))?;
    }
    if config_schema_version(conn)? == SCHEMA_VERSION_ENCRYPTED {
        set_config(
            conn,
            CONFIG_SCHEMA_VERSION,
            &SCHEMA_VERSION_CURRENT.to_string(),
        )?;
        debug!("credentials database migrated to v3");
    }

    conn.execute_batch(INDEXES)
        .map_err(|err| Error::StorageError(format!("create indexes: {err}")))?;
    Ok(())
}

/// Schema version recorded in `storage_config` (`1` when absent).
fn config_schema_version(conn: &Connection) -> Result<u32, Error> {
    match config_get(conn, CONFIG_SCHEMA_VERSION)? {
        None => Ok(SCHEMA_VERSION_CLEAR),
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| Error::StorageError(format!("invalid schema_version `{raw}`"))),
    }
}

/// Reads a `storage_config` key, returning `None` when it is absent.
fn config_get(conn: &Connection, key: &str) -> Result<Option<String>, Error> {
    conn.query_row(
        "SELECT value FROM storage_config WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|err| Error::StorageError(format!("read storage_config.{key}: {err}")))
}

/// Writes a `storage_config` key inside `conn` (or a transaction).
fn set_config(conn: &Connection, key: &str, value: &str) -> Result<(), Error> {
    conn.execute(
        "INSERT INTO storage_config (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|err| Error::StorageError(format!("write storage_config.{key}: {err}")))?;
    Ok(())
}

/// Reads every credential row with the columns a migration needs.
fn read_migration_rows(conn: &Connection) -> Result<Vec<MigrationRow>, Error> {
    let mut statement = conn
        .prepare(
            "SELECT credential_id, rp_id, rp_name, user_id, user_name,
                    private_key_der, encrypted_blob, discoverable, user_display_name,
                    sign_count, created_at, last_used_at
               FROM credentials",
        )
        .map_err(|err| Error::StorageError(format!("prepare migration scan: {err}")))?;

    let rows = statement
        .query_map([], |row| {
            Ok(MigrationRow {
                credential_id: row.get(0)?,
                rp_id: row.get(1)?,
                rp_name: row.get(2)?,
                user_id: row.get(3)?,
                user_name: row.get(4)?,
                private_key_der: row.get(5)?,
                encrypted_blob: row.get(6)?,
                discoverable: row.get(7)?,
                user_display_name: row.get(8)?,
                sign_count: row.get(9)?,
                created_at: row.get(10)?,
                last_used_at: row.get(11)?,
            })
        })
        .map_err(|err| Error::StorageError(format!("scan credentials: {err}")))?;

    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|err| Error::StorageError(format!("collect credentials: {err}")))
}

/// Resolves the database path from explicit inputs (no environment access).
#[must_use]
pub fn resolve_db_path(
    data_dir_override: Option<&Path>,
    xdg_data_home: Option<&Path>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = data_dir_override {
        return Some(dir.join(DB_FILE));
    }
    let base = xdg_data_home
        .map(Path::to_path_buf)
        .or_else(|| home.map(|dir| dir.join(".local").join("share")))?;
    Some(base.join(DATA_DIR).join(DB_FILE))
}

/// Resolves the database path from the process environment.
///
/// Precedence: `IMMUROK_PASSKEY_DATA_DIR` >
/// `$XDG_DATA_HOME/immurok-passkey/credentials.db` >
/// `~/.local/share/immurok-passkey/credentials.db`.
///
/// # Errors
///
/// Returns [`Error::StorageError`] when no base directory can be determined.
pub fn default_db_path() -> Result<PathBuf, Error> {
    let override_dir = std::env::var_os("IMMUROK_PASSKEY_DATA_DIR")
        .map(PathBuf::from)
        .filter(|dir| !dir.as_os_str().is_empty());
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|dir| !dir.as_os_str().is_empty());
    let home = dirs::home_dir();

    resolve_db_path(
        override_dir.as_deref(),
        xdg_data_home.as_deref(),
        home.as_deref(),
    )
    .ok_or_else(|| Error::StorageError("cannot resolve the credentials database path".to_owned()))
}

#[cfg(unix)]
fn create_file_0600(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(Error::StorageError(format!(
            "create database `{}`: {err}",
            path.display()
        ))),
    }
}

#[cfg(not(unix))]
fn create_file_0600(_path: &Path) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| {
        Error::StorageError(format!(
            "set mode {:o} on `{}`: {err}",
            mode,
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> CredentialStore {
        CredentialStore::open_in_memory().expect("in-memory store")
    }

    fn seed(store: &CredentialStore) {
        store
            .insert(NewCredential {
                credential_id: vec![0xaa; 32],
                rp_id: "auth.example".to_owned(),
                rp_name: "Example".to_owned(),
                user_id: b"user".to_vec(),
                user_name: "alice".to_owned(),
                private_key_der: vec![0x30],
                discoverable: false,
                user_display_name: String::new(),
            })
            .expect("insert");
    }

    #[test]
    fn bump_sign_count_fails_when_the_counter_is_exhausted() {
        let mut store = store();
        seed(&store);
        store
            .conn
            .execute(
                "UPDATE credentials SET sign_count = 4294967295 WHERE credential_id = ?1",
                params![vec![0xaa_u8; 32]],
            )
            .expect("force max sign_count");

        let err = store
            .bump_sign_count(&[0xaa; 32])
            .expect_err("exhausted counter must fail");
        assert!(matches!(err, Error::StorageError(_)));
        assert_eq!(
            store.list().expect("list")[0].sign_count,
            u32::MAX,
            "counter is left unchanged"
        );
    }

    #[test]
    fn bump_sign_count_is_atomic_and_increments_by_one() {
        let mut store = store();
        seed(&store);

        assert_eq!(store.bump_sign_count(&[0xaa; 32]).expect("first bump"), 2);
        assert_eq!(store.bump_sign_count(&[0xaa; 32]).expect("second bump"), 3);
        assert!(
            store
                .bump_sign_count(&[0xbb; 32])
                .expect_err("unknown id must fail")
                .to_string()
                .contains("not found")
        );
    }
}
