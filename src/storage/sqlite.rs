//! SQLite credential store.
//!
//! One [`CredentialStore`] holds a single [`rusqlite::Connection`] for the whole
//! process. The directory is created with mode `0700` and the database file is
//! forced to `0600`, correcting looser permissions if it already exists.
//!
//! Credentials are non-resident: they are looked up by `rp_id` (optionally
//! filtered by `allowCredentials`) rather than discovered by the authenticator.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params, params_from_iter};
use tracing::debug;

use crate::error::Error;

/// Directory name under the XDG data home.
const DATA_DIR: &str = "immurok-passkey";
/// Database file name.
const DB_FILE: &str = "credentials.db";

/// Longest hex prefix shown by `list`.
const DISPLAY_PREFIX_BYTES: usize = 8;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS credentials (
    credential_id   BLOB PRIMARY KEY NOT NULL,
    rp_id           TEXT NOT NULL,
    rp_name         TEXT NOT NULL,
    user_id         BLOB NOT NULL,
    user_name       TEXT NOT NULL,
    private_key_der BLOB NOT NULL,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    last_used_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_credentials_rp_id ON credentials (rp_id);
";

/// A credential to persist after a successful registration.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// A credential loaded for authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential {
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// Relying party identifier.
    pub rp_id: String,
    /// Decoded user handle.
    pub user_id: Vec<u8>,
    /// Account name.
    pub user_name: String,
    /// PKCS#8 DER private key.
    pub private_key_der: Vec<u8>,
    /// Current signature counter.
    pub sign_count: u32,
}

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

/// Raw columns shared by credential lookups.
type RawCredential = (Vec<u8>, String, Vec<u8>, String, Vec<u8>, i64);

fn read_raw_credential(row: &Row<'_>) -> rusqlite::Result<RawCredential> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn raw_into_stored(raw: RawCredential) -> Result<StoredCredential, Error> {
    let (credential_id, rp_id, user_id, user_name, private_key_der, sign_count) = raw;
    Ok(StoredCredential {
        credential_id,
        rp_id,
        user_id,
        user_name,
        private_key_der,
        sign_count: u32::try_from(sign_count)
            .map_err(|_| Error::StorageError("stored sign_count is out of range".to_owned()))?,
    })
}

/// Synchronous SQLite-backed credential store.
pub struct CredentialStore {
    conn: Connection,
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
        Self::from_connection(conn)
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
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] when the path cannot be resolved or the
    /// database cannot be opened.
    pub fn open_default() -> Result<Self, Error> {
        Self::open(&default_db_path()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, Error> {
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|err| Error::StorageError(format!("set busy timeout: {err}")))?;
        conn.execute_batch(SCHEMA)
            .map_err(|err| Error::StorageError(format!("apply schema: {err}")))?;
        Ok(Self { conn })
    }

    /// Inserts a new credential. A duplicate `credential_id` fails without
    /// overwriting the existing row.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures, including duplicates.
    pub fn insert(&self, credential: NewCredential) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO credentials (
                    credential_id, rp_id, rp_name, user_id, user_name,
                    private_key_der, sign_count, created_at, last_used_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, 1,
                    strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), NULL
                 )",
                params![
                    credential.credential_id,
                    credential.rp_id,
                    credential.rp_name,
                    credential.user_id,
                    credential.user_name,
                    credential.private_key_der,
                ],
            )
            .map_err(|err| Error::StorageError(format!("insert credential: {err}")))?;
        Ok(())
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
    /// slice matches nothing).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures.
    pub fn find(
        &self,
        rp_id: &str,
        allow: Option<&[Vec<u8>]>,
    ) -> Result<Option<StoredCredential>, Error> {
        let mut sql = String::from(
            "SELECT credential_id, rp_id, user_id, user_name, private_key_der, sign_count \
             FROM credentials WHERE rp_id = ?1",
        );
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

        sql.push_str(
            " ORDER BY (last_used_at IS NULL) ASC, last_used_at DESC, created_at DESC LIMIT 1",
        );

        let mut statement = self
            .conn
            .prepare(&sql)
            .map_err(|err| Error::StorageError(format!("prepare credential lookup: {err}")))?;

        let found = statement
            .query_row(params_from_iter(values), read_raw_credential)
            .optional()
            .map_err(|err| Error::StorageError(format!("read credential: {err}")))?;

        found.map(raw_into_stored).transpose()
    }

    /// Selects the sole credential for `rp_id`, if the choice is unambiguous.
    ///
    /// Reads at most two rows, using the same recency order as [`Self::find`]:
    /// a single row means "use it", two rows mean "the user cannot be guessed"
    /// and no row means "nothing registered".
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] on SQLite failures.
    pub fn find_unique_for_rp(&self, rp_id: &str) -> Result<UniqueCredential, Error> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT credential_id, rp_id, user_id, user_name, private_key_der, sign_count \
                 FROM credentials WHERE rp_id = ?1 \
                 ORDER BY (last_used_at IS NULL) ASC, last_used_at DESC, created_at DESC LIMIT 2",
            )
            .map_err(|err| {
                Error::StorageError(format!("prepare unique credential lookup: {err}"))
            })?;

        let mut rows = statement
            .query(params![rp_id])
            .map_err(|err| Error::StorageError(format!("query unique credential: {err}")))?;

        let mut found = Vec::with_capacity(2);
        while let Some(row) = rows
            .next()
            .map_err(|err| Error::StorageError(format!("read unique credential: {err}")))?
        {
            let raw = read_raw_credential(row)
                .map_err(|err| Error::StorageError(format!("read unique credential: {err}")))?;
            found.push(raw_into_stored(raw)?);
            if found.len() == 2 {
                break;
            }
        }

        match found.len() {
            0 => Ok(UniqueCredential::None),
            1 => Ok(UniqueCredential::Only(found.remove(0))),
            _ => Ok(UniqueCredential::Ambiguous),
        }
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
