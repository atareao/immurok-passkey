//! PIN lifecycle commands: `pin status`, `pin migrate` and `pin rotate`.
//!
//! The PIN never travels through the command line: [`read_pin`] pulls one line
//! from the injected reader and every command only writes non-secret results to
//! its `out` writer. The pieces take their I/O by argument so the behaviour is
//! testable without a terminal or a subprocess.

use std::io::{BufRead, Write};

use zeroize::Zeroizing;

use crate::crypto::age_wrapper::Argon2Params;
use crate::error::Error;
use crate::storage::sqlite::CredentialStore;

/// Shortest accepted PIN, in characters.
const MIN_PIN_LEN: usize = 4;
/// Longest accepted PIN, in characters.
const MAX_PIN_LEN: usize = 128;
/// Schema version whose credentials are encrypted at rest.
pub(crate) const SCHEMA_VERSION_ENCRYPTED: u32 = 2;

/// Writes the schema version and whether the store is encrypted at rest.
///
/// Never asks for a PIN and never changes the database.
///
/// # Errors
///
/// Returns [`Error::StorageError`] when the schema version cannot be read and
/// [`Error::HostInternal`] when writing to `out` fails.
pub fn status(store: &CredentialStore, out: &mut impl Write) -> Result<(), Error> {
    let status = store.migration_status()?;
    let state = if status.schema_version >= SCHEMA_VERSION_ENCRYPTED {
        "encrypted"
    } else {
        "not encrypted"
    };
    write_line(out, &format!("{state} (schema v{})", status.schema_version))
}

/// Reads one PIN line from `reader`, after showing `prompt` on `out`.
///
/// The line ending (`\n` or `\r\n`) is stripped and the result must be between
/// [`MIN_PIN_LEN`] and [`MAX_PIN_LEN`] characters. At most
/// [`MAX_PIN_LEN`] + 2 bytes are buffered, so an endless line cannot grow
/// memory. The PIN is returned in a [`Zeroizing`] buffer, is never written to
/// `out` and never appears in an error message; an empty `prompt` writes
/// nothing.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when stdin ends before a line, when the
/// line cannot be read, or when the PIN length is out of range, and
/// [`Error::HostInternal`] when writing the prompt fails.
pub fn read_pin(
    reader: &mut impl BufRead,
    prompt: &str,
    out: &mut impl Write,
) -> Result<Zeroizing<String>, Error> {
    if !prompt.is_empty() {
        write!(out, "{prompt}")
            .map_err(|err| Error::HostInternal(format!("write PIN prompt: {err}")))?;
        out.flush()
            .map_err(|err| Error::HostInternal(format!("flush PIN prompt: {err}")))?;
    }

    // The raw line is zeroized on drop so the PIN does not linger in memory.
    let mut line = Zeroizing::new(String::new());
    // Bounded read: `MAX_PIN_LEN` characters plus the longest line ending.
    let mut limited = std::io::Read::take(&mut *reader, (MAX_PIN_LEN + 2) as u64);
    let read = limited
        .read_line(&mut line)
        .map_err(|err| Error::InvalidRequest(format!("cannot read PIN from stdin: {err}")))?;
    if read == 0 {
        return Err(Error::InvalidRequest(
            "no PIN on stdin: the PIN is read from standard input".to_owned(),
        ));
    }

    let pin = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
    validate_pin(&pin)?;
    Ok(pin)
}

/// Encrypts every cleartext private key with `pin` (v1 -> v2).
///
/// Idempotent: on an encrypted store the PIN is validated and nothing is
/// rewritten.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when `pin` is out of range,
/// [`Error::InvalidPin`] when it does not open an encrypted store, and
/// [`Error::StorageError`] on database failures (nothing is changed then).
pub fn migrate(store: &mut CredentialStore, pin: &str, out: &mut impl Write) -> Result<(), Error> {
    validate_pin(pin)?;
    let report = store.migrate_to_encrypted(pin)?;
    let mut line = format!("migrated: {}, skipped: {}", report.migrated, report.skipped);
    if report.already_v3 {
        line.push_str(" (already encrypted)");
    }
    write_line(out, &line)
}

/// Re-encrypts the store from `old_pin` to `new_pin`.
///
/// The new PIN is validated before the store is touched.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when `new_pin` is out of range,
/// [`Error::InvalidPin`] when `old_pin` is wrong, and [`Error::StorageError`]
/// when the store is not encrypted or the transaction fails.
pub fn rotate(
    store: &mut CredentialStore,
    old_pin: &str,
    new_pin: &str,
    out: &mut impl Write,
) -> Result<(), Error> {
    // Reject a bad new PIN before list() or rotate_pin() touch the store.
    validate_pin(new_pin)?;
    // Report the blobs actually re-sealed, not every row: a row without key
    // material is not touched by the rotation.
    let credentials = store.encrypted_row_count()?;
    store.rotate_pin(old_pin, new_pin, &Argon2Params::default())?;
    write_line(
        out,
        &format!("PIN rotated (re-encrypted {credentials} credentials)"),
    )
}

/// Rejects a PIN outside `4..=128` characters without revealing it.
///
/// The message names only the bounds and the observed length, never the PIN
/// itself. Shared by the stdin reader and the terminal reader in the binary.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when the length is out of range.
pub fn validate_pin(pin: &str) -> Result<(), Error> {
    let len = pin.chars().count();
    if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&len) {
        return Err(Error::InvalidRequest(format!(
            "PIN must be between {MIN_PIN_LEN} and {MAX_PIN_LEN} characters (got {len})"
        )));
    }
    Ok(())
}

fn write_line(out: &mut impl Write, line: &str) -> Result<(), Error> {
    writeln!(out, "{line}").map_err(|err| Error::HostInternal(format!("write output: {err}")))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::Path;

    use super::*;
    use crate::error::Error;
    use crate::storage::sqlite::{CredentialStore, NewCredential};

    const PIN: &str = "1234";
    const NEW_PIN: &str = "987654";
    const RP: &str = "auth.example";

    fn credential(id: u8, user: &str) -> NewCredential {
        NewCredential {
            credential_id: vec![id; 32],
            rp_id: RP.to_owned(),
            rp_name: "Example".to_owned(),
            user_id: user.as_bytes().to_vec(),
            user_name: user.to_owned(),
            private_key_der: vec![0x30, 0x82, 0x01, 0x20, id],
            discoverable: false,
            user_display_name: String::new(),
        }
    }

    /// Creates a cleartext (v1) database with two seeded credentials.
    fn seed_v1(path: &Path) {
        let store = CredentialStore::open(path).expect("open v1");
        store
            .insert(credential(0xaa, "alice"))
            .expect("insert alice");
        store.insert(credential(0xbb, "bob")).expect("insert bob");
    }

    fn text(out: &[u8]) -> String {
        String::from_utf8(out.to_vec()).expect("utf8 output")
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

    fn row_counts(path: &Path) -> (i64, i64) {
        let conn = rusqlite::Connection::open(path).expect("raw open");
        let cleartext: i64 = conn
            .query_row(
                "SELECT count(*) FROM credentials WHERE private_key_der IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("count cleartext");
        let encrypted: i64 = conn
            .query_row(
                "SELECT count(*) FROM credentials WHERE encrypted_blob IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("count encrypted");
        (cleartext, encrypted)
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

    // ---- status -----------------------------------------------------------

    #[test]
    fn status_reports_cleartext_then_encrypted() {
        let mut store = CredentialStore::open_in_memory().expect("in-memory store");

        let mut out = Vec::new();
        status(&store, &mut out).expect("status v1");
        let cleartext = text(&out);
        assert!(
            cleartext.contains("not encrypted"),
            "v1 is reported as cleartext: {cleartext:?}"
        );
        assert!(
            cleartext.contains("schema v1"),
            "v1 schema version is shown: {cleartext:?}"
        );

        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");

        let mut out = Vec::new();
        status(&store, &mut out).expect("status v2");
        let encrypted = text(&out);
        assert!(
            encrypted.contains("encrypted") && !encrypted.contains("not encrypted"),
            "v2 is reported as encrypted: {encrypted:?}"
        );
        assert!(
            encrypted.contains("schema v3"),
            "the v3 schema version is shown: {encrypted:?}"
        );
    }

    // ---- read_pin ---------------------------------------------------------

    #[test]
    fn read_pin_accepts_a_newline_terminated_line() {
        let mut input = Cursor::new(b"1234\n");
        let mut out = Vec::new();
        let pin = read_pin(&mut input, "PIN: ", &mut out).expect("read PIN");
        assert_eq!(pin.as_str(), "1234");
        assert_eq!(text(&out), "PIN: ", "only the prompt is written");
    }

    #[test]
    fn read_pin_strips_a_crlf_ending() {
        let mut input = Cursor::new(b"1234\r\n");
        let mut out = Vec::new();
        let pin = read_pin(&mut input, "PIN: ", &mut out).expect("read PIN");
        assert_eq!(
            pin.as_str(),
            "1234",
            "the \\r of a CRLF line is not part of the PIN"
        );
    }

    #[test]
    fn read_pin_accepts_the_length_bounds() {
        let shortest = "a".repeat(MIN_PIN_LEN);
        let mut input = Cursor::new(shortest.as_bytes());
        let mut out = Vec::new();
        assert_eq!(
            read_pin(&mut input, "", &mut out)
                .expect("4-character PIN")
                .as_str(),
            shortest
        );

        let longest = "b".repeat(MAX_PIN_LEN);
        let mut line = longest.clone();
        line.push('\n');
        let mut input = Cursor::new(line.as_bytes());
        let mut out = Vec::new();
        assert_eq!(
            read_pin(&mut input, "", &mut out)
                .expect("128-character PIN")
                .as_str(),
            longest
        );
    }

    #[test]
    fn read_pin_rejects_a_three_character_pin() {
        let mut input = Cursor::new(b"abc\n");
        let mut out = Vec::new();
        let err = read_pin(&mut input, "PIN: ", &mut out).expect_err("3 characters must fail");
        match err {
            Error::InvalidRequest(message) => {
                assert!(message.contains('4'), "names the minimum: {message}");
                assert!(message.contains("128"), "names the maximum: {message}");
                assert!(!message.contains("abc"), "never echoes the PIN: {message}");
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
        assert_eq!(text(&out), "PIN: ", "the prompt is written, the PIN is not");
    }

    #[test]
    fn read_pin_rejects_a_129_character_pin() {
        let mut line = "c".repeat(MAX_PIN_LEN + 1);
        line.push('\n');
        let mut input = Cursor::new(line.as_bytes());
        let mut out = Vec::new();
        let err = read_pin(&mut input, "", &mut out).expect_err("129 characters must fail");
        assert!(matches!(err, Error::InvalidRequest(_)), "got {err:?}");
    }

    #[test]
    fn read_pin_rejects_an_empty_line() {
        let mut input = Cursor::new(b"\n");
        let mut out = Vec::new();
        let err = read_pin(&mut input, "", &mut out).expect_err("an empty PIN must fail");
        assert!(matches!(err, Error::InvalidRequest(_)), "got {err:?}");
    }

    #[test]
    fn read_pin_rejects_end_of_input_without_a_line() {
        let mut input = Cursor::new(&b""[..]);
        let mut out = Vec::new();
        let err = read_pin(&mut input, "", &mut out).expect_err("EOF must fail");
        match err {
            Error::InvalidRequest(message) => {
                assert!(
                    message.contains("stdin"),
                    "explains where the PIN comes from: {message}"
                );
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
    }

    #[test]
    fn read_pin_never_writes_the_pin_when_the_prompt_is_empty() {
        let mut input = Cursor::new(b"secret-pin\n");
        let mut out = Vec::new();
        let pin = read_pin(&mut input, "", &mut out).expect("read PIN");
        assert_eq!(pin.as_str(), "secret-pin");
        assert!(
            out.is_empty(),
            "an empty prompt writes nothing: {:?}",
            text(&out)
        );
    }

    #[test]
    fn read_pin_never_buffers_more_than_the_length_limit() {
        let mut line = "d".repeat(10_000);
        line.push('\n');
        let mut input = Cursor::new(line.into_bytes());
        let mut out = Vec::new();
        let err = read_pin(&mut input, "", &mut out).expect_err("an oversized PIN must fail");
        assert!(matches!(err, Error::InvalidRequest(_)), "got {err:?}");
        assert_eq!(
            input.position(),
            (MAX_PIN_LEN + 2) as u64,
            "reads at most MAX_PIN_LEN + the line ending"
        );
    }

    /// The non-TTY branch of the binary feeds stdin to [`read_pin`]; the TTY
    /// branch (`rpassword::prompt_password`) cannot be automated without a
    /// pseudo-terminal, so this is the path covered by tests.
    #[test]
    fn read_pin_covers_the_pipe_path_used_when_stdin_is_not_a_terminal() {
        let mut input = Cursor::new(b"pipe-pin\n");
        let mut out = Vec::new();
        let pin = read_pin(&mut input, "", &mut out).expect("read PIN from a pipe");
        assert_eq!(pin.as_str(), "pipe-pin");
        assert!(out.is_empty(), "a piped PIN writes no prompt");
    }

    #[test]
    fn validate_pin_accepts_the_bounds_and_rejects_out_of_range_pins() {
        validate_pin(&"a".repeat(MIN_PIN_LEN)).expect("4 characters");
        validate_pin(&"b".repeat(MAX_PIN_LEN)).expect("128 characters");

        let err = validate_pin("abc").expect_err("3 characters must fail");
        match err {
            Error::InvalidRequest(message) => {
                assert!(message.contains('4'), "names the minimum: {message}");
                assert!(message.contains("128"), "names the maximum: {message}");
                assert!(!message.contains("abc"), "never echoes the PIN: {message}");
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
    }

    // ---- migrate ----------------------------------------------------------

    #[test]
    fn migrate_encrypts_every_cleartext_key_and_reports_counts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);
        assert_eq!(row_counts(&path), (2, 0), "v1 keeps both keys in the clear");

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");

        let report = text(&out);
        assert!(
            report.contains("migrated: 2"),
            "counts the migrated rows: {report:?}"
        );
        assert!(
            report.contains("skipped: 0"),
            "nothing is skipped: {report:?}"
        );

        assert_eq!(
            store.migration_status().expect("status").schema_version,
            3,
            "the schema version is bumped to v3"
        );
        drop(store);

        assert_eq!(
            row_counts(&path),
            (0, 2),
            "no cleartext key remains and every row is encrypted"
        );
        assert!(
            config_value(&path, "kdf_salt").is_some(),
            "kdf_salt is stored"
        );
        assert!(config_value(&path, "canary").is_some(), "canary is stored");
    }

    #[test]
    fn migrate_is_idempotent_on_an_encrypted_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("first migration");
        let before = blobs(&path);

        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("second migration");
        let report = text(&out);
        assert!(
            report.contains("migrated: 0"),
            "a second migration rewrites nothing: {report:?}"
        );
        assert_eq!(blobs(&path), before, "ciphertexts are byte-identical");
    }

    #[test]
    fn migrate_with_a_wrong_pin_leaves_the_encrypted_store_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");
        let before = blobs(&path);

        let mut out = Vec::new();
        let err = migrate(&mut store, "0000", &mut out).expect_err("wrong PIN must fail");
        assert!(matches!(err, Error::InvalidPin), "got {err:?}");
        assert!(out.is_empty(), "nothing is reported on failure");
        assert_eq!(blobs(&path), before, "the database is untouched");
    }

    // ---- rotate -----------------------------------------------------------

    #[test]
    fn rotate_swaps_the_pin_used_to_open_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");

        let mut out = Vec::new();
        rotate(&mut store, PIN, NEW_PIN, &mut out).expect("rotate");
        assert!(
            text(&out).contains("PIN rotated"),
            "reports the rotation: {:?}",
            text(&out)
        );

        store.unlock(NEW_PIN).expect("the new PIN opens the store");
        let err = store
            .unlock(PIN)
            .expect_err("the old PIN must stop working");
        assert!(matches!(err, Error::InvalidPin), "got {err:?}");
    }

    #[test]
    fn rotate_with_a_wrong_current_pin_leaves_the_store_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");
        let before = blobs(&path);

        let mut out = Vec::new();
        let err = rotate(&mut store, "0000", NEW_PIN, &mut out).expect_err("wrong old PIN");
        assert!(matches!(err, Error::InvalidPin), "got {err:?}");
        assert_eq!(blobs(&path), before, "the database is untouched");
        store.unlock(PIN).expect("the old PIN still works");
    }

    /// Adds a credential row that never had key material (a v1 leftover), so
    /// `list()` counts one row more than there are blobs to re-encrypt.
    fn insert_keyless_row(path: &Path) {
        let conn = rusqlite::Connection::open(path).expect("raw open");
        conn.execute(
            "INSERT INTO credentials
                 (credential_id, rp_id, rp_name, user_id, user_name,
                  private_key_der, encrypted_blob, created_at)
             VALUES (?1, ?2, 'Example', x'75', 'legacy', NULL, NULL, '2024-01-01T00:00:00Z')",
            rusqlite::params![vec![0xcc_u8; 32], RP],
        )
        .expect("insert keyless row");
    }

    #[test]
    fn rotate_reports_the_encrypted_blob_count_not_the_row_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");
        insert_keyless_row(&path);
        assert_eq!(
            store.list().expect("list").len(),
            3,
            "three rows but only two hold an encrypted blob"
        );

        let mut out = Vec::new();
        rotate(&mut store, PIN, NEW_PIN, &mut out).expect("rotate");
        let report = text(&out);
        assert!(
            report.contains("re-encrypted 2 credentials"),
            "reports the blobs actually re-sealed: {report:?}"
        );
    }

    #[test]
    fn rotate_rejects_an_out_of_range_new_pin_before_touching_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("credentials.db");
        seed_v1(&path);

        let mut store = CredentialStore::open(&path).expect("reopen v1");
        let mut out = Vec::new();
        migrate(&mut store, PIN, &mut out).expect("migrate");
        let before = blobs(&path);

        let mut out = Vec::new();
        let err = rotate(&mut store, PIN, "abc", &mut out).expect_err("3-character new PIN");
        assert!(matches!(err, Error::InvalidRequest(_)), "got {err:?}");
        assert!(out.is_empty(), "nothing is reported on failure");
        assert_eq!(blobs(&path), before, "the database is untouched");
        store.unlock(PIN).expect("the old PIN still works");
    }
}
